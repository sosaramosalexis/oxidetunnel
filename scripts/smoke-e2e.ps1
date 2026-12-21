# End-to-end check through the hosted OpenTunnel relay:
#   TLS to https://<route>.<id>.opentunnel.xyz  -> relay -> oxidetunnel -> local echo server
# Usage:
#   $env:OXIDETUNNEL_ACCESS_KEY = '...'
#   powershell -ExecutionPolicy Bypass -File scripts\smoke-e2e.ps1 -HostName vpn.<id>.opentunnel.xyz
param(
    [Parameter(Mandatory = $true)][string]$HostName,
    [int]$EchoPort = 18081
)
$ErrorActionPreference = 'Stop'

if (-not $env:OXIDETUNNEL_ACCESS_KEY) { throw 'Set $env:OXIDETUNNEL_ACCESS_KEY first (same password oxidetunnel uses).' }
$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root 'target\release\oxidetunnel.exe'
if (-not (Test-Path $exe)) { throw "Build first: cargo build --release (looked for $exe)" }

$echo = Start-Job -ScriptBlock {
    param($port)
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $port)
    $listener.Start()
    try {
        $client = $listener.AcceptTcpClient()
        $stream = $client.GetStream()
        $buffer = New-Object byte[] 1024
        $read = $stream.Read($buffer, 0, $buffer.Length)
        $stream.Write($buffer, 0, $read)
        $stream.Flush()
        Start-Sleep -Milliseconds 200
        $client.Close()
    } finally {
        $listener.Stop()
    }
} -ArgumentList $EchoPort

$out = Join-Path $env:TEMP 'vpnexit-e2e-out.txt'
$err = Join-Path $env:TEMP 'vpnexit-e2e-err.txt'
Remove-Item $out, $err -ErrorAction SilentlyContinue
$proc = Start-Process -FilePath $exe -WorkingDirectory $root -RedirectStandardOutput $out -RedirectStandardError $err -PassThru -NoNewWindow

try {
    $deadline = (Get-Date).AddSeconds(60)
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Milliseconds 500
        if ((Test-Path $out) -and ((Get-Content $out -Raw -ErrorAction SilentlyContinue) -match 'tunnel ready')) { break }
        if ($proc.HasExited) { break }
    }
    if (-not ((Get-Content $out -Raw -ErrorAction SilentlyContinue) -match 'tunnel ready')) {
        throw "oxidetunnel did not become ready. stderr: $(Get-Content $err -Raw -ErrorAction SilentlyContinue)"
    }
    Start-Sleep -Milliseconds 500

    # The printed phone-setup URL must serve the profile through the relay.
    $readyText = Get-Content $out -Raw
    if ($readyText -notmatch 'phone setup\s*:\s*(https://\S+)') {
        throw "oxidetunnel did not print a phone setup URL. stdout: $readyText"
    }
    $setupUrl = $Matches[1]
    $profileResponse = Invoke-WebRequest -UseBasicParsing -Uri $setupUrl -TimeoutSec 20
    if ($profileResponse.StatusCode -ne 200) { throw "setup URL returned HTTP $($profileResponse.StatusCode)" }
    $profile = $profileResponse.Content | ConvertFrom-Json
    if ($profile.outbounds[0].server -ne $HostName) { throw "setup profile points at '$($profile.outbounds[0].server)'" }
    if ($profile.outbounds[0].password -ne $env:OXIDETUNNEL_ACCESS_KEY) { throw 'setup profile has the wrong access key' }
    Write-Host "PASS: phone setup URL serves the sing-box profile ($setupUrl)"
    try {
        Invoke-WebRequest -UseBasicParsing -Uri ($setupUrl -replace '/[0-9a-f]{32}$', '/00000000000000000000000000000000') -TimeoutSec 20 | Out-Null
        throw 'a wrong setup token was accepted'
    } catch {
        if ($_.Exception.Response -and [int]$_.Exception.Response.StatusCode -ne 404) { throw }
        Write-Host 'PASS: wrong setup token gets 404'
    }

    $key = (& $exe --hash-password $env:OXIDETUNNEL_ACCESS_KEY).Trim()
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $tcp = [System.Net.Sockets.TcpClient]::new($HostName, 443)
    $tcp.ReceiveTimeout = 15000
    $tcp.SendTimeout = 10000
    $ssl = [System.Net.Security.SslStream]::new($tcp.GetStream(), $false)
    $ssl.AuthenticateAsClient($HostName)
    Write-Host "TLS established with $HostName (certificate subject: $($ssl.RemoteCertificate.Subject))"

    $payload = 'hello-through-the-public-tunnel'
    $bytes = New-Object System.Collections.Generic.List[byte]
    $bytes.AddRange([Text.Encoding]::ASCII.GetBytes($key))
    $bytes.AddRange([byte[]]@(13, 10, 1, 1, 127, 0, 0, 1, [byte]($EchoPort -shr 8), [byte]($EchoPort -band 0xff), 13, 10))
    $bytes.AddRange([Text.Encoding]::UTF8.GetBytes($payload))
    $ssl.Write($bytes.ToArray(), 0, $bytes.Count)
    $ssl.Flush()

    $buffer = New-Object byte[] 4096
    $read = $ssl.Read($buffer, 0, $buffer.Length)
    $response = if ($read -gt 0) { [Text.Encoding]::UTF8.GetString($buffer, 0, $read) } else { '' }
    if ($response -ne $payload) { throw "unexpected response through tunnel: '$response'" }
    Write-Host 'PASS: public TLS URL -> relay -> oxidetunnel -> echo server -> back'
    $ssl.Dispose()
    $tcp.Close()
} finally {
    if (-not $proc.HasExited) { $proc.Kill() }
    Stop-Job $echo -ErrorAction SilentlyContinue | Out-Null
    Remove-Job $echo -Force -ErrorAction SilentlyContinue
}
