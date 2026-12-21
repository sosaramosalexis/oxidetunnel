# Smoke-tests oxidetunnel's local exit-proxy listener without touching OpenTunnel.
# Usage: powershell -ExecutionPolicy Bypass -File scripts\smoke-local.ps1
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root 'target\release\oxidetunnel.exe'
if (-not (Test-Path $exe)) { $exe = Join-Path $root 'target\debug\oxidetunnel.exe' }
if (-not (Test-Path $exe)) { throw "Build first: cargo build --release (looked for $exe)" }

$password = 'smoke-test-password'
$echoPort = 18081
$proxyPort = 18080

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
} -ArgumentList $echoPort

$psi = [System.Diagnostics.ProcessStartInfo]::new()
$psi.FileName = $exe
$psi.Arguments = "--local-only --listen 127.0.0.1:$proxyPort"
$psi.UseShellExecute = $false
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$psi.Environment['OXIDETUNNEL_ACCESS_KEY'] = $password
$proc = [System.Diagnostics.Process]::Start($psi)

function Invoke-Exit([string]$authKey, [string]$payload) {
    $client = [System.Net.Sockets.TcpClient]::new('127.0.0.1', $proxyPort)
    $client.ReceiveTimeout = 3000
    $stream = $client.GetStream()
    $bytes = New-Object System.Collections.Generic.List[byte]
    $bytes.AddRange([Text.Encoding]::ASCII.GetBytes($authKey))
    $bytes.AddRange([byte[]]@(13, 10, 1, 1, 127, 0, 0, 1, [byte]($echoPort -shr 8), [byte]($echoPort -band 0xff), 13, 10))
    $bytes.AddRange([Text.Encoding]::UTF8.GetBytes($payload))
    $stream.Write($bytes.ToArray(), 0, $bytes.Count)
    $stream.Flush()
    $buffer = New-Object byte[] 4096
    try { $read = $stream.Read($buffer, 0, $buffer.Length) } catch { $read = 0 }
    $client.Close()
    if ($read -le 0) { return '' }
    return [Text.Encoding]::UTF8.GetString($buffer, 0, $read)
}

try {
    Start-Sleep -Milliseconds 1500
    $key = (& $exe --hash-password $password).Trim()
    if ($key.Length -ne 56) { throw "unexpected hash output: '$key'" }

    $ok = Invoke-Exit $key 'hello-through-exit'
    if ($ok -ne 'hello-through-exit') { throw "echo through exit proxy failed: got '$ok'" }
    Write-Host 'PASS: authenticated CONNECT relays bytes both ways'

    $bad = Invoke-Exit ('0' * 56) 'should-not-arrive'
    if ($bad -ne '') { throw "wrong password was not rejected: got '$bad'" }
    Write-Host 'PASS: wrong password is rejected'
} finally {
    if (-not $proc.HasExited) { $proc.Kill() }
    Stop-Job $echo -ErrorAction SilentlyContinue | Out-Null
    Remove-Job $echo -Force -ErrorAction SilentlyContinue
}
