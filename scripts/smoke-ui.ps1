# Smoke-tests the dashboard and live password rotation without OpenTunnel
# (--local-only). Usage: powershell -ExecutionPolicy Bypass -File scripts\smoke-ui.ps1
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root 'target\release\oxidetunnel.exe'
if (-not (Test-Path $exe)) { throw "Build first: cargo build --release (looked for $exe)" }

$password = 'ui-test-password'
$echoPort = 18082
$proxyPort = 11080
$uiPort = 18787
$base = "http://127.0.0.1:$uiPort"

$echo = Start-Job -ScriptBlock {
    param($port)
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $port)
    $listener.Start()
    try {
        # Poll instead of blocking in AcceptTcpClient so Stop-Job can interrupt
        # this job during cleanup.
        while ($true) {
            if ($listener.Pending()) {
                $client = $listener.AcceptTcpClient()
                try {
                    $stream = $client.GetStream()
                    $buffer = New-Object byte[] 1024
                    $read = $stream.Read($buffer, 0, $buffer.Length)
                    if ($read -gt 0) { $stream.Write($buffer, 0, $read); $stream.Flush() }
                } catch {} finally { $client.Close() }
            } else {
                Start-Sleep -Milliseconds 40
            }
        }
    } finally {
        $listener.Stop()
    }
} -ArgumentList $echoPort

$out = Join-Path $env:TEMP 'vpnexit-ui-out.txt'
$err = Join-Path $env:TEMP 'vpnexit-ui-err.txt'
Remove-Item $out, $err -ErrorAction SilentlyContinue
$psi = [System.Diagnostics.ProcessStartInfo]::new()
$psi.FileName = $exe
$psi.Arguments = "--local-only --listen 127.0.0.1:$proxyPort --ui 127.0.0.1:$uiPort --no-open"
$psi.WorkingDirectory = $root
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
    # Wait for the dashboard to come up.
    $deadline = (Get-Date).AddSeconds(20)
    $status = $null
    while ((Get-Date) -lt $deadline) {
        try {
            $status = Invoke-RestMethod -Uri "$base/api/status" -TimeoutSec 2
            if ($status) { break }
        } catch { Start-Sleep -Milliseconds 300 }
    }
    if (-not $status) { throw "dashboard did not start. stderr: $(Get-Content $err -Raw -ErrorAction SilentlyContinue)" }

    $html = (Invoke-WebRequest -UseBasicParsing -Uri "$base/" -TimeoutSec 5).Content
    if ($html -notmatch '<title>OxideTunnel</title>' -or $html -notmatch 'id="powerBtn"') { throw 'dashboard HTML not served at /' }
    Write-Host 'PASS: dashboard page and /api/status served'

    if ($status.bridge -ne 'local-only') { throw "unexpected bridge state '$($status.bridge)'" }
    if ($status.name -ne 'vpn') { throw "status does not report the default profile name (got '$($status.name)')" }
    if ($status.access_key -ne $password) { throw 'status does not report the configured access key' }
    if ($status.devices.Count -ne 1) { throw 'local-only mode should start with one device profile' }
    if ($status.devices[0].access_key -ne $password) { throw 'the first device should carry the configured access key' }
    $lan = Invoke-RestMethod -Uri "$base/api/lan" -TimeoutSec 10
    if ($null -eq $lan.devices) { throw '/api/lan did not return a devices array' }
    Write-Host "PASS: /api/lan returns $($lan.count) neighbor device(s)"
    if ($status.qr_available -ne $false) { throw 'local-only mode should not offer a QR' }
    Write-Host 'PASS: status reports local-only mode and the configured password'

    try {
        Invoke-WebRequest -UseBasicParsing -Uri "$base/api/devices/missing/qr.svg" -TimeoutSec 5 | Out-Null
        throw 'qr.svg should be 404 without a setup link'
    } catch {
        if (-not $_.Exception.Response -or [int]$_.Exception.Response.StatusCode -ne 404) { throw }
        Write-Host 'PASS: per-device qr.svg is 404 without an active setup link'
    }

    try {
        Invoke-WebRequest -UseBasicParsing -Method Post -Uri "$base/api/devices" -ContentType 'application/json' -Body '{"name":"tablet"}' -TimeoutSec 5 | Out-Null
        throw 'device changes without X-OxideTunnel header should be rejected'
    } catch {
        if (-not $_.Exception.Response -or [int]$_.Exception.Response.StatusCode -ne 403) { throw }
        Write-Host 'PASS: device changes without the X-OxideTunnel header are rejected (403)'
    }

    $withDevice = Invoke-RestMethod -Method Post -Uri "$base/api/devices" -Headers @{ 'X-OxideTunnel' = '1' } -ContentType 'application/json' -Body '{"name":"tablet"}' -TimeoutSec 5
    if ($withDevice.devices.Count -ne 2) { throw 'adding a device did not add a second profile' }
    $tablet = $withDevice.devices | Where-Object { $_.name -eq 'tablet' }
    if (-not $tablet -or $tablet.access_key.Length -ne 32 -or $tablet.access_key -eq $password) {
        throw 'new device did not get its own 32-character access key'
    }
    Write-Host 'PASS: adding a device creates an independent 32-character access key'

    try {
        Invoke-WebRequest -UseBasicParsing -Method Post -Uri "$base/api/devices/rotate" -ContentType 'application/json' -Body "{`"id`":`"$($tablet.id)`"}" -TimeoutSec 5 | Out-Null
        throw 'rotation without X-OxideTunnel header should be rejected'
    } catch {
        if (-not $_.Exception.Response -or [int]$_.Exception.Response.StatusCode -ne 403) { throw }
        Write-Host 'PASS: rotation without the X-OxideTunnel header is rejected (403)'
    }

    $rotated = Invoke-RestMethod -Method Post -Uri "$base/api/devices/rotate" -Headers @{ 'X-OxideTunnel' = '1' } -ContentType 'application/json' -Body "{`"id`":`"$($tablet.id)`"}" -TimeoutSec 5
    $rotatedTablet = $rotated.devices | Where-Object { $_.id -eq $tablet.id }
    if (-not $rotatedTablet -or $rotatedTablet.access_key.Length -ne 32 -or $rotatedTablet.access_key -eq $tablet.access_key) { throw 'rotation did not produce a new 32-character access key' }
    $primary = $rotated.devices | Where-Object { $_.id -ne $tablet.id }
    if ($primary.access_key -ne $password) { throw 'rotating one device changed another device key' }
    Write-Host 'PASS: rotating one device replaces only its own access key'

    $oldKey = (& $exe --hash-password $tablet.access_key).Trim()
    $newKey = (& $exe --hash-password $rotatedTablet.access_key).Trim()
    $ok = Invoke-Exit $newKey 'hello-after-rotation'
    if ($ok -ne 'hello-after-rotation') { throw "new access key did not authenticate: got '$ok'" }
    Write-Host 'PASS: new access key authenticates new connections'
    $bad = Invoke-Exit $oldKey 'should-not-arrive'
    if ($bad -ne '') { throw 'old access key still authenticates after rotation' }
    Write-Host 'PASS: old access key is rejected after rotation'

    # --- VPN on/off switch ---
    try {
        Invoke-WebRequest -UseBasicParsing -Method Post -Uri "$base/api/vpn/off" -TimeoutSec 5 | Out-Null
        throw 'vpn/off without X-OxideTunnel header should be rejected'
    } catch {
        if (-not $_.Exception.Response -or [int]$_.Exception.Response.StatusCode -ne 403) { throw }
        Write-Host 'PASS: VPN switch without the X-OxideTunnel header is rejected (403)'
    }
    $off = Invoke-RestMethod -Method Post -Uri "$base/api/vpn/off" -Headers @{ 'X-OxideTunnel' = '1' } -TimeoutSec 5
    if ($off.enabled -ne $false -or $off.bridge -ne 'off') { throw 'VPN did not switch off' }
    Write-Host 'PASS: POST /api/vpn/off switches the VPN off'
    $blocked = Invoke-Exit $newKey 'while-off'
    if ($blocked -ne '') { throw 'a connection was relayed while the VPN was off' }
    Write-Host 'PASS: connections are refused while the VPN is off'
    $on = Invoke-RestMethod -Method Post -Uri "$base/api/vpn/on" -Headers @{ 'X-OxideTunnel' = '1' } -TimeoutSec 5
    if ($on.enabled -ne $true) { throw 'VPN did not switch on' }
    Write-Host 'PASS: POST /api/vpn/on switches the VPN on'
    $again = Invoke-Exit $newKey 'hello-after-on'
    if ($again -ne 'hello-after-on') { throw "connection after switching on failed: got '$again'" }
    Write-Host 'PASS: new connections work again after switching on'
} finally {
    if (-not $proc.HasExited) { $proc.Kill() }
    Stop-Job $echo -ErrorAction SilentlyContinue | Out-Null
    Remove-Job $echo -Force -ErrorAction SilentlyContinue
}
