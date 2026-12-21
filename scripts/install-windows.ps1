# Installs oxidetunnel as a background task on Windows (Task Scheduler).
#
#   powershell -ExecutionPolicy Bypass -File scripts\install-windows.ps1 -Name home
#   powershell -ExecutionPolicy Bypass -File scripts\install-windows.ps1 -Name work -Ui 0.0.0.0:8787
#
# What it does:
#   - creates %APPDATA%\oxidetunnel\oxidetunnel.env (access key, dashboard password, labels);
#     an existing config is kept, so re-running updates the task without changing secrets
#   - registers the scheduled task "oxidetunnel" to start hidden at your logon and restart
#     if it exits (no console window, no need to keep a terminal open)
#   - stops any running oxidetunnel and starts the task now
#   - logs go to %LOCALAPPDATA%\oxidetunnel\oxidetunnel.log and oxidetunnel.err.log
#
# Removing it: powershell -ExecutionPolicy Bypass -File scripts\uninstall-windows.ps1
param(
    [string]$Name = '',
    [string]$Route = '',
    [string]$Profile = '',
    [string]$Listen = '',
    [string]$Ui = '',
    [string]$UiPassword = '',
    [string]$Password = '',
    [switch]$ResetConfig
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root 'target\release\oxidetunnel.exe'
$launcher = Join-Path $PSScriptRoot 'run-windows.ps1'
$configDir = Join-Path $env:APPDATA 'oxidetunnel'
$configPath = Join-Path $configDir 'oxidetunnel.env'
$taskName = 'oxidetunnel'

function New-RandomKey([int]$Length) {
    $chars = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'
    -join (1..$Length | ForEach-Object { $chars[(Get-Random -Maximum $chars.Length)] })
}

if (-not (Test-Path $exe)) {
    Write-Host '==> Building oxidetunnel (release)...'
    Push-Location $root
    try { cargo build --release } finally { Pop-Location }
    if (-not (Test-Path $exe)) { throw "build did not produce $exe" }
}

# --- 1. Config file (kept on re-run unless -ResetConfig) ---------------------
New-Item -ItemType Directory -Force -Path $configDir | Out-Null
$existing = @{}
if ((Test-Path $configPath) -and -not $ResetConfig) {
    foreach ($line in Get-Content -Path $configPath) {
        $text = $line.Trim()
        if (-not $text -or $text.StartsWith('#')) { continue }
        $separator = $text.IndexOf('=')
        if ($separator -gt 0) { $existing[$text.Substring(0, $separator).Trim()] = $text.Substring($separator + 1).Trim() }
    }
}
function Pick([string]$value, [string]$key, [string]$fallback) {
    if ($value) { return $value }
    if ($existing.ContainsKey($key) -and $existing[$key]) { return $existing[$key] }
    return $fallback
}

$routeValue = Pick $Route 'OXIDETUNNEL_ROUTE' 'vpn'
$nameValue = Pick $Name 'OXIDETUNNEL_NAME' $routeValue
$profileValue = Pick $Profile 'OXIDETUNNEL_PROFILE' 'vpn'
$listenValue = Pick $Listen 'OXIDETUNNEL_LISTEN' '127.0.0.1:1080'
$uiValue = Pick $Ui 'OXIDETUNNEL_UI' '127.0.0.1:8787'
$accessKey = Pick $Password 'OXIDETUNNEL_ACCESS_KEY' (New-RandomKey 32)
$uiPasswordValue = if ($UiPassword) { $UiPassword } elseif ($existing['OXIDETUNNEL_UI_PASSWORD']) { $existing['OXIDETUNNEL_UI_PASSWORD'] } else { '' }
$uiHost = ($uiValue -split ':')[0]
if ($uiValue -and $uiHost -ne '127.0.0.1' -and $uiHost -ne 'localhost' -and $uiHost -ne '::1' -and -not $uiPasswordValue) {
    $uiPasswordValue = New-RandomKey 20
    Write-Host '==> Generated a dashboard login password (the dashboard is bound to a non-loopback address).'
}

$lines = @(
    '# oxidetunnel configuration (read by scripts\run-windows.ps1; keep this file private).',
    '# After editing, restart the task:  Stop-ScheduledTask oxidetunnel; Start-ScheduledTask oxidetunnel',
    "OXIDETUNNEL_ACCESS_KEY=$accessKey",
    "OXIDETUNNEL_NAME=$nameValue",
    "OXIDETUNNEL_ROUTE=$routeValue",
    "OXIDETUNNEL_PROFILE=$profileValue",
    "OXIDETUNNEL_LISTEN=$listenValue",
    "OXIDETUNNEL_UI=$uiValue"
)
if ($uiPasswordValue) { $lines += "OXIDETUNNEL_UI_PASSWORD=$uiPasswordValue" }
$lines += '# Optional:'
$lines += '# OPENTUNNEL_API=https://opentunnel.xyz'
Set-Content -Path $configPath -Value $lines -Encoding ASCII

# Only the current user may read the config (it holds the access key).
$user = "$env:USERDOMAIN\$env:USERNAME"
& icacls.exe $configPath /inheritance:r /grant:r "${user}:(R,W)" | Out-Null

# --- 2. Scheduled task --------------------------------------------------------
$action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" `
    -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$launcher`"" `
    -WorkingDirectory $root
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 10 -RestartInterval (New-TimeSpan -Minutes 1) `
    -MultipleInstances IgnoreNew -StartWhenAvailable

Write-Host "==> Registering scheduled task '$taskName' (starts at logon, hidden)..."
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings `
    -Description 'OxideTunnel: VPN-style exit proxy over OpenTunnel' -Force | Out-Null

# --- 3. (Re)start it now -------------------------------------------------------
Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
Get-Process -Name 'oxidetunnel' -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue }
Start-Sleep -Milliseconds 900
Start-ScheduledTask -TaskName $taskName

$outLog = Join-Path $env:LOCALAPPDATA 'oxidetunnel\oxidetunnel.log'
$deadline = (Get-Date).AddSeconds(60)
while ((Get-Date) -lt $deadline) {
    Start-Sleep -Milliseconds 700
    if ((Test-Path $outLog) -and ((Get-Content $outLog -Raw -Encoding UTF8 -ErrorAction SilentlyContinue) -match 'tunnel ready')) { break }
    if (-not (Get-Process -Name 'oxidetunnel' -ErrorAction SilentlyContinue)) {
        $state = (Get-ScheduledTask -TaskName $taskName).State
        if ($state -ne 'Running') { break }
    }
}

$proc = Get-Process -Name 'oxidetunnel' -ErrorAction SilentlyContinue | Select-Object -First 1
$ready = (Test-Path $outLog) -and ((Get-Content $outLog -Raw -Encoding UTF8 -ErrorAction SilentlyContinue) -match 'tunnel ready')
Write-Host ''
if ($proc -and $ready) {
    Write-Host "OxideTunnel is running in the background (PID $($proc.Id)) and starts automatically at logon."
} else {
    Write-Host "WARNING: oxidetunnel does not look ready yet. Check the logs:"
    Write-Host "  Get-Content `"$outLog`" -Tail 20"
    Write-Host "  Get-Content `"$(Join-Path $env:LOCALAPPDATA 'oxidetunnel\oxidetunnel.err.log')`" -Tail 20"
}
$publicUrl = (Get-Content $outLog -Encoding UTF8 -ErrorAction SilentlyContinue | Select-String -Pattern 'public URL\s*:\s*(\S+)' | Select-Object -First 1)
$profileName = (Get-Content $outLog -Encoding UTF8 -ErrorAction SilentlyContinue | Select-String -Pattern 'profile name\s*:\s*(\S+)' | Select-Object -First 1)
Write-Host ''
Write-Host "  Task      : $taskName  (Get-ScheduledTask $taskName | Format-List; logs in $env:LOCALAPPDATA\oxidetunnel)"
Write-Host "  Config    : $configPath"
if ($publicUrl) { Write-Host "  Tunnel    : $($publicUrl.Matches[0].Groups[1].Value)" }
if ($profileName) { Write-Host "  Profile   : $($profileName.Matches[0].Groups[1].Value)  (phone profile name from the QR code)" }
if ($uiValue) {
    Write-Host "  Dashboard : http://${uiValue}/   (bound address; use this PC's LAN IP or 127.0.0.1 with the port)"
}
if ($uiPasswordValue) {
    Write-Host "  Dashboard login: any username + password  $uiPasswordValue"
}
Write-Host ''
Write-Host '  Restart   : Stop-ScheduledTask oxidetunnel; Start-ScheduledTask oxidetunnel'
Write-Host '  Remove    : powershell -ExecutionPolicy Bypass -File scripts\uninstall-windows.ps1'
