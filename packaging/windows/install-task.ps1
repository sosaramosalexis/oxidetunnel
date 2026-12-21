# Registers and starts the "oxidetunnel" background task for an installed copy of the app.
# Shipped next to oxidetunnel.exe in the install folder; run by the installer when the
# "autostart" task is selected (or manually from an elevated/normal PowerShell).
param([string]$Name = '')

$ErrorActionPreference = 'Stop'
$appDir = $PSScriptRoot
$launcher = Join-Path $appDir 'run-windows.ps1'
$exe = Join-Path $appDir 'oxidetunnel.exe'
if (-not (Test-Path $exe)) { throw "oxidetunnel.exe not found in $appDir" }
if (-not (Test-Path $launcher)) { throw "run-windows.ps1 not found in $appDir" }

$user = "$env:USERDOMAIN\$env:USERNAME"
$configDir = Join-Path $env:APPDATA 'oxidetunnel'
$configPath = Join-Path $configDir 'oxidetunnel.env'
New-Item -ItemType Directory -Force -Path $configDir | Out-Null

if (-not (Test-Path $configPath)) {
    $chars = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'
    $key = -join (1..32 | ForEach-Object { $chars[(Get-Random -Maximum $chars.Length)] })
    $profileName = if ($Name) { $Name } else { 'vpn' }
    @(
        '# oxidetunnel configuration (keep this file private).',
        '# After editing, restart the task:  Stop-ScheduledTask oxidetunnel; Start-ScheduledTask oxidetunnel',
        "OXIDETUNNEL_ACCESS_KEY=$key",
        "OXIDETUNNEL_NAME=$profileName",
        'OXIDETUNNEL_ROUTE=vpn',
        'OXIDETUNNEL_PROFILE=vpn',
        'OXIDETUNNEL_LISTEN=127.0.0.1:1080',
        'OXIDETUNNEL_UI=127.0.0.1:8787'
    ) | Set-Content -Path $configPath -Encoding ASCII
    & icacls.exe $configPath /inheritance:r /grant:r "${user}:(R,W)" | Out-Null
}

$taskName = 'oxidetunnel'
$action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" `
    -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$launcher`"" `
    -WorkingDirectory $appDir
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 10 -RestartInterval (New-TimeSpan -Minutes 1) `
    -MultipleInstances IgnoreNew -StartWhenAvailable
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings `
    -Description 'OxideTunnel: VPN-style exit proxy over OpenTunnel' -Force | Out-Null

# Restart so the new binary and config take effect.
Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
Get-Process -Name 'oxidetunnel' -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue }
Start-Sleep -Milliseconds 900
Start-ScheduledTask -TaskName $taskName
