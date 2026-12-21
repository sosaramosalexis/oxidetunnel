# Removes the oxidetunnel Windows scheduled task and stops the process.
#
#   powershell -ExecutionPolicy Bypass -File scripts\uninstall-windows.ps1            keep config + tunnel identity
#   powershell -ExecutionPolicy Bypass -File scripts\uninstall-windows.ps1 -Purge     also delete config + logs
param([switch]$Purge)

$ErrorActionPreference = 'Continue'
$taskName = 'oxidetunnel'

Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
Get-Process -Name 'oxidetunnel' -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue }
Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue

if ($Purge) {
    Remove-Item -Recurse -Force (Join-Path $env:APPDATA 'oxidetunnel') -ErrorAction SilentlyContinue
    Remove-Item -Recurse -Force (Join-Path $env:LOCALAPPDATA 'oxidetunnel') -ErrorAction SilentlyContinue
    Write-Host 'Removed the oxidetunnel task, process, config, and logs.'
} else {
    Write-Host 'Removed the oxidetunnel task and stopped the process.'
    Write-Host "Kept $env:APPDATA\oxidetunnel (config) and the tunnel identity in $env:USERPROFILE\.local\share\opentunnel."
}
Write-Host 'To delete the tunnel on the OpenTunnel relay, run before purging:'
Write-Host '  $env:OXIDETUNNEL_ACCESS_KEY = "<access key>"; .\target\release\oxidetunnel.exe --delete-tunnel'
