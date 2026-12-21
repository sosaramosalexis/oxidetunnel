# Stops oxidetunnel and removes the "oxidetunnel" scheduled task (run by the uninstaller).
$ErrorActionPreference = 'SilentlyContinue'
$taskName = 'oxidetunnel'
Stop-ScheduledTask -TaskName $taskName
Get-Process -Name 'oxidetunnel', 'oxidetunnel-app' |
    ForEach-Object { Stop-Process -Id $_.Id -Force }
Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
exit 0
