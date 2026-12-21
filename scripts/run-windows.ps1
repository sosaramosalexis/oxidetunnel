# Background launcher used by the "oxidetunnel" Windows scheduled task.
# Reads the config file (KEY=VALUE lines), starts oxidetunnel hidden, and waits
# for it so Task Scheduler knows whether it exited and can restart it.
param(
    [string]$ConfigPath = (Join-Path $env:APPDATA 'oxidetunnel\oxidetunnel.env')
)

$ErrorActionPreference = 'Stop'
# Works both from an installed copy (oxidetunnel.exe next to this script) and from
# the repository (scripts\run-windows.ps1 -> ..\target\release\oxidetunnel.exe).
$exe = Join-Path $PSScriptRoot 'oxidetunnel.exe'
if (-not (Test-Path $exe)) {
    $root = Split-Path -Parent $PSScriptRoot
    $exe = Join-Path $root 'target\release\oxidetunnel.exe'
} else {
    $root = $PSScriptRoot
}
if (-not (Test-Path $exe)) { throw "oxidetunnel.exe not found at $exe (build with: cargo build --release)" }

$logDir = Join-Path $env:LOCALAPPDATA 'oxidetunnel'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$outLog = Join-Path $logDir 'oxidetunnel.log'
$errLog = Join-Path $logDir 'oxidetunnel.err.log'

if (Test-Path $ConfigPath) {
    foreach ($line in Get-Content -Path $ConfigPath) {
        $text = $line.Trim()
        if (-not $text -or $text.StartsWith('#')) { continue }
        $separator = $text.IndexOf('=')
        if ($separator -lt 1) { continue }
        $key = $text.Substring(0, $separator).Trim()
        $value = $text.Substring($separator + 1).Trim()
        if ($value.Length -ge 2 -and (($value.StartsWith('"') -and $value.EndsWith('"')) -or ($value.StartsWith("'") -and $value.EndsWith("'")))) {
            $value = $value.Substring(1, $value.Length - 2)
        }
        [Environment]::SetEnvironmentVariable($key, $value, 'Process')
    }
} else {
    throw "config file not found: $ConfigPath (run scripts\install-windows.ps1 first)"
}

$process = Start-Process -FilePath $exe -WorkingDirectory $root -RedirectStandardOutput $outLog -RedirectStandardError $errLog -WindowStyle Hidden -PassThru
$process.WaitForExit()
exit $process.ExitCode
