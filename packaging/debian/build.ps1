# Builds the Ubuntu/Debian desktop package (.deb) into dist\.
#
#   powershell -ExecutionPolicy Bypass -File packaging\debian\build.ps1
#
# Requirements: WSL2 with an Ubuntu/Debian distro that has Rust (or run
# packaging/debian/build.sh directly on Ubuntu/Debian). No Rust is needed on
# Windows; cargo runs inside WSL.
param([switch]$SkipBuild)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$distro = if ($env:OXIDETUNNEL_WSL_DISTRO) { $env:OXIDETUNNEL_WSL_DISTRO } else { 'Ubuntu' }

function ConvertTo-WslPath([string]$path) {
    $p = $path -replace '\\', '/'
    if ($p -match '^([A-Za-z]):(.*)$') {
        return "/mnt/$($Matches[1].ToLower())$($Matches[2])"
    }
    return $p
}

$script = Join-Path $root 'packaging\debian\build.sh'
$wslScript = ConvertTo-WslPath $script
$skip = if ($SkipBuild) { '1' } else { '0' }

Push-Location $root
try {
    Write-Host "==> Building .deb in WSL distro '$distro'..."
    & wsl -d $distro -- env "OXIDETUNNEL_SKIP_BUILD=$skip" bash $wslScript
    if ($LASTEXITCODE -ne 0) { throw "Debian package build failed (wsl exit $LASTEXITCODE)" }

    $deb = Get-ChildItem (Join-Path $root 'dist\oxidetunnel_*.deb') |
        Sort-Object LastWriteTime | Select-Object -Last 1
    if (-not $deb) { throw '.deb was not produced' }
    Write-Host "Built $($deb.FullName) ($([math]::Round($deb.Length / 1MB, 1)) MB)"
} finally {
    Pop-Location
}
