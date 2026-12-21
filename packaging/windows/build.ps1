# Builds the Windows engine, desktop app, and installer into dist\.
#
#   powershell -ExecutionPolicy Bypass -File packaging\windows\build.ps1
#
# Requirements: Rust (MSVC toolchain), Windows SDK (rc.exe for the icon/version
# resources), Inno Setup 6 (ISCC.exe, per-user install is fine).
param([switch]$SkipBuild)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)

$isccCandidates = @(
    (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe'),
    'C:\Program Files (x86)\Inno Setup 6\ISCC.exe',
    'C:\Program Files\Inno Setup 6\ISCC.exe'
) | Where-Object { Test-Path $_ }
$iscc = $isccCandidates | Select-Object -First 1
if (-not $iscc) {
    $command = Get-Command ISCC.exe -ErrorAction SilentlyContinue
    if ($command) { $iscc = $command.Source }
}
if (-not $iscc) { throw 'Inno Setup 6 (ISCC.exe) not found. Install it from https://jrsoftware.org/isdl.php or add ISCC.exe to PATH.' }

Push-Location $root
try {
    if (-not $SkipBuild) {
        Write-Host '==> Building engine (oxidetunnel.exe)...'
        cargo build --release --bin oxidetunnel
        if ($LASTEXITCODE -ne 0) { throw 'engine build failed' }
        Write-Host '==> Building desktop app (oxidetunnel-app.exe)...'
        cargo build --release --features gui --bin oxidetunnel-app
        if ($LASTEXITCODE -ne 0) { throw 'app build failed' }
    }

    $stage = Join-Path $root 'dist\stage'
    if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
    New-Item -ItemType Directory -Force -Path $stage | Out-Null
    Copy-Item 'target\release\oxidetunnel.exe' $stage
    Copy-Item 'target\release\oxidetunnel-app.exe' $stage
    Copy-Item 'scripts\run-windows.ps1' $stage
    Copy-Item 'packaging\windows\install-task.ps1' $stage
    Copy-Item 'packaging\windows\remove-task.ps1' $stage
    Copy-Item 'assets\oxidetunnel.ico' $stage

    Write-Host '==> Building installer with Inno Setup...'
    & $iscc (Join-Path $root 'packaging\windows\oxidetunnel.iss')
    if ($LASTEXITCODE -ne 0) { throw 'Inno Setup failed' }

    $installer = Get-ChildItem (Join-Path $root 'dist\oxidetunnel-setup-*.exe') |
        Sort-Object LastWriteTime | Select-Object -Last 1
    if (-not $installer) { throw 'installer was not produced' }
    Write-Host "Built $($installer.FullName) ($([math]::Round($installer.Length / 1MB, 1)) MB)"
} finally {
    Pop-Location
}
