param(
    [string]$Version = '',
    [string]$KeyPath = '',
    [string]$Ref = 'HEAD',
    [string]$Signer = '',
    [switch]$SkipBuild
)

$ErrorActionPreference = 'Stop'

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$cargoToml = Join-Path $root 'Cargo.toml'

if (-not $Version) {
    $match = [regex]::Match(
        (Get-Content -Raw -LiteralPath $cargoToml),
        '(?m)^version\s*=\s*"([^"]+)"'
    )
    if (-not $match.Success) { throw "Could not read the version from $cargoToml" }
    $Version = $match.Groups[1].Value
}

if (-not $KeyPath) { $KeyPath = $env:OXIDETUNNEL_SIGNING_KEY }
if (-not $KeyPath) {
    throw 'Provide -KeyPath (or set OXIDETUNNEL_SIGNING_KEY) to the Ed25519 private signing key.'
}
if (-not (Test-Path -LiteralPath $KeyPath -PathType Leaf)) {
    throw "Signing key not found: $KeyPath"
}
$KeyPath = (Resolve-Path -LiteralPath $KeyPath).Path

$dist = Join-Path $root 'dist'
New-Item -ItemType Directory -Force -Path $dist | Out-Null

$exe = Join-Path $dist "oxidetunnel-setup-$Version.exe"
if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) {
    throw "Windows installer not found: $exe (run packaging\windows\build.ps1 first)"
}

$debs = @(Get-ChildItem -LiteralPath $dist -Filter "oxidetunnel_${Version}_*.deb" -File)
if ($debs.Count -ne 1) {
    throw "Expected exactly one dist\oxidetunnel_${Version}_*.deb, found $($debs.Count) (run packaging\debian\build.ps1 first)"
}
$deb = $debs[0].FullName

if (-not $Signer) { $Signer = Join-Path $root 'target\release\oxidetunnel-sign.exe' }
if (-not $SkipBuild) {
    Push-Location $root
    try {
        & cargo build --release --locked --bin oxidetunnel-sign
        if ($LASTEXITCODE -ne 0) { throw 'Failed to build oxidetunnel-sign' }
    } finally {
        Pop-Location
    }
}
if (-not (Test-Path -LiteralPath $Signer -PathType Leaf)) {
    throw "Signer binary not found: $Signer"
}
$Signer = (Resolve-Path -LiteralPath $Signer).Path

$src = Join-Path $dist "oxidetunnel-src-$Version.tar.gz"
if (Test-Path -LiteralPath $src) { Remove-Item -LiteralPath $src -Force }
& git -C $root archive --format=tar.gz "--prefix=oxidetunnel-$Version/" -o $src $Ref
if ($LASTEXITCODE -ne 0) { throw "git archive failed for ref $Ref" }

$assets = @($exe, $deb, $src)
& $Signer sign $KeyPath @assets
if ($LASTEXITCODE -ne 0) { throw 'Signing release assets failed' }

$lines = foreach ($asset in $assets) {
    $hash = (Get-FileHash -LiteralPath $asset -Algorithm SHA256).Hash.ToLowerInvariant()
    $name = Split-Path -Leaf $asset
    "$hash  $name"
}
$sumsPath = Join-Path $dist 'SHA256SUMS'
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($sumsPath, (($lines -join "`n") + "`n"), $utf8NoBom)

& $Signer sign $KeyPath $sumsPath
if ($LASTEXITCODE -ne 0) { throw 'Signing SHA256SUMS failed' }

$sigFiles = @($assets + @($sumsPath)) | ForEach-Object { "$($_)" + '.sig' }
$uploadFiles = @($assets) + @($sumsPath) + @($sigFiles)
foreach ($file in $uploadFiles) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
        throw "Expected release file missing: $file"
    }
}

Write-Host ''
Write-Host "Signed release assets for v$Version in $dist"
Write-Host 'Sig files contain base64 Ed25519 signatures and must be uploaded next to their assets.'
Write-Host ''
Write-Host 'Upload with:'
Write-Host "  cd `"$dist`""
$names = ($uploadFiles | ForEach-Object { Split-Path -Leaf $_ } | ForEach-Object { "`"$_`"" }) -join ' '
Write-Host "  gh release create v$Version --title `"OxideTunnel v$Version`" --generate-notes $names"
