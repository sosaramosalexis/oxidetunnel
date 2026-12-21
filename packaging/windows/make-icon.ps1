# Builds the Windows icon set from the logo (assets\logo.jpg):
#   assets\oxidetunnel.ico   multi-size app / installer icon (16,24,32,48,64,128,256), 32-bit BMP entries
#   assets\oxidetunnel.png   256px preview of the icon
#   assets\logo-64.png/.b64  64px logo used for the dashboard mark and app splash
#   assets\tray-32.rgba      raw 32x32 RGBA pixels for the taskbar tray button
# Usage: powershell -ExecutionPolicy Bypass -File packaging\windows\make-icon.ps1
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$assets = Join-Path $root 'assets'
$source = [System.Drawing.Image]::FromFile((Join-Path $assets 'logo.jpg'))

# Crop a square around the tunnel (the logo is 1024x1024, tunnel centered near 512,512).
$crop = New-Object System.Drawing.Rectangle(232, 232, 560, 560)

function New-Resized([System.Drawing.Image]$image, [System.Drawing.Rectangle]$rect, [int]$size) {
    $bmp = New-Object System.Drawing.Bitmap($size, $size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::HighQuality
    $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.CompositingQuality = [System.Drawing.Drawing2D.CompositingQuality]::HighQuality
    $dst = New-Object System.Drawing.Rectangle(0, 0, $size, $size)
    $g.DrawImage($image, $dst, $rect, [System.Drawing.GraphicsUnit]::Pixel)
    $g.Dispose()
    return $bmp
}

function Get-PngBytes([System.Drawing.Bitmap]$bmp) {
    $ms = New-Object System.IO.MemoryStream
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    $bytes = $ms.ToArray()
    $ms.Dispose()
    return ,$bytes
}

# Classic 32-bit ICO image: BITMAPINFOHEADER + bottom-up BGRA pixels + AND mask.
function Get-IcoImageBytes([System.Drawing.Bitmap]$bmp) {
    $size = $bmp.Width
    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    $bw.Write([UInt32]40)                 # biSize
    $bw.Write([Int32]$size)               # biWidth
    $bw.Write([Int32]($size * 2))         # biHeight (XOR + AND)
    $bw.Write([UInt16]1)                  # biPlanes
    $bw.Write([UInt16]32)                 # biBitCount
    $bw.Write([UInt32]0)                  # biCompression = BI_RGB
    $bw.Write([UInt32]($size * $size * 4))# biSizeImage
    $bw.Write([Int32]0); $bw.Write([Int32]0)
    $bw.Write([UInt32]0); $bw.Write([UInt32]0)
    for ($y = $size - 1; $y -ge 0; $y--) {
        for ($x = 0; $x -lt $size; $x++) {
            $c = $bmp.GetPixel($x, $y)
            $bw.Write([Byte]$c.B); $bw.Write([Byte]$c.G); $bw.Write([Byte]$c.R); $bw.Write([Byte]255)
        }
    }
    $maskRowBytes = [int]([Math]::Ceiling($size / 32.0) * 4)
    $mask = New-Object byte[] ($maskRowBytes * $size)
    $bw.Write([byte[]]$mask)
    $bw.Flush()
    $bytes = $ms.ToArray()
    $bw.Close(); $ms.Close()
    return ,$bytes
}

$sizes = 16, 24, 32, 48, 64, 128, 256
$entries = @()
foreach ($size in $sizes) {
    $bmp = New-Resized $source $crop $size
    if ($size -eq 256) {
        [System.IO.File]::WriteAllBytes((Join-Path $assets 'oxidetunnel.png'), [byte[]](Get-PngBytes $bmp))
    }
    if ($size -eq 64) {
        $png64 = [byte[]](Get-PngBytes $bmp)
        [System.IO.File]::WriteAllBytes((Join-Path $assets 'logo-64.png'), $png64)
        [System.IO.File]::WriteAllText((Join-Path $assets 'logo-64.b64'), [Convert]::ToBase64String($png64))
    }
    if ($size -eq 32) {
        $rgba = New-Object byte[] (32 * 32 * 4)
        for ($y = 0; $y -lt 32; $y++) {
            for ($x = 0; $x -lt 32; $x++) {
                $c = $bmp.GetPixel($x, $y)
                $i = ($y * 32 + $x) * 4
                $rgba[$i] = $c.R; $rgba[$i + 1] = $c.G; $rgba[$i + 2] = $c.B; $rgba[$i + 3] = 255
            }
        }
        [System.IO.File]::WriteAllBytes((Join-Path $assets 'tray-32.rgba'), $rgba)
    }
    $entries += [pscustomobject]@{ Size = $size; Bytes = [byte[]](Get-IcoImageBytes $bmp) }
    $bmp.Dispose()
}

# ICO container.
$ms = New-Object System.IO.MemoryStream
$writer = New-Object System.IO.BinaryWriter($ms)
$writer.Write([UInt16]0)                  # reserved
$writer.Write([UInt16]1)                  # type: icon
$writer.Write([UInt16]$entries.Count)     # image count
$offset = 6 + 16 * $entries.Count
foreach ($entry in $entries) {
    $dim = if ($entry.Size -eq 256) { 0 } else { $entry.Size }
    $writer.Write([Byte]$dim)             # width
    $writer.Write([Byte]$dim)             # height
    $writer.Write([Byte]0)                # palette
    $writer.Write([Byte]0)                # reserved
    $writer.Write([UInt16]1)              # planes
    $writer.Write([UInt16]32)             # bits per pixel
    $writer.Write([UInt32]$entry.Bytes.Length)
    $writer.Write([UInt32]$offset)
    $offset += $entry.Bytes.Length
}
foreach ($entry in $entries) { $writer.Write([byte[]]$entry.Bytes) }
$writer.Flush()
[System.IO.File]::WriteAllBytes((Join-Path $assets 'oxidetunnel.ico'), $ms.ToArray())
$writer.Close(); $ms.Close()
$source.Dispose()
Write-Host "Wrote oxidetunnel.ico ($($entries.Count) sizes), oxidetunnel.png, logo-64.png/.b64, tray-32.rgba"
