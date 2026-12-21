# Generates assets\oxidetunnel.ico (256x256 PNG-compressed icon) for the Windows app
# and installer. Usage: powershell -ExecutionPolicy Bypass -File packaging\windows\make-icon.ps1
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$assets = Join-Path $root 'assets'
New-Item -ItemType Directory -Force -Path $assets | Out-Null

$size = 256
$bmp = New-Object System.Drawing.Bitmap($size, $size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
$g.TextRenderingHint = [System.Drawing.Text.TextRenderingHint]::AntiAliasGridFit
$g.Clear([System.Drawing.Color]::Transparent)

$rect = New-Object System.Drawing.RectangleF(8, 8, 240, 240)
$radius = 56.0
$path = New-Object System.Drawing.Drawing2D.GraphicsPath
$path.AddArc($rect.X, $rect.Y, $radius, $radius, 180, 90)
$path.AddArc($rect.Right - $radius, $rect.Y, $radius, $radius, 270, 90)
$path.AddArc($rect.Right - $radius, $rect.Bottom - $radius, $radius, $radius, 0, 90)
$path.AddArc($rect.X, $rect.Bottom - $radius, $radius, $radius, 90, 90)
$path.CloseFigure()

$gradient = New-Object System.Drawing.Drawing2D.LinearGradientBrush($rect, [System.Drawing.Color]::FromArgb(255, 45, 212, 191), [System.Drawing.Color]::FromArgb(255, 59, 130, 246), 45.0)
$g.FillPath($gradient, $path)

$font = New-Object System.Drawing.Font('Segoe UI', 152, [System.Drawing.FontStyle]::Bold, [System.Drawing.GraphicsUnit]::Pixel)
$format = New-Object System.Drawing.StringFormat
$format.Alignment = [System.Drawing.StringAlignment]::Center
$format.LineAlignment = [System.Drawing.StringAlignment]::Center
$ink = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 4, 32, 28))
$textRect = New-Object System.Drawing.RectangleF(0, -10, $size, $size)
$g.DrawString('O', $font, $ink, $textRect, $format)
$g.Dispose()

# Save as PNG (also kept next to the icon for reference), then wrap it in an ICO container.
$pngPath = Join-Path $assets 'oxidetunnel.png'
$bmp.Save($pngPath, [System.Drawing.Imaging.ImageFormat]::Png)
$pngBytes = [System.IO.File]::ReadAllBytes($pngPath)

$icoPath = Join-Path $assets 'oxidetunnel.ico'
$stream = [System.IO.File]::Create($icoPath)
$writer = New-Object System.IO.BinaryWriter($stream)
$writer.Write([UInt16]0)             # reserved
$writer.Write([UInt16]1)             # type: icon
$writer.Write([UInt16]1)             # image count
$writer.Write([Byte]0)               # width 0 = 256
$writer.Write([Byte]0)               # height 0 = 256
$writer.Write([Byte]0)               # palette
$writer.Write([Byte]0)               # reserved
$writer.Write([UInt16]1)             # color planes
$writer.Write([UInt16]32)            # bits per pixel
$writer.Write([UInt32]$pngBytes.Length)
$writer.Write([UInt32]22)            # image offset (header + 1 directory entry)
$writer.Write($pngBytes)
$writer.Close()
$stream.Close()
$bmp.Dispose()
Write-Host "Wrote $icoPath and $pngPath"
