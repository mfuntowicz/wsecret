# Crop one corner of a capture and scale it up, so a small radius can be judged
# as an image instead of by eye.
#
#   powershell -NoProfile -File spike/ui-probe/cropzoom.ps1 <in.png> <out.png> [x] [y] [w] [h] [scale]
#
# Defaults: the top-left 48 × 48 physical pixels at 6× — at this host's 200 % DPI
# that is a 24 DIP square, which contains a 4 DIP row radius and the DWM window
# corner. Pixels are nearest-neighbour so no resampling blurs the edge.
param(
  [Parameter(Mandatory = $true)][string]$In,
  [Parameter(Mandatory = $true)][string]$Out,
  [int]$X = 0,
  [int]$Y = 0,
  [int]$W = 48,
  [int]$H = 48,
  [int]$Scale = 6
)
Add-Type -AssemblyName System.Drawing
$src = [System.Drawing.Bitmap]::FromFile((Resolve-Path $In).Path)
try {
  $dst = New-Object System.Drawing.Bitmap ($W * $Scale), ($H * $Scale)
  try {
    $g = [System.Drawing.Graphics]::FromImage($dst)
    try {
      $dstRect = New-Object System.Drawing.Rectangle 0, 0, ($W * $Scale), ($H * $Scale)
      $srcRect = New-Object System.Drawing.Rectangle $X, $Y, $W, $H
      $dst.SetResolution(96, 96)
      $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::NearestNeighbor
      $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::Half
      $g.DrawImage($src, $dstRect, $srcRect, [System.Drawing.GraphicsUnit]::Pixel)
      $dst.Save((Join-Path (Get-Location) $Out), [System.Drawing.Imaging.ImageFormat]::Png)
      "SAVED $Out {0}x{1} from {2},{3} {4}x{5} at {6}x" -f ($W * $Scale), ($H * $Scale), $X, $Y, $W, $H, $Scale
    }
    finally { $g.Dispose() }
  }
  finally { $dst.Dispose() }
}
finally { $src.Dispose() }
