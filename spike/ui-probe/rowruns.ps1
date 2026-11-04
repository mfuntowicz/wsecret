# Print the horizontal colour runs of one image row, so a plate's edges can be
# read off a capture in *physical* pixels (÷ 2 = DIP at this host's 200 % DPI).
#
#   powershell -NoProfile -File spike/ui-probe/rowruns.ps1 <png> <y>
param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][int]$Y)
Add-Type -AssemblyName System.Drawing
$bmp = [System.Drawing.Bitmap]::FromFile((Resolve-Path $Path).Path)
try {
  $start = 0
  $prev = $bmp.GetPixel(0, $Y)
  for ($x = 1; $x -lt $bmp.Width; $x++) {
    $c = $bmp.GetPixel($x, $Y)
    if ([math]::Abs($c.R - $prev.R) + [math]::Abs($c.G - $prev.G) + [math]::Abs($c.B - $prev.B) -gt 12) {
      if ($x - $start -ge 3) {
        "x={0}..{1} ({2}px) rgb({3},{4},{5})" -f $start, ($x - 1), ($x - $start), $prev.R, $prev.G, $prev.B
      }
      $start = $x
    }
    $prev = $c
  }
  "x={0}..{1} ({2}px) rgb({3},{4},{5})" -f $start, ($bmp.Width - 1), ($bmp.Width - $start), $prev.R, $prev.G, $prev.B
}
finally { $bmp.Dispose() }
