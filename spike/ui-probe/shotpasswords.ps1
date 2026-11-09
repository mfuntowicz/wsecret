# Capture a real passwords-prototype window at a requested DIP size/state.
# The screenshot is produced by PrintWindow from the running native application;
# this script creates no mockup or substitute rendering.
param(
  [Parameter(Mandatory = $true)][string]$Out,
  [string]$Size = "1440x900",
  [ValidateSet("initial", "detail", "editor", "locked")][string]$State = "initial",
  [int]$Hold = 6000,
  [int]$Delay = 1800
)
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$exe = Join-Path $root "target/debug/wsecret-app.exe"
$wake = Join-Path $PSScriptRoot "wake.ps1"
$grab = Join-Path $PSScriptRoot "shotbytitle.ps1"

$parent = Split-Path -Parent $Out
if ($parent -and -not (Test-Path $parent)) { New-Item -ItemType Directory -Force $parent | Out-Null }
if (Test-Path $Out) { Remove-Item $Out }
$app = Start-Process -FilePath $exe -PassThru -NoNewWindow -ArgumentList @(
  "--size", $Size, "--state", $State, "--hold-ms", "$Hold"
)
try {
  Start-Sleep -Milliseconds $Delay
  powershell -NoProfile -ExecutionPolicy Bypass -File $wake | Out-Null
  $result = powershell -NoProfile -ExecutionPolicy Bypass -File $grab "Passwords" $Out
  $result
  $parts = $Size.ToLowerInvariant().Split('x')
  if ($result -match "client=(\d+)x(\d+)") {
    $sx = [double]$Matches[1] / [double]$parts[0]
    $heightDelta = [double]$Matches[2] - ([double]$parts[1] * $sx)
    "DIP_SIZE=$Size PIXEL_SIZE=$($Matches[1])x$($Matches[2]) DISPLAY_SCALE=$([Math]::Round($sx, 3)) HEIGHT_EXTRA_PX=$heightDelta STATE=$State"
  }
  $app | Wait-Process -Timeout 30
} finally {
  if (-not $app.HasExited) { Stop-Process -Id $app.Id -Force -ErrorAction SilentlyContinue }
}
