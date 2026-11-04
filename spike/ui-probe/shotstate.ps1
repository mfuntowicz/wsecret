# Capture one `--smoke` state of wsecret-app by exact window title.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File spike/ui-probe/shotstate.ps1 `
#       -Out docs/evidence-ui-after/r5/r5-locked.png -Action lock
#
# `-AsDefault` additionally points `SECRET_STORE` at `-Store`, so the app sees the
# store it opened as "the default one" and the caption renders `wsecret` alone
# (`docs/UI-CRITIQUE-R6.md` §3 item 2).
#
# `-Action` is `WSECRET_SMOKE_ACTION` (none|select|totp|nomatch|ssh|lock|hover|press|retype|group),
# `-Vault` is `WSECRET_SMOKE_VAULT`, `-Group` is `WSECRET_SMOKE_GROUP` (enter that group
# before the action runs), `-Theme` is `WSECRET_SMOKE_THEME` (light|dark) and
# `-Nofx` sets `WSECRET_SMOKE_NOFX=1`. It starts the real binary against the fixture store,
# waits for the state, wakes the display (an idle display paints window captures solid black)
# and grabs the window with `shotbytitle.ps1`. `-ExecutionPolicy Bypass` is needed on hosts
# whose machine policy disables script files; the two scripts it calls are the repo's own.
param(
  [Parameter(Mandatory = $true)][string]$Out,
  [string]$Action = "none",
  [string]$Vault = "",
  [string]$Group = "",
  [string]$Theme = "",
  [switch]$Nofx,
  [switch]$AsDefault,
  [string]$Pass = "hunter2",
  [string]$Store = "C:\Users\momo-\AppData\Local\Temp\ui-vaults\store",
  [int]$Hold = 9000,
  [int]$Delay = 2500
)
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$exe = Join-Path $root "target/debug/wsecret-app.exe"
$wake = Join-Path $PSScriptRoot "wake.ps1"
$grab = Join-Path $PSScriptRoot "shotbytitle.ps1"

$env:SECRET_NO_CONSOLE = "1"
$env:WSECRET_SMOKE_HOLD_MS = "$Hold"
$env:WSECRET_SMOKE_ACTION = $Action
foreach ($pair in @(@("WSECRET_SMOKE_VAULT", $Vault), @("WSECRET_SMOKE_GROUP", $Group), @("WSECRET_SMOKE_THEME", $Theme))) {
  if ($pair[1] -ne "") { Set-Item -Path ("Env:" + $pair[0]) -Value $pair[1] }
  else { Remove-Item -Path ("Env:" + $pair[0]) -ErrorAction SilentlyContinue }
}
if ($Nofx) { $env:WSECRET_SMOKE_NOFX = "1" } else { Remove-Item Env:WSECRET_SMOKE_NOFX -ErrorAction SilentlyContinue }
if ($AsDefault) { $env:SECRET_STORE = $Store } else { Remove-Item Env:SECRET_STORE -ErrorAction SilentlyContinue }

if (Test-Path $Out) { Remove-Item $Out }
$app = Start-Process -FilePath $exe -PassThru -NoNewWindow -ArgumentList @(
  "--smoke", "--store", $Store, "--passphrase", $Pass
)
Start-Sleep -Milliseconds $Delay
powershell -NoProfile -ExecutionPolicy Bypass -File $wake | Out-Null
powershell -NoProfile -ExecutionPolicy Bypass -File $grab wsecret $Out
$app | Wait-Process -Timeout 30
