[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)][string]$Exe,
  [string]$EvidenceDirectory,
  [string[]]$Modes
)
$ErrorActionPreference = "Stop"
if (-not $EvidenceDirectory) {
  $repo = Resolve-Path (Join-Path $PSScriptRoot "..\..\..\..")
  $EvidenceDirectory = Join-Path $repo "docs\passwords-prototype-evidence\dark"
}
if (-not (Test-Path $EvidenceDirectory)) { New-Item -ItemType Directory -Path $EvidenceDirectory -Force | Out-Null }
$harness = Join-Path $PSScriptRoot "uia_verify.ps1"
$cases = @(
  [pscustomobject]@{ Mode = "smoke"; State = "initial"; Size = "1440x900" },
  [pscustomobject]@{ Mode = "workflow"; State = "initial"; Size = "1440x900" },
  [pscustomobject]@{ Mode = "settings"; State = "initial"; Size = "1440x900" },
  [pscustomobject]@{ Mode = "filters"; State = "initial"; Size = "1440x900" },
  [pscustomobject]@{ Mode = "modal"; State = "editor"; Size = "1440x900" },
  [pscustomobject]@{ Mode = "overflow"; State = "initial"; Size = "1440x900" },
  [pscustomobject]@{ Mode = "narrow"; State = "detail"; Size = "900x720" },
  [pscustomobject]@{ Mode = "inactivity"; State = "initial"; Size = "1440x900" },
  [pscustomobject]@{ Mode = "add"; State = "initial"; Size = "1440x900" }
)
$failures = New-Object System.Collections.Generic.List[string]
foreach ($case in $cases) {
  if ($Modes -and $Modes -notcontains $case.Mode) { continue }
  Write-Host "TARGETED_BEGIN mode=$($case.Mode) state=$($case.State) size=$($case.Size)"
  try {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $harness -Mode $case.Mode -State $case.State -Size $case.Size -HoldSeconds 150 -Exe $Exe -AllowExistingProcess 2>&1 | Tee-Object -FilePath (Join-Path $EvidenceDirectory "$($case.Mode).log")
    if ($LASTEXITCODE -ne 0) {
      $failures.Add($case.Mode)
      Write-Host "TARGETED_FAIL mode=$($case.Mode) exit=$LASTEXITCODE"
    } else {
      Write-Host "TARGETED_PASS mode=$($case.Mode)"
    }
  } catch {
    $failures.Add($case.Mode)
    Write-Host "TARGETED_ERROR mode=$($case.Mode) error=$($_.Exception.Message)"
  }
}
if ($failures.Count) { throw "Targeted verification modes failed: $($failures -join ', ')" }
Write-Host "ALL_TARGETED_MODES_COMPLETE"
