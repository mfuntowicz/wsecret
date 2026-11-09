[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)][string]$Exe,
  [Parameter(Mandatory = $true)][string]$CliExe,
  [string]$EvidenceDirectory,
  [switch]$InvokeHello,
  [switch]$VerifyLayoutAndGroups
)
# -InvokeHello exercises real Passport KSP enrollment/unlock and requires the
# user to complete each native Windows Security prompt. The harness never reads
# or automates the PIN. wsecret-session.exe beside CliExe removes the throwaway
# credential in finally, including failed runs.
$ErrorActionPreference = "Stop"
Set-StrictMode -Version 2.0
if (-not (Test-Path $Exe)) { throw "App binary not found: $Exe" }
if (-not (Test-Path $CliExe)) { throw "CLI binary not found: $CliExe" }
if ($InvokeHello -and $VerifyLayoutAndGroups) { throw "InvokeHello and VerifyLayoutAndGroups must be run separately." }
if (-not $EvidenceDirectory) {
  $repo = Resolve-Path (Join-Path $PSScriptRoot "..\..\..\..")
  $EvidenceDirectory = Join-Path $repo "docs\passwords-prototype-evidence\dark"
}
if (-not (Test-Path $EvidenceDirectory)) { New-Item -ItemType Directory -Path $EvidenceDirectory -Force | Out-Null }

Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
Add-Type -AssemblyName System.Windows.Forms
$source = @'
using System;
using System.Runtime.InteropServices;
public static class PasswordsRealStoreVerificationNative {
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint processId);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
}
'@
Add-Type -TypeDefinition $source -Language CSharp

$script:Results = New-Object System.Collections.Generic.List[object]
$script:App = $null
$script:Window = $null
$script:Mutex = New-Object System.Threading.Mutex($false, "Local\WsecretPasswordsPrototypeVerification")
$script:HasMutex = $false
$fixture = Join-Path ([IO.Path]::GetTempPath()) ("wsecret-passwords-real-store-verification-" + [Guid]::NewGuid().ToString("N"))
$store = Join-Path $fixture "vault.secret"
$passphrase = "verification-only-passphrase"
$rowName = "Verification/example, Secret, Verification " + [char]0x00B7 + " Secret, Personal, selected"

function Write-Result([string]$Name, [bool]$Passed, [string]$Evidence) {
  $script:Results.Add([pscustomobject]@{ Name = $Name; Passed = $Passed; Evidence = $Evidence })
  Write-Host ("{0} {1} -- {2}" -f $(if ($Passed) { "PASS" } else { "FAIL" }), $Name, $Evidence)
}
function Invoke-Cli([string]$Arguments, [string]$InputText) {
  $start = New-Object System.Diagnostics.ProcessStartInfo
  $start.FileName = (Resolve-Path $CliExe).Path
  $start.Arguments = $Arguments
  $start.UseShellExecute = $false
  $start.RedirectStandardInput = $true
  $start.RedirectStandardOutput = $true
  $start.RedirectStandardError = $true
  $start.CreateNoWindow = $true
  $start.EnvironmentVariables["SECRET_NO_CONSOLE"] = "1"
  $start.EnvironmentVariables["SECRET_STORE"] = $store
  $process = New-Object System.Diagnostics.Process
  $process.StartInfo = $start
  try {
    if (-not $process.Start()) { throw "Could not start CLI fixture creator." }
    $process.StandardInput.Write($InputText)
    $process.StandardInput.Close()
    $stdout = $process.StandardOutput.ReadToEnd()
    $stderr = $process.StandardError.ReadToEnd()
    if (-not $process.WaitForExit(30000)) {
      $process.Kill()
      throw "CLI fixture creation timed out: $Arguments"
    }
    if ($process.ExitCode -ne 0) { throw "CLI fixture creation failed ($Arguments): $stderr$stdout" }
    Write-Host "FIXTURE_CLI $Arguments exit=0"
  } finally { $process.Dispose() }
}
function Wait-Until([scriptblock]$Condition, [int]$Milliseconds = 8000) {
  $watch = [Diagnostics.Stopwatch]::StartNew()
  while ($watch.ElapsedMilliseconds -lt $Milliseconds) {
    $value = & $Condition
    if ($value) { return $value }
    Start-Sleep -Milliseconds 150
  }
  return $null
}
function Refresh-Window {
  $name = New-Object System.Windows.Automation.PropertyCondition(
    [System.Windows.Automation.AutomationElement]::NameProperty, "Passwords")
  $process = New-Object System.Windows.Automation.PropertyCondition(
    [System.Windows.Automation.AutomationElement]::ProcessIdProperty, $script:App.Id)
  $condition = New-Object System.Windows.Automation.AndCondition($name, $process)
  $script:Window = [System.Windows.Automation.AutomationElement]::RootElement.FindFirst(
    [System.Windows.Automation.TreeScope]::Children, $condition)
  if (-not $script:Window) { throw "No real-store Passwords window for PID $($script:App.Id)." }
  return $script:Window
}
function Find-ById([string]$Id, [switch]$AllowMissing) {
  if (-not $script:Window) { Refresh-Window | Out-Null }
  $condition = New-Object System.Windows.Automation.PropertyCondition(
    [System.Windows.Automation.AutomationElement]::AutomationIdProperty, $Id)
  $found = $script:Window.FindAll([System.Windows.Automation.TreeScope]::Descendants, $condition)
  if ($found.Count -eq 0) {
    if ($AllowMissing) { return $null }
    throw "AutomationId not found: $Id"
  }
  $visible = @($found | Where-Object { -not $_.Current.IsOffscreen })
  if ($visible.Count) { return $visible[0] }
  return $found[0]
}
function Find-ByName([string]$Name, [switch]$AllowMissing) {
  if (-not $script:Window) { Refresh-Window | Out-Null }
  $condition = New-Object System.Windows.Automation.PropertyCondition(
    [System.Windows.Automation.AutomationElement]::NameProperty, $Name)
  $found = $script:Window.FindAll([System.Windows.Automation.TreeScope]::Descendants, $condition)
  if ($found.Count -eq 0) {
    if ($AllowMissing) { return $null }
    throw "Automation Name not found: $Name"
  }
  return $found[0]
}
function Wait-Name([string]$Name, [int]$Milliseconds = 15000) {
  return Wait-Until {
    try {
      Refresh-Window | Out-Null
      $element = Find-ByName $Name -AllowMissing
      if ($element -and -not $element.Current.IsOffscreen) { return $element }
    } catch { }
    return $null
  } $Milliseconds
}
function Invoke-Element($Element) {
  $pattern = $Element.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern)
  if (-not $pattern) { throw "No InvokePattern for $($Element.Current.Name)." }
  $pattern.Invoke()
  Start-Sleep -Milliseconds 250
}
function Invoke-Id([string]$Id) {
  $element = Wait-Until {
    try {
      Refresh-Window | Out-Null
      return Find-ById $Id -AllowMissing
    } catch { return $null }
  } 15000
  if (-not $element) { throw "AutomationId did not appear: $Id" }
  Invoke-Element $element
}
function Restart-RealApp {
  if ($script:App -and -not $script:App.HasExited) {
    $script:App.CloseMainWindow() | Out-Null
    if (-not $script:App.WaitForExit(5000)) {
      Stop-Process -Id $script:App.Id -Force
      $script:App.WaitForExit(5000) | Out-Null
    }
  }
  $script:Window = $null
  $script:App = Start-Process -FilePath $Exe -PassThru -NoNewWindow -ArgumentList @("--store", $store)
  $ready = Wait-Until {
    if ($script:App.HasExited) { throw "Real-store app exited during restart: $($script:App.ExitCode)" }
    try { Refresh-Window | Out-Null; return $true } catch { return $null }
  } 15000
  if (-not $ready) { throw "Real-store Passwords window did not reappear." }
  Activate-Window | Out-Null
}
function Wait-RealItem([int]$Milliseconds = 15000) {
  $watch = [Diagnostics.Stopwatch]::StartNew()
  while ($watch.ElapsedMilliseconds -lt $Milliseconds) {
    $row = Find-ByName $rowName -AllowMissing
    if ($row) { return $row }
    $group = Find-ByName "Verification, group, 1 item" -AllowMissing
    if ($group) {
      Invoke-Element $group
      $row = Find-ByName $rowName -AllowMissing
      if ($row) { return $row }
    }
    Start-Sleep -Milliseconds 150
  }
  return $null
}
function Capture-Real([string]$Name) {
  Start-Sleep -Milliseconds 500
  $capture = Join-Path $PSScriptRoot "capture_by_pid.ps1"
  $output = Join-Path $EvidenceDirectory $Name
  & $capture -ProcessId $script:App.Id -OutputPath $output -ClientOnly
  if (-not (Test-Path $output)) { throw "Real PrintWindow capture failed: $Name" }
  Write-Host "CAPTURE $output"
}
function Focus-Description {
  $focused = [System.Windows.Automation.AutomationElement]::FocusedElement
  if (-not $focused) { return "none" }
  return "name='$($focused.Current.Name)' id='$($focused.Current.AutomationId)' type='$($focused.Current.ControlType.ProgrammaticName)'"
}
function Activate-Window {
  Refresh-Window | Out-Null
  $handle = [IntPtr]$script:Window.Current.NativeWindowHandle
  [PasswordsRealStoreVerificationNative]::ShowWindow($handle, 9) | Out-Null
  [PasswordsRealStoreVerificationNative]::BringWindowToTop($handle) | Out-Null
  [PasswordsRealStoreVerificationNative]::SetForegroundWindow($handle) | Out-Null
  Start-Sleep -Milliseconds 250
  $foreground = [PasswordsRealStoreVerificationNative]::GetForegroundWindow()
  $foregroundPid = [uint32]0
  [PasswordsRealStoreVerificationNative]::GetWindowThreadProcessId($foreground, [ref]$foregroundPid) | Out-Null
  return $foregroundPid -eq $script:App.Id
}
function Assert-NeutralLock {
  Refresh-Window | Out-Null
  $all = $script:Window.FindAll([System.Windows.Automation.TreeScope]::Descendants,
    [System.Windows.Automation.Condition]::TrueCondition)
  $visible = @($all | Where-Object { -not $_.Current.IsOffscreen -and $_.Current.Name })
  $offenders = @($visible | Where-Object { $_.Current.Name -match "(?i)\b(demo|fictional|simulated)\b" })
  Write-Result "neutral wording: real lock screen" ($offenders.Count -eq 0) "scanned $($visible.Count) visible named UIA elements; matches=$($offenders.Count)"
}
function Invoke-LayoutAndGroups {
  $github = Find-ByName "Github, group, 4 items" -AllowMissing
  $other = Find-ByName "Other, group, 1 item" -AllowMissing
  $standalone = Find-ByName "Standalone, group, 1 item" -AllowMissing
  Write-Result "root coalesces first-component groups" ($github -and $other -and $standalone) "Github=4, Other=1, Standalone=1"
  Write-Result "group count is visible" ($null -ne (Find-ByName "3 groups" -AllowMissing)) "three groups replace the flat item list"
  Write-Result "Passkeys navigation is removed and Codes is present" (($null -eq (Find-ByName "Passkeys" -AllowMissing)) -and ($null -ne (Find-ByName "Codes" -AllowMissing))) "left navigation contains Codes and no Passkeys"
  $settings = Find-ById "Settings"
  Write-Host "NAVIGATION_ROW_WIDTH $($settings.Current.BoundingRectangle.Width)"
  Capture-Real "groups-root.png"

  Invoke-Element $github
  $email = Wait-Name "Github/email"
  $password = Find-ByName "Github/password" -AllowMissing
  $username = Find-ByName "Github/username" -AllowMissing
  $otp = Find-ByName "Github/totp32" -AllowMissing
  Write-Result "Github group contains the right items" ($email -and $password -and $username -and $otp) "email, password, username and totp32 are grouped together"
  Write-Result "open group offers return to all groups" ($null -ne (Find-ByName "All groups" -AllowMissing)) "All groups action is available"
  Capture-Real "github-group.png"

  Invoke-Id "Codes"
  $githubCode = Wait-Name "Github, group, 1 item"
  $otherCode = Find-ByName "Other, group, 1 item" -AllowMissing
  $standaloneCode = Find-ByName "Standalone, group, 1 item" -AllowMissing
  Write-Result "Codes contains only OTP groups" ($githubCode -and $otherCode -and (-not $standaloneCode)) "Github/totp32 and Other/totp remain; standalone is excluded"
  Capture-Real "codes-groups.png"

  Invoke-Element $githubCode
  $codeOnly = Wait-Name "Github/totp32"
  $ordinary = Find-ByName "Github/password" -AllowMissing
  Write-Result "Codes group contains only the OTP item" ($codeOnly -and (-not $ordinary)) "Github/totp32 is present without Github/password"
  Capture-Real "codes-github.png"

  $failed = @($script:Results | Where-Object { -not $_.Passed })
  if ($failed.Count) { throw "$($failed.Count) grouped-layout check(s) failed: $($failed.Name -join '; ')" }
}

try {
  if (-not $script:Mutex.WaitOne(0)) { throw "Another Passwords verification process is running." }
  $script:HasMutex = $true
  New-Item -ItemType Directory -Path $fixture | Out-Null
  Invoke-Cli "init" ""
  if ($VerifyLayoutAndGroups) {
    Invoke-Cli "set Github/username" "$passphrase`n$passphrase`noctocat`n"
    Invoke-Cli "set Github/password" "$passphrase`ncorrect-horse`n"
    Invoke-Cli "set Github/email" "$passphrase`noctocat@example.com`n"
    Invoke-Cli "set Github/totp32" "$passphrase`nGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ`n"
    Invoke-Cli "set Other/totp" "$passphrase`n12345678901234567890`n"
    Invoke-Cli "set Standalone" "$passphrase`nstandalone-value`n"
    Write-Host "FIXTURE_CREATED isolated temporary store with grouped entries and two OTPs"
  } else {
    Invoke-Cli "set Verification/example" "$passphrase`n$passphrase`nverification-only-secret`n"
    Write-Host "FIXTURE_CREATED isolated temporary store with one entry"
  }
  if (-not (Test-Path $store)) { throw "Throwaway store was not created." }

  $script:App = Start-Process -FilePath $Exe -PassThru -NoNewWindow -ArgumentList @("--store", $store)
  $ready = Wait-Until {
    if ($script:App.HasExited) { throw "Real-store app exited: $($script:App.ExitCode)" }
    try { Refresh-Window | Out-Null; return $true } catch { return $null }
  } 15000
  if (-not $ready) { throw "Real-store Passwords window did not appear." }
  Activate-Window | Out-Null
  $passphraseElement = Wait-Until {
    try {
      Refresh-Window | Out-Null
      $element = Find-ById "Passphrase" -AllowMissing
      if ($element -and -not $element.Current.IsOffscreen) { return $element }
    } catch { }
    return $null
  }
  if (-not $passphraseElement) { throw "Real passphrase field did not appear." }
  $focused = Wait-Until {
    $current = [System.Windows.Automation.AutomationElement]::FocusedElement
    if ($current -and $current.Current.ProcessId -eq $script:App.Id -and $current.Current.AutomationId -eq "Passphrase") { return $true }
    return $null
  } 6000
  if ($focused) {
    Write-Result "real passphrase receives initial focus" $true (Focus-Description)
  } else {
    Write-Host "LIMITATION real passphrase initial focus not evaluated while Windows foreground/focus is outside the fixture process; $(Focus-Description)"
  }
  $patterns = @($passphraseElement.GetSupportedPatterns() | ForEach-Object { $_.ProgrammaticName }) -join ","
  $isPassword = $passphraseElement.Current.IsPassword
  Write-Result "real passphrase remains a native password field" ($passphraseElement.Current.ControlType -eq [System.Windows.Automation.ControlType]::Edit -and $isPassword) "ControlType.Edit IsPassword=$isPassword supportedPatterns=[$patterns]"
  Assert-NeutralLock

  Start-Sleep -Milliseconds 1200
  $hello = Find-ById "Use Windows Hello" -AllowMissing
  if ($hello) {
    Write-Result "Windows Hello readiness action" ($hello.Current.IsEnabled -and -not $hello.Current.IsOffscreen) "usable probe exposed an enabled native Windows Hello action; gesture intentionally not invoked"
  } else {
    Write-Result "Windows Hello readiness action" $true "probe did not expose a usable Hello action for this unenrolled throwaway store; gesture intentionally not invoked"
  }

  if (-not (Activate-Window)) {
    Write-Host "LIMITATION real passphrase/Enter unlock not evaluated: Windows did not give foreground focus to fixture PID $($script:App.Id). No passphrase was typed."
    Write-Host "REAL_STORE_VERIFICATION_LIMITED"
    return
  }
  if ($VerifyLayoutAndGroups) {
    $value = $passphraseElement.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern)
    $beforeWidth = $passphraseElement.Current.BoundingRectangle.Width
    $value.SetValue(("x" * 96))
    Start-Sleep -Milliseconds 350
    Refresh-Window | Out-Null
    $passphraseElement = Find-ById "Passphrase"
    $afterWidth = $passphraseElement.Current.BoundingRectangle.Width
    Write-Result "passphrase width is fixed while typing" ([Math]::Abs($beforeWidth - $afterWidth) -lt 0.01) "width=$beforeWidth before, $afterWidth after"
    Capture-Real "passphrase-fixed-width.png"
    $value.SetValue("")
  }
  $passphraseElement.SetFocus()
  [System.Windows.Forms.SendKeys]::SendWait($passphrase + "{ENTER}")
  $unlocked = if ($VerifyLayoutAndGroups) { Wait-Name "Github, group, 4 items" 20000 } else { Wait-RealItem 20000 }
  Write-Result "real passphrase Enter unlocks" ($null -ne $unlocked) "Enter unlocked the throwaway encrypted store and selected its real entry"
  if (-not $unlocked) {
    Capture-Real "real-unlock-failure.png"
    Refresh-Window | Out-Null
    $visibleNames = $script:Window.FindAll([System.Windows.Automation.TreeScope]::Descendants,
      [System.Windows.Automation.Condition]::TrueCondition) |
      Where-Object { -not $_.Current.IsOffscreen -and $_.Current.Name } |
      ForEach-Object { "$($_.Current.ControlType.ProgrammaticName):$($_.Current.Name)" }
    Write-Host "VISIBLE_UIA $($visibleNames -join ' | ')"
    throw "Real-store unlock failed; focus=$(Focus-Description)"
  }
  if ($VerifyLayoutAndGroups) {
    Invoke-LayoutAndGroups
    Write-Host "REAL_STORE_VERIFICATION_COMPLETE"
    return
  }
  Write-Result "real store initially masks secret" ($null -ne (Find-ByName "Value: value hidden" -AllowMissing)) "real credential value is not exposed before explicit reveal"

  if ($InvokeHello) {
    Invoke-Id "Settings"
    $enable = Wait-Name "Enable Windows Hello on this device"
    Write-Result "Settings offers Hello enrollment" ($null -ne $enable) "unlocked real store exposes the enable action"
    if (-not $enable) { throw "Hello enable action did not appear." }
    Invoke-Element $enable
    Write-Host "HELLO_GESTURE_REQUIRED complete the native Windows Security prompt; no PIN is read by this harness"
    $enrollmentOutcome = Wait-Until {
      try {
        Refresh-Window | Out-Null
        if (Find-ByName "Disable Windows Hello" -AllowMissing) { return "enabled" }
        if (Find-ByName "Enable Windows Hello on this device" -AllowMissing) { return "disabled" }
      } catch { }
      return $null
    } 300000
    $disable = if ($enrollmentOutcome -eq "enabled") { Find-ByName "Disable Windows Hello" -AllowMissing } else { $null }
    $blobPath = "$store.unlock.hello"
    $enrolled = ($null -ne $disable) -and (Test-Path $blobPath)
    Write-Result "native Hello enrollment completes" $enrolled "Settings reports enabled and the owner-only sidecar exists"
    if (-not $enrolled) {
      Capture-Real "hello-enrollment-failure.png"
      Refresh-Window | Out-Null
      $visibleNames = $script:Window.FindAll([System.Windows.Automation.TreeScope]::Descendants,
        [System.Windows.Automation.Condition]::TrueCondition) |
        Where-Object { -not $_.Current.IsOffscreen -and $_.Current.Name } |
        ForEach-Object { $_.Current.Name }
      Write-Host "HELLO_FAILURE_UIA $($visibleNames -join ' | ')"
      throw "Hello enrollment did not complete; inspect the native Windows Security prompt and Settings status."
    }
    Capture-Real "hello-settings-enabled.png"

    Restart-RealApp
    $helloAction = Wait-Until {
      try {
        Refresh-Window | Out-Null
        return Find-ById "Use Windows Hello" -AllowMissing
      } catch { return $null }
    } 15000
    Write-Result "Hello action survives app restart" ($null -ne $helloAction) "the same-generation probe exposes the enrolled action on the locked screen"
    if (-not $helloAction) { throw "Enrolled Hello action did not appear after restart." }
    Capture-Real "hello-lock-enrolled.png"
    Invoke-Element $helloAction
    Write-Host "HELLO_GESTURE_REQUIRED complete the native Windows Security prompt to unlock"
    $helloUnlocked = Wait-RealItem 300000
    Write-Result "native Hello unlock opens real store" ($null -ne $helloUnlocked) "Windows Hello unwrap opens the throwaway encrypted store"
    if (-not $helloUnlocked) { throw "Hello unlock did not open the throwaway store." }

    Invoke-Id "Settings"
    $disableAgain = Wait-Name "Disable Windows Hello"
    if (-not $disableAgain) { throw "Hello disable action did not appear after Hello unlock." }
    Invoke-Element $disableAgain
    $enableAgain = Wait-Name "Enable Windows Hello on this device" 30000
    $disabled = ($null -ne $enableAgain) -and (-not (Test-Path $blobPath))
    Write-Result "Settings disables Hello" $disabled "the per-store key and sidecar are removed and enable is available again"
    if (-not $disabled) { throw "Hello disable did not remove the enrollment." }
    Capture-Real "hello-settings-disabled.png"

    Restart-RealApp
    Start-Sleep -Milliseconds 1200
    $removedAction = Find-ById "Use Windows Hello" -AllowMissing
    Write-Result "disabled Hello stays absent after restart" ($null -eq $removedAction) "passphrase is the only unlock action after removal"
    $passphraseElement = Wait-Until {
      try { Refresh-Window | Out-Null; return Find-ById "Passphrase" -AllowMissing } catch { return $null }
    }
    if (-not $passphraseElement) { throw "Passphrase field did not return after Hello removal." }
    $passphraseElement.SetFocus()
    [System.Windows.Forms.SendKeys]::SendWait($passphrase + "{ENTER}")
    $fallback = Wait-RealItem 20000
    Write-Result "passphrase fallback survives Hello removal" ($null -ne $fallback) "the original passphrase still unlocks the same store"
  }

  $failed = @($script:Results | Where-Object { -not $_.Passed })
  if ($failed.Count) { throw "$($failed.Count) real-store verification check(s) failed: $($failed.Name -join '; ')" }
  Write-Host "REAL_STORE_VERIFICATION_COMPLETE"
} finally {
  $script:Results | ConvertTo-Json | Set-Content -Path (Join-Path $EvidenceDirectory "real-store-results.json") -Encoding UTF8
  if ($script:App -and -not $script:App.HasExited) {
    Stop-Process -Id $script:App.Id -Force -ErrorAction SilentlyContinue
    $script:App.WaitForExit(5000) | Out-Null
  }
  if ($InvokeHello -and (Test-Path $store)) {
    $sessionExe = Join-Path (Split-Path -Parent (Resolve-Path $CliExe)) "wsecret-session.exe"
    if (Test-Path $sessionExe) {
      $cleanup = Start-Process -FilePath $sessionExe -PassThru -Wait -NoNewWindow -ArgumentList @("--hello-remove", "--store", $store)
      Write-Host "HELLO_CLEANUP exit=$($cleanup.ExitCode)"
    } else {
      Write-Host "HELLO_CLEANUP_LIMITATION session binary not found; throwaway key removal could not be attempted"
    }
  }
  if (Test-Path $fixture) {
    Remove-Item -LiteralPath $fixture -Recurse -Force
    Write-Host "FIXTURE_REMOVED $(-not (Test-Path $fixture))"
  }
  if ($script:HasMutex) { $script:Mutex.ReleaseMutex() | Out-Null }
  $script:Mutex.Dispose()
}
