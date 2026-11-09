# Black-box verification of the refined Passwords UI against throwaway encrypted stores.
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)][string]$Exe,
  [Parameter(Mandatory = $true)][string]$CliExe,
  [string]$EvidenceDirectory,
  [ValidateSet("Core", "Performance", "Lock", "Relock")][string]$Mode = "Core"
)
$ErrorActionPreference = "Stop"
Set-StrictMode -Version 2.0
if (-not (Test-Path $Exe)) { throw "App binary not found: $Exe" }
if (-not (Test-Path $CliExe)) { throw "CLI binary not found: $CliExe" }
if (-not $EvidenceDirectory) {
  $repo = Resolve-Path (Join-Path $PSScriptRoot "..\..\..\..")
  $EvidenceDirectory = Join-Path $repo "docs\passwords-prototype-evidence\refined"
}
if (-not (Test-Path $EvidenceDirectory)) { New-Item -ItemType Directory -Path $EvidenceDirectory -Force | Out-Null }
$EvidenceDirectory = (Resolve-Path $EvidenceDirectory).Path
$Exe = (Resolve-Path $Exe).Path
$CliExe = (Resolve-Path $CliExe).Path

Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$nativeSource = @'
using System;
using System.Runtime.InteropServices;
public static class PasswordsRefinedRealNative {
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint processId);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
    [DllImport("user32.dll")] public static extern IntPtr SendMessage(IntPtr hWnd, uint message, UIntPtr wParam, IntPtr lParam);
    [DllImport("user32.dll")] public static extern uint GetDpiForWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT rect);
    [DllImport("user32.dll")] public static extern bool OpenClipboard(IntPtr owner);
    [DllImport("user32.dll")] public static extern bool CloseClipboard();
    [DllImport("user32.dll")] public static extern IntPtr GetClipboardData(uint format);
    [DllImport("kernel32.dll")] public static extern IntPtr GlobalLock(IntPtr memory);
    [DllImport("kernel32.dll")] public static extern bool GlobalUnlock(IntPtr memory);
    public static string ReadClipboardText() {
        if (!OpenClipboard(IntPtr.Zero)) return null;
        try {
            IntPtr memory = GetClipboardData(13);
            if (memory == IntPtr.Zero) return null;
            IntPtr text = GlobalLock(memory);
            if (text == IntPtr.Zero) return null;
            try { return Marshal.PtrToStringUni(text); } finally { GlobalUnlock(memory); }
        } finally { CloseClipboard(); }
    }
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
}
'@
if (-not ("PasswordsRefinedRealNative" -as [type])) { Add-Type -TypeDefinition $nativeSource -Language CSharp }

$script:Results = New-Object System.Collections.Generic.List[object]
$script:App = $null
$script:Window = $null
$script:Mutex = New-Object System.Threading.Mutex($false, "Local\WsecretPasswordsPrototypeVerification")
$script:HasMutex = $false
$script:SavedClipboard = $null
$script:ClipboardAvailable = $false
$script:FixtureSetCount = 0
$fixture = Join-Path ([IO.Path]::GetTempPath()) ("wsecret-refined-" + $Mode.ToLowerInvariant() + "-" + [Guid]::NewGuid().ToString("N"))
$store = Join-Path $fixture "vault.secret"
$passphrase = "refined-verification-only-passphrase"
$urlTitle = "https://vault.example.test/login"
$urlValue = "refined-synthetic-url-value-7f2c9a"
$longParent = "Tr" + [char]0x00E8 + "s-long-dossier-pour-v" + [char]0x00E9 + "rifier-la-hi" + [char]0x00E9 + "rarchie/Comptes"
$longTitle = $longParent + "/" + [char]0x00C9 + "milie-with-an-intentionally-long-leaf-name-for-native-layout"
$longValue = "refined-synthetic-long-value-" + ("x7Q" * 70)
$renameOriginal = "Rename/Original"
$renameFinal = "Rename/Final"
$renameValue = "refined-synthetic-rename-value-4b8d"

function Write-Result([string]$Name, [bool]$Passed, [string]$Evidence) {
  $script:Results.Add([pscustomobject]@{ Name = $Name; Passed = $Passed; Evidence = $Evidence })
  Write-Host ("{0} {1} -- {2}" -f $(if ($Passed) { "PASS" } else { "FAIL" }), $Name, $Evidence)
}
function Assert-True([bool]$Condition, [string]$Name, [string]$Evidence) {
  Write-Result $Name $Condition $Evidence
  if (-not $Condition) { throw "$Name -- $Evidence" }
}
function Write-Limitation([string]$Name, [string]$Evidence) {
  $script:Results.Add([pscustomobject]@{ Name = "LIMITATION: $Name"; Passed = $true; Evidence = $Evidence })
  Write-Host "LIMITATION $Name -- $Evidence"
}
function Quote-Argument([string]$Value) { return '"' + $Value.Replace('"', '\"') + '"' }
function Invoke-Cli([string]$Arguments, [string]$InputText, [switch]$Quiet) {
  $start = New-Object System.Diagnostics.ProcessStartInfo
  $start.FileName = $CliExe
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
    if (-not $process.Start()) { throw "Could not start fixture CLI." }
    $process.StandardInput.Write($InputText)
    $process.StandardInput.Close()
    $stdout = $process.StandardOutput.ReadToEnd()
    $stderr = $process.StandardError.ReadToEnd()
    if (-not $process.WaitForExit(30000)) { $process.Kill(); throw "Fixture CLI timed out." }
    if ($process.ExitCode -ne 0) { throw "Fixture CLI failed ($Arguments): $stderr$stdout" }
    if (-not $Quiet) { Write-Host "FIXTURE_CLI $Arguments exit=0" }
    return $stdout
  } finally { $process.Dispose() }
}
function New-Secret([string]$Name, [string]$Value) {
  $inputText = if ($script:FixtureSetCount -eq 0) {
    $passphrase + "`n" + $passphrase + "`n" + $Value
  } else {
    $passphrase + "`n" + $Value
  }
  Invoke-Cli ("set " + (Quote-Argument $Name)) $inputText -Quiet | Out-Null
  $script:FixtureSetCount++
  Write-Host "FIXTURE_CLI set record exit=0"
}
function Wait-Until([scriptblock]$Condition, [int]$Milliseconds = 10000) {
  $watch = [Diagnostics.Stopwatch]::StartNew()
  while ($watch.ElapsedMilliseconds -lt $Milliseconds) {
    $value = & $Condition
    if ($value) { return $value }
    Start-Sleep -Milliseconds 100
  }
  return $null
}
function Refresh-Window {
  $name = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::NameProperty, "Passwords")
  $process = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ProcessIdProperty, $script:App.Id)
  $condition = New-Object System.Windows.Automation.AndCondition($name, $process)
  $script:Window = [System.Windows.Automation.AutomationElement]::RootElement.FindFirst([System.Windows.Automation.TreeScope]::Children, $condition)
  if (-not $script:Window) { throw "No Passwords window for fixture PID $($script:App.Id)." }
  return $script:Window
}
function Find-ById([string]$Id, [switch]$AllowMissing) {
  Refresh-Window | Out-Null
  $condition = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::AutomationIdProperty, $Id)
  $found = $script:Window.FindAll([System.Windows.Automation.TreeScope]::Descendants, $condition)
  if ($found.Count -eq 0) {
    if ($AllowMissing) { return $null }
    throw "AutomationId not found: $Id"
  }
  $visible = @($found | Where-Object { -not $_.Current.IsOffscreen -and $_.Current.BoundingRectangle.Width -gt 0 })
  if ($visible.Count) { return $visible[0] }
  return $found[0]
}
function Find-ByName([string]$Name, [switch]$AllowMissing) {
  Refresh-Window | Out-Null
  $condition = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::NameProperty, $Name)
  $found = $script:Window.FindAll([System.Windows.Automation.TreeScope]::Descendants, $condition)
  if ($found.Count -eq 0) {
    if ($AllowMissing) { return $null }
    throw "Automation Name not found: $Name"
  }
  $visible = @($found | Where-Object { -not $_.Current.IsOffscreen })
  if ($visible.Count) { return $visible[0] }
  return $found[0]
}
function Wait-Id([string]$Id, [bool]$Present = $true, [int]$Milliseconds = 10000) {
  return Wait-Until {
    try {
      $element = Find-ById $Id -AllowMissing
      if ($Present -and $element) { return $element }
      if (-not $Present -and -not $element) { return $true }
    } catch { }
    return $null
  } $Milliseconds
}
function Wait-Name([string]$Name, [bool]$Present = $true, [int]$Milliseconds = 10000) {
  return Wait-Until {
    try {
      $element = Find-ByName $Name -AllowMissing
      if ($Present -and $element) { return $element }
      if (-not $Present -and -not $element) { return $true }
    } catch { }
    return $null
  } $Milliseconds
}
function Invoke-Element($Element) {
  $pattern = $Element.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern)
  $pattern.Invoke()
  Start-Sleep -Milliseconds 250
}
function Invoke-Id([string]$Id) {
  $element = Wait-Id $Id
  if (-not $element) { throw "AutomationId did not appear: $Id" }
  Invoke-Element $element
}
function Set-Text([string]$Id, [string]$Text) {
  $element = Wait-Id $Id
  $pattern = $element.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern)
  $pattern.SetValue($Text)
  Start-Sleep -Milliseconds 350
}
function Get-Text([string]$Id) {
  $element = Find-ById $Id
  return $element.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).Current.Value
}
function Activate-Window {
  Refresh-Window | Out-Null
  $handle = [IntPtr]$script:Window.Current.NativeWindowHandle
  [PasswordsRefinedRealNative]::ShowWindow($handle, 9) | Out-Null
  [PasswordsRefinedRealNative]::BringWindowToTop($handle) | Out-Null
  [PasswordsRefinedRealNative]::SetForegroundWindow($handle) | Out-Null
  Start-Sleep -Milliseconds 250
  $pidValue = [uint32]0
  [PasswordsRefinedRealNative]::GetWindowThreadProcessId([PasswordsRefinedRealNative]::GetForegroundWindow(), [ref]$pidValue) | Out-Null
  return $pidValue -eq $script:App.Id
}
function Focus-Description {
  $focused = [System.Windows.Automation.AutomationElement]::FocusedElement
  if (-not $focused) { return "none" }
  return "name='$($focused.Current.Name)' id='$($focused.Current.AutomationId)' type='$($focused.Current.ControlType.ProgrammaticName)'"
}
function Get-List {
  return Find-ByName "Vault items"
}
function Get-Rows {
  $list = Get-List
  $condition = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::ListItem)
  return @($list.FindAll([System.Windows.Automation.TreeScope]::Children, $condition) | ForEach-Object { $_ })
}
function Get-RowAccessibleName($Row) {
  if ($Row.Current.Name) { return $Row.Current.Name }
  $buttonType = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)
  $button = $Row.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $buttonType)
  if ($button) { return $button.Current.Name }
  return ""
}
function Find-Row([string]$Title, [switch]$Selected) {
  $wanted = $Title + ", Secret,"
  foreach ($row in (Get-Rows)) {
    $accessibleName = Get-RowAccessibleName $row
    if ($accessibleName.StartsWith($wanted, [StringComparison]::Ordinal)) {
      if ($Selected -and -not $accessibleName.EndsWith(", selected", [StringComparison]::Ordinal)) { continue }
      return $row
    }
  }
  return $null
}
function Wait-Row([string]$Title, [switch]$Selected, [int]$Milliseconds = 10000) {
  return Wait-Until {
    try { $row = Find-Row $Title -Selected:$Selected; if ($row) { return $row } } catch { }
    return $null
  } $Milliseconds
}
function Select-Row([string]$Title) {
  $row = Wait-Row $Title
  if (-not $row) { throw "Row not found: $Title" }
  $selection = $row.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern)
  $selection.Select()
  Start-Sleep -Milliseconds 300
}
function Assert-SelectedDetail([string]$Title, [string]$Name) {
  $row = Wait-Row $Title -Selected
  if (-not $row) {
    foreach ($candidate in (Get-Rows)) {
      $selected = $candidate.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Current.IsSelected
      Write-Host "ROW_DIAGNOSTIC wanted=[$Title] actual=[$($candidate.Current.Name)] selected=$selected"
      $children = $candidate.FindAll([System.Windows.Automation.TreeScope]::Descendants, [System.Windows.Automation.Condition]::TrueCondition)
      foreach ($child in $children) {
        Write-Host "ROW_CHILD type=$($child.Current.ControlType.ProgrammaticName) id=[$($child.Current.AutomationId)] name=[$($child.Current.Name)]"
      }
    }
  }
  Assert-True ($null -ne $row) $Name "one row carries the expected title and selected suffix"
  $selectedRows = @((Get-Rows) | Where-Object { $_.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Current.IsSelected })
  Assert-True ($selectedRows.Count -eq 1 -and (Get-RowAccessibleName $selectedRows[0]).StartsWith($Title + ", Secret,", [StringComparison]::Ordinal)) ($Name + ": native single selection") "SelectionItem reports exactly one matching row"
  $list = Get-List
  $condition = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::NameProperty, $Title)
  $matches = $script:Window.FindAll([System.Windows.Automation.TreeScope]::Descendants, $condition)
  $detail = @($matches | Where-Object { -not $_.Current.IsOffscreen -and $_.Current.ControlType -eq [System.Windows.Automation.ControlType]::Text -and $_.Current.BoundingRectangle.Left -ge $list.Current.BoundingRectangle.Right })
  Assert-True ($detail.Count -ge 1) ($Name + ": detail identity") "full original title is exposed in the detail pane"
}
function Search([string]$Query) { Set-Text "vault-search" $Query }
function Find-Combo([string]$Name) {
  Refresh-Window | Out-Null
  $condition = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::ComboBox)
  foreach ($item in $script:Window.FindAll([System.Windows.Automation.TreeScope]::Descendants, $condition)) {
    if ($item.Current.Name -eq $Name) { return $item }
  }
  throw "ComboBox not found: $Name"
}
function Get-ComboSelection([string]$Name) {
  $combo = Find-Combo $Name
  return @($combo.GetCurrentPattern([System.Windows.Automation.SelectionPattern]::Pattern).Current.GetSelection() | ForEach-Object { $_.Current.Name })
}
function Capture([string]$Name) {
  Start-Sleep -Seconds 3
  $capture = Join-Path $PSScriptRoot "capture_by_pid.ps1"
  $out = Join-Path $EvidenceDirectory $Name
  & $capture -ProcessId $script:App.Id -OutputPath $out -ClientOnly
  if (-not (Test-Path $out)) { throw "Capture failed: $Name" }
  $image = New-Object System.Drawing.Bitmap -ArgumentList $out
  try { Write-Host ("CAPTURE {0} {1}x{2}px" -f $out, $image.Width, $image.Height) } finally { $image.Dispose() }
}
function Start-FixtureApp {
  $script:App = Start-Process -FilePath $Exe -PassThru -NoNewWindow -ArgumentList @("--store", $store)
  $ready = Wait-Until {
    if ($script:App.HasExited) { throw "Fixture app exited: $($script:App.ExitCode)" }
    try { Refresh-Window | Out-Null; return $true } catch { return $null }
  } 30000
  if (-not $ready) { throw "Passwords fixture window did not appear." }
  if (-not (Activate-Window)) { Write-Limitation "foreground keyboard input" "Windows did not give foreground ownership to fixture PID $($script:App.Id); PrintWindow/UIA remain available." }
}
function Unlock-Fixture {
  $passphraseElement = Wait-Id "Passphrase"
  if (-not $passphraseElement) { throw "Passphrase field absent." }
  if (Activate-Window) {
    $passphraseElement.SetFocus()
    $ready = Wait-Until {
      $focused = [System.Windows.Automation.AutomationElement]::FocusedElement
      if ($focused -and $focused.Current.ProcessId -eq $script:App.Id -and $focused.Current.AutomationId -eq "Passphrase") { return $true }
      return $null
    } 4000
    if (-not $ready) { throw "Native PasswordBox did not receive focus before Enter unlock: $(Focus-Description)" }
    [System.Windows.Forms.SendKeys]::SendWait($passphrase + "{ENTER}")
    Write-Host "UNLOCK_METHOD native keyboard Enter"
    return
  }
  try {
    $value = $passphraseElement.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern)
    $value.SetValue($passphrase)
    # IsPassword fields may intentionally return an empty or masked ValuePattern value;
    # successful SetValue is the available write-only UIA route, not a readable secret check.
    $passphraseElement.SetFocus()
    Start-Sleep -Milliseconds 250
    $focused = [System.Windows.Automation.AutomationElement]::FocusedElement
    if ($focused -and $focused.Current.ProcessId -eq $script:App.Id) {
      [System.Windows.Forms.SendKeys]::SendWait("{ENTER}")
      Write-Limitation "foreground window activation" "SetForegroundWindow was denied, but UIA focus reached the native PasswordBox and a real SendKeys Enter was delivered."
      return
    }
    $handle = [IntPtr]$script:Window.Current.NativeWindowHandle
    [PasswordsRefinedRealNative]::SendMessage($handle, 0x0006, [UIntPtr]::new([uint64]1), [IntPtr]0) | Out-Null
    [PasswordsRefinedRealNative]::SendMessage($handle, 0x0007, [UIntPtr]::Zero, [IntPtr]0) | Out-Null
    $key = [UIntPtr]::new([uint64]13)
    [PasswordsRefinedRealNative]::SendMessage($handle, 0x0100, $key, [IntPtr]1) | Out-Null
    [PasswordsRefinedRealNative]::SendMessage($handle, 0x0102, $key, [IntPtr]1) | Out-Null
    [PasswordsRefinedRealNative]::SendMessage($handle, 0x0101, $key, [IntPtr]::new(-1073741823)) | Out-Null
    Write-Limitation "foreground Enter keyboard gesture" "Windows lock screen owns foreground; set the native PasswordBox through UIA and sent real Enter key messages synchronously to the app HWND."
  } catch {
    throw "Real unlock is blocked: Windows has no foreground keyboard route and the native PasswordBox does not expose a usable ValuePattern. $($_.Exception.Message)"
  }
}
function Stop-FixtureApp {
  if ($script:App -and -not $script:App.HasExited) {
    Stop-Process -Id $script:App.Id -Force -ErrorAction SilentlyContinue
    $script:App.WaitForExit(5000) | Out-Null
  }
}
function Assert-NoRealSecretInTree([string]$Context) {
  Refresh-Window | Out-Null
  $all = $script:Window.FindAll([System.Windows.Automation.TreeScope]::Descendants, [System.Windows.Automation.Condition]::TrueCondition)
  $leaks = @($all | Where-Object { $_.Current.Name -and ($_.Current.Name.Contains($urlValue) -or $_.Current.Name.Contains($longValue) -or $_.Current.Name.Contains($renameValue)) })
  Assert-True ($leaks.Count -eq 0) $Context "masked/locked native UIA tree contains none of the synthetic secret values"
}

function Invoke-Core {
  New-Secret "Alpha/One" "refined-synthetic-alpha-one"
  New-Secret "Alpha/Two" "refined-synthetic-alpha-two"
  New-Secret $longTitle $longValue
  New-Secret $urlTitle $urlValue
  New-Secret $renameOriginal $renameValue
  New-Secret "Stale/First" "refined-synthetic-stale-first"
  New-Secret "Stale/Second" "refined-synthetic-stale-second"
  New-Secret "History/Unavailable" "refined-synthetic-history"
  Start-FixtureApp
  $dpi = [PasswordsRefinedRealNative]::GetDpiForWindow([IntPtr]$script:Window.Current.NativeWindowHandle)
  Write-Host "DISPLAY dpi=$dpi scale=$($dpi / 96.0) locale=$((Get-Culture).Name)"
  $field = Find-ById "Passphrase"
  $focused = Wait-Until { $f = [System.Windows.Automation.AutomationElement]::FocusedElement; if ($f -and $f.Current.ProcessId -eq $script:App.Id -and $f.Current.AutomationId -eq "Passphrase") { return $true }; return $null } 6000
  if ($focused) { Write-Result "real passphrase initial focus" $true (Focus-Description) } else { Write-Limitation "real passphrase initial focus" "Focus remains outside the fixture process: $(Focus-Description)" }
  Assert-True ($field.Current.ControlType -eq [System.Windows.Automation.ControlType]::Edit -and $field.Current.IsPassword) "real passphrase native password field" "ControlType.Edit and IsPassword=True"
  Unlock-Fixture
  $unlocked = Wait-Name "8 items"
  if (-not $unlocked) {
    $unlockError = Find-ById "Passphrase error" -AllowMissing
    $unlockErrorText = if ($unlockError) { $unlockError.Current.Name } else { "no native Passphrase error" }
    Write-Host "UNLOCK_DIAGNOSTIC $unlockErrorText; focus=$(Focus-Description)"
  }
  Assert-True ($null -ne $unlocked) "real Enter unlock and record count" "eight generic records loaded"
  Invoke-Id "Secrets"
  Assert-True ($null -ne (Wait-Name "8 items")) "Secrets filter count" "all eight real records included"
  Invoke-Id "Passkeys"
  Assert-True ($null -ne (Wait-Name "No matching items")) "generic records are not passkey-inferred" "Passkeys has no results for flat name+secret fixtures"
  Invoke-Id "All items"

  Search "vault.example.test"
  Assert-SelectedDetail $urlTitle "URL-shaped generic secret selection"
  Assert-True ($null -ne (Find-ByName "Value: value hidden" -AllowMissing)) "generic Secret Value mask" "URL-shaped name gains a Value field, not Password"
  Assert-True ($null -ne (Find-ById "Show secret")) "generic Show secret action" "Secret terminology is used"
  Assert-True ($null -ne (Find-ById "Copy secret")) "generic Copy secret action" "Secret copy action exists"
  Assert-True ($null -eq (Find-ById "Open website" -AllowMissing) -and $null -eq (Find-ById "Copy username" -AllowMissing) -and $null -eq (Find-ByName "Password: value hidden" -AllowMissing)) "URL-shaped name is not content-inferred" "no Website, Username, Open website, or Password UI"
  Assert-NoRealSecretInTree "generic secret initially masked"
  Capture "real-secret-wide.png"

  Invoke-Id "Show secret"
  Assert-True ($null -ne (Wait-Id "Hide secret")) "explicit generic reveal" "Hide secret replaces Show secret"
  $expectedReveal = Find-ByName ("Value: " + $urlValue) -AllowMissing
  if (-not $expectedReveal) {
    $textType = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Text)
    $valueTexts = @($script:Window.FindAll([System.Windows.Automation.TreeScope]::Descendants, $textType) | Where-Object { -not $_.Current.IsOffscreen -and $_.Current.Name.StartsWith("Value: ", [StringComparison]::Ordinal) })
    foreach ($valueText in $valueTexts) {
      $actual = $valueText.Current.Name.Substring(7)
      $isHidden = $actual -eq "value hidden"
      $isPass = $actual -eq $passphrase
      $passPair = $actual -eq ($passphrase + "`n" + $passphrase)
      $passThenUrl = $actual -eq ($passphrase + "`n" + $urlValue)
      $urlThenPass = $actual -eq ($urlValue + "`n" + $passphrase)
      Write-Host "REVEAL_DIAGNOSTIC valueLength=$($actual.Length) hidden=$isHidden passphrase=$isPass passPair=$passPair passThenUrl=$passThenUrl urlThenPass=$urlThenPass"
    }
  }
  Assert-True ($null -ne $expectedReveal) "revealed generic value faithful" "synthetic value matches exactly after deliberate reveal"
  Invoke-Id "Hide secret"
  Assert-NoRealSecretInTree "generic secret re-masked"

  try { $script:SavedClipboard = [System.Windows.Forms.Clipboard]::GetDataObject() } catch { Write-Limitation "clipboard preservation" $_.Exception.Message }
  $clipboardSentinel = "refined-clipboard-sentinel"
  try { [System.Windows.Forms.Clipboard]::SetText($clipboardSentinel) } catch { Write-Limitation "clipboard sentinel setup" $_.Exception.Message }
  $sentinelReadback = [System.Windows.Forms.Clipboard]::GetText()
  Assert-True ($sentinelReadback -eq $clipboardSentinel) "native clipboard sentinel roundtrip" "harness can write and read a synthetic clipboard value before invoking app Copy"
  Invoke-Id "Copy secret"
  Assert-True ($null -ne (Wait-Name "Secret copied.")) "Secret copied confirmation" "nonmodal confirmation uses Secret terminology"
  $copied = $null
  $copyMatched = Wait-Until {
    try {
      $copied = [System.Windows.Forms.Clipboard]::GetText()
      if ($copied -eq $urlValue) { return $true }
    } catch { }
    return $null
  } 3000
  try {
    if ($null -eq $copied) { $copied = [System.Windows.Forms.Clipboard]::GetText() }
    $script:ClipboardAvailable = $true
  } catch {
    $script:ClipboardAvailable = $false
    Write-Limitation "clipboard payload checks" "Copy was invoked and its native confirmation observed, but Windows clipboard readback failed: $($_.Exception.Message)"
  }
  $nativeCopied = [PasswordsRefinedRealNative]::ReadClipboardText()
  $nativeCopyMatched = $nativeCopied -eq $urlValue
  if ($nativeCopyMatched) { $copyMatched = $true }
  if ($script:ClipboardAvailable) {
    if (-not $copyMatched) {
      $passPair = $nativeCopied -eq ($passphrase + "`n" + $passphrase)
      $urlPair = $nativeCopied -eq ($urlValue + "`n" + $urlValue)
      $passThenUrl = $nativeCopied -eq ($passphrase + "`n" + $urlValue)
      $urlThenPass = $nativeCopied -eq ($urlValue + "`n" + $passphrase)
      Write-Host "CLIPBOARD_DIAGNOSTIC formsLength=$($copied.Length) nativeLength=$($nativeCopied.Length) expectedLength=$($urlValue.Length) unchangedSentinel=$($copied -eq $clipboardSentinel) nativeMatch=$nativeCopyMatched passPair=$passPair urlPair=$urlPair passThenUrl=$passThenUrl urlThenPass=$urlThenPass"
    }
    Assert-True ($null -ne $copyMatched) "masked Copy secret uses exact stored value" "Win32 clipboard equals the synthetic fixture within a bounded readback wait; value not logged"
  }

  Invoke-Id "Edit"
  Assert-True ($null -ne (Wait-Id "Edit item-dialog")) "generic editor opens" "Edit item dialog exists"
  Assert-True ((Get-Text "Title") -eq $urlTitle) "generic editor full title" "full URL-shaped identifier is retained in Title"
  Assert-True (@(Get-ComboSelection "Item type") -contains "Secret") "generic editor Secret type" "Item type selection remains Secret"
  Assert-True ($null -ne (Find-ById "Secret") -and $null -eq (Find-ById "Website" -AllowMissing) -and $null -eq (Find-ById "Username" -AllowMissing)) "generic editor supported fields only" "Secret field present; Website and Username absent"
  Capture "real-edit-dialog.png"
  Invoke-Id "Cancel"
  Assert-True ($null -ne (Wait-Id "Edit item-dialog" $false)) "generic editor Cancel" "editor closes without mutation"

  Search "Alpha/"
  Assert-True ($null -ne (Wait-Name "2 items")) "same-parent search count" "Alpha/One and Alpha/Two remain separate records"
  Select-Row "Alpha/One"
  Assert-SelectedDetail "Alpha/One" "first same-parent record"
  Assert-True ($null -ne (Find-ByName "Path: Alpha" -AllowMissing)) "slash parent breadcrumb" "parent segment is shown as hierarchy"
  Select-Row "Alpha/Two"
  Assert-SelectedDetail "Alpha/Two" "second same-parent record independently selectable"
  Search "One"
  Assert-True ($null -ne (Wait-Name "1 item")) "leaf segment search" "leaf search finds Alpha/One"
  Search "Alpha/Two"
  Assert-True ($null -ne (Wait-Name "1 item")) "full slash-name search" "full identifier finds the exact independent record"
  Capture "slash-detail.png"

  Search ([char]0x00C9 + "milie-with")
  Assert-SelectedDetail $longTitle "accented long slash-name"
  Assert-True ($null -ne (Find-ByName ("Path: " + $longParent) -AllowMissing)) "accented parent hierarchy" "full accented parent is exposed"
  Search "Comptes"
  Assert-True ($null -ne (Wait-Name "1 item")) "accented parent segment search" "parent segment matches the full original title"
  Search $longTitle
  Assert-True ($null -ne (Wait-Name "1 item")) "accented full-name search" "complete Unicode identifier matches"
  $edit = Find-ById "Edit"
  Assert-True (-not $edit.Current.IsOffscreen -and $edit.Current.IsEnabled) "long-title actions reachable" "Edit remains visible and enabled"
  Capture "long-title-detail.png"
  Invoke-Id "Show secret"
  $shownLong = Find-ByName ("Value: " + $longValue)
  $windowRect = $script:Window.Current.BoundingRectangle
  $list = Get-List
  Assert-True ($shownLong.Current.BoundingRectangle.Right -le $windowRect.Right -and $shownLong.Current.BoundingRectangle.Left -ge $list.Current.BoundingRectangle.Right) "long revealed value wraps in detail" "long synthetic value stays within native detail bounds"
  Invoke-Id "Hide secret"

  Search "History/Unavailable"
  Assert-SelectedDetail "History/Unavailable" "unknown real metadata record"
  foreach ($prefix in @("Created ", "Updated ", "Last used ")) {
    $condition = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Text)
    $dates = @($script:Window.FindAll([System.Windows.Automation.TreeScope]::Descendants, $condition) | Where-Object { -not $_.Current.IsOffscreen -and $_.Current.Name -and $_.Current.Name.StartsWith($prefix, [StringComparison]::Ordinal) })
    Assert-True ($dates.Count -eq 0) "unknown metadata omitted: $($prefix.Trim())" "no fabricated date or epoch is exposed"
  }
  Assert-True ($null -eq (Find-ByName "Not used yet" -AllowMissing)) "unavailable history differs from confirmed non-use" "Not used yet is absent for a real backend record"

  Search "Stale/"
  Assert-True ($null -ne (Wait-Name "2 items")) "stale-action fixture count" "two adjacent generic records visible"
  Select-Row "Stale/First"
  $staleCopy = Find-ById "Copy secret"
  $staleEdit = Find-ById "Edit"
  Select-Row "Stale/Second"
  try { $staleCopy.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke() } catch { Write-Host "STALE_COPY old native element invalidated" }
  Start-Sleep -Milliseconds 500
  if ($script:ClipboardAvailable) {
    $afterStale = [System.Windows.Forms.Clipboard]::GetText()
    Assert-True ($afterStale -ne "refined-synthetic-stale-first") "stale Copy cannot copy prior selection" "clipboard does not contain the prior row's synthetic value"
  } else {
    Write-Limitation "stale Copy payload" "old native Copy was invoked after selection changed; clipboard payload could not be read in this Windows session"
  }
  try { $staleEdit.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke() } catch { Write-Host "STALE_EDIT old native element invalidated" }
  Start-Sleep -Milliseconds 500
  $dialog = Find-ById "Edit item-dialog" -AllowMissing
  if ($dialog) {
    Assert-True ((Get-Text "Title") -eq "Stale/Second") "stale Edit cannot edit prior selection" "if native recycling invokes Edit, its draft is the current row only"
    Invoke-Id "Cancel"
  } else { Write-Result "stale Edit ignored after selection" $true "old action did not open an editor" }
  Assert-SelectedDetail "Stale/Second" "selection after stale actions"

  $first = Wait-Row "Stale/First"
  $second = Wait-Row "Stale/Second"
  $watch = [Diagnostics.Stopwatch]::StartNew()
  for ($i = 0; $i -lt 16; $i++) {
    $target = if ($i % 2 -eq 0) { $first } else { $second }
    try { $target.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Select() } catch { }
  }
  $watch.Stop()
  Assert-SelectedDetail "Stale/Second" "rapid adjacent native selection"
  Write-Host "TIMING rapid_selection_16_ms=$($watch.ElapsedMilliseconds)"

  Search $renameOriginal
  Select-Row $renameOriginal
  Search ""
  foreach ($next in @("Rename/First", "Rename/Second", $renameFinal)) {
    Invoke-Id "Edit"
    Assert-True ($null -ne (Wait-Id "Title")) "rename editor opens" "editor ready for $next"
    Set-Text "Title" $next
    Invoke-Id "Save"
    Assert-SelectedDetail $next "immediate repeated rename to $next"
    Assert-True ($null -ne (Wait-Name "8 items")) "rename keeps record count" "eight records remain after $next"
  }
  Search "Rename/"
  Assert-True ($null -ne (Wait-Name "1 item")) "repeated renames leave one record" "no duplicate rows or tombstones"
  Assert-SelectedDetail $renameFinal "final rename identity"
  Assert-True ($null -eq (Find-Row $renameOriginal) -and $null -eq (Find-Row "Rename/First") -and $null -eq (Find-Row "Rename/Second")) "old rename identities removed" "previous titles are absent"
  Search $renameFinal
  if ($script:ClipboardAvailable) {
    Invoke-Id "Copy secret"
    Assert-True ([System.Windows.Forms.Clipboard]::GetText() -eq $renameValue) "renames preserve stored secret value" "final record still copies the original synthetic value"
  }
  Search $urlTitle
  Select-Row $urlTitle
  Invoke-Id "Show secret"
  Assert-True ($null -ne (Wait-Id "Hide secret")) "reveal before lock" "generic value deliberately revealed"
  Invoke-Id "Settings"
  Invoke-Id "Lock now"
  Assert-True ($null -ne (Wait-Id "Passphrase")) "Settings Lock now locks real store" "real passphrase surface returns"
  Assert-NoRealSecretInTree "locked real store hides secret values"
  Assert-True ($null -eq (Find-ByName "Vault items" -AllowMissing)) "locked real store hides vault" "list and detail are absent"
  Capture "locked.png"
  Unlock-Fixture
  Assert-True ($null -ne (Wait-Name "Vault items")) "real store re-unlocks after Lock now" "native vault surface and records reload with the prior search preserved"
  Search ""
  Assert-True ($null -ne (Wait-Name "8 items")) "real re-unlock record count" "all eight records are present after clearing the preserved search"
  Search $urlTitle
  Assert-SelectedDetail $urlTitle "post-lock generic selection"
  Assert-True ($null -ne (Find-ByName "Value: value hidden" -AllowMissing)) "mask resets after lock" "generic value is masked after a fresh unlock"
  Assert-NoRealSecretInTree "post-lock initial mask"

  Stop-FixtureApp
  $expectedValues = [ordered]@{
    "Alpha/One" = "refined-synthetic-alpha-one"
    "Alpha/Two" = "refined-synthetic-alpha-two"
    $longTitle = $longValue
    $urlTitle = $urlValue
    $renameFinal = $renameValue
    "Stale/First" = "refined-synthetic-stale-first"
    "Stale/Second" = "refined-synthetic-stale-second"
    "History/Unavailable" = "refined-synthetic-history"
  }
  $valuesFaithful = $true
  foreach ($entry in $expectedValues.GetEnumerator()) {
    $stored = Invoke-Cli ("dump " + (Quote-Argument $entry.Key)) ($passphrase + "`n") -Quiet
    if ($stored -ne $entry.Value) { $valuesFaithful = $false }
  }
  $names = Invoke-Cli "list" ($passphrase + "`n") -Quiet
  Assert-True $valuesFaithful "all encrypted store values unchanged" "CLI dump equality passed for all eight records without logging secret values"
  $nameLines = @($names -split "`r?`n" | Where-Object { $_ })
  Assert-True ($nameLines.Count -eq 8 -and $names.Contains($renameFinal) -and -not $names.Contains($renameOriginal)) "encrypted store names and count after renames" "exactly eight names; only final rename identity remains"
}

function Invoke-Lock {
  New-Secret $urlTitle $urlValue
  Start-FixtureApp
  $dpi = [PasswordsRefinedRealNative]::GetDpiForWindow([IntPtr]$script:Window.Current.NativeWindowHandle)
  Write-Host "DISPLAY dpi=$dpi scale=$($dpi / 96.0) locale=$((Get-Culture).Name)"
  $field = Find-ById "Passphrase"
  Assert-True ($field.Current.ControlType -eq [System.Windows.Automation.ControlType]::Edit -and $field.Current.IsPassword) "real locked passphrase native password field" "ControlType.Edit and IsPassword=True"
  $focused = [System.Windows.Automation.AutomationElement]::FocusedElement
  if ($focused -and $focused.Current.ProcessId -eq $script:App.Id -and $focused.Current.AutomationId -eq "Passphrase") { Write-Result "real locked passphrase focus" $true (Focus-Description) } else { Write-Limitation "real locked passphrase focus" "Windows foreground focus is outside the fixture: $(Focus-Description)" }
  Assert-True ($null -eq (Find-ByName "Vault items" -AllowMissing)) "real locked store hides vault" "no list or detail is exposed before unlock"
  Assert-NoRealSecretInTree "real locked store hides generic Secret"
  Capture "locked.png"
  Stop-FixtureApp
  $stored = Invoke-Cli ("dump " + (Quote-Argument $urlTitle)) ($passphrase + "`n") -Quiet
  if ($stored -ne $urlValue) { Write-Host "DUMP_DIAGNOSTIC storedLength=$($stored.Length) expectedLength=$($urlValue.Length)" }
  Assert-True ($stored -eq $urlValue) "real locked fixture remains intact" "encrypted value matches after native lock inspection; value not logged"
}

function Invoke-Relock {
  New-Secret $urlTitle $urlValue
  Start-FixtureApp
  Unlock-Fixture
  Assert-True ($null -ne (Wait-Name "1 item")) "initial real unlock for relock check" "one record loaded"
  Invoke-Id "Settings"
  Invoke-Id "Lock now"
  Assert-True ($null -ne (Wait-Id "Passphrase")) "real relock surface" "Lock now returns to Passphrase"
  Unlock-Fixture
  $reunlocked = Wait-Name "Vault items"
  if (-not $reunlocked) {
    $unlockError = Find-ById "Passphrase error" -AllowMissing
    $unlockErrorText = if ($unlockError) { $unlockError.Current.Name } else { "no native Passphrase error" }
    Write-Host "RELOCK_DIAGNOSTIC $unlockErrorText; focus=$(Focus-Description)"
  }
  Assert-True ($null -ne $reunlocked) "second native Enter unlock" "real vault list returns after Settings Lock now"
  Stop-FixtureApp
  $stored = Invoke-Cli ("dump " + (Quote-Argument $urlTitle)) ($passphrase + "`n") -Quiet
  Assert-True ($stored -eq $urlValue) "relock encrypted value remains readable" "CLI dump matches the synthetic fixture without logging its value"
}

function Invoke-Performance {
  for ($i = 0; $i -lt 234; $i++) { New-Secret ("Perf/Record{0:D3}" -f $i) ("refined-perf-value-{0:D3}" -f $i) }
  Start-FixtureApp
  $watch = [Diagnostics.Stopwatch]::StartNew()
  Unlock-Fixture
  Assert-True ($null -ne (Wait-Name "234 items" $true 30000)) "234-record real-store unlock" "native count published within bounded wait"
  $watch.Stop()
  $unlockMs = $watch.ElapsedMilliseconds
  $firstBeforeScroll = Wait-Row "Perf/Record000"
  $firstBeforeScroll.SetFocus()
  Activate-Window | Out-Null
  $scrollWatch = [Diagnostics.Stopwatch]::StartNew()
  [System.Windows.Forms.SendKeys]::SendWait("{END}")
  Start-Sleep -Milliseconds 700
  $scrollWatch.Stop()
  $lastAfterScroll = Wait-Row "Perf/Record233" -Selected
  Write-Result "234-record native End-key scroll exercised" ($null -ne $lastAfterScroll) "native End key reaches and selects Perf/Record233 at the end of the full list"
  Search "Perf/Record000"
  Assert-True ($null -ne (Wait-Name "1 item")) "234-record exact-name search" "one exact native match is published"
  $searchWatch = [Diagnostics.Stopwatch]::StartNew()
  Search "Perf/Record00"
  $prefixCount = Wait-Name "10 items"
  $searchWatch.Stop()
  if (-not $prefixCount) {
    $textType = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Text)
    $counts = @($script:Window.FindAll([System.Windows.Automation.TreeScope]::Descendants, $textType) | Where-Object { $_.Current.Name -match "^\d+ items$" } | ForEach-Object { $_.Current.Name })
    Write-Host "PERF_SEARCH_DIAGNOSTIC visibleCounts=$($counts -join ',') searchValue=$((Get-Text 'vault-search')) elapsedMs=$($searchWatch.ElapsedMilliseconds)"
  }
  Assert-True ($null -ne $prefixCount) "234-record prefix search" "ten matching native rows published"
  Search ""
  Search "Perf/Record00"
  $first = Wait-Row "Perf/Record000"
  $second = Wait-Row "Perf/Record001"
  $selectionWatch = [Diagnostics.Stopwatch]::StartNew()
  for ($i = 0; $i -lt 24; $i++) {
    $target = if ($i % 2 -eq 0) { $first } else { $second }
    $target.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Select()
  }
  $selectionWatch.Stop()
  Start-Sleep -Milliseconds 500
  Assert-SelectedDetail "Perf/Record001" "234-record repeated selection"
  Search ""
  Assert-True ($null -ne (Wait-Name "234 items")) "234-record full-list restoration" "all synthetic records return after prefix search and scrolling"
  Capture "performance-234.png"
  Write-Host ("PERFORMANCE unlock_ms={0} prefix_search_ms={1} scroll_settle_ms={2} selections_24_ms={3}" -f $unlockMs, $searchWatch.ElapsedMilliseconds, $scrollWatch.ElapsedMilliseconds, $selectionWatch.ElapsedMilliseconds)
  $script:Results.Add([pscustomobject]@{ Name = "performance timings"; Passed = $true; Evidence = "unlock_ms=$unlockMs; prefix_search_ms=$($searchWatch.ElapsedMilliseconds); scroll_settle_ms=$($scrollWatch.ElapsedMilliseconds); selections_24_ms=$($selectionWatch.ElapsedMilliseconds)" })
}

try {
  if (-not $script:Mutex.WaitOne(0)) { throw "Another Passwords verification process is running." }
  $script:HasMutex = $true
  New-Item -ItemType Directory -Path $fixture | Out-Null
  Invoke-Cli "init" "" | Out-Null
  if ($Mode -eq "Core") { Invoke-Core } elseif ($Mode -eq "Lock") { Invoke-Lock } elseif ($Mode -eq "Relock") { Invoke-Relock } else { Invoke-Performance }
  $failed = @($script:Results | Where-Object { -not $_.Passed })
  if ($failed.Count) { throw "$($failed.Count) refined real-store check(s) failed." }
  Write-Host "REFINED_REAL_VERIFICATION_COMPLETE mode=$Mode"
} finally {
  $resultPath = Join-Path $EvidenceDirectory ("real-" + $Mode.ToLowerInvariant() + "-results.json")
  $script:Results | ConvertTo-Json | Set-Content -Path $resultPath -Encoding UTF8
  Stop-FixtureApp
  if ($script:SavedClipboard) {
    try { [System.Windows.Forms.Clipboard]::SetDataObject($script:SavedClipboard, $true) } catch { Write-Host "WARN previous clipboard could not be restored." }
  }
  if (Test-Path $fixture) { Remove-Item -LiteralPath $fixture -Recurse -Force; Write-Host "FIXTURE_REMOVED $(-not (Test-Path $fixture))" }
  if ($script:HasMutex) { $script:Mutex.ReleaseMutex() | Out-Null }
  $script:Mutex.Dispose()
}
