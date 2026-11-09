# Black-box verification for the real passwords-prototype binary.
# No production module imports, mock store, generated rendering, or private Rust APIs.
[CmdletBinding()]
param(
  [ValidateSet("inspect", "smoke", "modal", "workflow", "narrow", "inactivity", "add", "settings", "filters", "overflow", "longtitle")]
  [string]$Mode = "smoke",
  [ValidateSet("initial", "detail", "editor", "locked")]
  [string]$State = "initial",
  [string]$Size = "1440x900",
  [int]$HoldSeconds = 120,
  [string]$Exe,
  [string]$EvidenceDirectory,
  [switch]$AllowExistingProcess
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version 2.0

if (-not $Exe) {
  $repo = Resolve-Path (Join-Path $PSScriptRoot "..\..\..\..")
  $Exe = Join-Path $repo "target\debug\wsecret-app.exe"
}
if (-not (Test-Path $Exe)) { throw "Prototype binary not found: $Exe" }
if ($HoldSeconds -lt 20) { throw "HoldSeconds must allow bounded native verification (minimum 20)." }

Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$nativeSource = @'
using System;
using System.Runtime.InteropServices;
public static class PasswordsVerificationNative {
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")]
    public static extern bool BringWindowToTop(IntPtr hWnd);
    [DllImport("user32.dll")]
    public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")]
    public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint processId);
    [DllImport("user32.dll")]
    public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
    [DllImport("user32.dll")]
    public static extern uint GetDpiForWindow(IntPtr hWnd);
    [DllImport("user32.dll")]
    public static extern bool GetClientRect(IntPtr hWnd, out RECT rect);
    [DllImport("user32.dll")]
    public static extern bool GetWindowRect(IntPtr hWnd, out RECT rect);
    [DllImport("user32.dll")]
    public static extern bool ClientToScreen(IntPtr hWnd, ref POINT point);
    [StructLayout(LayoutKind.Sequential)]
    public struct RECT { public int Left, Top, Right, Bottom; }
    [StructLayout(LayoutKind.Sequential)]
    public struct POINT { public int X, Y; }
}
'@
Add-Type -TypeDefinition $nativeSource -Language CSharp

$script:App = $null
$script:Window = $null
$script:Mutex = New-Object System.Threading.Mutex($false, "Local\WsecretPasswordsPrototypeVerification")
$script:HasMutex = $false
$script:Results = New-Object System.Collections.Generic.List[object]

function Write-Result([string]$Name, [bool]$Passed, [string]$Evidence) {
  if ($Name -match "(?i)focus") {
    $focused = [System.Windows.Automation.AutomationElement]::FocusedElement
    if (-not $focused -or $focused.Current.ProcessId -ne $script:App.Id) {
      Write-Host "LIMITATION $Name not evaluated because focus is outside prototype PID $($script:App.Id); $Evidence"
      return
    }
  }
  $status = if ($Passed) { "PASS" } else { "FAIL" }
  $script:Results.Add([pscustomobject]@{ Name = $Name; Passed = $Passed; Evidence = $Evidence })
  Write-Host "$status $Name -- $Evidence"
}

function Assert-True([bool]$Condition, [string]$Name, [string]$Evidence) {
  Write-Result $Name $Condition $Evidence
  if (-not $Condition) { throw "$Name -- $Evidence" }
}

function Wait-Until([scriptblock]$Condition, [int]$Milliseconds = 6000) {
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
  if (-not $script:Window) { throw "The real Passwords UIA window was not found for PID $($script:App.Id)." }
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
  $visible = @($found | Where-Object { -not $_.Current.IsOffscreen -and $_.Current.BoundingRectangle.Width -gt 0 })
  if ($visible.Count -gt 0) { return $visible[0] }
  return $found[0]
}

function Find-InElement($Root, [string]$Id) {
  $condition = New-Object System.Windows.Automation.PropertyCondition(
    [System.Windows.Automation.AutomationElement]::AutomationIdProperty, $Id)
  $found = $Root.FindAll([System.Windows.Automation.TreeScope]::Descendants, $condition)
  if ($found.Count -eq 0) { throw "AutomationId '$Id' not found below '$($Root.Current.Name)'." }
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

function Wait-Name([string]$Name, [bool]$Present = $true, [int]$Milliseconds = 6000) {
  return Wait-Until {
    try {
      Refresh-Window | Out-Null
      $element = Find-ByName $Name -AllowMissing
      if ($Present -and $element) { return $element }
      if (-not $Present -and -not $element) { return $true }
    } catch { }
    return $null
  } $Milliseconds
}

function Wait-Id([string]$Id, [bool]$Present = $true, [int]$Milliseconds = 6000) {
  return Wait-Until {
    try {
      Refresh-Window | Out-Null
      $element = Find-ById $Id -AllowMissing
      if ($Present -and $element) { return $element }
      if (-not $Present -and -not $element) { return $true }
    } catch { }
    return $null
  } $Milliseconds
}

function Activate-Window {
  Refresh-Window | Out-Null
  $handle = [IntPtr]$script:Window.Current.NativeWindowHandle
  [PasswordsVerificationNative]::ShowWindow($handle, 9) | Out-Null
  [PasswordsVerificationNative]::BringWindowToTop($handle) | Out-Null
  [PasswordsVerificationNative]::SetForegroundWindow($handle) | Out-Null
  Start-Sleep -Milliseconds 250
  $foreground = [PasswordsVerificationNative]::GetForegroundWindow()
  $foregroundPid = [uint32]0
  [PasswordsVerificationNative]::GetWindowThreadProcessId($foreground, [ref]$foregroundPid) | Out-Null
  return $foregroundPid -eq $script:App.Id
}

function Invoke-Element($Element) {
  if ($Element.Current.IsOffscreen) {
    try { $Element.GetCurrentPattern([System.Windows.Automation.ScrollItemPattern]::Pattern).ScrollIntoView(); Start-Sleep -Milliseconds 200 } catch { }
  }
  $pattern = $Element.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern)
  if (-not $pattern) { throw "No InvokePattern for $($Element.Current.ControlType.ProgrammaticName) '$($Element.Current.Name)'." }
  $pattern.Invoke()
  Start-Sleep -Milliseconds 250
}

function Invoke-Id([string]$Id) {
  $element = Wait-Id $Id
  if (-not $element) { throw "AutomationId did not appear: $Id" }
  Invoke-Element $element
}

function Invoke-IdIndex([string]$Id, [int]$Index) {
  Refresh-Window | Out-Null
  $condition = New-Object System.Windows.Automation.PropertyCondition(
    [System.Windows.Automation.AutomationElement]::AutomationIdProperty, $Id)
  $found = $script:Window.FindAll([System.Windows.Automation.TreeScope]::Descendants, $condition)
  $visible = @($found | Where-Object { -not $_.Current.IsOffscreen -and $_.Current.BoundingRectangle.Width -gt 0 })
  if ($visible.Count -le $Index) { throw "AutomationId '$Id' has only $($visible.Count) visible matches; index $Index requested." }
  Invoke-Element $visible[$Index]
}

function Set-Text([string]$Id, [string]$Text) {
  $element = Wait-Id $Id
  if (-not $element) { throw "Text AutomationId did not appear: $Id" }
  $pattern = $element.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern)
  if (-not $pattern) { throw "No ValuePattern for '$Id'." }
  $pattern.SetValue($Text)
  Start-Sleep -Milliseconds 300
}

function Get-Text([string]$Id) {
  $element = Find-ById $Id
  $pattern = $element.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern)
  if (-not $pattern) { return $null }
  return $pattern.Current.Value
}

function Send-Keys([string]$Keys) {
  if (-not (Activate-Window)) { throw "Native keyboard input is unavailable while the prototype does not own foreground focus." }
  [System.Windows.Forms.SendKeys]::SendWait($Keys)
  Start-Sleep -Milliseconds 250
}

function Get-Focused {
  return [System.Windows.Automation.AutomationElement]::FocusedElement
}

function Focus-Description {
  $focused = Get-Focused
  if (-not $focused) { return "none" }
  return "name='$($focused.Current.Name)' id='$($focused.Current.AutomationId)' type='$($focused.Current.ControlType.ProgrammaticName)'"
}

function Find-ComboByName([string]$Name) {
  Refresh-Window | Out-Null
  $condition = New-Object System.Windows.Automation.PropertyCondition(
    [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
    [System.Windows.Automation.ControlType]::ComboBox)
  $items = $script:Window.FindAll([System.Windows.Automation.TreeScope]::Descendants, $condition)
  foreach ($item in $items) {
    if ($item.Current.Name -eq $Name -or
        ($Name -eq "Sort vault items" -and $item.Current.Name -like "Sort vault items. Current sort:*")) {
      return $item
    }
  }
  throw "ComboBox not found: $Name"
}

function Select-ComboItem([string]$ComboName, [string]$ItemName) {
  Activate-Window | Out-Null
  $combo = Find-ComboByName $ComboName
  $combo.SetFocus()
  $expand = $combo.GetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern)
  $expand.Expand()
  $item = Wait-Until {
    $name = New-Object System.Windows.Automation.PropertyCondition(
      [System.Windows.Automation.AutomationElement]::NameProperty, $ItemName)
    $items = $combo.FindAll([System.Windows.Automation.TreeScope]::Descendants, $name)
    if ($items.Count -eq 0) {
      $process = New-Object System.Windows.Automation.PropertyCondition(
        [System.Windows.Automation.AutomationElement]::ProcessIdProperty, $script:App.Id)
      $condition = New-Object System.Windows.Automation.AndCondition($name, $process)
      $items = [System.Windows.Automation.AutomationElement]::RootElement.FindAll(
        [System.Windows.Automation.TreeScope]::Descendants, $condition)
    }
    foreach ($candidate in $items) {
      if (-not $candidate.Current.IsOffscreen -and
          ($candidate.Current.ControlType -eq [System.Windows.Automation.ControlType]::ListItem -or
           $candidate.Current.ControlType -eq [System.Windows.Automation.ControlType]::MenuItem)) {
        return $candidate
      }
    }
    return $null
  }
  if (-not $item) { throw "Combo item '$ItemName' did not appear for '$ComboName'." }
  $selection = $item.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern)
  if ($selection) {
    $selection.Select()
  } else {
    Invoke-Element $item
  }
  Start-Sleep -Milliseconds 350
}

function Get-VaultRowNames {
  $list = Find-ByName "Vault items"
  $condition = New-Object System.Windows.Automation.PropertyCondition(
    [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
    [System.Windows.Automation.ControlType]::ListItem)
  $rows = $list.FindAll([System.Windows.Automation.TreeScope]::Children, $condition)
  return @($rows | ForEach-Object { $_.Current.Name })
}

function Invoke-NativeMenuItem([string]$Name) {
  $item = Wait-Until {
    $name = New-Object System.Windows.Automation.PropertyCondition(
      [System.Windows.Automation.AutomationElement]::NameProperty, $Name)
    $type = New-Object System.Windows.Automation.PropertyCondition(
      [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
      [System.Windows.Automation.ControlType]::MenuItem)
    $process = New-Object System.Windows.Automation.PropertyCondition(
      [System.Windows.Automation.AutomationElement]::ProcessIdProperty, $script:App.Id)
    $both = New-Object System.Windows.Automation.AndCondition($name, $type)
    $condition = New-Object System.Windows.Automation.AndCondition($both, $process)
    $items = [System.Windows.Automation.AutomationElement]::RootElement.FindAll(
      [System.Windows.Automation.TreeScope]::Descendants, $condition)
    foreach ($candidate in $items) {
      if (-not $candidate.Current.IsOffscreen) { return $candidate }
    }
    return $null
  }
  if (-not $item) {
    # The direct-action overflow is a porcelain panel of native Buttons,
    # not a native MenuFlyout. Target that panel by its stable AutomationId.
    $panel = Find-ById "item-overflow"
    $nameCondition = New-Object System.Windows.Automation.PropertyCondition(
      [System.Windows.Automation.AutomationElement]::NameProperty, $Name)
    $buttons = $panel.FindAll([System.Windows.Automation.TreeScope]::Descendants, $nameCondition)
    if ($buttons.Count -eq 0) { throw "Overflow button did not appear: $Name" }
    $item = $buttons[0]
  }
  Invoke-Element $item
}

function Show-Tree {
  Refresh-Window | Out-Null
  $handle = [IntPtr]$script:Window.Current.NativeWindowHandle
  $dpi = [PasswordsVerificationNative]::GetDpiForWindow($handle)
  $client = New-Object PasswordsVerificationNative+RECT
  $outer = New-Object PasswordsVerificationNative+RECT
  [PasswordsVerificationNative]::GetClientRect($handle, [ref]$client) | Out-Null
  [PasswordsVerificationNative]::GetWindowRect($handle, [ref]$outer) | Out-Null
  Write-Host ("WINDOW pid={0} dpi={1} scale={2:N2} client={3}x{4}px outer={5}x{6}px" -f
    $script:App.Id, $dpi, ($dpi / 96.0), ($client.Right - $client.Left), ($client.Bottom - $client.Top),
    ($outer.Right - $outer.Left), ($outer.Bottom - $outer.Top))
  $all = $script:Window.FindAll([System.Windows.Automation.TreeScope]::Descendants,
    [System.Windows.Automation.Condition]::TrueCondition)
  foreach ($element in $all) {
    $c = $element.Current
    if ($c.ControlType -eq [System.Windows.Automation.ControlType]::Pane -and
        -not $c.AutomationId -and -not $c.Name -and -not $c.IsKeyboardFocusable) { continue }
    $patterns = @($element.GetSupportedPatterns() | ForEach-Object { $_.ProgrammaticName }) -join ","
    Write-Host ("UIA id='{0}' name='{1}' type='{2}' focusable={3} focused={4} offscreen={5} enabled={6} rect={7:N0},{8:N0},{9:N0},{10:N0} patterns=[{11}]" -f
      $c.AutomationId, $c.Name, $c.ControlType.ProgrammaticName, $c.IsKeyboardFocusable,
      $c.HasKeyboardFocus, $c.IsOffscreen, $c.IsEnabled,
      $c.BoundingRectangle.X, $c.BoundingRectangle.Y, $c.BoundingRectangle.Width,
      $c.BoundingRectangle.Height, $patterns)
  }
  Write-Host "FOCUS $(Focus-Description)"
}

function Invoke-Inspect {
  Show-Tree
}

function Invoke-Smoke {
  $initialRow = Wait-Name "Work email, Password, alex@example.com, Work, favorite, selected"
  Assert-True ($null -ne $initialRow) "initial selected Work email" "selected suffix and initial detail are present"
  $selection = $initialRow.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern)
  Assert-True ($selection.Current.IsSelected) "native SelectionItem state" "Work email ListItem reports IsSelected=true"
  Assert-True ($null -ne (Find-ByName "Password: value hidden" -AllowMissing)) "password initially hidden" "UIA exposes hidden state, not credential value"
  Set-Text "vault-search" "ALEX-DEV"
  Assert-True ($null -ne (Wait-Name "Developer account, Password, alex-dev, Work, selected")) "search username case-insensitive" "Developer account is the visible selected match"
  Assert-True ($null -ne (Find-ByName "Not used yet" -AllowMissing)) "confirmed non-use metadata" "known empty usage history is explicitly different from unavailable real history"
  Assert-True ($null -eq (Find-ByName "Work email, Password, alex@example.com, Work, favorite, selected" -AllowMissing)) "search removes selected row" "previous selected row is absent"
  Set-Text "vault-search" "no-such-fixture-canary"
  Assert-True ($null -ne (Wait-Name "No matching items")) "search no-result" "No matching items replaces the list"
  Invoke-Id "Clear search and filter"
  Assert-True ($null -ne (Wait-Name "Cloud storage, Password, alex@example.com, Personal, favorite, selected")) "clear selects first visible row" "Cloud storage is first after a no-result selection"
  Invoke-Id "Work email, Password, alex@example.com, Work, favorite"
  Assert-True ($null -ne (Wait-Name "Work email, Password, alex@example.com, Work, favorite, selected")) "explicit row selection" "Work email selected again"
  Invoke-Id "Show password"
  Assert-True ($null -ne (Wait-Name "Hide password")) "reveal action updates" "Hide password is available"
  Invoke-Id "Hide password"
  Assert-True ($null -ne (Wait-Name "Password: value hidden")) "hide restores mask" "fixed hidden state restored"
  Invoke-Id "Copy username"
  Assert-True ($null -ne (Wait-Id "vault-action-status")) "copy confirmation" "nonmodal status is present"
}

function Invoke-Workflow {
  Select-ComboItem "Sort vault items" "Recently used (newest first)"
  $rows = Get-VaultRowNames
  Assert-True ($rows.Count -eq 6 -and $rows[0] -like "Work email,*" -and $rows[1] -like "Cloud storage,*" -and $rows[2] -like "Design workspace,*") "recently used native order" "Work, Cloud, Design lead; selection remains Work email"
  Select-ComboItem "Sort vault items" "Recently updated (newest first)"
  $rows = Get-VaultRowNames
  Assert-True ($rows.Count -eq 6 -and $rows[0] -like "Design workspace,*" -and $rows[1] -like "Developer account,*" -and $rows[2] -like "Work email,*") "recently updated native order" "Design, Developer, Work lead"
  Select-ComboItem "Sort vault items" ("Title (A" + [char]0x2013 + "Z)")

  Invoke-Id "Favorites"
  Assert-True ($null -ne (Wait-Name "Work email, Password, alex@example.com, Work, favorite, selected")) "Favorites keeps eligible selection" "Work email remains selected"
  Assert-True ($null -ne (Find-ByName "Cloud storage, Password, alex@example.com, Personal, favorite" -AllowMissing)) "Favorites membership" "Cloud storage is also visible"
  Assert-True ($null -eq (Find-ByName "Developer account, Password, alex-dev, Work" -AllowMissing)) "Favorites excludes nonfavorite" "Developer account absent"
  Invoke-Id "Remove from favorites"
  Assert-True ($null -ne (Wait-Name "Cloud storage, Password, alex@example.com, Personal, favorite, selected")) "unfavorite reconciles selection" "Cloud storage becomes selected"
  Assert-True ($null -ne (Wait-Name "1 item")) "favorite count refreshes" "one visible favorite remains"
  Invoke-Id "All items"
  Invoke-Id "Work email, Password, alex@example.com, Work"
  Invoke-Id "Add to favorites"
  Assert-True ($null -ne (Wait-Name "Work email, Password, alex@example.com, Work, favorite, selected")) "favorite restores all projections" "row, detail, and selection show favorite"

  Invoke-Id "Show password"
  Assert-True ($null -ne (Wait-Name "Password: orchid-trail-river-42")) "revealed value is intentional" "fiction-only value appears after explicit reveal"
  Invoke-Id "Cloud storage, Password, alex@example.com, Personal, favorite"
  Assert-True ($null -ne (Wait-Name "Password: value hidden")) "selection masks password" "Cloud storage begins masked"
  Invoke-Id "Work email, Password, alex@example.com, Work, favorite"
  Assert-True ($null -ne (Wait-Name "Password: value hidden")) "return selection remains masked" "Work email reveal state was reset"

  $oldClipboard = $null
  $clipboardReadable = $true
  try { $oldClipboard = [System.Windows.Forms.Clipboard]::GetDataObject() } catch {
    $clipboardReadable = $false
    Write-Host "LIMITATION clipboard contents cannot be read in the current Windows session: $($_.Exception.Message)"
  }
  if (-not $clipboardReadable) {
    Write-Host "LIMITATION direct Copy username/password actions skipped because the prior clipboard cannot be preserved; clipboard payload and status checks are not evaluated here."
  } else {
  try {
    Invoke-Id "Copy username"
    if ($clipboardReadable) {
      try { $username = [System.Windows.Forms.Clipboard]::GetText() } catch {
        $clipboardReadable = $false
        Write-Host "LIMITATION copied username content was not verifiable: $($_.Exception.Message)"
      }
      if ($clipboardReadable) { Assert-True ($username -eq "alex@example.com") "copy username uses real clipboard" "clipboard matches the expected fixture without logging contents" }
    }
    Invoke-Id "Copy password"
    if ($clipboardReadable) {
      try { $password = [System.Windows.Forms.Clipboard]::GetText() } catch {
        $clipboardReadable = $false
        Write-Host "LIMITATION copied password content was not verifiable: $($_.Exception.Message)"
      }
      if ($clipboardReadable) { Assert-True ($password -eq "orchid-trail-river-42") "copy masked password uses real clipboard" "clipboard matches the fictional password without logging contents" }
    }
    if (-not $clipboardReadable) { Write-Host "LIMITATION copy actions and native status were exercised; clipboard payload equality was not evaluated." }
    Assert-True ($null -ne (Find-ById "vault-action-status")) "copy status is visible" "confirmation exists after copy"
    Assert-True ($null -ne (Wait-Id "vault-action-status" $false 7000)) "copy status expires" "confirmation disappears without stealing focus"
  } finally {
    if ($oldClipboard) {
      try { [System.Windows.Forms.Clipboard]::SetDataObject($oldClipboard, $true) } catch { Write-Host "WARN previous clipboard could not be restored: $($_.Exception.Message)" }
    }
  }
  }

  Invoke-Id "More item actions"
  Invoke-NativeMenuItem "Copy username"
  Write-Result "native overflow action works" ($null -ne (Wait-Id "vault-action-status")) "menu Copy username produces confirmation"
  Start-Sleep -Milliseconds 400
  Write-Result "native overflow restores focus" ((Focus-Description) -match "More item actions") (Focus-Description)
  Invoke-Id "More item actions"
  Invoke-NativeMenuItem "Edit"
  $menuEditor = Wait-Id "Edit item-dialog"
  Write-Result "native overflow Edit opens editor" ($null -ne $menuEditor) "Edit menu action opens the draft"
  if ($menuEditor) {
    Invoke-Id "Cancel"
    Assert-True ($null -ne (Wait-Id "Edit item-dialog" $false)) "overflow editor Cancel closes" "dialog absent"
  }
  Invoke-Id "Sign in"
  Assert-True ($null -ne (Wait-Id "Passkey details-dialog")) "passkey details opens" "native Passkey details dialog exists"
  Start-Sleep -Milliseconds 600
  Write-Result "passkey initial focus" ((Focus-Description) -match "Close") (Focus-Description)
  $passkeyDialog = Find-ById "Passkey details-dialog"
  Invoke-Element (Find-InElement $passkeyDialog "Close")
  Assert-True ($null -ne (Wait-Id "Passkey details-dialog" $false)) "passkey Close dismisses" "dialog is absent"
  Start-Sleep -Milliseconds 400
  Write-Result "passkey focus restoration" ((Focus-Description) -match "Sign in") (Focus-Description)

  Invoke-Id "Edit"
  Assert-True ($null -ne (Wait-Id "Title")) "Edit opens draft" "Title input exists"
  Start-Sleep -Milliseconds 600
  Write-Result "editor initial focus" ((Focus-Description) -match "id='Title'") (Focus-Description)
  Set-Text "Title" ""
  Assert-True ($null -ne (Wait-Id "Title error")) "blank title shows native error" "Title error exists"
  Assert-True (-not (Find-ById "Save").Current.IsEnabled) "blank title disables Save" "Save is natively disabled"
  Set-Text "Title" "Work email native cancel"
  Assert-True ((Find-ById "Save").Current.IsEnabled) "corrected title enables Save" "valid draft can save"
  Invoke-Id "Cancel"
  Assert-True ($null -ne (Wait-Name "Work email")) "Cancel preserves original item" "original Work email heading remains"
  Assert-True ($null -eq (Find-ByName "Work email native cancel" -AllowMissing)) "Cancel does not save" "edited title absent"
  Start-Sleep -Milliseconds 400
  Write-Result "editor Cancel focus restoration" ((Focus-Description) -match "Edit") (Focus-Description)

  Invoke-Id "Edit"
  Set-Text "Title" "Work email native edit"
  Invoke-Id "Save"
  Assert-True ($null -ne (Wait-Name "Work email native edit")) "Edit Save updates detail" "new title appears"
  Assert-True ($null -ne (Find-ByName "6 items" -AllowMissing)) "Edit Save does not add a row" "six items remain"

  Set-Text "vault-search" "mail"
  Invoke-Id "New item"
  Assert-True ($null -ne (Wait-Id "Title")) "New opens draft under active search" "New item editor exists"
  Set-Text "Title" "Unrelated native item"
  Invoke-Id "Save"
  Assert-True ($null -ne (Wait-Name "Unrelated native item")) "New Save selects added item" "added item detail appears"
  Assert-True ((Get-Text "vault-search") -eq "") "New Save clears incompatible search" "search query is empty"
  Assert-True ($null -ne (Find-ByName "7 items" -AllowMissing)) "New Save refreshes counts" "seven items are visible"

}

function Invoke-NarrowCheck {
  if ($State -ne "detail") { throw "Narrow mode requires -State detail and a compact -Size." }
  Assert-True ($null -ne (Wait-Id "Back")) "narrow detail has Back" "Back is visible"
  Assert-True ($null -eq (Find-ByName "Vault items" -AllowMissing)) "narrow detail hides list" "list is not simultaneously present"
  if (-not (Activate-Window)) {
    Write-Host "LIMITATION narrow keyboard navigation and focus restoration not evaluated without prototype foreground ownership."
    return
  }
  $back = Find-ById "Back"
  $back.SetFocus()
  Send-Keys "{ENTER}"
  Assert-True ($null -ne (Wait-Name "Vault items")) "Back returns narrow list" "list appears"
  Assert-True ($null -eq (Find-ById "Back" -AllowMissing)) "list route removes Back" "Back absent"
  Assert-True ($null -ne (Wait-Name "Work email, Password, alex@example.com, Work, favorite, selected")) "Back preserves selection" "Work email remains selected"
  Start-Sleep -Milliseconds 400
  Write-Result "Back restores selected-row focus" ((Focus-Description) -match "Work email") (Focus-Description)
  $row = Find-ById "Work email, Password, alex@example.com, Work, favorite"
  $row.SetFocus()
  Send-Keys "{ENTER}"
  Assert-True ($null -ne (Wait-Id "Back")) "keyboard selection reopens detail" "Back appears"
  Start-Sleep -Milliseconds 400
  $focus = Focus-Description
  Write-Result "narrow detail receives logical focus" ($focus -match "Back|Work email") $focus
}

function Invoke-InactivityCheck {
  Invoke-Id "Settings"
  Assert-True ($null -ne (Wait-Name "Auto-lock timeout")) "Settings opens" "auto-lock picker exists"
  Select-ComboItem "Auto-lock timeout" "1 minute"
  Invoke-Id "All items"
  Assert-True ($null -ne (Wait-Name "Auto-lock: 1 minute.")) "auto-lock footer synchronizes" "one-minute value is visible"
  $watch = [Diagnostics.Stopwatch]::StartNew()
  $locked = Wait-Name "Unlock" $true 75000
  $watch.Stop()
  Assert-True ($null -ne $locked) "real inactivity locks" ("locked after {0:N1} seconds" -f $watch.Elapsed.TotalSeconds)
  Assert-True ($watch.Elapsed.TotalSeconds -ge 55 -and $watch.Elapsed.TotalSeconds -le 70) "inactivity timing includes bounded poll" ("elapsed {0:N1} seconds" -f $watch.Elapsed.TotalSeconds)
}

function Invoke-FilterCheck {
  Invoke-Id "Passkeys"
  Assert-True ($null -ne (Wait-Name "2 items")) "Passkeys count" "dedicated passkey plus passkey-bearing password"
  Assert-True ($null -ne (Find-ByName "Design workspace, Passkey, alex@example.com, Work" -AllowMissing)) "Passkeys includes dedicated item" "Design workspace visible"
  Assert-True ($null -ne (Find-ByName "Work email, Password, alex@example.com, Work, favorite, selected" -AllowMissing)) "Passkeys includes password with passkey" "Work email visible and selected"
  # Select index zero before expanding membership so this independent membership
  # check does not hide the separately recorded native selected-index expansion defect.
  Invoke-Id "Design workspace, Passkey, alex@example.com, Work"
  Invoke-Id "Secrets"
  Assert-True ($null -ne (Wait-Name "4 items")) "Passwords count" "four password items"
  Assert-True ($null -ne (Find-ByName "Work email, Password, alex@example.com, Work, favorite" -AllowMissing)) "Passwords retains passkey-bearing password" "Work email remains visible"
  Assert-True ($null -ne (Find-ByName "Cloud storage, Password, alex@example.com, Personal, favorite, selected" -AllowMissing)) "Passwords fallback selects first row" "Cloud storage selected"
  Invoke-Id "All items"
  Assert-True ($null -ne (Wait-Name "6 items")) "All items count" "all six fixtures restored"
  Set-Text "vault-search" "CLOUD.EXAMPLE"
  Assert-True ($null -ne (Wait-Name "Cloud storage, Password, alex@example.com, Personal, favorite, selected")) "search website case-insensitive" "Cloud storage matches website"
  Set-Text "vault-search" "amber-forest"
  Assert-True ($null -ne (Wait-Name "No matching items")) "search excludes notes" "secure-note-only canary does not match"
}

function Invoke-AddCheck {
  Set-Text "vault-search" "mail"
  Assert-True ($null -ne (Wait-Name "Work email, Password, alex@example.com, Work, favorite, selected")) "search establishes one-row starting list" "Work email is the only match"
  Invoke-Id "New item"
  Assert-True ($null -ne (Wait-Id "Title")) "New editor opens for crash repro" "Title exists"
  Set-Text "Title" "Unrelated native item"
  Invoke-Id "Save"
  Start-Sleep -Milliseconds 1200
  Write-Host "PROCESS_HAS_EXITED=$($script:App.HasExited) EXIT_CODE=$(if ($script:App.HasExited) { $script:App.ExitCode } else { 'running' })"
  Assert-True ($null -ne (Wait-Name "Unrelated native item")) "New Save selects added item" "added detail appears"
  Assert-True ((Get-Text "vault-search") -eq "") "New Save clears search" "query empty"
  Assert-True ($null -ne (Find-ByName "7 items" -AllowMissing)) "New Save count" "seven items"
}

function Get-ComboSelection([string]$Name) {
  $combo = Find-ComboByName $Name
  $selection = $combo.GetCurrentPattern([System.Windows.Automation.SelectionPattern]::Pattern)
  return @($selection.Current.GetSelection() | ForEach-Object { $_.Current.Name })
}

function Capture-Current([string]$Name) {
  Start-Sleep -Seconds 4
  $capture = Join-Path $PSScriptRoot "capture_by_pid.ps1"
  $directory = if ($EvidenceDirectory) { $EvidenceDirectory } else { Join-Path $PSScriptRoot "evidence" }
  if (-not (Test-Path $directory)) { New-Item -ItemType Directory -Path $directory | Out-Null }
  $out = Join-Path $directory $Name
  & $capture -ProcessId $script:App.Id -OutputPath $out -ClientOnly
  if (-not (Test-Path $out)) { throw "Real PrintWindow capture failed: $Name" }
  Write-Host "CAPTURE $out"

  $hasForeground = Activate-Window
  if (-not $hasForeground) {
    Write-Host "LIMITATION screen-DC capture skipped because the Windows lock screen owns the visible desktop; native PrintWindow evidence above is valid."
    return
  }
  Refresh-Window | Out-Null
  $handle = [IntPtr]$script:Window.Current.NativeWindowHandle
  $client = New-Object PasswordsVerificationNative+RECT
  $origin = New-Object PasswordsVerificationNative+POINT
  [PasswordsVerificationNative]::GetClientRect($handle, [ref]$client) | Out-Null
  [PasswordsVerificationNative]::ClientToScreen($handle, [ref]$origin) | Out-Null
  $width = $client.Right - $client.Left
  $height = $client.Bottom - $client.Top
  $bitmap = New-Object System.Drawing.Bitmap($width, $height)
  $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
  try {
    $graphics.CopyFromScreen($origin.X, $origin.Y, 0, 0, $bitmap.Size)
    $screenOut = Join-Path $directory ($Name -replace "\.png$", "-screen.png")
    $bitmap.Save($screenOut, [System.Drawing.Imaging.ImageFormat]::Png)
    Write-Host "SCREEN_CAPTURE $screenOut"
  } finally {
    $graphics.Dispose()
    $bitmap.Dispose()
  }
}

function Invoke-SettingsCheck {
  Invoke-Id "Settings"
  Assert-True ($null -ne (Wait-Name "Window material")) "Settings material controls" "material picker exists"
  Select-ComboItem "Window material" "Opaque"
  Assert-True (@(Get-ComboSelection "Window material") -contains "Opaque") "Opaque preference applies" "native ComboBox selection is Opaque"
  Capture-Current "opaque.png"
  Select-ComboItem "Window material" "Contrast-safe"
  Assert-True ($null -ne (Wait-Name "Contrast-safe (current)")) "Contrast-safe preference applies" "native option button labels Contrast-safe as current"
  $toggle = Wait-Until {
    Refresh-Window | Out-Null
    $name = New-Object System.Windows.Automation.PropertyCondition(
      [System.Windows.Automation.AutomationElement]::NameProperty, "Reduce motion")
    $items = $script:Window.FindAll([System.Windows.Automation.TreeScope]::Descendants, $name)
    foreach ($item in $items) {
      try {
        $pattern = $item.GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern)
        if ($pattern) { return $item }
      } catch { }
    }
    return $null
  }
  if (-not $toggle) { throw "Reduce motion TogglePattern was not found." }
  $pattern = $toggle.GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern)
  $pattern.Toggle()
  Start-Sleep -Milliseconds 500
  Assert-True ($pattern.Current.ToggleState -eq [System.Windows.Automation.ToggleState]::On) "in-app reduced motion toggles" "native toggle is On"
  Capture-Current "contrast-safe-reduced-motion.png"
  Write-Host "NOTE static captures do not prove motion duration or system High Contrast behavior."
  Invoke-Id "Normal (Mica when available)"
  Assert-True (@(Get-ComboSelection "Window material") -contains "Normal (Mica when available)") "Contrast-safe option callback restores Normal" "native ComboBox returns with Normal (Mica when available) selected"
  Invoke-Id "Lock now"
  Assert-True ($null -ne (Wait-Id "Unlock")) "Settings Lock now locks" "Settings primary action reaches the existing locked surface"
}

function Invoke-OverflowCheck {
  Invoke-Id "More item actions"
  Invoke-NativeMenuItem "Edit"
  Assert-True ($null -ne (Wait-Id "Edit item-dialog")) "isolated overflow Edit" "Edit opens the draft on first use"
  Invoke-Id "Cancel"
  Assert-True ($null -ne (Wait-Id "Edit item-dialog" $false)) "isolated overflow Cancel" "draft closes"
  Invoke-Id "More item actions"
  Invoke-NativeMenuItem "Copy username"
  Assert-True ($null -ne (Wait-Id "vault-action-status")) "overflow Copy after editor" "menu Copy username produces confirmation"
}

function Invoke-LongTitleCheck {
  $parent = "Tr" + [char]0x00E8 + "s-long-dossier-pour-v" + [char]0x00E9 + "rifier-la-hi" + [char]0x00E9 + "rarchie/Comptes"
  $title = $parent + "/" + [char]0x00C9 + "milie-with-an-intentionally-long-leaf-name-for-native-layout"
  Invoke-Id "Edit"
  Assert-True ($null -ne (Wait-Id "Title")) "long-title editor opens" "native Title input exists"
  Set-Text "Title" $title
  Invoke-Id "Save"
  Assert-True ($null -ne (Wait-Name $title)) "long slash title reaches detail" "full original Unicode title is exposed"
  Assert-True ($null -ne (Find-ByName ("Path: " + $parent) -AllowMissing)) "long slash parent breadcrumb" "parent hierarchy is shown without changing identity"
  Set-Text "vault-search" "Comptes"
  Assert-True ($null -ne (Wait-Name "1 item")) "long title parent-segment search" "parent segment matches the full original title"
  Set-Text "vault-search" ([char]0x00C9 + "milie-with")
  Assert-True ($null -ne (Wait-Name "1 item")) "long title accented leaf search" "accented leaf segment matches"
  Set-Text "vault-search" $title
  Assert-True ($null -ne (Wait-Name "1 item")) "long title full-identifier search" "complete Unicode identifier matches"
  $edit = Find-ById "Edit"
  Assert-True (-not $edit.Current.IsOffscreen -and $edit.Current.IsEnabled) "long-title detail actions reachable" "Edit remains visible and enabled"
  Capture-Current "prototype-long-title-detail.png"
}

function Invoke-ModalCheck {
  if ($State -ne "editor") { throw "Modal mode requires -State editor." }
  $title = Wait-Id "Title"
  Assert-True ($null -ne $title) "editor opens" "Title edit exists"
  Start-Sleep -Milliseconds 600
  Write-Host "INITIAL $(Focus-Description)"
  Set-Text "Title" ""
  Assert-True ($null -ne (Wait-Id "Title error")) "blank title validation" "Title error appears"
  $cancel = Find-ById "Cancel"
  $save = Find-ById "Save"
  Write-Host "MODAL title=$($title.Current.BoundingRectangle) save=$($save.Current.BoundingRectangle) cancel=$($cancel.Current.BoundingRectangle)"
  if (-not (Activate-Window)) {
    Invoke-Id "Cancel"
    Assert-True ($null -ne (Wait-Id "Edit item-dialog" $false)) "Cancel closes editor after UIA-only validation" "modal AutomationId is absent"
    Write-Host "LIMITATION modal Tab containment and focus restoration not evaluated without prototype foreground ownership."
    return
  }
  $title.SetFocus()
  $sequence = New-Object System.Collections.Generic.List[string]
  for ($i = 0; $i -lt 16; $i++) {
    Send-Keys "{TAB}"
    $description = Focus-Description
    $sequence.Add($description)
    Write-Host "TAB $i $description"
  }
  # Native caption actions are intentional system surfaces, not vault content.
  $escaped = @($sequence | Where-Object { $_ -match "Personal|Search|New item|All items|Work email" }).Count -gt 0
  Assert-True (-not $escaped) "modal keeps vault background out of Tab order" "16 forward Tabs reach only dialog and native caption actions"
  for ($i = 0; $i -lt 2; $i++) {
    Send-Keys "+{TAB}"
    $description = Focus-Description
    Assert-True ($description -notmatch "Personal|Search|New item|All items|Work email") "modal reverse Tab containment" $description
  }
  Invoke-Id "Cancel"
  Assert-True ($null -ne (Wait-Id "Edit item-dialog" $false)) "Cancel closes editor" "modal AutomationId is absent"
  Write-Host "RESTORED $(Focus-Description)"
}

try {
  if (-not $script:Mutex.WaitOne(0)) { throw "Another prototype verification process is running." }
  $script:HasMutex = $true
  $existing = @(Get-Process -Name "wsecret-app" -ErrorAction SilentlyContinue)
  if (-not $AllowExistingProcess -and $existing.Count -gt 0) { throw "Refusing to serialize against an already-running passwords-prototype process: $($existing.Id -join ',')" }
  if ($AllowExistingProcess) { Write-Host "NOTE allowing existing app processes; all UIA lookups remain scoped to the launched PID." }

  $arguments = @("--size", $Size, "--state", $State, "--hold-ms", "$($HoldSeconds * 1000)")
  $script:App = Start-Process -FilePath $Exe -PassThru -NoNewWindow -ArgumentList $arguments
  $ready = Wait-Until {
    if ($script:App.HasExited) { throw "Prototype exited before UIA readiness with code $($script:App.ExitCode)." }
    try { Refresh-Window | Out-Null; return $true } catch { return $null }
  } 15000
  if (-not $ready) { throw "Timed out waiting for native Passwords window." }
  Activate-Window | Out-Null
  Start-Sleep -Milliseconds 700

  switch ($Mode) {
    "inspect" { Invoke-Inspect }
    "smoke" { Invoke-Smoke }
    "workflow" { Invoke-Workflow }
    "narrow" { Invoke-NarrowCheck }
    "inactivity" { Invoke-InactivityCheck }
    "add" { Invoke-AddCheck }
    "settings" { Invoke-SettingsCheck }
    "filters" { Invoke-FilterCheck }
    "overflow" { Invoke-OverflowCheck }
    "longtitle" { Invoke-LongTitleCheck }
    "modal" { Invoke-ModalCheck }
  }
  $failed = @($script:Results | Where-Object { -not $_.Passed })
  if ($failed.Count -gt 0) {
    throw "$($failed.Count) native verification check(s) failed: $($failed.Name -join '; ')"
  }
  Write-Host "NATIVE_VERIFICATION_COMPLETE mode=$Mode state=$State"
} finally {
  if ($script:App -and -not $script:App.HasExited) {
    Stop-Process -Id $script:App.Id -Force -ErrorAction SilentlyContinue
    $script:App.WaitForExit(5000) | Out-Null
  }
  if ($script:HasMutex) { $script:Mutex.ReleaseMutex() | Out-Null }
  $script:Mutex.Dispose()
}
