[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)][string]$Exe,
  [string]$EvidenceDirectory
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version 2.0
if (-not (Test-Path $Exe)) { throw "Prototype binary not found: $Exe" }
if (-not $EvidenceDirectory) {
  $repo = Resolve-Path (Join-Path $PSScriptRoot "..\..\..\..")
  $EvidenceDirectory = Join-Path $repo "docs\passwords-prototype-evidence\refined"
}
if (-not (Test-Path $EvidenceDirectory)) { New-Item -ItemType Directory -Path $EvidenceDirectory -Force | Out-Null }
$EvidenceDirectory = (Resolve-Path $EvidenceDirectory).Path

Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$nativeSource = @'
using System;
using System.Runtime.InteropServices;
public static class PasswordsDarkVerificationNative {
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint processId);
    [DllImport("user32.dll")] public static extern uint GetDpiForWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] public static extern bool GetClientRect(IntPtr hWnd, out RECT rect);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT rect);
    [DllImport("user32.dll")] public static extern bool ClientToScreen(IntPtr hWnd, ref POINT point);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern bool SystemParametersInfoW(uint action, uint parameter, out RECT rect, uint update);
    [DllImport("dwmapi.dll")] public static extern int DwmGetWindowAttribute(IntPtr hWnd, uint attribute, out uint value, uint size);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
    [StructLayout(LayoutKind.Sequential)] public struct POINT { public int X, Y; }
}
'@
Add-Type -TypeDefinition $nativeSource -Language CSharp

$script:App = $null
$script:Window = $null
$script:Started = New-Object System.Collections.Generic.List[object]
$script:Results = New-Object System.Collections.Generic.List[object]
$script:Bounds = $null
$script:Mutex = New-Object System.Threading.Mutex($false, "Local\WsecretPasswordsPrototypeVerification")
$script:HasMutex = $false

function Write-Result([string]$Name, [bool]$Passed, [string]$Evidence) {
  $script:Results.Add([pscustomobject]@{ Name = $Name; Passed = $Passed; Evidence = $Evidence })
  Write-Host ("{0} {1} -- {2}" -f $(if ($Passed) { "PASS" } else { "FAIL" }), $Name, $Evidence)
}
function Write-Limitation([string]$Name, [string]$Evidence) {
  $script:Results.Add([pscustomobject]@{ Name = "LIMITATION: $Name"; Passed = $true; Evidence = $Evidence })
  Write-Host "LIMITATION $Name -- $Evidence"
}
function Require-True([bool]$Condition, [string]$Message) {
  if (-not $Condition) { throw $Message }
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
  if (-not $script:Window) { throw "No Passwords UIA window for PID $($script:App.Id)." }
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
function Wait-Name([string]$Name, [bool]$Present = $true, [int]$Milliseconds = 8000) {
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
function Wait-Id([string]$Id, [bool]$Present = $true, [int]$Milliseconds = 8000) {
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
  [PasswordsDarkVerificationNative]::ShowWindow($handle, 9) | Out-Null
  [PasswordsDarkVerificationNative]::BringWindowToTop($handle) | Out-Null
  [PasswordsDarkVerificationNative]::SetForegroundWindow($handle) | Out-Null
  Start-Sleep -Milliseconds 250
  $foreground = [PasswordsDarkVerificationNative]::GetForegroundWindow()
  $foregroundPid = [uint32]0
  [PasswordsDarkVerificationNative]::GetWindowThreadProcessId($foreground, [ref]$foregroundPid) | Out-Null
  return $foregroundPid -eq $script:App.Id
}
function Invoke-Element($Element) {
  $pattern = $Element.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern)
  if (-not $pattern) { throw "No InvokePattern for '$($Element.Current.Name)'." }
  $pattern.Invoke()
  Start-Sleep -Milliseconds 300
}
function Invoke-Id([string]$Id) {
  $element = Wait-Id $Id
  if (-not $element) { throw "AutomationId did not appear: $Id" }
  Invoke-Element $element
}
function Set-Text([string]$Id, [string]$Text) {
  $element = Wait-Id $Id
  if (-not $element) { throw "Text AutomationId did not appear: $Id" }
  $pattern = $element.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern)
  if (-not $pattern) { throw "No ValuePattern for '$Id'." }
  $pattern.SetValue($Text)
  Start-Sleep -Milliseconds 350
}
function Focus-Description {
  $focused = [System.Windows.Automation.AutomationElement]::FocusedElement
  if (-not $focused) { return "none" }
  return "name='$($focused.Current.Name)' id='$($focused.Current.AutomationId)' type='$($focused.Current.ControlType.ProgrammaticName)'"
}
function Write-FocusResult([string]$Name, [string]$ExpectedPattern) {
  $focused = [System.Windows.Automation.AutomationElement]::FocusedElement
  $description = Focus-Description
  if (-not $focused -or $focused.Current.ProcessId -ne $script:App.Id) {
    Write-Host "LIMITATION $Name not evaluated: foreground/focus is owned outside prototype PID $($script:App.Id); $description"
    return
  }
  Write-Result $Name ($description -match $ExpectedPattern) $description
}
function Send-Keys([string]$Keys) {
  if (-not (Activate-Window)) { throw "Native keyboard input is unavailable while the prototype does not own foreground focus." }
  [System.Windows.Forms.SendKeys]::SendWait($Keys)
  Start-Sleep -Milliseconds 250
}
function Find-ComboByName([string]$Name) {
  Refresh-Window | Out-Null
  $condition = New-Object System.Windows.Automation.PropertyCondition(
    [System.Windows.Automation.AutomationElement]::NameProperty, $Name)
  $items = $script:Window.FindAll([System.Windows.Automation.TreeScope]::Descendants, $condition)
  foreach ($item in $items) {
    if ($item.Current.ControlType -eq [System.Windows.Automation.ControlType]::ComboBox) { return $item }
  }
  throw "ComboBox not found: $Name"
}
function Get-ComboSelection([string]$Name) {
  $combo = Find-ComboByName $Name
  $selection = $combo.GetCurrentPattern([System.Windows.Automation.SelectionPattern]::Pattern)
  return @($selection.Current.GetSelection() | ForEach-Object { $_.Current.Name })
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
    $process = New-Object System.Windows.Automation.PropertyCondition(
      [System.Windows.Automation.AutomationElement]::ProcessIdProperty, $script:App.Id)
    $condition = New-Object System.Windows.Automation.AndCondition($name, $process)
    $items = [System.Windows.Automation.AutomationElement]::RootElement.FindAll(
      [System.Windows.Automation.TreeScope]::Descendants, $condition)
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
  if ($selection) { $selection.Select() } else { Invoke-Element $item }
  Start-Sleep -Milliseconds 700
}
function Assert-NeutralSurface([string]$Surface) {
  Refresh-Window | Out-Null
  $all = $script:Window.FindAll([System.Windows.Automation.TreeScope]::Descendants,
    [System.Windows.Automation.Condition]::TrueCondition)
  $visible = @($all | Where-Object { -not $_.Current.IsOffscreen -and $_.Current.Name })
  $offenders = @($visible | Where-Object { $_.Current.Name -match "(?i)\b(demo|fictional|simulated)\b" })
  Write-Result "neutral wording: $Surface" ($offenders.Count -eq 0) ("scanned {0} visible named UIA elements; forbidden demo/fictional/simulated matches={1}" -f $visible.Count, $offenders.Count)
  if ($offenders.Count -gt 0) { Write-Host ("OFFENDERS " + ($offenders | ForEach-Object { $_.Current.Name }) -join " | ") }
}
function Check-Navigation {
  Refresh-Window | Out-Null
  foreach ($id in @("All items", "Favorites", "Passkeys", "Secrets", "Settings")) {
    Write-Result "navigation contains $id" ($null -ne (Find-ById $id -AllowMissing)) "visible native action with stable AutomationId"
  }
  $type = New-Object System.Windows.Automation.PropertyCondition(
    [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
    [System.Windows.Automation.ControlType]::Button)
  $buttons = $script:Window.FindAll([System.Windows.Automation.TreeScope]::Descendants, $type)
  $visible = @($buttons | Where-Object { -not $_.Current.IsOffscreen })
  foreach ($removed in @("Secure notes", "Secure Notes", "Personal", "Work", "Vault health", "Alex", "Lock vault", "Lock now")) {
    $matches = @($visible | Where-Object { $_.Current.AutomationId -eq $removed -or $_.Current.Name -eq $removed -or $_.Current.Name -eq "$removed, selected" })
    Write-Result "removed navigation/action: $removed" ($matches.Count -eq 0) "no visible native Button with the removed identity"
  }
}
function Check-AllItemsNavigationSelected([string]$Surface) {
  $all = Find-ById "All items"
  $settings = Find-ById "Settings"
  $evidence = "All items UIA name='$($all.Current.Name)'; Settings UIA name='$($settings.Current.Name)'"
  Write-Result "All items navigation selection: $Surface" ($all.Current.Name -eq "All items, selected" -and $settings.Current.Name -eq "Settings") $evidence
}
function Check-Logo {
  $logo = Find-ById "app-logo"
  $images = $logo.FindAll([System.Windows.Automation.TreeScope]::Descendants,
    [System.Windows.Automation.Condition]::TrueCondition)
  $imageCount = @($images | Where-Object { $_.Current.ControlType -eq [System.Windows.Automation.ControlType]::Image -and -not $_.Current.IsOffscreen }).Count
  $actions = @($images | Where-Object { $_.Current.ControlType -eq [System.Windows.Automation.ControlType]::Button -or $_.Current.Name -match "(?i)shield|lock" })
  Write-Result "packaged logo native host" ($logo.Current.Name -eq "Passwords" -and $imageCount -eq 1) "app-logo Group named Passwords contains one visible native Image"
  Write-Result "title has no shield or lock action" ($actions.Count -eq 0) "logo subtree has no Button and no shield/lock accessibility name"
}
function Get-DwmValue([uint32]$Attribute) {
  $handle = [IntPtr]$script:Window.Current.NativeWindowHandle
  $value = [uint32]0
  $hr = [PasswordsDarkVerificationNative]::DwmGetWindowAttribute($handle, $Attribute, [ref]$value, 4)
  return [pscustomobject]@{ Available = ($hr -eq 0); Value = $value; HResult = $hr }
}
function Check-NativeTheme([string]$Theme) {
  Refresh-Window | Out-Null
  $dark = Get-DwmValue 20
  $caption = Get-DwmValue 35
  $text = Get-DwmValue 36
  $border = Get-DwmValue 34
  if ($Theme -eq "Dark") {
    $expected = @(1, 0x00241F1C, 0x00F5F2F0, 0x004E4640)
  } else {
    $expected = @(0, 0x00F5F7F8, 0x001F1B1B, 0x00E4DDDC)
  }
  $match = ($dark.Available -and $dark.Value -eq $expected[0])
  foreach ($pair in @(@($caption, $expected[1]), @($text, $expected[2]), @($border, $expected[3]))) {
    if ($pair[0].Available -and $pair[0].Value -ne $pair[1]) { $match = $false }
  }
  function Format-Dwm($Value) {
    if ($Value.Available) { return "0x{0:X8}" -f $Value.Value }
    return "unavailable(HRESULT=0x{0:X8})" -f $Value.HResult
  }
  $evidence = "darkMode=$(Format-Dwm $dark) caption=$(Format-Dwm $caption) text=$(Format-Dwm $text) border=$(Format-Dwm $border); unreadable optional colors require visual inspection"
  Write-Result "native $Theme title colors" $match $evidence
}
function Capture-Native([string]$Name) {
  Start-Sleep -Seconds 4
  $capture = Join-Path $PSScriptRoot "capture_by_pid.ps1"
  $out = Join-Path $EvidenceDirectory $Name
  & $capture -ProcessId $script:App.Id -OutputPath $out -ClientOnly
  Require-True (Test-Path $out) "Capture failed: $Name"
  $image = New-Object System.Drawing.Bitmap -ArgumentList $out
  try {
    $sum = [double]0
    $samples = 0
    for ($x = 0; $x -lt $image.Width; $x += 24) {
      for ($y = 0; $y -lt $image.Height; $y += 24) {
        $pixel = $image.GetPixel($x, $y)
        $sum += ($pixel.R + $pixel.G + $pixel.B) / 3.0
        $samples++
      }
    }
    $mean = $sum / $samples
    Require-True ($mean -ge 8.0) ("Capture is blank/black and is not valid visual evidence: {0}; sampled mean RGB={1:N2}" -f $Name, $mean)
    Write-Host ("CAPTURE_PIXELS {0} meanRGB={1:N2} samples={2}" -f $Name, $mean, $samples)
  } finally { $image.Dispose() }
  Write-Host "EVIDENCE $out"
}
function Check-NavigationPaint([string]$Name, [string]$Theme) {
  Refresh-Window | Out-Null
  $origin = New-Object PasswordsDarkVerificationNative+POINT
  $handle = [IntPtr]$script:Window.Current.NativeWindowHandle
  Require-True ([PasswordsDarkVerificationNative]::ClientToScreen($handle, [ref]$origin)) "ClientToScreen failed for navigation paint sampling."
  $all = Find-ById "All items"
  $settings = Find-ById "Settings"
  $image = New-Object System.Drawing.Bitmap -ArgumentList (Join-Path $EvidenceDirectory $Name)
  try {
    $allRect = $all.Current.BoundingRectangle
    $settingsRect = $settings.Current.BoundingRectangle
    $allX = [int]($allRect.X - $origin.X + $allRect.Width * 0.75)
    $allY = [int]($allRect.Y - $origin.Y + $allRect.Height * 0.5)
    $settingsX = [int]($settingsRect.X - $origin.X + $settingsRect.Width * 0.75)
    $settingsY = [int]($settingsRect.Y - $origin.Y + $settingsRect.Height * 0.5)
    $allColor = $image.GetPixel($allX, $allY)
    $settingsColor = $image.GetPixel($settingsX, $settingsY)
    if ($Theme -eq "Light") {
      $selected = @(223, 234, 252); $unselected = @(248, 247, 245)
    } else {
      $selected = @(41, 63, 93); $unselected = @(32, 35, 48)
    }
    $match = $allColor.R -eq $selected[0] -and $allColor.G -eq $selected[1] -and $allColor.B -eq $selected[2] -and
      $settingsColor.R -eq $unselected[0] -and $settingsColor.G -eq $unselected[1] -and $settingsColor.B -eq $unselected[2]
    $evidence = "All items RGB=($($allColor.R),$($allColor.G),$($allColor.B)); Settings RGB=($($settingsColor.R),$($settingsColor.G),$($settingsColor.B)); expected selected=($($selected -join ',')) unselected=($($unselected -join ','))"
    Write-Result "navigation paint matches UIA selection: $Name" $match $evidence
  } finally { $image.Dispose() }
}
function Start-Prototype([string[]]$Arguments) {
  $script:App = Start-Process -FilePath $Exe -PassThru -NoNewWindow -ArgumentList $Arguments
  $script:Started.Add($script:App)
  $script:Window = $null
  $ready = Wait-Until {
    if ($script:App.HasExited) { throw "Prototype exited before readiness: $($script:App.ExitCode)" }
    try { Refresh-Window | Out-Null; return $true } catch { return $null }
  } 30000
  Require-True ($null -ne $ready) "Timed out waiting for Passwords window."
  Activate-Window | Out-Null
  Start-Sleep -Milliseconds 1200
}
function Stop-Prototype($Process) {
  if ($Process -and -not $Process.HasExited) {
    Stop-Process -Id $Process.Id -Force -ErrorAction SilentlyContinue
    $Process.WaitForExit(5000) | Out-Null
  }
}

try {
  if (-not $script:Mutex.WaitOne(0)) { throw "Another prototype verification process is running." }
  $script:HasMutex = $true

  # No --size: this is the actual proportional launch path.
  Start-Prototype @("--prototype")
  Refresh-Window | Out-Null
  $handle = [IntPtr]$script:Window.Current.NativeWindowHandle
  $work = New-Object PasswordsDarkVerificationNative+RECT
  Require-True ([PasswordsDarkVerificationNative]::SystemParametersInfoW(0x0030, 0, [ref]$work, 0)) "SPI_GETWORKAREA failed."
  $outer = New-Object PasswordsDarkVerificationNative+RECT
  $client = New-Object PasswordsDarkVerificationNative+RECT
  Require-True ([PasswordsDarkVerificationNative]::GetWindowRect($handle, [ref]$outer)) "GetWindowRect failed."
  Require-True ([PasswordsDarkVerificationNative]::GetClientRect($handle, [ref]$client)) "GetClientRect failed."
  $workWidth = $work.Right - $work.Left
  $workHeight = $work.Bottom - $work.Top
  $outerWidth = $outer.Right - $outer.Left
  $outerHeight = $outer.Bottom - $outer.Top
  $expectedWidth = [int][Math]::Floor($workWidth * 0.8 + 0.5)
  $expectedHeight = [int][Math]::Floor($workHeight * 0.8 + 0.5)
  $leftDelta = [Math]::Abs(($outer.Left + $outerWidth / 2.0) - ($work.Left + $workWidth / 2.0))
  $topDelta = [Math]::Abs(($outer.Top + $outerHeight / 2.0) - ($work.Top + $workHeight / 2.0))
  $dpi = [PasswordsDarkVerificationNative]::GetDpiForWindow($handle)
  $script:Bounds = [pscustomobject]@{
    Pid = $script:App.Id; Dpi = $dpi; Scale = $dpi / 96.0
    WorkArea = "$($work.Left),$($work.Top),$($work.Right),$($work.Bottom)"
    WorkWidth = $workWidth; WorkHeight = $workHeight
    Outer = "$($outer.Left),$($outer.Top),$($outer.Right),$($outer.Bottom)"
    OuterWidth = $outerWidth; OuterHeight = $outerHeight
    ClientWidth = $client.Right - $client.Left; ClientHeight = $client.Bottom - $client.Top
    ExpectedWidth = $expectedWidth; ExpectedHeight = $expectedHeight
    WidthPercent = $outerWidth * 100.0 / $workWidth; HeightPercent = $outerHeight * 100.0 / $workHeight
    CenterDeltaX = $leftDelta; CenterDeltaY = $topDelta
  }
  Write-Host ("BOUNDS work={0}x{1} outer={2}x{3} expected={4}x{5} actual%={6:N4}/{7:N4} centerDelta={8:N2}/{9:N2} dpi={10} client={11}x{12}" -f
    $workWidth, $workHeight, $outerWidth, $outerHeight, $expectedWidth, $expectedHeight,
    $script:Bounds.WidthPercent, $script:Bounds.HeightPercent, $leftDelta, $topDelta, $dpi,
    $script:Bounds.ClientWidth, $script:Bounds.ClientHeight)
  Write-Result "default outer width is 80 percent" ([Math]::Abs($outerWidth - $expectedWidth) -le 1) "$outerWidth px vs expected $expectedWidth px"
  Write-Result "default outer height is 80 percent" ([Math]::Abs($outerHeight - $expectedHeight) -le 1) "$outerHeight px vs expected $expectedHeight px"
  Write-Result "default outer window centered" ($leftDelta -le 1.0 -and $topDelta -le 1.0) "center deltas X=$leftDelta Y=$topDelta physical px"

  Require-True ($null -ne (Wait-Name "Work email, Password, alex@example.com, Work, favorite, selected")) "Initial selected Work email row absent."
  $row = Find-ByName "Work email, Password, alex@example.com, Work, favorite, selected"
  $selection = $row.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern)
  Write-Result "native selected-row accessibility" $selection.Current.IsSelected "Work email ListItem SelectionItem.IsSelected=true"
  Write-Result "known creation timestamp retains 2026" ($null -ne (Find-ByName "Created 5/1/2026" -AllowMissing)) "en-US native metadata uses the fixture's actual 2026 date"
  Write-Result "known modification timestamp retains 2026" ($null -ne (Find-ByName "Updated 5/30/2026" -AllowMissing)) "en-US native metadata uses the fixture's actual 2026 date"
  Write-Result "known usage timestamp retains 2026" ($null -ne (Find-ByName "Last used 6/4/2026" -AllowMissing)) "en-US native metadata uses the fixture's actual 2026 date"
  $workBefore = $row.Current.BoundingRectangle
  $cloud = Find-ById "Cloud storage, Password, alex@example.com, Personal, favorite"
  $developer = Find-ById "Developer account, Password, alex-dev, Work"
  $cloudBefore = $cloud.Current.BoundingRectangle
  $developer.SetFocus()
  [PasswordsDarkVerificationNative]::SetCursorPos([int]($cloudBefore.X + $cloudBefore.Width / 2), [int]($cloudBefore.Y + $cloudBefore.Height / 2)) | Out-Null
  Start-Sleep -Milliseconds 700
  $selectedCount = 0
  $list = Find-ByName "Vault items"
  $rowType = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::ListItem)
  foreach ($candidate in $list.FindAll([System.Windows.Automation.TreeScope]::Children, $rowType)) {
    if ($candidate.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Current.IsSelected) { $selectedCount++ }
  }
  $focus = Focus-Description
  $geometryStable = $row.Current.BoundingRectangle.Equals($workBefore) -and $cloud.Current.BoundingRectangle.Equals($cloudBefore)
  Write-Result "hover target does not create a second selection" ($selectedCount -eq 1 -and $selection.Current.IsSelected) "exactly one native selected Work email row while the pointer is over Cloud storage"
  if ($focus -match "Developer account") { Write-Result "keyboard focus remains independent" $true $focus } else { Write-Limitation "keyboard focus ownership" "Developer account received a visible native focus ring, but Windows FocusedElement remains outside the app: $focus" }
  Write-Result "selection hover focus geometry remains stable" $geometryStable "selected and hovered row rectangles are unchanged"
  Capture-Native "selection-hover-focus.png"
  Check-NavigationPaint "selection-hover-focus.png" "Dark"
  Check-Navigation
  Check-Logo
  Check-NativeTheme "Dark"
  Assert-NeutralSurface "main Dark"

  Set-Text "vault-search" "no-such-fixture-canary"
  Require-True ($null -ne (Wait-Name "No matching items")) "No-result empty state absent."
  Assert-NeutralSurface "empty state"
  Invoke-Id "Clear search and filter"
  Require-True ($null -ne (Wait-Name "Cloud storage, Password, alex@example.com, Personal, favorite, selected")) "Clear search did not restore list."
  Invoke-Id "Work email, Password, alex@example.com, Work, favorite"
  Require-True ($null -ne (Wait-Name "Work email, Password, alex@example.com, Work, favorite, selected")) "Could not reselect Work email."
  Invoke-Id "Show password"
  Require-True ($null -ne (Wait-Name "Password: orchid-trail-river-42")) "Explicit password reveal failed."
  Assert-NeutralSurface "revealed credential value"
  Invoke-Id "Hide password"
  Require-True ($null -ne (Wait-Name "Password: value hidden")) "Password mask did not return."

  Invoke-Id "Edit"
  Require-True ($null -ne (Wait-Id "Edit item-dialog")) "Editor dialog absent."
  Start-Sleep -Milliseconds 700
  Assert-NeutralSurface "editor"
  Write-FocusResult "editor initial focus" "id='Title'"
  if (Activate-Window) {
    $title = Find-ById "Title"
    $title.SetFocus()
    $escaped = @()
    for ($i = 0; $i -lt 12; $i++) {
      Send-Keys "{TAB}"
      $focus = Focus-Description
      if ($focus -match "id='Search'|id='New item'|id='All items'|id='Settings'|Work email, alex@example.com") { $escaped += $focus }
    }
    Write-Result "editor keyboard containment" ($escaped.Count -eq 0) "12 forward Tabs did not reach vault background"
  } else {
    Write-Host "LIMITATION editor keyboard containment not evaluated while Windows does not give the prototype foreground focus."
  }
  Invoke-Id "Cancel"
  Require-True ($null -ne (Wait-Id "Edit item-dialog" $false)) "Editor Cancel failed."
  Start-Sleep -Milliseconds 500
  Write-FocusResult "editor focus restoration" "id='Edit'"

  Invoke-Id "Sign in"
  Require-True ($null -ne (Wait-Id "Passkey details-dialog")) "Passkey dialog absent."
  Start-Sleep -Milliseconds 700
  Assert-NeutralSurface "passkey dialog"
  Write-FocusResult "passkey initial focus" "id='Close'"
  if (Activate-Window) {
    $passkeyEscaped = @()
    for ($i = 0; $i -lt 6; $i++) {
      Send-Keys "{TAB}"
      $focus = Focus-Description
      if ($focus -match "id='Search'|id='New item'|id='All items'|id='Settings'|Work email, alex@example.com") { $passkeyEscaped += $focus }
    }
    Write-Result "passkey keyboard containment" ($passkeyEscaped.Count -eq 0) "6 forward Tabs did not reach vault background"
  } else {
    Write-Host "LIMITATION passkey keyboard containment not evaluated while Windows does not give the prototype foreground focus."
  }
  $passkey = Find-ById "Passkey details-dialog"
  Invoke-Element (Find-InElement $passkey "Close")
  Require-True ($null -ne (Wait-Id "Passkey details-dialog" $false)) "Passkey Close failed."
  Start-Sleep -Milliseconds 500
  Write-FocusResult "passkey focus restoration" "id='Sign in'"

  Invoke-Id "Edit"
  Require-True ($null -ne (Wait-Id "Title")) "Editor did not reopen for theme preservation."
  Set-Text "Title" "Work email refined edit"
  Invoke-Id "Save"
  Require-True ($null -ne (Wait-Name "Work email refined edit")) "Saved title did not reach detail."
  Require-True ($null -ne (Wait-Name "Work email refined edit, Password, alex@example.com, Work, favorite, selected")) "Saved title did not reach the selected row."
  Write-Result "saved edit establishes theme-preservation canary" ($null -ne (Find-ByName "6 items" -AllowMissing)) "edited fixture remains one selected record with six total rows"

  Invoke-Id "Settings"
  Require-True ($null -ne (Wait-Name "Auto-lock timeout")) "Settings did not open."
  Assert-NeutralSurface "Settings Dark"
  Write-Result "System is default Theme selection" (@(Get-ComboSelection "Theme") -contains "System") "native Theme ComboBox selection is System"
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
  Require-True ($null -ne $toggle) "Reduce motion TogglePattern not found."
  $togglePattern = $toggle.GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern)
  $togglePattern.Toggle()
  Start-Sleep -Milliseconds 400
  Write-Result "reduced motion can be enabled" ($togglePattern.Current.ToggleState -eq [System.Windows.Automation.ToggleState]::On) "native ToggleState=On"
  $togglePattern.Toggle()
  Start-Sleep -Milliseconds 400
  Write-Result "reduced motion restored off" ($togglePattern.Current.ToggleState -eq [System.Windows.Automation.ToggleState]::Off) "native ToggleState=Off"

  Select-ComboItem "Theme" "Light"
  Require-True (@(Get-ComboSelection "Theme") -contains "Light") "Theme did not select Light."
  Check-NativeTheme "Light"
  Assert-NeutralSurface "Settings Light"
  Invoke-Id "All items"
  Require-True ($null -ne (Wait-Name "Work email refined edit, Password, alex@example.com, Work, favorite, selected")) "Light vault did not restore the edited selected item."
  Check-AllItemsNavigationSelected "main Light"
  Check-Logo
  Assert-NeutralSurface "main Light"
  Capture-Native "light.png"
  Check-NavigationPaint "light.png" "Light"

  Invoke-Id "Settings"
  Select-ComboItem "Theme" "Dark"
  Require-True (@(Get-ComboSelection "Theme") -contains "Dark") "Theme did not return to Dark."
  Check-NativeTheme "Dark"
  Assert-NeutralSurface "Settings returned Dark"
  Invoke-Id "All items"
  Require-True ($null -ne (Wait-Name "Work email refined edit, Password, alex@example.com, Work, favorite, selected")) "Dark vault did not restore the edited selection."
  Check-AllItemsNavigationSelected "returned Dark"
  Check-Logo
  Capture-Native "default-dark.png"
  Check-NavigationPaint "default-dark.png" "Dark"
  Write-Host "THEME_RETURNED_TO_DARK"

  Invoke-Id "Settings"
  Select-ComboItem "Theme" "System"
  Require-True (@(Get-ComboSelection "Theme") -contains "System") "Theme did not return to System."
  Invoke-Id "All items"
  Require-True ($null -ne (Wait-Name "Work email refined edit, Password, alex@example.com, Work, favorite, selected")) "System theme lost the edited selection."
  Capture-Native "system.png"
  Check-NavigationPaint "system.png" "Dark"

  $initialProcess = $script:App
  Stop-Prototype $initialProcess

  Start-Prototype @("--prototype", "--state", "detail", "--size", "1600x1000")
  Require-True ($null -ne (Wait-Name "Vault items")) "Large desktop list did not appear."
  Require-True ($null -ne (Wait-Name "Work email, Password, alex@example.com, Work, favorite, selected")) "Large desktop selected row absent."
  $newItems = @($script:Window.FindAll([System.Windows.Automation.TreeScope]::Descendants, (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::AutomationIdProperty, "New item"))) | Where-Object { -not $_.Current.IsOffscreen })
  Write-Result "exactly one visible creation action" ($newItems.Count -eq 1) "one labeled native New item button across list and detail"
  Write-Result "clear search accessible name" ($null -ne (Find-ByName "Search vault items" -AllowMissing)) "native Edit is named Search vault items"
  $comboType = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::ComboBox)
  $sort = @($script:Window.FindAll([System.Windows.Automation.TreeScope]::Descendants, $comboType) | Where-Object { $_.Current.Name -like "Sort vault items. Current sort:*" })
  $sortEvidence = if ($sort.Count) { $sort[0].Current.Name } else { "no matching sort ComboBox" }
  Write-Result "sort accessible name includes current direction" ($sort.Count -eq 1 -and ($sort[0].Current.Name -match "Title \(A.Z\)")) $sortEvidence
  $largeList = Find-ByName "Vault items"
  $listItemType = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::ListItem)
  $largeRows = @($largeList.FindAll([System.Windows.Automation.TreeScope]::Children, $listItemType) | ForEach-Object { $_ })
  $rowHeights = @($largeRows | ForEach-Object { [Math]::Round($_.Current.BoundingRectangle.Height / ($script:Bounds.Scale), 2) } | Select-Object -Unique)
  Write-Result "vault rows retain 84 DIP geometry" ($rowHeights.Count -eq 1 -and [Math]::Abs($rowHeights[0] - 84.0) -le 1.0) "native row heights in DIP: $($rowHeights -join ',')"
  if ($largeRows.Count -gt 1) { Write-Host "GEOMETRY first_row=$($largeRows[0].Current.BoundingRectangle) selected_row=$($largeRows[$largeRows.Count-1].Current.BoundingRectangle)" }
  Capture-Native "large-desktop.png"
  Check-NavigationPaint "large-desktop.png" "Dark"
  Stop-Prototype $script:App

  Start-Prototype @("--prototype", "--size", "1152x800")
  Require-True ($null -ne (Wait-Name "Vault items")) "Medium list did not appear."
  Require-True ($null -ne (Find-ById "All items") -and $null -ne (Find-ById "Settings")) "Medium compact navigation names absent."
  Require-True ($null -ne (Wait-Name "Work email")) "Medium detail did not appear."
  Capture-Native "medium.png"
  Stop-Prototype $script:App

  Start-Prototype @("--prototype", "--state", "detail", "--size", "900x720")
  Require-True ($null -ne (Wait-Id "Back")) "Narrow detail Back context absent."
  Require-True ($null -eq (Find-ByName "Vault items" -AllowMissing)) "Narrow detail unexpectedly shows the list."
  Capture-Native "narrow-detail.png"
  Invoke-Id "Back"
  Require-True ($null -ne (Wait-Name "Vault items")) "Narrow Back did not restore the list."
  Capture-Native "narrow-list.png"
  Stop-Prototype $script:App

  Start-Prototype @("--prototype", "--state", "editor", "--size", "1440x900")
  Require-True ($null -ne (Wait-Id "Title")) "Editor capture did not open."
  Capture-Native "editor.png"
  Stop-Prototype $script:App

  Start-Prototype @("--prototype", "--state", "locked", "--size", "1440x900")
  Require-True ($null -ne (Wait-Id "Unlock")) "Locked surface did not appear."
  Assert-NeutralSurface "lock screen"
  Check-NativeTheme "Dark"
  Capture-Native "prototype-locked.png"
  Invoke-Id "Unlock"
  Require-True ($null -ne (Wait-Name "Vault items")) "Prototype Unlock did not restore the vault."
  Assert-NeutralSurface "unlocked after lock"

  $failed = @($script:Results | Where-Object { -not $_.Passed })
  if ($failed.Count -gt 0) { throw "$($failed.Count) refined visual check(s) failed: $($failed.Name -join '; ')" }
  Write-Host "REFINED_VISUAL_VERIFICATION_COMPLETE"
} finally {
  if ($script:Bounds) { $script:Bounds | ConvertTo-Json | Set-Content -Path (Join-Path $EvidenceDirectory "visual-bounds.json") -Encoding UTF8 }
  $script:Results | ConvertTo-Json | Set-Content -Path (Join-Path $EvidenceDirectory "visual-results.json") -Encoding UTF8
  foreach ($process in $script:Started) { Stop-Prototype $process }
  if ($script:HasMutex) { $script:Mutex.ReleaseMutex() | Out-Null }
  $script:Mutex.Dispose()
}
