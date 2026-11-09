# Black-box native UI verification for hierarchical Passwords and live Codes.
# Uses one throwaway encrypted store and the real wsecret-app/wsecret binaries.
# No production module imports, mock store, generated rendering, or real credentials.
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)][string]$Exe,
  [Parameter(Mandatory = $true)][string]$CliExe,
  [string]$EvidenceDirectory,
  [ValidateRange(32, 120)][int]$CountdownTimeoutSeconds = 40
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version 2.0
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
  throw "Hierarchy verification requires a native interactive Windows session."
}
if (-not (Test-Path $Exe -PathType Leaf)) { throw "App binary not found: $Exe" }
if (-not (Test-Path $CliExe -PathType Leaf)) { throw "CLI binary not found: $CliExe" }
$Exe = (Resolve-Path $Exe).Path
$CliExe = (Resolve-Path $CliExe).Path
if (-not $EvidenceDirectory) {
  $repo = Resolve-Path (Join-Path $PSScriptRoot "..\..\..\..")
  $EvidenceDirectory = Join-Path $repo "docs\passwords-prototype-evidence\hierarchy"
}
if (-not (Test-Path $EvidenceDirectory)) {
  New-Item -ItemType Directory -Path $EvidenceDirectory -Force | Out-Null
}
$EvidenceDirectory = (Resolve-Path $EvidenceDirectory).Path

Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$nativeSource = @'
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class PasswordsHierarchyVerificationNative {
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint processId);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
    [DllImport("user32.dll")] public static extern IntPtr SendMessage(IntPtr hWnd, uint message, UIntPtr wParam, IntPtr lParam);
    [DllImport("user32.dll")] public static extern uint GetDpiForWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool GetClientRect(IntPtr hWnd, out RECT rect);
    [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr hWnd, IntPtr after, int x, int y, int width, int height, uint flags);
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }

    // Must match ui/passwords/mapping.rs: UTF-8 path bytes and wrapping FNV-1a.
    public static string StoreFingerprint(string path) {
        unchecked {
            ulong hash = 0xcbf29ce484222325UL;
            foreach (byte value in Encoding.UTF8.GetBytes(path)) {
                hash ^= value;
                hash *= 0x100000001b3UL;
            }
            return hash.ToString("x16");
        }
    }
    public static string Hex(string value) {
        StringBuilder output = new StringBuilder();
        foreach (byte item in Encoding.UTF8.GetBytes(value)) output.Append(item.ToString("x2"));
        return output.ToString();
    }
}
'@
if (-not ("PasswordsHierarchyVerificationNative" -as [type])) {
  Add-Type -TypeDefinition $nativeSource -Language CSharp
}
[PasswordsHierarchyVerificationNative]::SetProcessDPIAware() | Out-Null

$script:Results = New-Object System.Collections.Generic.List[object]
$script:SensitiveValues = New-Object System.Collections.Generic.List[string]
$script:App = $null
$script:Window = $null
$script:Mutex = New-Object System.Threading.Mutex($false, "Local\WsecretPasswordsPrototypeVerification")
$script:HasMutex = $false
$script:SavedClipboard = $null
$script:ClipboardProbeWorks = $false
$script:FixtureSetCount = 0
$script:FixtureCreated = $false
$script:OriginalNames = $null
$script:OriginalStoreHash = $null
$script:MappingValueWritten = $false
$script:RunError = $null
$script:StartedUtc = [DateTime]::UtcNow
$fixture = Join-Path ([IO.Path]::GetTempPath()) ("wsecret-hierarchy-verification-" + [Guid]::NewGuid().ToString("N"))
$store = Join-Path $fixture "vault.secret"
$passphrase = "hierarchy-verification-only-passphrase"
$validSeed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
$invalidSeed = "synthetic-not-base32!"
$mappingRegistryKey = "HKCU:\Software\wsecret\RootMappings"
$mappingValueName = [PasswordsHierarchyVerificationNative]::StoreFingerprint($store)
$clipboardSentinel = "hierarchy-clipboard-sentinel-not-a-code"

$legacyPassword = "GitHub/password"
$legacyCode = "GitHub/totp32"
$privateContainer = "Private/GitHub"
$privatePassword = "Private/GitHub/password"
$privateCode = "Private/GitHub/totp32"
$privateInvalidCode = "totp32/Private/GitHub"
$sshPrimary = "Private/GitHub/SSH/id_ed25519"
$sshSecondary = "Private/GitHub/SSH/id_rsa"
$namedDefaultPassword = "Default/Imported/password"
$standalone = "Standalone"
$otherCode = "Other/totp32"

foreach ($value in @(
  $passphrase,
  $validSeed,
  $invalidSeed,
  "synthetic-legacy-password",
  "synthetic-value-bearing-github-payload",
  "synthetic-private-password",
  "synthetic-ssh-placeholder-ed25519-not-a-key",
  "synthetic-ssh-placeholder-rsa-not-a-key",
  "synthetic-named-default-password",
  "synthetic-standalone-value"
)) { $script:SensitiveValues.Add($value) }

function Protect-Text([string]$Text) {
  if ($null -eq $Text) { return "" }
  $protected = $Text
  foreach ($value in $script:SensitiveValues) {
    if ($value.Length -gt 0) { $protected = $protected.Replace($value, "<redacted>") }
  }
  return $protected
}
function Protect-UiText([string]$Text) {
  $protected = Protect-Text $Text
  # Live codes belong in the review PNG, not in the JSON/UIA diagnostic log.
  return [regex]::Replace($protected, '(?<!\d)\d{3}[ -]?\d{3}(?!\d)', '<live-code>')
}
function Get-Sha256Hex([string]$Path) {
  $stream = [IO.File]::OpenRead($Path)
  $sha = [Security.Cryptography.SHA256]::Create()
  try {
    $hash = $sha.ComputeHash($stream)
    return [BitConverter]::ToString($hash).Replace("-", "")
  } finally {
    $sha.Dispose()
    $stream.Dispose()
  }
}
function Write-Result([string]$Name, [bool]$Passed, [string]$Evidence) {
  $safeEvidence = Protect-Text $Evidence
  $script:Results.Add([pscustomobject]@{
    Name = $Name
    Passed = $Passed
    Status = $(if ($Passed) { "Passed" } else { "Failed" })
    Evidence = $safeEvidence
  })
  Write-Host ("{0} {1} -- {2}" -f $(if ($Passed) { "PASS" } else { "FAIL" }), $Name, $safeEvidence)
}
function Assert-True([bool]$Condition, [string]$Name, [string]$Evidence) {
  Write-Result $Name $Condition $Evidence
  if (-not $Condition) { throw (Protect-Text "$Name -- $Evidence") }
}
function Write-Limitation([string]$Name, [string]$Evidence) {
  $safeEvidence = Protect-Text $Evidence
  $script:Results.Add([pscustomobject]@{
    Name = "LIMITATION: $Name"
    Passed = $null
    Status = "Limited"
    Evidence = $safeEvidence
  })
  Write-Host "LIMITATION $Name -- $safeEvidence"
}
function Quote-Argument([string]$Value) { return '"' + $Value.Replace('"', '\"') + '"' }
function Invoke-Cli([string]$Arguments, [string]$InputText) {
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
    if (-not $process.WaitForExit(30000)) {
      $process.Kill()
      throw "Fixture CLI timed out."
    }
    # Do not copy stdout/stderr into an exception: fixture input includes seeds.
    if ($process.ExitCode -ne 0) { throw "Fixture CLI failed with exit code $($process.ExitCode)." }
    return $stdout
  } finally { $process.Dispose() }
}
function New-Secret([string]$Name, [string]$Value) {
  $inputText = if ($script:FixtureSetCount -eq 0) {
    $passphrase + "`n" + $passphrase + "`n" + $Value
  } else {
    $passphrase + "`n" + $Value
  }
  Invoke-Cli ("set " + (Quote-Argument $Name)) $inputText | Out-Null
  $script:FixtureSetCount++
  Write-Host "FIXTURE_CLI set $Name exit=0"
}
function Get-StoreNames {
  $output = Invoke-Cli "list" ($passphrase + "`n")
  return @($output -split "`r?`n" | Where-Object { $_.Length -gt 0 })
}
function Set-MappingFixture {
  # Explicit mappings make branch identity deterministic without renaming records.
  # The value name is unique to the random throwaway store path; no user mapping is read or overwritten.
  $mapping = "v1`n" +
    [PasswordsHierarchyVerificationNative]::Hex("GitHub") + "=D`n" +
    [PasswordsHierarchyVerificationNative]::Hex("Other") + "=D`n" +
    [PasswordsHierarchyVerificationNative]::Hex("Private") + "=V:" + [PasswordsHierarchyVerificationNative]::Hex("Private") + "`n" +
    [PasswordsHierarchyVerificationNative]::Hex("Default") + "=V:" + [PasswordsHierarchyVerificationNative]::Hex("Default") + "`n"
  if (-not (Test-Path $mappingRegistryKey)) {
    New-Item -Path $mappingRegistryKey -Force | Out-Null
  }
  $existing = Get-ItemProperty -Path $mappingRegistryKey -Name $mappingValueName -ErrorAction SilentlyContinue
  if ($null -ne $existing) { throw "Refusing to overwrite an existing mapping value for the fixture fingerprint." }
  New-ItemProperty -Path $mappingRegistryKey -Name $mappingValueName -PropertyType String -Value $mapping | Out-Null
  $script:MappingValueWritten = $true
}
function Wait-Until([scriptblock]$Condition, [int]$Milliseconds = 10000) {
  $watch = [Diagnostics.Stopwatch]::StartNew()
  while ($watch.ElapsedMilliseconds -lt $Milliseconds) {
    $value = & $Condition
    if ($value) { return $value }
    Start-Sleep -Milliseconds 120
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
  if (-not $script:Window) { throw "No Passwords window for fixture PID $($script:App.Id)." }
  return $script:Window
}
function Get-VisibleElements {
  Refresh-Window | Out-Null
  $all = $script:Window.FindAll(
    [System.Windows.Automation.TreeScope]::Descendants,
    [System.Windows.Automation.Condition]::TrueCondition)
  return @($all | Where-Object {
    -not $_.Current.IsOffscreen -and
    $_.Current.BoundingRectangle -and $_.Current.BoundingRectangle.Width -gt 0 -and
    $_.Current.BoundingRectangle.Height -gt 0
  })
}
function Get-AllElements {
  Refresh-Window | Out-Null
  $all = $script:Window.FindAll(
    [System.Windows.Automation.TreeScope]::Descendants,
    [System.Windows.Automation.Condition]::TrueCondition)
  return @($all)
}
function Find-ByNameAnywhere([string]$Name) {
  $found = @(Get-AllElements | Where-Object { $_.Current.Name -eq $Name })
  if ($found.Count -eq 0) { return $null }
  return $found[0]
}
function Find-ById([string]$Id, [switch]$AllowMissing) {
  $found = @(Get-VisibleElements | Where-Object { $_.Current.AutomationId -eq $Id })
  if ($found.Count -eq 0) {
    if ($AllowMissing) { return $null }
    throw "Visible AutomationId not found: $Id"
  }
  return $found[0]
}
function Find-ByName([string]$Name, [switch]$AllowMissing) {
  $found = @(Get-VisibleElements | Where-Object { $_.Current.Name -eq $Name })
  if ($found.Count -eq 0) {
    if ($AllowMissing) { return $null }
    throw "Visible Automation Name not found: $Name"
  }
  return $found[0]
}
function Find-ByNamePattern([string]$Pattern, [switch]$AllowMissing) {
  $found = @(Get-VisibleElements | Where-Object { $_.Current.Name -match $Pattern })
  if ($found.Count -eq 0) {
    if ($AllowMissing) { return $null }
    throw "Visible Automation Name pattern not found: $Pattern"
  }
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
function Wait-NamePattern([string]$Pattern, [int]$Milliseconds = 10000) {
  return Wait-Until {
    try { return Find-ByNamePattern $Pattern -AllowMissing } catch { return $null }
  } $Milliseconds
}
function Ensure-ElementVisible($Element) {
  if ($Element.Current.IsOffscreen) {
    try {
      $Element.GetCurrentPattern([System.Windows.Automation.ScrollItemPattern]::Pattern).ScrollIntoView()
      Start-Sleep -Milliseconds 350
    } catch {
      throw "The target native element is offscreen and cannot scroll into view."
    }
  }
}
function Invoke-Element($Element) {
  Ensure-ElementVisible $Element
  try {
    $pattern = $Element.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern)
    $pattern.Invoke()
  } catch {
    try {
      $selection = $Element.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern)
      $selection.Select()
    } catch {
      throw "The target native element supports neither Invoke nor SelectionItem."
    }
  }
  Start-Sleep -Milliseconds 300
}
function Invoke-Id([string]$Id) {
  $element = Wait-Id $Id
  if (-not $element) { throw "AutomationId did not appear: $Id" }
  Invoke-Element $element
}
function Focus-Description {
  $focused = [System.Windows.Automation.AutomationElement]::FocusedElement
  if (-not $focused) { return "none" }
  return "id='$($focused.Current.AutomationId)' type='$($focused.Current.ControlType.ProgrammaticName)' inFixture=$($focused.Current.ProcessId -eq $script:App.Id)"
}
function Activate-Window {
  Refresh-Window | Out-Null
  $handle = [IntPtr]$script:Window.Current.NativeWindowHandle
  [PasswordsHierarchyVerificationNative]::ShowWindow($handle, 9) | Out-Null
  [PasswordsHierarchyVerificationNative]::BringWindowToTop($handle) | Out-Null
  [PasswordsHierarchyVerificationNative]::SetForegroundWindow($handle) | Out-Null
  Start-Sleep -Milliseconds 250
  $pidValue = [uint32]0
  [PasswordsHierarchyVerificationNative]::GetWindowThreadProcessId(
    [PasswordsHierarchyVerificationNative]::GetForegroundWindow(), [ref]$pidValue) | Out-Null
  return $pidValue -eq $script:App.Id
}
function Start-FixtureApp {
  $quotedStore = '"' + $store.Replace('"', '\"') + '"'
  $script:App = Start-Process -FilePath $Exe -PassThru -NoNewWindow -ArgumentList @("--store", $quotedStore)
  $ready = Wait-Until {
    if ($script:App.HasExited) { throw "Fixture app exited: $($script:App.ExitCode)" }
    try { Refresh-Window | Out-Null; return $true } catch { return $null }
  } 30000
  if (-not $ready) { throw "Passwords fixture window did not appear." }
  if (-not (Activate-Window)) {
    Write-Limitation "foreground keyboard input" "SetForegroundWindow was denied; UIA and native window messages remain available."
  }
}
function Unlock-Fixture {
  $passphraseElement = Wait-Id "Passphrase" $true 15000
  if (-not $passphraseElement) { throw "Native passphrase field absent." }
  Assert-True ($passphraseElement.Current.ControlType -eq [System.Windows.Automation.ControlType]::Edit -and
    $passphraseElement.Current.IsPassword) "real encrypted store uses a native password field" "ControlType.Edit and IsPassword are exposed"
  if (Activate-Window) {
    $passphraseElement.SetFocus()
    $focused = Wait-Until {
      $current = [System.Windows.Automation.AutomationElement]::FocusedElement
      if ($current -and $current.Current.ProcessId -eq $script:App.Id -and $current.Current.AutomationId -eq "Passphrase") { return $true }
      return $null
    } 4000
    if ($focused) {
      [System.Windows.Forms.SendKeys]::SendWait($passphrase + "{ENTER}")
      Write-Host "UNLOCK_METHOD native keyboard Enter"
      return
    }
  }
  try {
    $value = $passphraseElement.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern)
    $value.SetValue($passphrase)
    $passphraseElement.SetFocus()
    Start-Sleep -Milliseconds 250
    $focused = [System.Windows.Automation.AutomationElement]::FocusedElement
    if ($focused -and $focused.Current.ProcessId -eq $script:App.Id) {
      [System.Windows.Forms.SendKeys]::SendWait("{ENTER}")
      Write-Limitation "foreground Enter gesture" "UIA focus reached the PasswordBox and native Enter was delivered after foreground activation was denied."
      return
    }
    $handle = [IntPtr]$script:Window.Current.NativeWindowHandle
    [PasswordsHierarchyVerificationNative]::SendMessage($handle, 0x0006, [UIntPtr]::new([uint64]1), [IntPtr]0) | Out-Null
    [PasswordsHierarchyVerificationNative]::SendMessage($handle, 0x0007, [UIntPtr]::Zero, [IntPtr]0) | Out-Null
    $key = [UIntPtr]::new([uint64]13)
    [PasswordsHierarchyVerificationNative]::SendMessage($handle, 0x0100, $key, [IntPtr]1) | Out-Null
    [PasswordsHierarchyVerificationNative]::SendMessage($handle, 0x0102, $key, [IntPtr]1) | Out-Null
    [PasswordsHierarchyVerificationNative]::SendMessage($handle, 0x0101, $key, [IntPtr]::new(-1073741823)) | Out-Null
    Write-Limitation "foreground Enter keyboard gesture" "The native PasswordBox was set through UIA and Enter was sent to the app HWND."
  } catch {
    throw "Real unlock is blocked: no foreground keyboard route or write-only UIA PasswordBox route is available. $(Focus-Description)"
  }
}
function Stop-FixtureApp {
  if ($script:App -and -not $script:App.HasExited) {
    Stop-Process -Id $script:App.Id -Force -ErrorAction SilentlyContinue
    $script:App.WaitForExit(5000) | Out-Null
  }
}
function Get-ElementText($Element) {
  $parts = New-Object System.Collections.Generic.List[string]
  if ($Element.Current.Name) { $parts.Add($Element.Current.Name) }
  $children = $Element.FindAll(
    [System.Windows.Automation.TreeScope]::Descendants,
    [System.Windows.Automation.Condition]::TrueCondition)
  foreach ($child in $children) {
    if (-not $child.Current.IsOffscreen -and $child.Current.Name) { $parts.Add($child.Current.Name) }
  }
  return ($parts -join " | ")
}
function Get-List {
  $items = Find-ByName "Vault items" -AllowMissing
  if ($items) { return $items }
  $contents = Find-ByName "Vault folder contents" -AllowMissing
  if ($contents) { return $contents }
  return Find-ByName "Vault folders"
}
function Wait-VaultSurface([int]$Milliseconds = 10000) {
  return Wait-Until {
    try {
      $items = Find-ByName "Vault items" -AllowMissing
      if ($items) { return $items }
      $contents = Find-ByName "Vault folder contents" -AllowMissing
      if ($contents) { return $contents }
      $folders = Find-ByName "Vault folders" -AllowMissing
      if ($folders) { return $folders }
    } catch { }
    return $null
  } $Milliseconds
}
function Get-Rows {
  $list = Get-List
  $buttonCondition = New-Object System.Windows.Automation.PropertyCondition(
    [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
    [System.Windows.Automation.ControlType]::Button)
  return @($list.FindAll([System.Windows.Automation.TreeScope]::Descendants, $buttonCondition) |
    Where-Object {
      $name = Get-RowAccessibleName $_
      $name.Contains(", Secret,") -or $name.Contains(", Password,") -or
      $name.Contains(", Passkey,") -or $name.Contains(", Secure note,") -or
      $name.Contains(", folder,") -or $name.Contains(", group,")
    })
}
function Get-RowAccessibleName($Row) {
  if ($Row.Current.Name) { return $Row.Current.Name }
  $buttonType = New-Object System.Windows.Automation.PropertyCondition(
    [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
    [System.Windows.Automation.ControlType]::Button)
  $button = $Row.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $buttonType)
  if ($button) { return $button.Current.Name }
  return ""
}
function Find-RowsByLabel([string]$Label) {
  $matchedRows = New-Object System.Collections.Generic.List[object]
  foreach ($row in (Get-Rows)) {
    $name = Get-RowAccessibleName $row
    $text = Get-ElementText $row
    if ($name -eq $Label -or $name.StartsWith($Label + ",", [StringComparison]::Ordinal) -or
      $text -match ("(^|\| )" + [regex]::Escape($Label) + "( \| |$|,|$)")) {
      $matchedRows.Add($row)
    }
  }
  return $matchedRows.ToArray()
}
function Wait-ContainerRow([string]$Label, [int]$Milliseconds = 10000) {
  return Wait-Until {
    try {
      $rows = @(Find-RowsByLabel $Label)
      if ($rows.Count -gt 0) { return $rows[0] }
      # Child folders also have a compact action in the right-hand Folders section.
      $actions = @(Get-VisibleElements | Where-Object {
        $_.Current.ControlType -eq [System.Windows.Automation.ControlType]::Button -and
        ($_.Current.Name.StartsWith($Label + ", folder,", [StringComparison]::Ordinal) -or
          $_.Current.AutomationId.StartsWith($Label + ", folder,", [StringComparison]::Ordinal))
      })
      if ($actions.Count -gt 0) { return $actions[0] }
      Refresh-Window | Out-Null
      $all = $script:Window.FindAll(
        [System.Windows.Automation.TreeScope]::Descendants,
        [System.Windows.Automation.Condition]::TrueCondition)
      $offscreen = @($all | Where-Object {
        $_.Current.ControlType -eq [System.Windows.Automation.ControlType]::Button -and
        ($_.Current.Name.StartsWith($Label + ", folder,", [StringComparison]::Ordinal) -or
          $_.Current.AutomationId.StartsWith($Label + ", folder,", [StringComparison]::Ordinal))
      })
      if ($offscreen.Count -gt 0) {
        Ensure-ElementVisible $offscreen[0]
        return $offscreen[0]
      }
    } catch { }
    return $null
  } $Milliseconds
}
function Open-Container([string]$Label) {
  $row = Wait-ContainerRow $Label
  if (-not $row) { throw "Container row did not appear: $Label" }
  Write-Host "OPEN_CONTAINER_ROW type=$($row.Current.ControlType.ProgrammaticName) name=$($row.Current.Name) patterns=$(($row.GetSupportedPatterns() | ForEach-Object { $_.ProgrammaticName }) -join ',')"
  Invoke-Element $row
}
function Find-RecordRow([string]$RawPath, [string]$Leaf) {
  $fallback = $null
  foreach ($row in (Get-Rows)) {
    $name = Get-RowAccessibleName $row
    $text = Get-ElementText $row
    if ($text.IndexOf($RawPath, [StringComparison]::Ordinal) -ge 0) { return $row }
    if (-not $fallback -and ($name -eq $Leaf -or $name.StartsWith($Leaf + ",", [StringComparison]::Ordinal))) {
      $fallback = $row
    }
  }
  return $fallback
}
function Wait-RecordRow([string]$RawPath, [string]$Leaf, [int]$Milliseconds = 10000) {
  return Wait-Until {
    try { return Find-RecordRow $RawPath $Leaf } catch { return $null }
  } $Milliseconds
}
function Select-Record([string]$RawPath, [string]$Leaf) {
  $row = Wait-RecordRow $RawPath $Leaf
  if (-not $row) { throw "Record row did not appear: $RawPath" }
  Invoke-Element $row
}
function Wait-SelectedRecordAction([string]$RawPath, [int]$Milliseconds = 10000) {
  return Wait-Until {
    try {
      $actions = @(Get-VisibleElements | Where-Object {
        $_.Current.ControlType -eq [System.Windows.Automation.ControlType]::Button -and
        $_.Current.AutomationId.StartsWith($RawPath + ",", [StringComparison]::Ordinal) -and
        $_.Current.Name.EndsWith(", selected", [StringComparison]::Ordinal)
      })
      if ($actions.Count -gt 0) { return $actions[0] }
    } catch { }
    return $null
  } $Milliseconds
}
function Select-VaultChoice([string]$Choice, [string]$RequiredMarker, [string]$ForbiddenMarker = "") {
  $requiredSecondary = ""
  if ($Choice -eq "Default" -and $RequiredMarker -eq "Ungrouped") { $requiredSecondary = "Legacy records" }
  if ($Choice -eq "Default" -and $RequiredMarker -eq "Imported") { $requiredSecondary = "Mapped vault" }
  $selected = $false
  $candidates = @(Get-VisibleElements | Where-Object {
    $_.Current.ControlType -eq [System.Windows.Automation.ControlType]::Button -and
    $_.Current.AutomationId -eq $Choice
  })
  foreach ($candidate in $candidates) {
    $text = Get-ElementText $candidate
    if ($requiredSecondary -and $text.IndexOf($requiredSecondary, [StringComparison]::Ordinal) -lt 0) { continue }
    Invoke-Element $candidate
    $selected = $true
    break
  }
  if (-not $selected) {
    throw "Native vault navigation choice '$Choice' with secondary '$requiredSecondary' was not found."
  }
  $marker = Wait-Until {
    try {
      if (Find-ByName $RequiredMarker -AllowMissing) { return $true }
      if ((Find-RowsByLabel $RequiredMarker).Count -gt 0) { return $true }
    } catch { }
    return $null
  } 5000
  if (-not $marker) { throw "Vault choice '$Choice' did not reveal marker '$RequiredMarker'." }
  if ($ForbiddenMarker) {
    $forbidden = Find-ByName $ForbiddenMarker -AllowMissing
    if ($forbidden) { throw "Vault choice '$Choice' unexpectedly retained forbidden marker '$ForbiddenMarker'." }
  }
  return $true
}
function Invoke-ContainerBack([string]$ExpectedParent) {
  $named = Find-ByName ("Back to " + $ExpectedParent) -AllowMissing
  if ($named) { Invoke-Element $named; return }
  $byId = Find-ById "container-back" -AllowMissing
  if ($byId) { Invoke-Element $byId; return }
  $allContainers = Find-ByName "All containers" -AllowMissing
  if ($allContainers) { Invoke-Element $allContainers; return }
  $back = Find-ById "Back" -AllowMissing
  if ($back) { Invoke-Element $back; return }
  throw "No native container Back action was found for parent '$ExpectedParent'."
}
function Assert-NavigationCount([string]$Id, [string]$Label, [int]$Expected) {
  $element = Find-ById $Id
  $parent = [System.Windows.Automation.TreeWalker]::ControlViewWalker.GetParent($element)
  $text = if ($parent) { Get-ElementText $parent } else { Get-ElementText $element }
  $escaped = [regex]::Escape($Label)
  $matched = $text -match ("(?i)(" + $escaped + "\D*" + $Expected + "|" + $Expected + "\D*" + $escaped + ")")
  Assert-True $matched "$Label navigation count" "Native navigation exposes $Expected for $Label"
}
function Assert-NoSensitiveValues([string]$Context) {
  $leaks = New-Object System.Collections.Generic.List[object]
  foreach ($element in (Get-VisibleElements)) {
    foreach ($text in @($element.Current.Name, $element.Current.AutomationId)) {
      if (-not $text) { continue }
      foreach ($value in $script:SensitiveValues) {
        if ($value.Length -gt 0 -and $text.IndexOf($value, [StringComparison]::Ordinal) -ge 0) {
          $leaks.Add($element)
          break
        }
      }
    }
  }
  Assert-True ($leaks.Count -eq 0) $Context "Visible UIA names and IDs contain no fixture secret or token seed; offending elements=$($leaks.Count)"
}
function Capture-Evidence([string]$Name) {
  Assert-NoSensitiveValues ("capture safety: " + $Name)
  Start-Sleep -Milliseconds 400
  $capture = Join-Path $PSScriptRoot "capture_by_pid.ps1"
  $output = Join-Path $EvidenceDirectory $Name
  & $capture -ProcessId $script:App.Id -OutputPath $output -ClientOnly
  if (-not (Test-Path $output -PathType Leaf)) { throw "Native capture failed: $Name" }

  $snapshot = New-Object System.Collections.Generic.List[object]
  foreach ($element in (Get-VisibleElements)) {
    $bounds = $element.Current.BoundingRectangle
    $snapshot.Add([pscustomobject]@{
      Name = (Protect-UiText $element.Current.Name)
      AutomationId = (Protect-UiText $element.Current.AutomationId)
      ControlType = $(if ($element.Current.ControlType) { $element.Current.ControlType.ProgrammaticName } else { "Unknown" })
      IsEnabled = $element.Current.IsEnabled
      X = [Math]::Round($bounds.X, 2)
      Y = [Math]::Round($bounds.Y, 2)
      Width = [Math]::Round($bounds.Width, 2)
      Height = [Math]::Round($bounds.Height, 2)
    })
  }
  $sidecar = [IO.Path]::ChangeExtension($output, ".uia.json")
  $snapshot.ToArray() | ConvertTo-Json -Depth 4 | Set-Content -Path $sidecar -Encoding UTF8
  $image = New-Object System.Drawing.Bitmap -ArgumentList $output
  try { Write-Host ("CAPTURE {0} {1}x{2}px" -f $output, $image.Width, $image.Height) } finally { $image.Dispose() }
}
function Get-LiveCodeSnapshot {
  $code = $null
  $remaining = $null
  foreach ($element in (Get-VisibleElements)) {
    $name = $element.Current.Name
    if (-not $name) { continue }
    $trimmed = $name.Trim()
    if ($trimmed -match '^(?:(?:Current code|One-time code):\s*)?(\d{3})[ -]?(\d{3})$' -or
      $trimmed -match '^(?:Current code|One-time code) (\d{3})[ -]?(\d{3})$') {
      $code = $Matches[1] + $Matches[2]
    } elseif ($trimmed -match '(?i)^(?:Current code:\s*)?(\d{3})[ -]?(\d{3})(?:\D+)(\d{1,2})\s*(?:s|sec|secs|second|seconds)\b') {
      $code = $Matches[1] + $Matches[2]
      $remaining = [int]$Matches[3]
    }
    if ($trimmed -match '(?i)(remaining|left|expires|refreshes|code|^\d)' -and
      $trimmed -match '(?i)(\d{1,2})\s*(?:s|sec|secs|second|seconds)\s*(?:remaining|left)?\s*$') {
      $remaining = [int]$Matches[1]
    } elseif ($trimmed -match '(?i)(?:remaining|left|expires in|refreshes in)\D*(\d{1,2})\s*(?:s|sec|secs|second|seconds)?\s*$') {
      $remaining = [int]$Matches[1]
    }
  }
  if ($code -and $null -ne $remaining) {
    return [pscustomobject]@{ Code = $code; Remaining = $remaining }
  }
  return $null
}
function Wait-LiveCode([int]$Milliseconds = 10000) {
  return Wait-Until {
    try { return Get-LiveCodeSnapshot } catch { return $null }
  } $Milliseconds
}
function Assert-LiveCountdown {
  $first = Wait-LiveCode 15000
  Assert-True ($null -ne $first) "ready code and countdown are visible" "One six-digit code and a numeric remaining-seconds label are exposed"
  if (-not $first) { return }
  $watch = [Diagnostics.Stopwatch]::StartNew()
  $observed = $null
  $transition = ""
  while ($watch.Elapsed.TotalSeconds -lt $CountdownTimeoutSeconds) {
    Start-Sleep -Milliseconds 250
    $next = Get-LiveCodeSnapshot
    if (-not $next) { continue }
    if ($next.Remaining -lt $first.Remaining) {
      $observed = $next
      $transition = $(if ($next.Code -eq $first.Code) { "countdown decreased within one code interval" } else { "code changed while countdown decreased" })
      break
    }
    if ($next.Remaining -gt $first.Remaining -and $next.Code -ne $first.Code) {
      $observed = $next
      $transition = "code and countdown changed together across a boundary"
      break
    }
  }
  $passed = $null -ne $observed
  $evidence = if ($passed) {
    "remaining=$($first.Remaining) -> $($observed.Remaining); $transition; code values omitted"
  } else {
    "No code/countdown transition observed within $CountdownTimeoutSeconds seconds; code values omitted"
  }
  Assert-True $passed "live shared code countdown advances" $evidence
}
function Find-CodeAction([ValidateSet("Copy", "Source")][string]$Kind, [switch]$AllowMissing) {
  $ids = if ($Kind -eq "Copy") {
    @("Copy code", "Copy code: GitHub", "Copy one-time code", "copy-code")
  } else {
    @("Show in vault", "Open source", "Open source record", "Open source item", "View source", "open-code-source")
  }
  foreach ($id in $ids) {
    $element = Find-ById $id -AllowMissing
    if ($element) { return $element }
  }
  $pattern = if ($Kind -eq "Copy") {
    '(?i)^Copy (?:the )?(?:current )?(?:(?:one-time|verification|authentication) )?code(?:: .+)?$'
  } else {
    '(?i)^(?:Show in vault|(?:Open|View|Show|Go to) (?:the )?(?:source|original)(?: record| item)?)$'
  }
  $action = Find-ByNamePattern $pattern -AllowMissing
  if (-not $action -and -not $AllowMissing) { throw "Native $Kind code action was not found." }
  return $action
}
function Assert-CodeCopy {
  $action = Find-CodeAction "Copy"
  Assert-True ($action.Current.IsEnabled) "ready code exposes an enabled Copy action" "The current ready code can be copied"
  if ($script:ClipboardProbeWorks) {
    [System.Windows.Forms.Clipboard]::SetText($clipboardSentinel)
  }
  Invoke-Element $action
  if (-not $script:ClipboardProbeWorks) {
    Write-Limitation "code clipboard payload" "Copy was invoked, but this Windows session did not allow a sentinel/readback probe. This is not a payload pass."
    return
  }
  $copied = Wait-Until {
    try {
      $value = [System.Windows.Forms.Clipboard]::GetText()
      if ($value -match '^\d{6}$') { return $value }
    } catch { }
    return $null
  } 5000
  Assert-True ($null -ne $copied) "Copy code places ungrouped digits on the native clipboard" "Clipboard changed from the sentinel to exactly six digits; copied value omitted"
}
function Test-TextHasRawPath([string]$Text, [string]$RawPath) {
  $pattern = "(^|\| )" + [regex]::Escape($RawPath) + "(?=,| \||$)"
  return $Text -match $pattern
}
function Assert-PrivateCodesRoot {
  $root = Wait-ContainerRow "GitHub"
  Assert-True ($null -ne $root) "Codes returns to the Private container root" "The Private/GitHub folder is visible after selecting Codes"
  $rows = @(Get-Rows)
  $github = @(Find-RowsByLabel "GitHub")
  $other = @(Find-RowsByLabel "Other")
  Assert-True ($rows.Count -eq 1 -and $github.Count -eq 1 -and $other.Count -eq 0) "Codes root stays scoped to the Private vault" "Only Private/GitHub has matching code descendants; Default/Other and legacy GitHub are absent"
}
function Assert-ScopedCodes {
  $valid = Wait-RecordRow $privateCode "totp32"
  $invalid = Wait-RecordRow $privateInvalidCode "totp32"
  Assert-True ($null -ne $valid -and $null -ne $invalid) "Codes stays scoped to Private/GitHub" "Valid and invalid Private/GitHub code records remain visible, including invalid configuration"
  $rows = @(Get-Rows)
  $outOfScope = New-Object System.Collections.Generic.List[object]
  foreach ($row in $rows) {
    $text = Get-ElementText $row
    $name = Get-RowAccessibleName $row
    if ((Test-TextHasRawPath $text $otherCode) -or
      (Test-TextHasRawPath $text $legacyCode) -or
      $name.StartsWith("Other", [StringComparison]::Ordinal)) {
      $outOfScope.Add($row)
    }
  }
  Assert-True ($rows.Count -eq 2 -and $outOfScope.Count -eq 0) "scoped Codes excludes other vaults and containers" "Exactly two Private/GitHub code rows are present; legacy GitHub and Other codes are absent"
}
function Set-NarrowWindow {
  Activate-Window | Out-Null
  $handle = [IntPtr]$script:Window.Current.NativeWindowHandle
  $dpi = [PasswordsHierarchyVerificationNative]::GetDpiForWindow($handle)
  if ($dpi -eq 0) { $dpi = 96 }
  $width = [int][Math]::Round(900 * $dpi / 96)
  $height = [int][Math]::Round(720 * $dpi / 96)
  $flags = 0x0002 -bor 0x0004 -bor 0x0010 -bor 0x0020 # NOMOVE | NOZORDER | NOACTIVATE | FRAMECHANGED
  $placed = [PasswordsHierarchyVerificationNative]::SetWindowPos($handle, [IntPtr]::Zero, 0, 0, $width, $height, $flags)
  Assert-True $placed "native narrow window resize" "SetWindowPos requested an outer size derived from 900x720 DIP at DPI $dpi"
  Start-Sleep -Milliseconds 900
  $rect = New-Object PasswordsHierarchyVerificationNative+RECT
  if (-not [PasswordsHierarchyVerificationNative]::GetClientRect($handle, [ref]$rect)) { throw "GetClientRect failed after narrow resize." }
  $clientWidth = [Math]::Round(($rect.Right - $rect.Left) * 96 / $dpi, 1)
  $clientHeight = [Math]::Round(($rect.Bottom - $rect.Top) * 96 / $dpi, 1)
  Assert-True ($clientWidth -le 900 -and $clientWidth -ge 720 -and $clientHeight -ge 600) "narrow layout uses a real compact client area" "client=${clientWidth}x${clientHeight} DIP at DPI $dpi"
}

try {
  if (-not $script:Mutex.WaitOne(0)) { throw "Another Passwords verification process is running." }
  $script:HasMutex = $true
  New-Item -ItemType Directory -Path $fixture | Out-Null
  Invoke-Cli "init" "" | Out-Null
  New-Secret $legacyPassword "synthetic-legacy-password"
  New-Secret $legacyCode $validSeed
  New-Secret $privateContainer "synthetic-value-bearing-github-payload"
  New-Secret $privatePassword "synthetic-private-password"
  New-Secret $privateCode $validSeed
  New-Secret $privateInvalidCode $invalidSeed
  New-Secret $sshPrimary "synthetic-ssh-placeholder-ed25519-not-a-key"
  New-Secret $sshSecondary "synthetic-ssh-placeholder-rsa-not-a-key"
  New-Secret $namedDefaultPassword "synthetic-named-default-password"
  New-Secret $standalone "synthetic-standalone-value"
  New-Secret $otherCode $validSeed
  $script:FixtureCreated = Test-Path $store -PathType Leaf
  Assert-True $script:FixtureCreated "throwaway encrypted fixture created" "Eleven synthetic records were written only to the isolated temporary store"
  $script:OriginalNames = @(Get-StoreNames)
  Assert-True ($script:OriginalNames.Count -eq 11) "fixture retains eleven exact raw record names" "CLI list returned eleven original names before native UI launch"
  $script:OriginalStoreHash = Get-Sha256Hex $store
  Set-MappingFixture

  try {
    $script:SavedClipboard = [System.Windows.Forms.Clipboard]::GetDataObject()
  } catch {
    Write-Limitation "clipboard preservation" "The previous clipboard data object could not be obtained."
  }
  try {
    [System.Windows.Forms.Clipboard]::SetText($clipboardSentinel)
    $script:ClipboardProbeWorks = [System.Windows.Forms.Clipboard]::GetText() -eq $clipboardSentinel
  } catch {
    $script:ClipboardProbeWorks = $false
  }
  if (-not $script:ClipboardProbeWorks) {
    Write-Limitation "clipboard sentinel probe" "Windows clipboard readback is unavailable; the later payload assertion will be marked Limited."
  }

  Start-FixtureApp
  Unlock-Fixture
  $unlocked = Wait-VaultSurface 25000
  Assert-True ($null -ne $unlocked) "real passphrase unlocks the actual application" "The native vault folder list appeared in the fixture process"

  Assert-NavigationCount "All items" "All items" 11
  Assert-NavigationCount "Secrets" "Secrets" 7
  Assert-NavigationCount "Codes" "Codes" 4
  Assert-True ($null -eq (Find-ByName "Passkeys" -AllowMissing)) "Passkeys navigation remains absent" "Codes is present and Passkeys has no visible navigation row"
  $duplicates = @(Find-RowsByLabel "GitHub")
  $defaultRows = @($duplicates | Where-Object { (Get-ElementText $_).Contains("Default") })
  $privateRows = @($duplicates | Where-Object { (Get-ElementText $_).Contains("Private") })
  Assert-True ($duplicates.Count -eq 2 -and $defaultRows.Count -eq 1 -and $privateRows.Count -eq 1) "duplicate GitHub containers keep distinct vault identities" "All vaults shows exactly two GitHub rows with Default and Private secondary labels"
  if ($defaultRows.Count -eq 1) {
    $text = Get-ElementText $defaultRows[0]
    Assert-True ($text -match '\b2\s+(?:entries|records?|items?)\b') "legacy GitHub recursive count" "Default/GitHub summarizes two entries"
  }
  if ($privateRows.Count -eq 1) {
    $text = Get-ElementText $privateRows[0]
    Assert-True ($text -match '\b6\s+(?:entries|records?|items?)\b' -and $text -match '\b1\s+(?:folder|container)\b') "value-bearing GitHub recursive count and direct folder count" "Private/GitHub summarizes six recursive entries and one direct folder"
  }
  Capture-Evidence "00-all-vaults.png"

  Select-VaultChoice "Default" "Ungrouped" "Imported"
  foreach ($container in @("GitHub", "Other", "Ungrouped")) {
    Assert-True ($null -ne (Wait-ContainerRow $container)) "virtual Default contains $container" "$container is projected under virtual Default"
  }
  Assert-True ($null -eq (Find-ByName "Imported" -AllowMissing)) "virtual and named Default are not merged" "Imported belongs only to the real named Default vault"
  Capture-Evidence "01-default-normalized.png"

  Select-VaultChoice "Default" "Imported" "Ungrouped"
  Assert-True ($null -ne (Wait-ContainerRow "Imported")) "raw Default root maps to the named Default vault" "Default/Imported/password appears as Imported under the named Default choice"
  Assert-True ($null -eq (Find-ByName "Ungrouped" -AllowMissing) -and $null -eq (Find-ByName "GitHub" -AllowMissing)) "named Default excludes virtual Default records" "Ungrouped and legacy GitHub are absent"
  Capture-Evidence "02-named-default.png"

  Select-VaultChoice "Private" "GitHub"
  Open-Container "GitHub"
  Capture-Evidence "03-private-github-debug.png"
  Write-Host "GITHUB_DETAIL_UIA $((Get-VisibleElements | ForEach-Object { $_.Current.Name }) -join ' | ')"
  $masked = Wait-Name "Value: value hidden" $true 10000
  Assert-True ($null -ne $masked) "value-bearing GitHub renders its masked payload" "Opening Private/GitHub exposes a masked value while retaining children"
  Assert-True ($null -ne (Find-ByNamePattern '^6 records . 1 folder$' -AllowMissing)) "selected GitHub detail exposes recursive and direct-folder counts" "The detail heading summarizes six records and one direct folder separated by the native count delimiter"
  Assert-True ($null -ne (Wait-RecordRow $privatePassword "password")) "GitHub direct entries remain visible beside its payload" "Private/GitHub/password is present"
  Capture-Evidence "03-private-github-value.png"
  $foldersHeading = Find-ByNameAnywhere "Folders"
  if ($foldersHeading) { Ensure-ElementVisible $foldersHeading }
  $sshFolder = Wait-ContainerRow "SSH"
  Write-Host "FOLDER_CHECK headingPresent=$($null -ne $foldersHeading) sshPresent=$($null -ne $sshFolder)"
  Assert-True ($null -ne $sshFolder -and $null -ne $foldersHeading) "GitHub has a separate compact Folders section" "The native ScrollItem pattern brought Folders and the direct SSH child into view"
  Capture-Evidence "04-private-github-folders.png"

  Open-Container "SSH"
  Assert-True ($null -ne (Wait-RecordRow $sshPrimary "id_ed25519") -and $null -ne (Wait-RecordRow $sshSecondary "id_rsa")) "nested SSH navigation lists its exact records" "id_ed25519 and id_rsa are visible below Private/GitHub/SSH"
  $breadcrumb = Wait-Until {
    try {
      $back = Find-ById "Back" -AllowMissing
      $github = Find-ById "breadcrumb-GitHub" -AllowMissing
      $private = Find-ById "breadcrumb-Private" -AllowMissing
      if ($back -and $github -and $private) { return $true }
    } catch { }
    return $null
  } 10000
  Assert-True ($null -ne $breadcrumb) "nested SSH exposes its parent context" "Back plus Private and GitHub breadcrumb actions are visible below Private/GitHub/SSH"
  Capture-Evidence "05-private-github-ssh.png"
  Invoke-ContainerBack "GitHub"
  Assert-True ($null -ne (Wait-Name "Value: value hidden" $true 10000)) "container Back restores the GitHub payload" "The parent container's masked value is restored"
  Assert-True ($null -ne (Wait-ContainerRow "SSH")) "container Back returns to value-bearing GitHub" "SSH folder is visible again after Back"

  Invoke-Id "Codes"
  Assert-PrivateCodesRoot
  Open-Container "GitHub"
  Assert-ScopedCodes
  Select-Record $privateCode "totp32"
  $ready = Wait-LiveCode 15000
  Assert-True ($null -ne $ready) "scoped ready code renders digits and remaining seconds" "The Private/GitHub/totp32 source exposes a ready live-code panel"
  Capture-Evidence "06-codes-private-github-live.png"
  Assert-LiveCountdown
  Assert-CodeCopy

  $sourceAction = Find-CodeAction "Source"
  Invoke-Element $sourceAction
  $sourceDetail = Wait-Until {
    try {
      if (-not (Find-ByName ("Source: " + $privateCode) -AllowMissing)) { return $null }
      $allItems = Find-ById "All items" -AllowMissing
      if (-not $allItems -or $allItems.Current.Name -notmatch ', selected$') { return $null }
      $sourceRow = Find-RecordRow $privateCode "totp32"
      if (-not $sourceRow) { return $null }
      $selectedSource = Wait-SelectedRecordAction $privateCode 1000
      $sourceRows = @(Get-Rows | Where-Object { (Get-RowAccessibleName $_) -notmatch ', folder,' })
      Write-Host "SOURCE_CHECK row=$($null -ne $sourceRow) selected=$($null -ne $selectedSource) count=$($sourceRows.Count)"
      Write-Host "SOURCE_ROW_NAMES $(($sourceRows | ForEach-Object { Get-RowAccessibleName $_ }) -join ' || ')"
      if ($selectedSource -and $sourceRows.Count -eq 3) { return $true }
    } catch { }
    return $null
  } 10000
  Assert-True ($null -ne $sourceDetail) "code source action selects the original raw source record" "Show in vault selects Private/GitHub/totp32 in All items, exposes its exact source path, and restores the three direct entries; seed material remains masked"
  Capture-Evidence "07-code-source-record.png"

  Invoke-Id "Codes"
  Assert-PrivateCodesRoot
  Open-Container "GitHub"
  Assert-ScopedCodes
  Select-Record $privateInvalidCode "totp32"
  $invalidMessage = Wait-NamePattern '(?i)^Code unavailable:|invalid.*(?:code|configuration|base32|secret)|(?:code|configuration|base32|secret).*invalid' 10000
  Assert-True ($null -ne $invalidMessage) "invalid code configuration stays visible with an error" "The malformed synthetic Base32 record is not discarded or rendered as ready"
  $invalidCopy = Find-ById ("Copy code: " + $privateInvalidCode) -AllowMissing
  Assert-True ($null -eq $invalidCopy -or -not $invalidCopy.Current.IsEnabled) "invalid code has no enabled Copy action" "The malformed record's own row action is disabled; no copyable placeholder is offered"
  $invalidPanelCopy = Find-ById "Copy code: GitHub" -AllowMissing
  Assert-True ($null -eq $invalidPanelCopy) "invalid code panel omits the ready Copy action" "The selected invalid panel has no ready-panel Copy code action; the other valid row remains independently usable"
  Assert-True ($null -eq (Get-LiveCodeSnapshot)) "invalid code has no fabricated code or countdown" "No ready six-digit/remaining-seconds pair is shown for the selected invalid record"
  Capture-Evidence "08-code-invalid-configuration.png"

  Invoke-Id "All items"
  Open-Container "GitHub"
  Open-Container "SSH"
  Set-NarrowWindow
  Assert-True ($null -ne (Wait-Name "Vault items")) "narrow layout retains nested container navigation" "The native list remains available in SSH at the compact width"
  Capture-Evidence "09-narrow-ssh-list.png"
  Select-Record $sshPrimary "id_ed25519"
  Assert-True ($null -ne (Wait-Id "Back")) "narrow record detail provides shell Back" "Selecting id_ed25519 opens a compact detail route with Back"
  Assert-True ($null -eq (Find-ByName "Vault items" -AllowMissing)) "narrow detail does not show a second list pane" "The vault list is not simultaneously visible"
  Assert-True ($null -ne (Wait-SelectedRecordAction $sshPrimary)) "narrow detail preserves the exact selected SSH record" "The Private/GitHub/SSH/id_ed25519 container entry is visibly selected; no payload reveal is requested"
  Capture-Evidence "10-narrow-ssh-detail.png"
  Invoke-Id "Back"
  Assert-True ($null -ne (Wait-Name "Vault items")) "narrow shell Back restores the nested list" "The compact list route is visible again"
  Assert-True ($null -ne (Wait-RecordRow $sshPrimary "id_ed25519") -and $null -ne (Wait-RecordRow $sshSecondary "id_rsa")) "narrow Back preserves the SSH container scope" "Both SSH records remain in the restored list; navigation did not jump to a root"
  Capture-Evidence "11-narrow-ssh-back.png"
} catch {
  $script:RunError = Protect-Text $_.Exception.Message
  Write-Host "HARNESS_ERROR_LOCATION $($_.InvocationInfo.PositionMessage)"
  Write-Result "harness execution" $false $script:RunError
  Write-Host "ERROR $(Protect-Text $script:RunError)"
} finally {
  try { Stop-FixtureApp } catch { Write-Result "fixture application stopped" $false "The spawned fixture process could not be stopped cleanly." }

  if ($script:FixtureCreated -and $script:OriginalNames) {
    try {
      $finalNames = @(Get-StoreNames)
      $differences = @(Compare-Object $script:OriginalNames $finalNames)
      Write-Result "native UI leaves all raw record names unchanged" ($finalNames.Count -eq 11 -and $differences.Count -eq 0) "CLI list after shutdown has the same eleven exact names; no rename or projection was persisted"
    } catch {
      Write-Result "native UI leaves all raw record names unchanged" $false "Post-run CLI name comparison failed."
    }
  }
  if ($script:FixtureCreated -and $script:OriginalStoreHash) {
    try {
      $finalHash = Get-Sha256Hex $store
      Write-Result "native UI leaves encrypted store bytes unchanged" ($finalHash -eq $script:OriginalStoreHash) "SHA-256 equality passed; hash values are omitted from the log"
    } catch {
      Write-Result "native UI leaves encrypted store bytes unchanged" $false "Post-run encrypted store hash comparison failed."
    }
  }

  if ($script:MappingValueWritten) {
    try { Remove-ItemProperty -Path $mappingRegistryKey -Name $mappingValueName -ErrorAction Stop } catch { }
    $remainingMapping = Get-ItemProperty -Path $mappingRegistryKey -Name $mappingValueName -ErrorAction SilentlyContinue
    Write-Result "throwaway root mapping removed" ($null -eq $remainingMapping) "Only the unique store-fingerprint mapping value was targeted; shared preferences were retained"
  }
  if ($script:SavedClipboard) {
    try {
      [System.Windows.Forms.Clipboard]::SetDataObject($script:SavedClipboard, $true)
    } catch {
      Write-Limitation "clipboard restoration" "The previous clipboard could not be restored; the synthetic code clipboard will be cleared."
      try { [System.Windows.Forms.Clipboard]::Clear() } catch { }
    }
  } else {
    try { [System.Windows.Forms.Clipboard]::Clear() } catch { }
  }
  if (Test-Path $fixture) {
    try { Remove-Item -LiteralPath $fixture -Recurse -Force -ErrorAction Stop } catch { }
  }
  $fixtureRemoved = -not (Test-Path $fixture)
  Write-Result "throwaway encrypted fixture removed" $fixtureRemoved "Temporary store and directory removal=$fixtureRemoved"

  $failed = @($script:Results | Where-Object { $_.Passed -eq $false }).Count
  $limited = @($script:Results | Where-Object { $_.Status -eq "Limited" }).Count
  $report = [pscustomobject]@{
    SchemaVersion = 1
    StartedUtc = $script:StartedUtc.ToString("o")
    CompletedUtc = [DateTime]::UtcNow.ToString("o")
    Application = $Exe
    Cli = $CliExe
    EvidenceDirectory = $EvidenceDirectory
    FixtureRemoved = $fixtureRemoved
    MappingValueRemoved = (-not $script:MappingValueWritten -or $null -eq (Get-ItemProperty -Path $mappingRegistryKey -Name $mappingValueName -ErrorAction SilentlyContinue))
    Failed = $failed
    Limited = $limited
    Error = $(if ($script:RunError) { Protect-Text $script:RunError } else { $null })
    Results = $script:Results.ToArray()
  }
  $resultPath = Join-Path $EvidenceDirectory "hierarchy-results.json"
  try {
    $report | ConvertTo-Json -Depth 7 | Set-Content -Path $resultPath -Encoding UTF8
    Write-Host "RESULTS $resultPath"
  } catch {
    Write-Host "REPORT_SERIALIZATION_ERROR $($_.Exception.GetType().FullName): $($_.Exception.Message) at $($_.InvocationInfo.PositionMessage)"
    Write-Host "ERROR Could not write hierarchy-results.json."
    if (-not $script:RunError) { $script:RunError = "Could not write hierarchy-results.json." }
  }
  if ($script:HasMutex) { $script:Mutex.ReleaseMutex() | Out-Null }
  $script:Mutex.Dispose()
}

$finalFailures = @($script:Results | Where-Object { $_.Passed -eq $false }).Count
if ($script:RunError -or $finalFailures -gt 0) {
  throw "Hierarchy native verification failed; inspect hierarchy-results.json and the captured evidence."
}
Write-Host "HIERARCHY_NATIVE_VERIFICATION_COMPLETE failures=0 limitations=$(@($script:Results | Where-Object { $_.Status -eq 'Limited' }).Count)"
