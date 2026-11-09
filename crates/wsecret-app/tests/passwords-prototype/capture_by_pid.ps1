[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)][int]$ProcessId,
  [Parameter(Mandatory = $true)][string]$OutputPath,
  [switch]$ClientOnly
)

$ErrorActionPreference = "Stop"
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
Add-Type -AssemblyName System.Drawing

$source = @'
using System;
using System.Runtime.InteropServices;
public static class PasswordsPidCaptureNativeV2 {
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint flags, uint dx, uint dy, uint data, System.UIntPtr extraInfo);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint processId);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT rect);
    [DllImport("user32.dll")] public static extern bool GetClientRect(IntPtr hWnd, out RECT rect);
    [DllImport("user32.dll")] public static extern bool ClientToScreen(IntPtr hWnd, ref POINT point);
    [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr hWnd, IntPtr dc, uint flags);
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
    [StructLayout(LayoutKind.Sequential)] public struct POINT { public int X, Y; }
}
'@
if (-not ("PasswordsPidCaptureNativeV2" -as [type])) {
  Add-Type -TypeDefinition $source -Language CSharp
}
[PasswordsPidCaptureNativeV2]::SetProcessDPIAware() | Out-Null

$name = New-Object System.Windows.Automation.PropertyCondition(
  [System.Windows.Automation.AutomationElement]::NameProperty, "Passwords")
$process = New-Object System.Windows.Automation.PropertyCondition(
  [System.Windows.Automation.AutomationElement]::ProcessIdProperty, $ProcessId)
$condition = New-Object System.Windows.Automation.AndCondition($name, $process)
$window = [System.Windows.Automation.AutomationElement]::RootElement.FindFirst(
  [System.Windows.Automation.TreeScope]::Children, $condition)
if (-not $window) { throw "No Passwords window for PID $ProcessId." }
$handle = [IntPtr]$window.Current.NativeWindowHandle
if ($ClientOnly) {
  $hasForeground = $false
  Write-Host "CAPTURE_CLIENT hwnd=$handle pid=$ProcessId method=PrintWindow (no input injection)"
} else {
[PasswordsPidCaptureNativeV2]::ShowWindow($handle, 9) | Out-Null
for ($attempt = 0; $attempt -lt 4; $attempt++) {
  [PasswordsPidCaptureNativeV2]::BringWindowToTop($handle) | Out-Null
  [PasswordsPidCaptureNativeV2]::SetForegroundWindow($handle) | Out-Null
  Start-Sleep -Milliseconds 250
  $foregroundHandle = [PasswordsPidCaptureNativeV2]::GetForegroundWindow()
  $foregroundPid = [uint32]0
  [PasswordsPidCaptureNativeV2]::GetWindowThreadProcessId($foregroundHandle, [ref]$foregroundPid) | Out-Null
  if ($foregroundPid -eq $ProcessId) { break }
  if ($attempt -eq 1) {
    $logoCondition = New-Object System.Windows.Automation.PropertyCondition(
      [System.Windows.Automation.AutomationElement]::AutomationIdProperty, "app-logo")
    $logo = $window.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $logoCondition)
    if ($logo -and -not $logo.Current.IsOffscreen) {
      $rect = $logo.Current.BoundingRectangle
      $x = [int]($rect.X + $rect.Width / 2)
      $y = [int]($rect.Y + $rect.Height / 2)
      [PasswordsPidCaptureNativeV2]::SetCursorPos($x, $y) | Out-Null
      [PasswordsPidCaptureNativeV2]::mouse_event(0x0002, 0, 0, 0, [System.UIntPtr]::Zero)
      [PasswordsPidCaptureNativeV2]::mouse_event(0x0004, 0, 0, 0, [System.UIntPtr]::Zero)
      Start-Sleep -Milliseconds 350
    }
  }
}
$foregroundHandle = [PasswordsPidCaptureNativeV2]::GetForegroundWindow()
$foregroundPid = [uint32]0
[PasswordsPidCaptureNativeV2]::GetWindowThreadProcessId($foregroundHandle, [ref]$foregroundPid) | Out-Null
$hasForeground = $foregroundPid -eq $ProcessId
Write-Host "CAPTURE_FOREGROUND hwnd=$foregroundHandle pid=$foregroundPid targetHwnd=$handle targetPid=$ProcessId"
if (-not $hasForeground) {
  Write-Host "NOTE foreground unavailable; capturing the real native HWND directly with PrintWindow."
}
}
Start-Sleep -Milliseconds 350

$outer = New-Object PasswordsPidCaptureNativeV2+RECT
if (-not [PasswordsPidCaptureNativeV2]::GetWindowRect($handle, [ref]$outer)) { throw "GetWindowRect failed." }
$width = $outer.Right - $outer.Left
$height = $outer.Bottom - $outer.Top
if ($width -le 0 -or $height -le 0) { throw "Invalid outer capture dimensions ${width}x${height}." }
$bitmap = New-Object System.Drawing.Bitmap($width, $height)
$graphics = [System.Drawing.Graphics]::FromImage($bitmap)
try {
  if ($ClientOnly -or -not $hasForeground) {
    $dc = $graphics.GetHdc()
    $printed = [PasswordsPidCaptureNativeV2]::PrintWindow($handle, $dc, 2)
    $graphics.ReleaseHdc($dc)
    if (-not $printed) { throw "PrintWindow failed." }
    if ($ClientOnly) {
      $client = New-Object PasswordsPidCaptureNativeV2+RECT
      $origin = New-Object PasswordsPidCaptureNativeV2+POINT
      if (-not [PasswordsPidCaptureNativeV2]::GetClientRect($handle, [ref]$client)) { throw "GetClientRect failed." }
      if (-not [PasswordsPidCaptureNativeV2]::ClientToScreen($handle, [ref]$origin)) { throw "ClientToScreen failed." }
      $x = $origin.X - $outer.Left
      $y = $origin.Y - $outer.Top
      $clientWidth = $client.Right - $client.Left
      $clientHeight = $client.Bottom - $client.Top
      $crop = New-Object System.Drawing.Rectangle($x, $y, $clientWidth, $clientHeight)
      $cropped = $bitmap.Clone($crop, $bitmap.PixelFormat)
      try { $cropped.Save($OutputPath, [System.Drawing.Imaging.ImageFormat]::Png) } finally { $cropped.Dispose() }
      Write-Output "SAVED $OutputPath client=${clientWidth}x${clientHeight} outer=${width}x${height} pid=$ProcessId method=PrintWindow"
    } else {
      $bitmap.Save($OutputPath, [System.Drawing.Imaging.ImageFormat]::Png)
      Write-Output "SAVED $OutputPath outer=${width}x${height} pid=$ProcessId method=PrintWindow"
    }
  } else {
    $graphics.CopyFromScreen($outer.Left, $outer.Top, 0, 0, $bitmap.Size)
    $bitmap.Save($OutputPath, [System.Drawing.Imaging.ImageFormat]::Png)
    Write-Output "SAVED $OutputPath outer=${width}x${height} pid=$ProcessId method=Screen"
  }
} finally {
  $graphics.Dispose()
  $bitmap.Dispose()
}
