# Auditor helper (R2): click at a window-relative point, then send keys.
# Usage: clicktype.ps1 <title> <relX> <relY> <keys>
$src = @'
using System;
using System.Runtime.InteropServices;
public class CT {
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern IntPtr FindWindowW(string cls, string name);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int cmd);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint f, uint dx, uint dy, uint d, IntPtr e);
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
    [StructLayout(LayoutKind.Sequential)]
    public struct RECT { public int left, top, right, bottom; }
    public static string Click(string title, int rx, int ry) {
        SetProcessDPIAware();
        IntPtr h = FindWindowW(null, title);
        if (h == IntPtr.Zero) { return "WINDOW_NOT_FOUND " + title; }
        ShowWindow(h, 9);
        SetForegroundWindow(h);
        System.Threading.Thread.Sleep(300);
        RECT r; GetWindowRect(h, out r);
        int x = r.left + rx, y = r.top + ry;
        SetCursorPos(x, y);
        System.Threading.Thread.Sleep(150);
        mouse_event(0x0002, 0, 0, 0, IntPtr.Zero); // LEFTDOWN
        System.Threading.Thread.Sleep(60);
        mouse_event(0x0004, 0, 0, 0, IntPtr.Zero); // LEFTUP
        return "clicked=" + x + "," + y + " rect=" + r.left + "," + r.top;
    }
}
'@
Add-Type -TypeDefinition $src -Language CSharp
if ($args.Count -lt 4) { "usage: clicktype.ps1 <title> <relX> <relY> <keys>"; exit 1 }
[CT]::Click($args[0], [int]$args[1], [int]$args[2])
Start-Sleep -Milliseconds 500
$ws = New-Object -ComObject WScript.Shell
$ws.SendKeys($args[3])
"sent=" + $args[3]
