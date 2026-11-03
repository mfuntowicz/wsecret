# Auditor helper (R2): activate a window by exact title and send one keystroke.
# Usage: keyinject.ps1 <title> <keys>     (keys in SendKeys syntax, e.g. "a")
$src = @'
using System;
using System.Runtime.InteropServices;
public class WAct {
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern IntPtr FindWindowW(string cls, string name);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int cmd);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern int GetWindowTextW(IntPtr h, System.Text.StringBuilder s, int n);
    public static string Activate(string title) {
        IntPtr h = FindWindowW(null, title);
        if (h == IntPtr.Zero) { return "WINDOW_NOT_FOUND " + title; }
        ShowWindow(h, 9); // SW_RESTORE
        bool ok = SetForegroundWindow(h);
        IntPtr fg = GetForegroundWindow();
        var sb = new System.Text.StringBuilder(256);
        GetWindowTextW(fg, sb, 256);
        return "activated=" + ok + " foreground=[" + sb.ToString() + "]";
    }
}
'@
Add-Type -TypeDefinition $src -Language CSharp
if ($args.Count -lt 2) { "usage: keyinject.ps1 <title> <keys>"; exit 1 }
$r = [WAct]::Activate($args[0])
$r
Start-Sleep -Milliseconds 400
$ws = New-Object -ComObject WScript.Shell
$ws.SendKeys($args[1])
"sent=" + $args[1]
