# Wake the display: a tiny SendInput mouse move (usually wakes a monitor in
# console sessions) plus a report of the desktop state afterwards.
$src = @'
using System;
using System.Runtime.InteropServices;
public class Wake {
    [StructLayout(LayoutKind.Sequential)]
    public struct INPUT { public uint type; public MOUSE mi; }
    [StructLayout(LayoutKind.Sequential)]
    public struct MOUSE { public int dx, dy; public uint mouseData, dwFlags, time; public IntPtr extra; }
    [DllImport("user32.dll")] public static extern uint SendInput(uint n, INPUT[] p, int size);
    [DllImport("user32.dll")] public static extern bool GetCursorPos(out POINT p);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr h, System.Text.StringBuilder s, int n);
    [StructLayout(LayoutKind.Sequential)]
    public struct POINT { public int x, y; }
    public static string Nudge() {
        POINT cp; GetCursorPos(out cp);
        INPUT[] p = new INPUT[2];
        p[0].type = 0; p[0].mi.dx = cp.x; p[0].mi.dy = cp.y; p[0].mi.dwFlags = 0x0001;
        p[1].type = 0; p[1].mi.dx = cp.x + 2; p[1].mi.dy = cp.y; p[1].mi.dwFlags = 0x0001;
        uint sent = SendInput(2, p, Marshal.SizeOf(typeof(INPUT)));
        IntPtr fg = GetForegroundWindow();
        var sb = new System.Text.StringBuilder(256);
        GetWindowTextW(fg, sb, 256);
        return "sent=" + sent + " cursor=" + cp.x + "," + cp.y + " foreground=[" + sb.ToString() + "]";
    }
}
'@
Add-Type -TypeDefinition $src -Language CSharp
[Wake]::Nudge()
