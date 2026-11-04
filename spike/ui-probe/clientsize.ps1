# Measure a window's outer and *client* rect in physical pixels and DIP.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File spike/ui-probe/clientsize.ps1 wsecret
#
# The spec pins the **client** (`docs/UI-REDESIGN.md` §3: "Screens at 420 DIP"), and
# `SetWindowPos` takes the outer rect, so the number that matters cannot be read off
# the capture: it is asked for here (`docs/UI-QA-R5.md` §11.8, `DEVIATIONS.md` D34).
param([string]$Title = "wsecret")
$src = @'
using System;
using System.Runtime.InteropServices;

public class CSize {
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern IntPtr FindWindowW(string cls, string name);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern bool GetClientRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern uint GetDpiForWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();

    [StructLayout(LayoutKind.Sequential)]
    public struct RECT { public int left, top, right, bottom; }

    public static string Measure(string title) {
        SetProcessDPIAware();
        IntPtr h = FindWindowW(null, title);
        if (h == IntPtr.Zero) { return "WINDOW_NOT_FOUND " + title; }
        RECT o, c;
        if (!GetWindowRect(h, out o)) { return "NO_OUTER_RECT"; }
        if (!GetClientRect(h, out c)) { return "NO_CLIENT_RECT"; }
        uint dpi = GetDpiForWindow(h);
        double s = dpi / 96.0;
        int ow = o.right - o.left, oh = o.bottom - o.top;
        int cw = c.right - c.left, ch = c.bottom - c.top;
        return string.Format(
            "dpi={0} scale={1:0.00}\n" +
            "outer={2}x{3}px = {4:0.0}x{5:0.0} DIP\n" +
            "client={6}x{7}px = {8:0.0}x{9:0.0} DIP\n" +
            "frame={10}x{11}px = {12:0.0}x{13:0.0} DIP",
            dpi, s,
            ow, oh, ow / s, oh / s,
            cw, ch, cw / s, ch / s,
            ow - cw, oh - ch, (ow - cw) / s, (oh - ch) / s);
    }
}
'@
Add-Type -TypeDefinition $src -Language CSharp
[CSize]::Measure($Title)
