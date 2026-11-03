# Reality-check helper: real screen grab of a window by *exact title* (the box runs
# other WinUI 3 apps sharing the `WinUIDesktopWin32WindowClass` class, so class-only
# FindWindowW can photograph the wrong app). Usage:
#   powershell -File titlegrab.ps1 "<window title>" <out.png>
$src = @'
using System;
using System.Drawing;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;

public class TGrab {
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern IntPtr FindWindowW(string cls, string name);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();

    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();

    [StructLayout(LayoutKind.Sequential)]
    public struct RECT { public int left, top, right, bottom; }

    public static string Shot(string title, string path) {
        SetProcessDPIAware();
        IntPtr h = FindWindowW(null, title);
        if (h == IntPtr.Zero) { return "WINDOW_NOT_FOUND " + title; }
        for (int i = 0; i < 10; i++) {
            SetForegroundWindow(h);
            System.Threading.Thread.Sleep(300);
            if (GetForegroundWindow() == h) { break; }
        }
        if (GetForegroundWindow() != h) { return "FOREFROUND_REFUSED " + title; }
        System.Threading.Thread.Sleep(300);
        RECT r;
        GetWindowRect(h, out r);
        int w = r.right - r.left, ht = r.bottom - r.top;
        if (w <= 0 || ht <= 0) { return "BAD_RECT " + w + "x" + ht; }
        using (var bmp = new Bitmap(w, ht)) {
            using (var g = Graphics.FromImage(bmp)) {
                g.CopyFromScreen(r.left, r.top, 0, 0, new Size(w, ht));
            }
            bmp.Save(path, ImageFormat.Png);
        }
        return "SAVED " + path + " " + w + "x" + ht;
    }
}
'@
Add-Type -TypeDefinition $src -Language CSharp -ReferencedAssemblies System.Drawing,System.Drawing.Primitives
if ($args.Count -ge 2) { [TGrab]::Shot($args[0], $args[1]) } else { "usage: titlegrab.ps1 <title> <out.png>" }
