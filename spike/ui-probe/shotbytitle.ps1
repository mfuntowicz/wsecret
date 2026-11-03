# Reality-check helper: PrintWindow grab by *exact title* (no foreground needed).
# Usage: powershell -File shotbytitle.ps1 "<window title>" <out.png>
$src = @'
using System;
using System.Drawing;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;

public class TShot {
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern IntPtr FindWindowW(string cls, string name);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr dc, uint flags);
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();

    [StructLayout(LayoutKind.Sequential)]
    public struct RECT { public int left, top, right, bottom; }

    public static string Shot(string title, string path) {
        SetProcessDPIAware();
        IntPtr h = FindWindowW(null, title);
        if (h == IntPtr.Zero) { return "WINDOW_NOT_FOUND " + title; }
        RECT r;
        GetWindowRect(h, out r);
        int w = r.right - r.left, ht = r.bottom - r.top;
        if (w <= 0 || ht <= 0) { return "BAD_RECT " + w + "x" + ht; }
        using (var bmp = new Bitmap(w, ht)) {
            using (var g = Graphics.FromImage(bmp)) {
                IntPtr dc = g.GetHdc();
                bool ok = PrintWindow(h, dc, 2);
                g.ReleaseHdc(dc);
                bmp.Save(path, ImageFormat.Png);
                return "SAVED " + path + " " + w + "x" + ht + " printwindow=" + ok;
            }
        }
    }
}
'@
Add-Type -TypeDefinition $src -Language CSharp -ReferencedAssemblies System.Drawing,System.Drawing.Primitives
if ($args.Count -ge 2) { [TShot]::Shot($args[0], $args[1]) } else { "usage: shotbytitle.ps1 <title> <out.png>" }
