# Reality-check helper: PrintWindow grab by *exact title* (no foreground needed).
# Usage: powershell -File shotbytitle.ps1 "<window title>" <out.png>
#
# The saved image is the window's **client area**, not its outer rect: since
# `docs/DEVIATIONS.md` D34 the OS frame is added *around* the 420 DIP client, and
# `PrintWindow` paints the frame band black. Cropping to the client keeps every
# capture's pixel 0,0 on the page's top-left corner, which is what the geometry
# claims in `docs/UI-QA-R5.md` are measured from.
$src = @'
using System;
using System.Drawing;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;

public class TShot {
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern IntPtr FindWindowW(string cls, string name);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern bool GetClientRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern bool ClientToScreen(IntPtr h, ref POINT p);
    [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr dc, uint flags);
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();

    [StructLayout(LayoutKind.Sequential)]
    public struct RECT { public int left, top, right, bottom; }
    [StructLayout(LayoutKind.Sequential)]
    public struct POINT { public int x, y; }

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
                RECT c;
                POINT origin = new POINT();
                if (!GetClientRect(h, out c) || !ClientToScreen(h, ref origin)) {
                    bmp.Save(path, ImageFormat.Png);
                    return "SAVED " + path + " " + w + "x" + ht + " printwindow=" + ok + " (+client-rect failed)";
                }
                int ox = origin.x - r.left, oy = origin.y - r.top;
                int cw = c.right - c.left, ch = c.bottom - c.top;
                var client = new Rectangle(ox, oy, cw, ch);
                if (ox < 0 || oy < 0 || ox + cw > w || oy + ch > ht) { client = new Rectangle(0, 0, w, ht); }
                using (var cropped = bmp.Clone(client, bmp.PixelFormat)) {
                    cropped.Save(path, ImageFormat.Png);
                }
                return "SAVED " + path + " client=" + cw + "x" + ch + " of " + w + "x" + ht + " printwindow=" + ok;
            }
        }
    }
}
'@
Add-Type -TypeDefinition $src -Language CSharp -ReferencedAssemblies System.Drawing,System.Drawing.Primitives
if ($args.Count -ge 2) { [TShot]::Shot($args[0], $args[1]) } else { "usage: shotbytitle.ps1 <title> <out.png>" }
