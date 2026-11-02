# Spike helper: grab a bitmap of a window by class name so a "it renders" claim is
# backed by pixels. Usage: powershell -File shot.ps1 <window-class> <out.png>
$src = @'
using System;
using System.Drawing;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;

public class Cap {
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern IntPtr FindWindowW(string cls, string name);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr dc, uint flags);

    [StructLayout(LayoutKind.Sequential)]
    public struct RECT { public int left, top, right, bottom; }

    public static string Shot(string cls, string path) {
        IntPtr h = FindWindowW(cls, null);
        if (h == IntPtr.Zero) { return "WINDOW_NOT_FOUND " + cls; }
        RECT r;
        GetWindowRect(h, out r);
        int w = r.right - r.left;
        int ht = r.bottom - r.top;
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
if ($args.Count -ge 2) { [Cap]::Shot($args[0], $args[1]) } else { "usage: shot.ps1 <class> <out.png>" }
