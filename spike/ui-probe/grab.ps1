# Spike helper: real screen grab of a window's rect (BitBlt of the desktop), which
# is the only way to see a DWM-composed Mica backdrop. PrintWindow cannot.
# Usage: powershell -File grab.ps1 <window-class> <out.png>
$src = @'
using System;
using System.Drawing;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;

public class Grab {
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern IntPtr FindWindowW(string cls, string name);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);

    [StructLayout(LayoutKind.Sequential)]
    public struct RECT { public int left, top, right, bottom; }

    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();

    [DllImport("user32.dll")] public static extern int GetSystemMetrics(int index);

    public static string Shot(string cls, string path) {
        SetProcessDPIAware(); // otherwise GetWindowRect is DPI-virtualised and the grab is offset
        if (cls == "@screen") {
            int sw = GetSystemMetrics(0), sh = GetSystemMetrics(1);
            using (var bmp = new Bitmap(sw, sh)) {
                using (var g = Graphics.FromImage(bmp)) { g.CopyFromScreen(0, 0, 0, 0, new Size(sw, sh)); }
                bmp.Save(path, ImageFormat.Png);
            }
            return "SAVED " + path + " " + sw + "x" + sh;
        }
        IntPtr h = FindWindowW(cls, null);
        if (h == IntPtr.Zero) { return "WINDOW_NOT_FOUND " + cls; }
        SetForegroundWindow(h);
        System.Threading.Thread.Sleep(400);
        RECT r;
        GetWindowRect(h, out r);
        int w = r.right - r.left, ht = r.bottom - r.top;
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
if ($args.Count -ge 2) { [Grab]::Shot($args[0], $args[1]) } else { "usage: grab.ps1 <class> <out.png>" }
