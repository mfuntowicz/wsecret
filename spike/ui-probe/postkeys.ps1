# Reality-check helper: post WM_KEYDOWN/WM_KEYUP/WM_CHAR directly to a window by
# exact title (SendKeys/SetForegroundWindow are foreground-locked in this session).
# Usage:
#   powershell -File postkeys.ps1 "<title>" enter      # WM_KEYDOWN VK_RETURN
#   powershell -File postkeys.ps1 "<title>" ctrlr      # Ctrl down, R down/up, Ctrl up
#   powershell -File postkeys.ps1 "<title>" text:hello # WM_CHAR per code unit
$src = @'
using System;
using System.Runtime.InteropServices;

public class PostKeys {
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern IntPtr FindWindowW(string cls, string name);
    [DllImport("user32.dll")]
    public static extern bool PostMessageW(IntPtr h, uint msg, IntPtr w, IntPtr l);

    const uint WM_KEYDOWN = 0x100, WM_KEYUP = 0x101, WM_CHAR = 0x102, WM_MOUSEMOVE = 0x200;
    const uint VK_RETURN = 0x0D, VK_CONTROL = 0x11, VK_R = 0x52, VK_DOWN = 0x28;

    static IntPtr LParam(uint repeat, uint scan, uint extended, uint context, uint prev, uint trans) {
        return (IntPtr)(repeat | (scan << 16) | (extended << 24) | (context << 29) | (prev << 30) | (trans << 31));
    }

    public static string Send(string title, string what) {
        // `class:<name>` looks the window up by class: the session helper has two
        // windows titled "wsecret" (the message-only tray window and the flyout),
        // and FindWindowW by title finds the first one.
        IntPtr h = title.StartsWith("class:")
            ? FindWindowW(title.Substring(6), null)
            : FindWindowW(null, title);
        if (h == IntPtr.Zero) { return "WINDOW_NOT_FOUND " + title; }
        switch (what) {
            case "enter":
                PostMessageW(h, WM_KEYDOWN, (IntPtr)VK_RETURN, LParam(1, 0x1C, 0, 0, 0, 0));
                PostMessageW(h, WM_KEYUP, (IntPtr)VK_RETURN, LParam(1, 0x1C, 0, 0, 1, 1));
                return "POSTED enter";
            case "ctrlr":
                PostMessageW(h, WM_KEYDOWN, (IntPtr)VK_CONTROL, LParam(1, 0x1D, 0, 0, 0, 0));
                PostMessageW(h, WM_KEYDOWN, (IntPtr)VK_R, LParam(1, 0x13, 0, 0, 0, 0));
                PostMessageW(h, WM_KEYUP, (IntPtr)VK_R, LParam(1, 0x13, 0, 0, 1, 1));
                PostMessageW(h, WM_KEYUP, (IntPtr)VK_CONTROL, LParam(1, 0x1D, 0, 0, 1, 1));
                return "POSTED ctrlr";
            default:
                if (what.StartsWith("down:")) {
                    int count = int.Parse(what.Substring(5));
                    for (int i = 0; i < count; i++) {
                        PostMessageW(h, WM_KEYDOWN, (IntPtr)VK_DOWN, LParam(1, 0x50, 1, 0, 0, 0));
                        PostMessageW(h, WM_KEYUP, (IntPtr)VK_DOWN, LParam(1, 0x50, 1, 0, 1, 1));
                    }
                    return "POSTED down x" + count;
                }
                if (what.StartsWith("move:")) {
                    int y = int.Parse(what.Substring(5));
                    IntPtr lp = (IntPtr)(((y & 0xFFFF) << 16) | 40);
                    PostMessageW(h, WM_MOUSEMOVE, IntPtr.Zero, lp);
                    return "POSTED move y=" + y;
                }
                if (what.StartsWith("text:")) {
                    foreach (char c in what.Substring(5)) {
                        PostMessageW(h, WM_CHAR, (IntPtr)c, LParam(1, 0, 0, 0, 0, 0));
                    }
                    return "POSTED text";
                }
                return "UNKNOWN " + what;
        }
    }
}
'@
Add-Type -TypeDefinition $src -Language CSharp
if ($args.Count -ge 2) { [PostKeys]::Send($args[0], $args[1]) } else { "usage: postkeys.ps1 <title> <enter|ctrlr|down:N|move:Y|text:...>" }
