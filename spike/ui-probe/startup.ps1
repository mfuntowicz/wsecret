# Spike helper: time from process start to that process owning a window of
# <window-class>. Filtered by PID, because this machine already runs other
# WinUI 3 apps (LlamaApp, SurfaceApp.Desktop) that use the same window class.
# Usage: powershell -File startup.ps1 <exe> <window-class> [runs]
param(
    [string]$Exe,
    [string]$Class,
    [int]$Runs = 3
)
$src = @'
using System;
using System.Text;
using System.Runtime.InteropServices;
public class F {
    public delegate bool EnumProc(IntPtr h, IntPtr l);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc p, IntPtr l);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetClassNameW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);

    // Does process `target` own a window of class `cls`?
    public static bool OwnedBy(uint target, string cls) {
        bool found = false;
        EnumWindows((h, l) => {
            uint pid; GetWindowThreadProcessId(h, out pid);
            if (pid != target) return true;
            var name = new StringBuilder(256);
            GetClassNameW(h, name, 256);
            if (name.ToString() == cls) { found = true; return false; }
            return true;
        }, IntPtr.Zero);
        return found;
    }
}
'@
Add-Type -TypeDefinition $src -Language CSharp

for ($i = 0; $i -lt $Runs; $i++) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $proc = Start-Process -FilePath $Exe -PassThru -WindowStyle Normal
    $found = -1
    while ($sw.ElapsedMilliseconds -lt 20000) {
        if ([F]::OwnedBy([uint32]$proc.Id, $Class)) { $found = $sw.ElapsedMilliseconds; break }
        Start-Sleep -Milliseconds 5
    }
    Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    if ($found -lt 0) { "RUN $i : WINDOW_NEVER_APPEARED" } else { "RUN $i : time_to_window_ms=$found" }
    Start-Sleep -Milliseconds 700
}
