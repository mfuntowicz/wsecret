# Enumerate top-level windows with their PID, class and title.
$src = @'
using System;
using System.Text;
using System.Runtime.InteropServices;
public class E {
    public delegate bool P(IntPtr h, IntPtr l);
    [DllImport("user32.dll")] public static extern bool EnumWindows(P p, IntPtr l);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetClassNameW(IntPtr h, StringBuilder s, int n);
}
'@
Add-Type -TypeDefinition $src -Language CSharp
$sb = New-Object Text.StringBuilder
[E]::EnumWindows({
    param($h, $l)
    $p = 0
    [E]::GetWindowThreadProcessId($h, [ref]$p) | Out-Null
    $t = New-Object Text.StringBuilder 256
    [E]::GetWindowTextW($h, $t, 256) | Out-Null
    $c = New-Object Text.StringBuilder 128
    [E]::GetClassNameW($h, $c, 128) | Out-Null
    if ($t.Length -gt 0) {
        [void]$sb.AppendLine("PID=$p CLASS=$($c.ToString()) TITLE=[$($t.ToString())]")
    }
    return $true
}, [IntPtr]::Zero) | Out-Null
Write-Output $sb.ToString()
