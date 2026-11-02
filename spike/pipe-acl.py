"""Read the DACL + owner of \\\\.\\pipe\\openssh-ssh-agent.

Resolves the open question: is the machine-wide (LocalSystem) OpenSSH agent
reachable by other users, or scoped to the logged-on user?
"""
import ctypes
from ctypes import wintypes

GENERIC_READ = 0x80000000
OPEN_EXISTING = 3
SE_KERNEL_OBJECT = 6
DACL_SECURITY_INFORMATION = 0x4
OWNER_SECURITY_INFORMATION = 0x1
SDDL_REVISION_1 = 1

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

kernel32.CreateFileW.restype = wintypes.HANDLE
kernel32.CreateFileW.argtypes = [
    wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
    wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
]

advapi32.GetSecurityInfo.restype = wintypes.DWORD
advapi32.GetSecurityInfo.argtypes = [
    wintypes.HANDLE, ctypes.c_int, wintypes.DWORD,
    ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
    ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
    ctypes.POINTER(ctypes.c_void_p),
]

advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype = wintypes.BOOL
advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
    ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
    ctypes.POINTER(wintypes.LPWSTR), ctypes.POINTER(wintypes.DWORD),
]

PIPE = r"\\.\pipe\openssh-ssh-agent"

h = kernel32.CreateFileW(PIPE, GENERIC_READ, 0, None, OPEN_EXISTING, 0, None)
if h == wintypes.HANDLE(-1).value or h == 0xFFFFFFFFFFFFFFFF:
    raise OSError(f"CreateFileW failed: {ctypes.get_last_error()}")

psd = ctypes.c_void_p()
rc = advapi32.GetSecurityInfo(h, SE_KERNEL_OBJECT,
                              DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION,
                              None, None, None, None, ctypes.byref(psd))
if rc != 0:
    raise OSError(f"GetSecurityInfo failed: {rc} (need READ_CONTROL)")

sddl = wintypes.LPWSTR()
size = wintypes.DWORD()
if not advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW(
        psd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION,
        ctypes.byref(sddl), ctypes.byref(size)):
    raise OSError(f"SDDL conversion failed: {ctypes.get_last_error()}")

print("pipe:", PIPE)
print("SDDL:", sddl.value)
kernel32.LocalFree(psd)
kernel32.LocalFree(sddl)
kernel32.CloseHandle(h)

# Also report the agent's process identity for context.
import subprocess
print()
print(subprocess.run(
    ["powershell", "-NoProfile", "-Command",
     "$p=Get-Process ssh-agent -EA SilentlyContinue; if($p){"
     "$o=Get-CimInstance Win32_Process -Filter ('ProcessId='+$p.Id);"
     "'agent pid={0} path={1}' -f $p.Id,$o.ExecutablePath}"],
    capture_output=True, text=True).stdout.strip())
