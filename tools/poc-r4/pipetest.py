import ctypes, ctypes.wintypes as wt

K32 = ctypes.WinDLL("kernel32", use_last_error=True)
HANDLE = ctypes.c_void_p
K32.CreateNamedPipeW.restype = HANDLE
K32.CreateNamedPipeW.argtypes = [ctypes.c_wchar_p, wt.DWORD, wt.DWORD, wt.DWORD,
                                 wt.DWORD, wt.DWORD, wt.DWORD, HANDLE]
K32.CloseHandle.restype = wt.BOOL
K32.CloseHandle.argtypes = [HANDLE]

name = chr(92)*2 + "." + chr(92) + "pipe" + chr(92) + "reducer-probe"
print("name:", ascii(name))
h = K32.CreateNamedPipeW(name, 3, 0, 8, 1 << 20, 1 << 20, 0, None)
print("handle:", h, "err:", ctypes.get_last_error())
if h and h != ctypes.c_void_p(-1).value:
    K32.CloseHandle(h)
    print("PIPE CREATE OK")
