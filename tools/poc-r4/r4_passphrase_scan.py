"""R4-06 memory scan: is the CLI passphrase still readable after the prompt?

B's `launch.py` only launches the binary; the needle scan was the reducer's own
driver. This is that driver, keeping the same method: launch `wsecret pass KEY
SUB…` with the passphrase on stdin, and while the process lives, read its memory
with ReadProcessMemory and look for the passphrase (ASCII and UTF-16LE).

The command is chosen so that the process keeps working *after* the passphrase
buffer has been dropped: the store's `opslimit` makes each chained `pass`
derivation ~15 ms, and 40 subkeys give a ~0.6 s tail. A residue copy would show up
in that tail; a wiped buffer cannot.
"""
import ctypes, ctypes.wintypes as wt, os, struct, subprocess, sys, time

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
HANDLE = ctypes.c_void_p
k32.OpenProcess.restype = HANDLE
k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.CloseHandle.argtypes = [HANDLE]
k32.ReadProcessMemory.restype = wt.BOOL
k32.ReadProcessMemory.argtypes = [HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                                  ctypes.POINTER(ctypes.c_size_t)]

PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
MEM_COMMIT = 0x1000


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
                ("AllocationProtect", wt.DWORD), ("__alignment1", wt.DWORD),
                ("RegionSize", ctypes.c_size_t), ("State", wt.DWORD),
                ("Protect", wt.DWORD), ("Type", wt.DWORD), ("__alignment2", wt.DWORD)]


k32.VirtualQueryEx.argtypes = [HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION),
                               ctypes.c_size_t]


def scan(pid, needles):
    """Return a list of (needle-label, address) hits in the process."""
    h = k32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)
    if not h:
        return None
    hits = []
    try:
        address = 0
        mbi = MEMORY_BASIC_INFORMATION()
        while k32.VirtualQueryEx(h, ctypes.c_void_p(address), ctypes.byref(mbi),
                                 ctypes.sizeof(mbi)):
            size = mbi.RegionSize
            if not size:
                break
            if mbi.State == MEM_COMMIT and mbi.Protect not in (0x01,):  # not PAGE_NOACCESS
                buf = ctypes.create_string_buffer(size)
                got = ctypes.c_size_t(0)
                if k32.ReadProcessMemory(h, ctypes.c_void_p(mbi.BaseAddress), buf, size,
                                         ctypes.byref(got)) and got.value:
                    data = buf.raw[:got.value]
                    for label, needle in needles:
                        offset = data.find(needle)
                        while offset >= 0:
                            hits.append((label, (mbi.BaseAddress or 0) + offset))
                            offset = data.find(needle, offset + 1)
            address = (mbi.BaseAddress or 0) + size
            if address <= (mbi.BaseAddress or 0):
                break
    finally:
        k32.CloseHandle(h)
    return hits


def main():
    exe = sys.argv[1]
    store = sys.argv[2]
    passphrase = sys.argv[3]
    keys = sys.argv[4:]
    env = dict(os.environ)
    env["SECRET_NO_CONSOLE"] = "1"
    env["SECRET_STORE"] = store
    needles = [("ascii", passphrase.encode()),
               ("utf16", passphrase.encode("utf-16-le"))]
    started = time.monotonic()
    proc = subprocess.Popen([exe, "pass"] + keys, stdin=subprocess.PIPE,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
    proc.stdin.write((passphrase + "\n").encode())
    proc.stdin.flush()
    proc.stdin.close()
    samples = 0
    hit_times = []
    labels = set()
    final_pass_hit = False
    while proc.poll() is None:
        hits = scan(proc.pid, needles)
        samples += 1
        now = time.monotonic() - started
        if hits:
            hit_times.append(now)
            labels.update(label for label, _ in hits)
            # B's criterion: the passphrase was still there in the *final* pass, i.e.
            # it survived the zeroizing drop and the whole command.
            final_pass_hit = True
        else:
            final_pass_hit = False
        time.sleep(0.005)
    ended = time.monotonic() - started
    print(f"process lifetime {ended*1000:.0f} ms, {samples} memory samples, "
          f"{len(hit_times)} with a hit")
    if hit_times:
        print(f"hit times (ms): {[round(t*1000) for t in hit_times]}, needles: {sorted(labels)}")
        print(f"LAST HIT at {hit_times[-1]*1000:.0f} ms "
              f"({(ended-hit_times[-1])*1000:.0f} ms before exit)")
    print(f"present in the FINAL pass: {final_pass_hit}")
    if final_pass_hit:
        print("R4-06 RESULT: FAIL passphrase still readable at process exit")
    else:
        print("R4-06 RESULT: attack FAILED (no copy survives the prompt buffer's drop)")


main()
