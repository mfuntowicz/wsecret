"""Reducer A-01 re-run: fake SSH agent that captures ADD_IDENTITY payloads.
Usage: python r4_fakeagent.py <simple-pipe-name> <save-path>
Serves the wire protocol: answers 0 identities, SUCCESS on add/remove."""
import ctypes, ctypes.wintypes as wt, struct, sys

K32 = ctypes.WinDLL("kernel32", use_last_error=True)
HANDLE = ctypes.c_void_p
K32.CreateNamedPipeW.restype = HANDLE
K32.CreateNamedPipeW.argtypes = [ctypes.c_wchar_p, wt.DWORD, wt.DWORD, wt.DWORD,
                                 wt.DWORD, wt.DWORD, wt.DWORD, HANDLE]
K32.ConnectNamedPipe.restype = wt.BOOL
K32.ConnectNamedPipe.argtypes = [HANDLE, HANDLE]
K32.ReadFile.restype = wt.BOOL
K32.ReadFile.argtypes = [HANDLE, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), HANDLE]
K32.WriteFile.restype = wt.BOOL
K32.WriteFile.argtypes = [HANDLE, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), HANDLE]
K32.DisconnectNamedPipe.restype = wt.BOOL
K32.DisconnectNamedPipe.argtypes = [HANDLE]
K32.CloseHandle.restype = wt.BOOL
K32.CloseHandle.argtypes = [HANDLE]
INVALID_HANDLE = ctypes.c_void_p(-1).value

def read_exact(h, n):
    out = bytearray()
    while len(out) < n:
        buf = ctypes.create_string_buffer(n - len(out))
        nread = wt.DWORD(0)
        ok = K32.ReadFile(h, buf, n - len(out), ctypes.byref(nread), None)
        if not ok:
            raise OSError(f"ReadFile failed ({ctypes.get_last_error()})")
        if nread.value == 0:
            raise EOFError("pipe closed")
        out += buf.raw[:nread.value]
    return bytes(out)

def write_all(h, data):
    sent = 0
    while sent < len(data):
        chunk = data[sent:]
        buf = ctypes.create_string_buffer(chunk)
        nwr = wt.DWORD(0)
        ok = K32.WriteFile(h, buf, len(chunk), ctypes.byref(nwr), None)
        if not ok:
            raise OSError(f"WriteFile failed ({ctypes.get_last_error()})")
        sent += nwr.value

def frame(payload):
    return struct.pack(">I", len(payload)) + payload

def main():
    simple = sys.argv[1]
    save_path = sys.argv[2]
    pipe_path = chr(92)*2 + "." + chr(92) + "pipe" + chr(92) + simple
    h = K32.CreateNamedPipeW(pipe_path, 3, 0, 8, 1 << 20, 1 << 20, 0, None)
    if not h or h == INVALID_HANDLE:
        print(f"CreateNamedPipe failed: {ctypes.get_last_error()}", flush=True)
        sys.exit(1)
    print(f"ready on {pipe_path}", flush=True)
    conn = 0
    while True:
        ok = K32.ConnectNamedPipe(h, None)
        if not ok:
            err = ctypes.get_last_error()
            if err != 535:
                continue
        conn += 1
        print(f"-- connection {conn}", flush=True)
        try:
            while True:
                hdr = read_exact(h, 4)
                (ln,) = struct.unpack(">I", hdr)
                payload = read_exact(h, ln) if ln else b""
                kind = payload[0] if payload else -1
                print(f"   request type {kind} len {ln}", flush=True)
                if kind in (17, 25) and save_path:
                    with open(save_path, "ab") as f:
                        f.write(payload)
                    print(f"   SAVED {len(payload)}-byte ADD_IDENTITY", flush=True)
                if kind == 11:
                    reply = frame(bytes([12]) + struct.pack(">I", 0))
                elif kind in (17, 25, 18):
                    reply = frame(bytes([6]))
                elif kind == 13:  # SIGN_REQUEST -> right algorithm, foreign bytes
                    inner = struct.pack(">I", 11) + b"ssh-ed25519" + struct.pack(">I", 64) + b"\x42" * 64
                    reply = frame(bytes([14]) + struct.pack(">I", len(inner)) + inner)
                    print("   replied SIGN_RESPONSE with 64x0x42 foreign signature", flush=True)
                else:
                    reply = frame(bytes([5]))
                write_all(h, reply)
        except (EOFError, OSError) as e:
            print(f"   connection ended: {e}", flush=True)
        K32.DisconnectNamedPipe(h)

main()
