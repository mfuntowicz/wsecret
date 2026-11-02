"""Reducer B-02/B-01 re-run: header opslimit manipulation on a store written by the shipped CLI."""
import os, shutil, struct, subprocess, sys

R4 = r"C:\Users\momo-\AppData\Local\Temp\wsec-reduce-r4"
WSEC = r"C:\Users\momo-\workspace\wsecret\target\release\wsecret.exe"
os.makedirs(R4 + r"\b02", exist_ok=True)
store = R4 + r"\b02\store"
if os.path.exists(store):
    os.remove(store)

env = dict(os.environ); env["SECRET_NO_CONSOLE"] = "1"; env["SECRET_STORE"] = store

def wsec(args, stdin, tmo=30):
    p = subprocess.run([WSEC] + args, input=stdin, capture_output=True, env=env, timeout=tmo)
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")

# create a store via the shipped CLI: init 10000 (default) + one entry
rc, out, err = wsec(["init"], b"reducer-b02-pass\nreducer-b02-pass\n")
print("init rc:", rc, err.strip())
rc, out, err = wsec(["set", "b02/entry"], b"reducer-b02-pass\nreducer-b02-pass\nmy-b02-secret-value\n")
print("set rc:", rc, err.strip())
hdr = open(store, "rb").read(512)
ver = hdr[0]; master = hdr[1:33]; (ops,) = struct.unpack("<Q", hdr[33:41])
print(f"header: version={ver} opslimit={ops} master={master.hex()[:16]}...")

# control: list works
rc, out, err = wsec(["list"], b"reducer-b02-pass\n")
print("control list rc:", rc, "out:", out.strip())

# attack: patch opslimit 10000 -> 100
data = bytearray(open(store, "rb").read())
struct.pack_into("<Q", data, 33, 100)
low = R4 + r"\b02\store-low"
open(low, "wb").write(bytes(data))
env["SECRET_STORE"] = low
rc, out, err = wsec(["list"], b"reducer-b02-pass\n")
print(f"PATCHED (opslimit 100) list rc={rc} stdout={out!r} stderr={err!r}")

# and with the correct passphrase on the low store, show also finds nothing
rc, out, err = wsec(["show", "b02/entry"], b"reducer-b02-pass\n")
print(f"PATCHED show rc={rc} stdout={out!r} stderr={err!r}")

# reverse direction: 2^64-1 -> hang check (timeout 8)
struct.pack_into("<Q", data, 33, 0xFFFFFFFFFFFFFFFF)
hi = R4 + r"\b02\store-hang"
open(hi, "wb").write(bytes(data))
env["SECRET_STORE"] = hi
try:
    rc, out, err = wsec(["list"], b"reducer-b02-pass\n", tmo=8)
    print(f"HANG STORE list rc={rc} (unexpected) {err!r}")
except subprocess.TimeoutExpired:
    print("HANG STORE list: TIMEOUT after 8s (A-04/B-02 hang CONFIRMED)")

# floor check: opslimit 99 refused
struct.pack_into("<Q", data, 33, 99)
lo2 = R4 + r"\b02\store-99"
open(lo2, "wb").write(bytes(data))
env["SECRET_STORE"] = lo2
rc, out, err = wsec(["list"], b"reducer-b02-pass\n")
print(f"opslimit=99 list rc={rc} stderr={err.strip()!r}")
