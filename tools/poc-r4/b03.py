"""Reducer B-03 re-run: duplicate/replay/truncate tampering of a CLI-written store."""
import os, shutil, struct, subprocess

R4 = r"C:\Users\momo-\AppData\Local\Temp\wsec-reduce-r4"
WSEC = r"C:\Users\momo-\workspace\wsecret\target\release\wsecret.exe"
D = R4 + r"\b03"
os.makedirs(D, exist_ok=True)
store = D + r"\store"
if os.path.exists(store):
    os.remove(store)
env = dict(os.environ); env["SECRET_NO_CONSOLE"] = "1"; env["SECRET_STORE"] = store

def wsec(args, stdin, tmo=30):
    p = subprocess.run([WSEC] + args, input=stdin, capture_output=True, env=env, timeout=tmo)
    return p.returncode, p.stdout.decode("utf-8","replace"), p.stderr.decode("utf-8","replace")

PW = b"reducer-b03-pass\n"
wsec(["init"], b"reducer-b03-pass\nreducer-b03-pass\n")
wsec(["set", "alpha"], PW + PW + b"ALPHA-secret\n")
wsec(["set", "beta"], PW + b"BETA-secret\n")
wsec(["set", "gamma"], PW + b"GAMMA-secret\n")
rc, out, _ = wsec(["list"], PW)
print("baseline list:", out.strip().splitlines(), "rc:", rc)

orig = open(store, "rb").read()
nblocks = len(orig) // 512
print("blocks:", nblocks)

# find which block holds 'alpha' by deleting it and observing
# 1) duplicate the 2nd block -> same entry twice?
dup = orig + orig[512:1024]
open(store, "wb").write(dup)
rc, out, err = wsec(["list"], PW)
print("after DUPLICATE last-block list:", out.strip().splitlines(), "rc:", rc, "stderr:", err.strip())
open(store, "wb").write(orig)  # restore

# 2) delete alpha via update to DELETED:alpha, save the block that dies, replay it
rc, out, err = wsec(["update", "alpha", "DELETED:alpha"], PW)
print("update alpha->DELETED rc:", rc, err.strip())
rc, out, err = wsec(["list"], PW)
print("after delete list:", out.strip().splitlines())
rc, out, err = wsec(["show", "alpha"], PW)
print("show alpha after delete: rc:", rc, err.strip().splitlines()[-1] if err else "")

# replay: alpha was block 1 (first entry written); splice the original block 1 back in
replayed = orig[:512] + orig[512:1024] + open(store, "rb").read()[512:]
open(store, "wb").write(replayed)
rc, out, err = wsec(["list"], PW)
print("after REPLAY list:", out.strip().splitlines(), "rc:", rc)
rc, out, err = wsec(["show", "alpha"], PW)
print("show alpha after replay: rc:", rc, "out:", out.strip(), "stderr:", err.strip())

# 3) truncate last block
data = open(store, "rb").read()
open(store, "wb").write(data[:512*(len(data)//512 - 1)])
rc, out, err = wsec(["list"], PW)
print("after TRUNCATE list:", out.strip().splitlines(), "rc:", rc, "stderr:", err.strip())
