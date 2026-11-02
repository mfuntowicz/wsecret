#!/usr/bin/env bash
# Build the shipping artifacts and *verify* the two properties that have already
# bitten us: the subsystem (a GUI app must never allocate a console) and the size.
#
# Why: `target/dist/wsecret-app.exe` was once left over from a pre-fix build and
# showed a black console window behind the UI even though `cargo test` was green.
# Nothing in the test suite builds the `dist` profile, so the artifact was stale
# without anyone noticing. This script is the only supported way to produce what
# we ship.
set -euo pipefail

cd "$(dirname "$0")/.."

echo "== building (profile dist: lto, strip, panic=abort) =="
cargo build --profile dist -p wsecret-cli -p wsecret-session -p wsecret-app

python - <<'PY'
import struct, sys, os

EXPECT = {
    "wsecret.exe": 3,           # console: it is a CLI
    "wsecret-session.exe": 2,   # GUI: tray helper, no console window
    "wsecret-app.exe": 2,       # GUI: WinUI 3, no console window
}
BUDGET = {"wsecret.exe": 400_000, "wsecret-session.exe": 300_000, "wsecret-app.exe": 3_000_000}

def subsystem(path):
    with open(path, "rb") as f:
        d = f.read(2048)
    pe = struct.unpack_from("<I", d, 0x3C)[0]
    return struct.unpack_from("<H", d, pe + 24 + 68)[0]

bad = 0
for name, want in EXPECT.items():
    p = os.path.join("target", "dist", name)
    if not os.path.exists(p):
        print(f"MISSING  {p}"); bad += 1; continue
    got = subsystem(p)
    size = os.path.getsize(p)
    ok = got == want and size <= BUDGET[name]
    if not ok:
        bad += 1
    kind = {2: "GUI", 3: "CONSOLE"}.get(got, str(got))
    want_kind = {2: "GUI", 3: "CONSOLE"}[want]
    print(f"{'OK  ' if ok else 'FAIL'}  {name:<22} subsystem={got} ({kind:<7} want {want_kind:<7}) "
          f"{size:>9,} B (budget {BUDGET[name]:,})")

if bad:
    print(f"\n{bad} artifact(s) failed validation - do not ship these.")
    sys.exit(1)
print("\nall artifacts valid")
PY
