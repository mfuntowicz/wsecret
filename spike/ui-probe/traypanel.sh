#!/usr/bin/env bash
# Re-capture the tray flyout (`wsecret-session`) in both states.
#
#   spike/ui-probe/traypanel.sh <out-prefix> unlocked|locked
#
# The flyout lists names only while the *helper* can unlock without a prompt
# (`docs/DEVIATIONS.md` D24/D16: it refuses to prompt from inside the message
# loop), so the unlocked state needs a DPAPI-sealed store key:
#
#   SECRET_NO_CONSOLE=1 ./target/debug/wsecret-session.exe --store "$STORE" \
#       --enrol-dpapi <<< "hunter2"        # writes <store>.unlock.dpapi
#
# …and the locked state is the same store **without** that file. This script
# enrols for the unlocked shot and removes the blob again, so the throwaway
# fixture store is left exactly as it was found.
#
# Two captures per run:
#   <out>.png         PrintWindow of the panel's client area — the clean surface
#                     (type, rows, size); the desktop's "Activate Windows"
#                     watermark is a topmost overlay and is not part of the window.
#   <out>-screen.png  a real screen grab of the window rect — the only way to see
#                     the DWM-composed corner rounding (`rowruns.ps1` reads it).
set -u
cd "$(dirname "$0")/../.." || exit 1
OUT="${1%.png}"
MODE="${2:-unlocked}"
STORE="C:/Users/momo-/AppData/Local/Temp/ui-vaults/store"
PS="powershell -NoProfile -ExecutionPolicy Bypass -File"
EXE=./target/debug/wsecret-session.exe

if [ "$MODE" = "unlocked" ]; then
  SECRET_NO_CONSOLE=1 "$EXE" --store "$STORE" --enrol-dpapi <<< "hunter2" >/dev/null 2>&1
fi

$PS spike/ui-probe/wake.ps1 >/dev/null 2>&1
if [ "$MODE" = "unlocked" ]; then
  WSECRET_SESSION_PANEL=1 "$EXE" --store "$STORE" --idle-timeout 0 >/tmp/wsecret-tray.log 2>&1 &
else
  # The passphrase tier: the helper unlocks at start-up and then cannot re-unlock
  # for the flyout, which is exactly the "locked" state the panel reports.
  WSECRET_SESSION_PANEL=1 SECRET_NO_CONSOLE=1 "$EXE" --store "$STORE" --idle-timeout 0 \
    >/tmp/wsecret-tray.log 2>&1 <<< "hunter2" &
fi
PID=$!
sleep 6
$PS spike/ui-probe/wake.ps1 >/dev/null 2>&1
# A posted WM_MOUSEMOVE so the capture shows a **row band** (the 4 DIP rounded
# fill), not just the square page fill. Every keyboard path into the flyout is
# gated on visible + foreground + focus (SECURITY-R5 SA-1/W-2) and this host's
# process cannot take the foreground, so a posted VK_DOWN is correctly ignored;
# a created process can post the pointer-over message only to the flyout it names
# by class, and the pointer path moves no secret either.
$PS spike/ui-probe/postkeys.ps1 class:wsecret-session-panel move:300 >/dev/null 2>&1
sleep 1
$PS spike/ui-probe/grab.ps1 "wsecret-session-panel" "$OUT-screen.png"
$PS spike/ui-probe/shotbytitle.ps1 wsecret "$OUT.png"
kill "$PID" 2>/dev/null
sleep 1
kill -9 "$PID" 2>/dev/null

if [ "$MODE" = "unlocked" ]; then
  # Put the fixture back: the passphrase tier, no sealed key on disk.
  rm -f "$STORE.unlock.dpapi"
fi
echo "--- helper log ---"
cat /tmp/wsecret-tray.log 2>/dev/null
