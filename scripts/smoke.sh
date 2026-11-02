#!/usr/bin/env bash
# Non-interactive smoke test for wsecret.exe.
#
# Why this file exists: wsecret opens CONIN$ (the Windows equivalent of /dev/tty)
# to prompt for the passphrase, exactly like upstream opens /dev/tty. In a script
# or an agent shell there is nobody to type, so a missing flag makes the process
# block forever. Every invocation below is therefore:
#   * SECRET_NO_CONSOLE=1  -> prompt state comes from stdin instead of the console
#   * explicit stdin        -> printf 'pass\n' | ... or < /dev/null
#   * timeout               -> a mistake costs 30s, not an hour
set -uo pipefail

BIN="${BIN:-target/release/wsecret.exe}"
PW="${PW:-hunter2}"
TMO="${TMO:-30}"
WORK="$(mktemp -d)"
export SECRET_STORE="$WORK/store"
export SECRET_NO_CONSOLE=1

fail=0
step() { printf '\n=== %s\n' "$*"; }
run()  { timeout "$TMO" "$@"; local rc=$?; [ $rc -eq 124 ] && { echo "!! TIMEOUT (124) - would have hung"; rc=99; }; return $rc; }

cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT

step "init";                run "$BIN" init </dev/null;                       [ $? -eq 0 ] || fail=1
step "set (pass, confirm, secret)"; printf '%s\n%s\nsecret-value\n' "$PW" "$PW" | run "$BIN" set test/key || fail=1
step "show";                printf '%s\n' "$PW" | run "$BIN" show test/key || fail=1
step "list";                printf '%s\n' "$PW" | run "$BIN" list </dev/null || fail=1
step "pass (deterministic)"; printf '%s\n' "$PW" | run "$BIN" pass me@domain.com 2026 || fail=1
step "version";             run "$BIN" version </dev/null || fail=1
step "ssh gen";             printf '%s\n' "$PW" | run "$BIN" ssh gen ssh/smoke || fail=1
step "ssh load";            printf '%s\n' "$PW" | run "$BIN" ssh load || fail=1
step "ssh status";          printf '%s\n' "$PW" | run "$BIN" ssh status || fail=1
step "ssh unload (cleanup)"; printf '%s\n' "$PW" | run "$BIN" ssh unload || fail=1

step "RESULT"
if [ $fail -eq 0 ]; then echo "PASS"; else echo "FAIL"; fi
exit $fail
