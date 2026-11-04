#!/usr/bin/env bash
# Re-capture the whole docs/evidence-ui-after set against the client-420-DIP build.
set -u
cd "$(dirname "$0")/../.." || exit 1
PS="powershell -NoProfile -ExecutionPolicy Bypass -File"
FIX="C:/Users/momo-/AppData/Local/Temp/ui-vaults/store"
BROKEN="C:/Users/momo-/AppData/Local/Temp/ui-vaults/store-broken"
MISSING="C:/Users/momo-/AppData/Local/Temp/ui-vaults/no-such-store"
LOG=/tmp/shots.log
: > "$LOG"

shot() {
  local out="$1"; shift
  echo "=== $out $*" | tee -a "$LOG"
  $PS "$PWD/spike/ui-probe/shotstate.ps1" -Out "$out" "$@" 2>&1 | tee -a "$LOG" | tail -2
}

# --- the r5 set (independent QA captures, re-taken at the new width) ---------
shot docs/evidence-ui-after/r5/r5-vault-all.png -Action none
shot docs/evidence-ui-after/r5/r5-vault-dev.png -Action none -Vault Dev
shot docs/evidence-ui-after/r5/r5-select.png -Action select
shot docs/evidence-ui-after/r5/r5-totp.png -Action totp
shot docs/evidence-ui-after/r5/r5-nomatch.png -Action nomatch
shot docs/evidence-ui-after/r5/r5-ssh.png -Action ssh
shot docs/evidence-ui-after/r5/r5-locked.png -Action lock
shot docs/evidence-ui-after/r5/r5-failed-unlock.png -Action retype -Pass wrongpass
shot docs/evidence-ui-after/r5/r5-hover.png -Action hover
shot docs/evidence-ui-after/r5/r5-press.png -Action press
shot docs/evidence-ui-after/r5/r5-light-select.png -Action select -Theme light
shot docs/evidence-ui-after/r5/r5-light-lock.png -Action lock -Theme light
shot docs/evidence-ui-after/r5/r5-nofx.png -Action lock -Nofx
shot docs/evidence-ui-after/r5/r5-totp-unreadable.png -Action totp -Store "$BROKEN"
# the new §3 state: the store does not exist (D-3)
shot docs/evidence-ui-after/r5/r5-store-missing.png -Action none -Store "$MISSING"
# the default store: the caption must read `wsecret` alone (§3 item 2)
shot docs/evidence-ui-after/r5/r5-vault-default.png -Action none -AsDefault
# a disabled quiet button: the reveal window is open, so it must be killed by hand
shot docs/evidence-ui-after/r5/r5-select-reveal-disabled.png -Action reveal -Delay 3000 -Hold 20000

# --- the after-* set --------------------------------------------------------
shot docs/evidence-ui-after/after-none.png -Action none
shot docs/evidence-ui-after/after-vaults.png -Action none -Vault Dev
shot docs/evidence-ui-after/after-select.png -Action select
shot docs/evidence-ui-after/after-totp.png -Action totp
shot docs/evidence-ui-after/after-nomatch.png -Action nomatch
shot docs/evidence-ui-after/after-ssh.png -Action ssh
shot docs/evidence-ui-after/after-lock.png -Action lock
shot docs/evidence-ui-after/after-failed-unlock.png -Action retype -Pass wrongpass
shot docs/evidence-ui-after/after-hover.png -Action hover
shot docs/evidence-ui-after/after-press.png -Action press
shot docs/evidence-ui-after/after-nofx.png -Action lock -Nofx
shot docs/evidence-ui-after/after-light-select.png -Action select -Theme light
shot docs/evidence-ui-after/after-light-lock.png -Action lock -Theme light
shot docs/evidence-ui-after/after-store-missing.png -Action none -Store "$MISSING"
shot docs/evidence-ui-after/after-vault-default.png -Action none -AsDefault
shot docs/evidence-ui-after/r2-verify-locked.png -Action lock
shot docs/evidence-ui-after/r2-verify-ssh.png -Action ssh
echo "done" | tee -a "$LOG"
