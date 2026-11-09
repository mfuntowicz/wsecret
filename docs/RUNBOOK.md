# RUNBOOK — `wsecret-session`, the logon helper

Operational guide for `crates/wsecret-session`: how to install it, what makes it take the
SSH keys away again, what to do when it dies with keys loaded, and exactly which residual
risks apply to this process.

Design background: `docs/SSH-ON-WINDOWS.md` (why a helper exists at all), `docs/DEVIATIONS.md`
D2/D13/D16, `docs/V1-ACCEPTANCE.md` F5/F6. This file is the operator's view.

---

## 1. What the helper is, in one paragraph

The Windows OpenSSH agent has no key lifetime and no per-use consent, and it is a
machine-wide `LocalSystem` service, so a key pushed into it stays usable until somebody
removes it — logoff does not remove it (`docs/SSH-ON-WINDOWS.md` §2). `wsecret-session` is
the only component that can remove it, so it owns the whole lifecycle: **unlock → push →
watch the session → evict**. It never writes a private key to disk and it never keeps the
store key in memory after the push.

---

## 1.1 The tray icon, and why it "does not show up"

`wsecret-session` has **no window**: it runs a message-only window plus one notification-area
icon (by design — `PROJECT.md` §2.1). If nothing appears after starting it, check in this order:

1. **Windows 11 hides new tray icons by default.** They land in the overflow flyout (the `^`
   chevron next to the clock). Enable it under *Settings → Personalization → Taskbar → Other
   system tray icons*, or drag the icon onto the taskbar. This is the usual answer.
2. **Is it running?** `tasklist /FI "IMAGENAME eq wsecret-session.exe"`. A second instance exits
   silently with code 0 (single-instance mutex) — it will not add a second icon.
3. **Look for what the icon is.** Since `DEVIATIONS.md` D24 it is a monochrome padlock that follows
   the taskbar theme (it used to be the stock, generic Windows application icon), and the tooltip
   is `wsecret — locked` or `wsecret — unlocked, N keys`.
4. **Left click** toggles the 300 × 460 DIP quick-copy flyout; **right click** opens the classic
   menu (Unlock, Lock, Load/Unload keys, Autostart, Open app, Quit). A double click is deliberately
   the menu, not a launch (`SECURITY-R3 R3-L-05`).
5. If the log says `the notification-area icon could not be added`, the shell refused the icon
   (Explorer restarted mid-add, or a non-interactive desktop); restarting the helper adds it again.

The icon pixels are rasterised in `crates/wsecret-session/src/tray_icon.rs` (unit tested) and can
be inspected without the shell:

```
cargo run -p wsecret-session --example tray-icon-bmp -- target/tray-icon.bmp
```

## 2. Install

### 2.1 Prerequisites

| | |
|---|---|
| store | an existing `wsecret` store (`wsecret init`), ideally with at least one key from `wsecret ssh gen`/`ssh import` |
| agent | the `ssh-agent` service must be **running** (`Get-Service ssh-agent`); the helper refuses to push while it is stopped, because the well-known pipe name is unowned then (D16) |
| binary | `wsecret-session.exe`, ideally next to `wsecret.exe` and `wsecret-app.exe` |

### 2.2 First run, by hand (recommended)

```powershell
# 1. prove it works before installing anything
wsecret-session.exe --no-tray --once --store "$env:USERPROFILE\.secret"
#    -> "unlocked with passphrase", "loaded 1 key", the agent identities, "evicted 1 key"

# 2. optional: make logon silent (DPAPI tier). One passphrase prompt, then no more.
wsecret-session.exe --enrol-dpapi --store "$env:USERPROFILE\.secret"
#    writes  %USERPROFILE%\.secret.unlock.dpapi   (owner-only DACL, DPAPI ciphertext)

# 3. run the resident helper with the tray icon and watch the tooltip
wsecret-session.exe --verbose
```

`--once` is the smoke test: it unlocks, pushes, prints the agent's identities (marking the
keys it loaded as `[wsecret:<name>]` and everything else as `[other]`), then evicts and
exits. It is safe to run next to a normal session as long as no other helper is running —
it takes the same single-instance mutex and exits 0 with
`another wsecret-session is already running in this session` if one is.

### 2.3 Autostart: the `Run` key (what `--install-autostart` does)

```powershell
wsecret-session.exe --install-autostart --store "$env:USERPROFILE\.secret"
wsecret-session.exe --autostart-status      # -> enabled: "…\wsecret-session.exe" --store "…"
wsecret-session.exe --uninstall-autostart   # -> autostart removed
```

It writes exactly one value, and **never needs elevation**:

```
HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run
    wsecret-session = "C:\path\wsecret-session.exe" --store "C:\Users\me\.secret"
```

Both paths are quoted, and the store path is recorded explicitly so the helper unlocks the
same store at logon whatever `SECRET_STORE` happens to be in the logon environment. The tray
menu's **Autostart: on/off** item toggles the same value.

Trade-offs of the `Run` key: it starts early (before the shell is fully up), it is not
delayed, and it is not restarted if it crashes.

### 2.4 Autostart: Task Scheduler (the alternative)

Use this when you want the ~15 s delay (`docs/SSH-ON-WINDOWS.md` §6), a restart on failure,
or a start that is not tied to the `Run` key:

```powershell
$exe   = "$env:LOCALAPPDATA\Programs\wsecret\wsecret-session.exe"
$store = "$env:USERPROFILE\.secret"
$action  = New-ScheduledTaskAction -Execute $exe -Argument "--store `"$store`""
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$trigger.Delay = "PT15S"
$principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive
$settings  = New-ScheduledTaskSettingsSet -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) `
                                          -ExecutionTimeLimit (New-TimeSpan -Hours 0)
Register-ScheduledTask -TaskName "wsecret-session" -Action $action -Trigger $trigger `
    -Principal $principal -Settings $settings
```

* **`-LogonType Interactive`** (the "run only when user is logged on" option) is required:
  the DPAPI tier is per-user and the agent pipe is per-session, so a "run whether user is
  logged on or not" task cannot work.
* Do **not** tick "Run with highest privileges": the helper needs no elevation, and running
  it elevated would put the store key in an administrator token's process.
* Pick one mechanism. If both are installed, the second instance exits 0 (single-instance
  mutex), so you get a harmless duplicate start rather than a fight.

### 2.5 Uninstall

```powershell
wsecret-session.exe --uninstall-autostart
# then, if you enrolled the silent tier:
Remove-Item "$env:USERPROFILE\.secret.unlock.dpapi"
# and, if you used Task Scheduler:
Unregister-ScheduledTask -TaskName "wsecret-session"
```

Removing the `.unlock.dpapi` file is how you go back to the passphrase prompt; nothing else
refers to it.

---

## 3. What evicts the keys, and when

Eviction removes **only the public blobs this helper pushed**, by public key blob, never by
name and never by "everything that looks like ours". A key that was already in the agent when
the helper started — your own, one you loaded with `wsecret ssh load`, or one left behind by a
helper that was killed — is never touched.

| trigger | source | effect |
|---|---|---|
| workstation lock | `WTS_SESSION_LOCK` | evict |
| logoff | `WTS_SESSION_LOGOFF` | evict |
| session disconnect (RDP) | `WTS_SESSION_DISCONNECT` | evict |
| idle timeout | `GetLastInputInfo`, checked every 30 s | evict when the session has had **no keyboard/mouse input** for `--idle-timeout` seconds (default **900** = 15 min; `0` disables) |
| tray → **Lock (evict keys)** | menu | evict |
| tray → **Unload keys** | menu | evict, but stay unlocked |
| tray → **Quit**, window close, Ctrl-C | menu / console handler | evict, then exit |
| workstation unlock | `WTS_SESSION_UNLOCK` | **re-unlock and push** (silent with DPAPI, one prompt with the passphrase tier) |

Notes that matter in practice:

* **"Idle" means idle.** The timer measures the session's last input, not "time since
  unlock", so a session you are actively using keeps its keys indefinitely. On a machine
  where something synthesises input events (`SendInput`), the idle timer may never fire —
  lock the session instead; that path is a real notification, not a heuristic.
* **Suspend/resume** is not a separate trigger: a resume is normally preceded by a lock, and
  the lock evicts. If you suspend with the session unlocked, the keys stay until the idle
  timeout or the next lock.
* **The store key is not kept.** After the push it is dropped and wiped, so "Load keys" while
  unlocked unlocks again (silent with DPAPI). This is why the tray can show *unlocked, 0 keys*
  after an "Unload keys".
* **The store file is only open during an unlock.** The helper does not hold the store
  handle, so `wsecret set` keeps working while the helper runs (D10 makes an open handle
  exclusive).

---

## 4. Recover when the helper dies with keys loaded

Symptom: `ssh-add -l` still lists one of your `wsecret` keys, but no `wsecret-session.exe` is
running (`Get-Process wsecret-session` is empty). This is expected: the helper is the only
thing that evicts, so if it is killed hard (`TerminateProcess`, a bugcheck, a power loss) the
keys stay in the agent until something removes them.

**Fix, in order of preference:**

```powershell
# 1. the normal path: let the CLI remove the stored keys from the agent
#    (the CLI does not read the DPAPI blob, so it asks for the passphrase)
wsecret ssh unload                      # removes every *stored* key that is loaded
wsecret ssh unload NAME                 # or just one

# 2. if you cannot run the CLI, restart the agent service (drops every key, including
#    keys you loaded by hand — that is the point of it being a blunt tool)
Restart-Service ssh-agent               # needs elevation

# 3. or sign out and back in — but only after the service restarted, because the agent
#    outlives a logoff (docs/SSH-ON-WINDOWS.md §2)
```

Then start the helper again; it will re-push on its next unlock.

**Why a hard kill is not a "wsecret bug":** `PROJECT.md` §3 forbids the helper from keeping a
watchdog process, and the agent protocol has no "expire at" option on Windows (D2). The
mitigations that *are* in place: the console handler turns Ctrl-C / console-close into a
clean evict, the tray's Quit evicts before exiting, and `WM_DESTROY` evicts as a last resort.
A `TerminateProcess` bypasses all three.

**If the agent is not running at all**, nothing was pushed and there is nothing to clean up;
the helper logs `ssh agent: …` and the tray shows `locked`.

---

## 5. Unlock tiers

| tier | when it is used | what it costs |
|---|---|---|
| **DPAPI** (silent) | `<store>.unlock.dpapi` exists | no prompt at logon; any process running as you can call `CryptUnprotectData` too |
| **passphrase** (parity) | no blob, or `--passphrase` | one prompt per unlock, on `CONIN$` with echo off; falls back to stdin with a warning when there is no console (`SECRET_NO_CONSOLE=1`, mintty, a service) |

* `--passphrase` always wins, so you can always get back to the prompt without deleting the
  blob.
* The blob is **bound to the store**: it contains the header's master key and `opslimit` next
  to the wrapped store key, so a swapped or edited store is refused with
  `the DPAPI unlock blob is unusable: it was sealed for a different store`. Re-run
  `--enrol-dpapi` after replacing a store.
* The blob is created with the owner-only DACL from `docs/DEVIATIONS.md` D14
  (`D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)`) and contains DPAPI ciphertext, never the raw
  key.
* A passphrase that decrypts nothing is a **failed unlock** (`exit 1`), not a silent
  "unlocked, 0 keys" — at logon there is nobody to ask "retype it to confirm". A genuinely
  empty store therefore cannot be unlocked with the passphrase tier; use `--enrol-dpapi` or
  the CLI for that.

---

## 5.1 Unlock with Windows Hello

The third tier wraps the store key behind an RSA-2048 key in the **Microsoft Passport Key
Storage Provider** (the Windows Hello KSP). Wrapping is silent (public key); **every unwrap
is a private-key operation that demands the Windows Hello gesture** — a same-user process
can no longer unwrap the key silently, and the blob is useless on any other machine. The
sidecar is `<store>.unlock.hello` beside the store (owner-only DACL, D14) and holds ciphertext, the public master key and opslimit (both already plaintext in the
store), and a public-key fingerprint. `docs/DEVIATIONS.md` D40 is the frozen format.

### Enrol, status, remove

In the Passwords app, unlock with your passphrase and open **Settings → Windows Hello**. Choose
**Enable Windows Hello on this device** and complete the native Windows Security prompt. The app
writes the owner-only `<store>.unlock.hello` sidecar and proves it with a real private-key unwrap
before reporting success; a successful enrolment removes the older silent `.unlock.dpapi` tier.
**Disable Windows Hello** removes only this vault's Hello key and sidecar, leaving other applications'
credentials untouched. Your passphrase remains available as a fallback throughout.

The session CLI exposes the same operations:

```console
# after unlocking with the passphrase: one Hello gesture at key creation,
# writes <store>.unlock.hello, warns and deletes <store>.unlock.dpapi
wsecret-session --enrol-hello

# what the blob and the KSP say right now (no passphrase, no prompt, exit 0)
wsecret-session --hello-status

# back to the passphrase: deletes the Hello key and the sidecar
wsecret-session --hello-remove
```

* `--enrol-hello` **refuses** (exit 1, nothing changed) unless the created key proves a
  per-use gate — `NgcCacheType=1` and `PinCacheIsGestureRequired=1` read back from the key,
  `Key Usage` without key import (owner decision 5; no consent-only mode). On refusal the
  DPAPI sidecar is left exactly as it was.
* On success it **warns and deletes `<store>.unlock.dpapi`**: the Hello gesture buys nothing
  while the silent DPAPI tier can still unwrap (weakest tier wins). Both the deletion and
  what it means are printed.
* The output names the padding scheme, the wrapped length and the key fingerprint — never
  any key material.

### Fallbacks — the passphrase is never taken away

| situation | what you see | what to do |
|---|---|---|
| Hello key gone (TPM clear, "forgot my PIN", profile rebuild) | `--hello-status`: `key: gone`; unlock says the key is gone | `--hello-remove`, then `--enrol-hello` again |
| the key was replaced by another process | unlock refuses: `the key was replaced` | `--hello-remove`, then `--enrol-hello` again |
| torn / foreign / other-store blob | one sentence naming the reason | `--hello-remove`, then `--enrol-hello` again |
| you cancelled the Windows Security dialog | clean abort, never retried | unlock again when you mean it |
| the device has no Hello (Server SKU) | `--hello-status`: `key: Windows Hello is not available` | stay on DPAPI/passphrase |

### Native verification (2026-11-09)

`crates/wsecret-app/tests/passwords-prototype/real_store_verify.ps1 -InvokeHello` created an isolated
one-entry vault and passed this complete sequence on Windows 11 ARM64:

1. Native password field received focus; **Enter** unlocked the real store and selected its Secret.
2. **Settings → Enable Windows Hello on this device** completed the native enrolment and created the
   owner-only sidecar.
3. After an app restart, **Use Windows Hello** appeared; the real native unwrap opened the same store.
4. **Disable Windows Hello** removed the per-store credential and sidecar. A second restart exposed
   only passphrase unlock, which still opened the original store.
5. The `finally` cleanup attempted `--hello-remove` again and removed the temporary vault. No PIN was
   read or automated.

Same-generation probe handling was exercised by both restarts. Reducer tests separately cover duplicate
Enter, Hello, enrol and disable requests, empty passphrases, and lock-time cancellation of busy state.
The interactive Windows Security prompts are the environment boundary: a person must complete each
one; the harness cannot automate them. Earlier unqualified key creation failed with `0x80070539`, which
is why production now uses the SID-qualified key name in D43.

Real `PrintWindow` evidence and machine-readable results are in
`docs/passwords-prototype-evidence/hello/`:

- `hello-lock-enrolled.png` — enrolled lock screen with Hello and passphrase alternatives;
- `hello-settings-enabled.png` — enabled state and Disable action;
- `hello-settings-disabled.png` — disabled state, Enable action, and passphrase guidance;
- `real-store-results.json` — the assertions from the final run.

### What Hello does **not** protect

* **An attacker with the Windows password.** The Hello PIN resets with it.
* **The SSH-agent and clipboard paths.** Keys already pushed to the agent are not gated by
  Hello; copy behaviour is unchanged.
* **Face recognition auto-approves** when you are in front of the camera. Never treat this
  tier as biometric protection; the gesture is a per-use *gate*, not an identity proof.
* **Anything while `<store>.unlock.dpapi` exists.** The silent tier still unwraps —
  `--enrol-hello` deletes the blob for exactly this reason.
* **The logon helper is not Hello-aware** (owner decision 3: it must never prompt). With only
  Hello enrolled the helper **starts locked at every logon** and says so — the SSH agent gets
  no keys at logon until something unlocks the store. If you want the silent logon loading
  back, run `--enrol-dpapi` after enrolling Hello (that re-opens the silent-unwrap hole —
  the trade is yours, and it is stated here so nobody discovers it at logon).

---

## 6. Logging and diagnostics

* `--verbose` writes to **stderr only**: unlock tier, per-key `pushed`/`evicted`/`left alone`,
  session events, idle decisions. Key *names* appear only at `--verbose`.
* No files, no telemetry, no secrets. A passphrase, a private key or a ciphertext can never
  reach the log: the logger takes `&str` and every call site builds it from names, counts and
  tier labels.
* `--no-tray` runs the same helper without the notification-area icon (session watching
  still works) — useful for CI and for `--once`.
* The tray tooltip is the state: `wsecret — locked` / `wsecret — unlocked, 2 keys`.

---

## 7. Residual risks that apply to this process

These are the entries of `docs/SECURITY-R1.md` §4 that this process either inherits or
introduces. They are stated here in plain language because the helper is where they become
operational.

1. **No per-use consent (HIGH, platform).** Once a key is in the Windows agent, *any* process
   of that user — including malware — can authenticate with it silently. The eviction points
   above shrink the window; they are not a gate. If you need a gate, you need the future
   "own agent" option (`docs/SSH-ON-WINDOWS.md` §6, option B).
2. **The agent is machine-wide (HIGH, platform).** It runs as `LocalSystem`, its pipe grants
   read/write to *all authenticated users*, and keys survive logoff until eviction. On a
   shared machine another account can list and use the keys this helper pushed. The helper
   does not and cannot fix this; on a shared machine do not use the MS keystore at all.
3. **Plaintext exists elsewhere (MEDIUM, inherent).** The agent process holds the private key
   in cleartext; pagefile/hibernation/crash dumps may contain secrets. "Never written to disk
   by wsecret" ≠ "never exists in plaintext anywhere". This helper adds no new copy: it
   decrypts, pushes, and wipes (SECURITY-R1 M-01/M-02 are fixed in `wsecret-ssh`).
4. **The DPAPI tier is a convenience tier (MEDIUM, opt-in).** `--enrol-dpapi` means the store
   key is recoverable by any process running as you, with no gesture. It protects the blob at
   rest (copied off the box, backups, synced folders) and nothing else. It is opt-in for
   exactly this reason; the passphrase tier remains the strong one.
5. **The passphrase is the whole vault (MEDIUM, inherent).** The KDF is CPU-only
   (~1.7 ms/try at the default `opslimit = 10 000`), so a weak passphrase falls to an offline
   attack on a copied store file. The helper's prompt does not change this.
6. **A store that "suddenly looks empty" is an alarm, not a bug (MEDIUM, inherited).** After a
   swap or tamper, unlock shows zero entries with no error (upstream behaviour). With the
   passphrase tier the helper reports a failed unlock instead of a silent success; with the
   DPAPI tier the header binding catches a swapped store. Neither catches a store that was
   replaced *and* re-enrolled.
7. **Environment variables steer secrets (LOW, inherited — narrowed in round 4).**
   `SECRET_STORE` decides which store is unlocked (a *device* name is refused now, D20).
   `SSH_AUTH_SOCK` is deliberately ignored, and so is `WSECRET_SSH_AUTH_SOCK` since round 4
   (R4-01, D16): an environment variable is inherited by the helper and by every child and can be
   made persistent with `setx`, so it cannot express consent to hand over a private key. The only
   way to a non-default agent is the per-invocation flag `wsecret ssh load --agent <pipe>`.
8. **A killed helper leaves keys behind (LOW, this process).** See §4. The window is "until
   the next lock, logoff, idle timeout or manual unload".
9. **The tray is a plain Win32 window (LOW, this process).** No UI toolkit is linked into the
   process that holds key material (`PROJECT.md` §2.1). The tray shows counts and state only;
   it never displays a secret, so `SetWindowDisplayAffinity` is not needed here (it is on the
   app's secret-revealing surfaces).
10. **Session notifications are not authenticated (MEDIUM, platform — SECURITY-R3 R3-H-01,
    hardened in round 4 by R4-02).**
    Any process running as you can `PostMessage` a `WM_WTSSESSION_CHANGE` to this helper's
    window; Win32 offers no way to tell a forgery from a real notification. Three checks
    shrink it: a notification must name *your* session, an **unlock** is only acted on when
    `WTSQuerySessionInformation(WTSSessionInfoEx)` says the session really is unlocked, and an
    unlock additionally needs a lock to have been observed first — where that "lock seen" latch
    is now armed **only by a WTS-verified lock**, so a forged `Lock`+`Unlock` *pair* no longer
    re-pushes the keys (`tools/poc-r4/a02.py` is the regression test). A forged `Lock` still costs
    you an eviction (the safe direction). What remains: a same-user process can force evictions
    (denial of service) and can pop the tray menu under your cursor. Such a process could already
    call `CryptUnprotectData` on an enrolled blob, which is why the DPAPI tier is described as a
    convenience tier (§7.4).
11. **A blocked prompt used to freeze the watchdog (MEDIUM — SECURITY-R3 M-01).** The
    passphrase prompt runs on the message-loop thread, so while it waits, a real lock/logoff
    notification waits behind it. The resident helper therefore only prompts for its *startup*
    unlock; afterwards an unlock that would need a prompt fails with an actionable error
    instead of wedging the eviction path. Enrol DPAPI (§5) if you want re-unlocks to work
    unattended.
12. **A squatted mutex looks like success (LOW — SECURITY-R3 R3-L-04).** Any same-user process
    can create `Local\wsecret-session` first. The helper now checks for its own tray window
    when the mutex already exists: with the window it exits 0 ("already running"), without it
    it exits 1 and says the mutex was taken.

---

## 8. Quick reference

```
wsecret-session [--store PATH] [--passphrase] [--idle-timeout SECS]
                [--enrol-dpapi] [--install-autostart|--uninstall-autostart|--autostart-status]
                [--verbose] [--no-tray] [--once] [--help]
```

| want | command |
|---|---|
| prove it works | `wsecret-session --no-tray --once` |
| logon silently | `wsecret-session --enrol-dpapi` then `--install-autostart` |
| keep a prompt at logon | do not enrol; `--install-autostart` only |
| no tray icon | `--no-tray` |
| evict sooner | `--idle-timeout 300` |
| never evict on idle | `--idle-timeout 0` (lock/logoff still evict) |
| see what it does | `--verbose` (stderr) |
| check autostart | `--autostart-status` |
| keys stuck after a crash | `wsecret ssh unload` |

Exit codes: `0` success (including "another instance is already running"), `1` a reported
failure, `2` an unusable command line.

## Importing from 1Password

Export from 1Password: **Settings -> Export -> .1pux**, then

```powershell
wsecret import C:\Users\you\Downloads\<account>.1pux           # dry run: names and counts
wsecret import C:\Users\you\Downloads\<account>.1pux --apply   # writes the entries
```

A store entry is a name plus one value, so an item becomes several entries
(`1p/<vault>/<title>`, `/username`, `/notes`, `/url`, one per custom field, and
`totp32/1p/<vault>/<title>` for a one-time password). Documents and attachments cannot be stored and
are listed as skipped (`DEVIATIONS.md` D28). `--overwrite` replaces entries that already exist;
without it they are left alone and counted.

**The `.1pux` file is not encrypted.** Delete it after the import (Shift+Delete).
