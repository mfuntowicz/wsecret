# SECURITY-R3 — adversarial audit of `wsecret-session` + `wsecret-app`

**Scope:** git HEAD `8445c78`; the two crates that had never been audited:
`crates/wsecret-session/src/*.rs` (DPAPI unlock, push/evict, tray, session
notifications, autostart) and `crates/wsecret-app/src/**/*.rs` (WinUI 3,
clipboard, capture exclusion, reveal window, off-thread vault access). No code
was changed.

**Method:** code review as an attacker, plus **executed live probes on this
Windows 11 machine** (build 28000, `ssh-agent` service running): real DPAPI
enrol/replay/corruption runs of the release binaries, registry inspection of the
autostart value, `icacls` on the blob, and `PostMessage` from an unrelated
process (PowerShell) against the running helper's window. Probing used a
throwaway store in `%TEMP%\wsec-audit-r3` (deleted afterwards) and one
throwaway ed25519 key; the agent was verified clean afterwards (only the
pre-existing user key remains — it survived every eviction, confirming the
push-engine invariant live).

**Threat model deltas (from the task):** (a) same-user process that can send
window messages / read the registry / read argv; (b) attacker who can replace or
corrupt `<store>.unlock.dpapi`; (c) attacker who can restart/stop the ssh-agent
service; (d) attacker who can see the screen or a recording; (e) clipboard
reader; (f) autostart influencer.

---

## 1. Findings

Counts: **2 HIGH · 3 MEDIUM · 5 LOW** (10 total).
Each is **TESTED** (executed on this machine) or **REASONED** (from code).

| ID | Severity | Area | Finding | Evidence | TESTED/REASONED |
|---|---|---|---|---|---|
| R3-H-01 | HIGH | session / tray | The helper trusts unauthenticated window messages: a forged `WM_WTSSESSION_CHANGE` with `wParam=WTS_SESSION_UNLOCK` makes it silently unlock via DPAPI and **push the keys with no user gesture**; forged `WTS_SESSION_LOCK` evicts them (DoS); a forged tray double-click launches `wsecret-app.exe`; a forged `WM_CLOSE` evicts and kills the helper. The "keys exist only while the session is unlocked" property is void against same-user malware. | `sys.rs:1046-1050` (`WM_WTSSESSION_CHANGE` → `on_session_event`), `sys.rs:1071` (dblclick → `MENU_OPEN_APP`), `helper.rs:485-489`, `machine.rs:62-66` (no message authentication exists in Win32) | **TESTED** |
| R3-H-02 | HIGH | app / clipboard | Copied secrets are written as plain `CF_UNICODETEXT` with **no history/cloud exclusion formats** (`CanIncludeInClipboardHistory=0`, `CanUploadToCloudClipboard=0`, `ExcludeClipboardContentFromMonitorProcessing`). Windows 11 clipboard history (Win+V) and Cloud Clipboard capture the secret at copy time; the 30-second clear only empties the live clipboard — it cannot purge history or a synced copy. | `sys.rs:321` (the only `SetClipboardData` call; grep confirms no exclusion formats anywhere in the crate), `clipboard.rs:44-61` | **REASONED** |
| R3-M-01 | MEDIUM | session / DoS | The passphrase prompt runs **on the message-loop thread** (window proc → `on_session_event` → `do_unlock` → `ReadConsoleW`/stdin). While it blocks, every queued message — a real `WTS_SESSION_LOCK`/`LOGOFF`, even `WM_CLOSE` — goes unprocessed: the eviction watchdog is dead for as long as the prompt waits. One forged (or real) unlock event with the passphrase tier wedges the helper indefinitely; keys loaded earlier stay in the agent across a real lock. | `sys.rs:1046-1050` (handler runs inside `window_proc`), `unlock.rs:281-295` (`ReadConsoleW` block), `helper.rs:276-301` | **TESTED** (35 s wedge: forged LOCK and WM_CLOSE only processed after stdin EOF) |
| R3-M-02 | MEDIUM | app / capture | The **main** window's capture exclusion fails open and silently: `capture_excluded = exclude_from_capture(hwnd).is_ok()` records a bool and nothing else — if `SetWindowDisplayAffinity` is refused, the vault keeps working, the user is never told, and **TOTP codes (secrets) are drawn unprotected** in the detail pane. The reveal window fails closed (refuses to draw); the main window does not. | `ui/shell.rs:852-857`, `ui/views.rs` (TOTP code `TextBlock` in the main window) | **REASONED** (smoke prints `capture_excluded=false` only because smoke deliberately skips the call, `shell.rs:852-855`) |
| R3-M-03 | MEDIUM | app / secret lifetime | Secrets cross into the WinUI toolkit as **plain unwiped `String`s**: the passphrase is re-rendered into the `PasswordBox` via `self.passphrase.to_string()` on every view pass, and the reveal window hands the secret to a `TextBlock` via `to_display_string().to_string()` — that copy lives in the toolkit's property store until teardown and is never wiped, so "closing the reveal window wipes the secret" (APP-UX §3.3) only holds for the `SecretText`, not the on-screen copy. | `ui/views.rs:63`, `ui/reveal.rs:217` | **REASONED** |
| R3-L-01 | LOW | session / DPAPI | The DPAPI out-buffer is **not wiped before `LocalFree`**: `dpapi_unprotect` copies the 73-byte plaintext (store key inside) into a `Zeroizing` Vec, then frees the `LocalAlloc`'d original unwiped — the store key sits in the process heap until reuse. Same pattern in the `Sealed::store_key` stack copy (acknowledged in a code comment). | `sys.rs:570-586`, `unlock.rs:153-158` | **REASONED** |
| R3-L-02 | LOW | app / logging | `Msg` derives `Debug` and carries `PassphraseChanged(String)` — the full passphrase would print if the message is ever `{:?}`-logged (the reactor's diagnostics pipeline is exactly the kind of place). Latent: nothing logs it today. Violates PROJECT.md §3.1 in spirit. | `ui/shell.rs:148-151` | **REASONED** |
| R3-L-03 | LOW | session / autostart | Uninstall is not ownership-checked: `--uninstall-autostart` (and the tray toggle) delete the `wsecret-session` value **whatever its contents**, and install overwrites blindly. A foreign value placed under the same name is destroyed — cleanup overreach, minor data loss, no privilege gained (HKCU is the user's own hive). | `autostart.rs:76-78`, `sys.rs` `registry_delete_value` | **TESTED** (foreign value planted, then removed by `--uninstall-autostart`) |
| R3-L-04 | LOW | session / DoS | Single-instance mutex squatting: any same-user process can pre-create `Local\wsecret-session`; the logon helper then exits 0 ("already running") and **never pushes keys** — a silent availability kill that looks like success in the log. | `sys.rs` `SingleInstance::acquire`, `main.rs` `resident()` | **REASONED** |
| R3-L-05 | LOW | session / tray | Menu-popup spoofing: a forged `WM_APP_TRAY` with `lParam = WM_LBUTTONUP/WM_RBUTTONUP` opens the **real** context menu at the cursor position (`TrackPopupMenu`, modal, re-entrant). UI-redress potential: the user's next click can land on "Quit" or "Lock (evict keys)". Menu command ids themselves are **not** spoofable — the wndproc never handles `WM_COMMAND` (verified: posted `WM_COMMAND` with `wParam=MENU_LOCK` produced nothing). | `sys.rs:1062-1076` | **TESTED** (dblclick path launched `wsecret-app.exe`; menu path code-reviewed) |

### What held up (negative results, all relevant to the assigned questions)

* **DPAPI cross-store binding (TESTED):** enrolled `storeA`, copied
  `storeA.unlock.dpapi` onto `storeB`; `--once` on B refused with `the DPAPI
  unlock blob is unusable: it was sealed for a different store; run
  --enrol-dpapi again`, exit 1. The `Sealed` binding (master key + opslimit,
  `unlock.rs:146-148`) works. Forging a *valid* blob for a hostile store
  additionally needs the victim's store key (unknown) or a same-user
  `CryptProtectData` call (adversary a, who can already unprotect the real
  blob) — no escalation.
* **Corrupt blobs (TESTED):** truncated (100 B), bit-flipped, and empty blobs
  each produced a clean typed error (`unwrapping the store key with DPAPI: …`)
  and exit 1 — no panic, no partial state. `Sealed::decode`'s every-truncation
  sweep is also unit-tested.
* **DACL at creation (TESTED):** `icacls` on the fresh blob shows exactly
  `OWNER RIGHTS:(F)`, `NT AUTHORITY\SYSTEM:(F)`, `BUILTIN\Administrators:(F)` —
  the D14 descriptor, applied because the file is deleted and recreated with
  `CREATE_NEW` (`sys.rs:598-605`); a pre-planted permissive file cannot
  survive enrol.
* **`--enrol-dpapi` with a wrong passphrase (TESTED):** refused (`the
  passphrase decrypted nothing in this store`), **no blob written**, exit 1.
* **Autostart quoting (TESTED):** the registry value is
  `"C:\…\wsecret-session.exe" --store "C:\…\dir with spaces\storeA"` — both
  paths quoted (verified in the live registry with a spaced store path). The
  `C:\Program.exe` class of hijack does not apply.
* **Argv secrets (TESTED):** `wsecret-app --passphrase x` without `--smoke` is
  a usage error (exit 2); `wsecret-session` has no passphrase-value flag at
  all (only the force-prompt switch). See residual R6 for the smoke exception.
* **Push/evict hygiene (TESTED):** across all probes the pre-existing agent
  key was never touched; eviction removed exactly the pushed blob; a second
  unlock did not double-push.
* **Reveal window (TESTED in smoke):** `SMOKE reveal_window=guarded`,
  `reveal_hidden=focus_lost after_ms=3036` — capture guard is verified before
  the secret is drawn and the window dies on focus loss / at the end of the
  grace period. It fails closed when the guard fails (`reveal.rs:127-138`).
* **Wedged agent:** pipe *reads* are deadline-bounded (R1 fix); writes remain
  unbounded but a wedged agent produces an error on the next read, and the
  `WM_CLOSE` path still reaches `on_destroy` → evict. Combined with R3-M-01,
  the residual is the message-thread blockage, not a silent hang.

---

## 2. R3-H-01 detail — the tray window is a remote control

The helper's window is a message-only window titled `wsecret`, class
`wsecret-session-tray`, in the user's session. Win32 offers **no message
authentication between same-integrity processes**: any process that finds the
window (`FindWindowEx(HWND_MESSAGE, …)`) can `PostMessage` to it, and the
window procedure cannot distinguish a real `WTSRegisterSessionNotification`
delivery from a forgery.

Executed proof (PowerShell, unrelated process, helper running with DPAPI
enrolled, one key in the store):

```
PostMessage(hwnd, 0x02B1, 7, 1)  -> helper log: "session event Lock: running [Evict]"
                                    ssh-add -l: auditkey GONE (workstation never locked)
PostMessage(hwnd, 0x02B1, 8, 1)  -> helper log: "unlocked with dpapi (1 key loaded)"
                                    ssh-add -l: auditkey BACK — no user gesture, no prompt
PostMessage(hwnd, 0x8000, 0, 0x0203)  -> wsecret-app.exe launched (MENU_OPEN_APP)
PostMessage(hwnd, 0x0010, 0, 0)       -> "shutdown: pushed 0, evicted 1"; helper exits
```

**Attack narrative:** same-user malware polls/observes the helper, and whenever
it needs the victim's SSH keys it posts one message. The keys reappear in the
agent — even while the workstation is *actually* locked, since the malware runs
in the same session and the DPAPI unlock needs no gesture. Eviction-on-lock,
the helper's core security claim (RUNBOOK §3), is thus reduced to
"eviction-until-malware-wants-the-keys". The malware then signs through the
agent silently (the platform-level no-consent issue already documented).

Honest scoping: adversary (a) could already call `CryptUnprotectData` on the
blob themselves, parse the store, and replay `ADD_IDENTITY` into the agent by
hand — the DPAPI tier is explicitly a convenience tier. What this finding adds
is that the *passphrase tier loses its advantage too* in practice (most users
will enrol DPAPI), and that the attack is a one-liner against the running
helper rather than a reimplementation of the client. It also enables pure
**DoS** (forced evict on a loop) and **helper kill** (`WM_CLOSE`).

**Fix direction:** there is no perfect fix in Win32, but the hole can be
shrunk a lot: (1) on `WTS_SESSION_UNLOCK`, verify reality before acting —
`WTSQuerySessionInformation(WTSSessionInfoEx)` / compare against a real event
rate, and *never* re-push within N seconds of a programmatic trigger while the
session is still locked (`GetLastInputInfo` sanity, `WTSGetActiveConsoleSessionId`
vs the message's session id in `lParam`); (2) make re-unlock-after-evict
require either a real WTS unlock *sequence* (lock→unlock pair observed) or a
user gesture on the tray; (3) drop `MENU_OPEN_APP` from the double-click path
or pin it to a verified left-button transition; (4) document the residue
(same-user processes can forge session events) in RUNBOOK §7.

## 3. R3-H-02 detail — the clipboard clear does not reach history

`clipboard_set_text` makes exactly one `SetClipboardData(CF_UNICODETEXT, …)`
call (`sys.rs:321`). Windows 11 keeps two parallel copies the 30 s
`EmptyClipboard` never touches:

* **Clipboard history (Win+V)** — enabled by default on many machines;
  snapshots every copy. Cleared only via the history UI or
  `CanIncludeInClipboardHistory` (DWORD 0) placed alongside the data.
* **Cloud Clipboard** — syncs clipboard text across devices;
  `CanUploadToCloudClipboard` (DWORD 0) opts out; and
  `ExcludeClipboardContentFromMonitorProcessing` (any value) keeps the copy
  out of clipboard *listeners* entirely.

So even with the fingerprint-guarded clear working perfectly, a secret copied
once may persist in the user's history and on *other devices*. For an
ed25519 private key exported… (the app never copies private keys — but
passwords and TOTP seeds are copied). **Fix:** register the three formats and
set them in the same open/close bracket as the `CF_UNICODETEXT` write — a few
lines in `clipboard_set_text`.

## 4. What an attacker can do today (plain language)

* **Same-user malware (a)** can: make the helper push the victim's SSH keys
  into the agent on demand, with no prompt and even while the screen is locked
  (R3-H-01); evict them to break the user's SSH (R3-H-01); kill the helper
  cleanly with one message (R3-H-01); pop the tray menu under the user's
  cursor (R3-L-05); wedge the helper's watchdog for as long as a passphrase
  prompt is blocked (R3-M-01); read everything the user copies, including the
  30-second clipboard window and the Win+V history afterwards (R3-H-02);
  prevent the helper from ever starting by squatting its mutex (R3-L-04);
  read the store and DPAPI blob and attack the passphrase offline; with DPAPI
  enrolled, recover the store key directly (documented tier trade-off).
* **Blob tamperer (b)** can: delete/corrupt `<store>.unlock.dpapi` — the
  helper then falls back to the passphrase tier or reports a clean error
  (TESTED: no panic, no unlock). It **cannot** unlock store B with store A's
  blob (TESTED), cannot forge a blob without the store key, and cannot learn
  anything from the blob offline (DPAPI). Maximum damage: forced re-prompt.
* **Service controller (c)** can: stop `ssh-agent` — the helper refuses to
  push (D16) and reports it; restart wipes all agent keys including ours
  (documented RUNBOOK §4). No key exposure.
* **Screen watcher / recorder (d)** can: see TOTP codes in the main window
  *if* capture exclusion is refused there (fail-open, R3-M-02); cannot capture
  the reveal window (fail-closed, TESTED); cannot capture the main window in
  the normal interactive case (verified in R1 acceptance F7); can always see
  entry *names* — names are not secret by design.
* **Clipboard reader (e)** can: take anything copied in the 30 s window
  (accepted, documented), and additionally everything that ever landed in
  clipboard history / cloud sync (R3-H-02).
* **Autostart influencer (f)** can: point the Run value at anything (HKCU is
  theirs) — but the value wsecret writes is quoted (TESTED), so a planted
  `C:\Program.exe` gains nothing from our entry; uninstall may delete a value
  that isn't ours (R3-L-03).

## 5. Residual risks the README/UI must state

1. **The tray helper obeys forged session messages.** Any same-user process
   can trigger unlock/push (with DPAPI enrolled: silently), forced evict, or
   shutdown of the helper. "Keys are present only while your session is
   unlocked" is a best-effort statement, not a guarantee against malware.
2. **Copied secrets may persist in Windows clipboard history (Win+V) and Cloud
   Clipboard** even after wsecret clears the live clipboard. Until the
   exclusion formats are set, users handling high-value secrets should disable
   clipboard history/cloud sync or prefer the reveal window over copy.
3. **The main window's screenshot protection can silently be off** (if the OS
   refuses `SetWindowDisplayAffinity`); only the reveal window guarantees it.
   The status bar should say so when the read-back fails — today it says
   nothing.
4. **A blocked passphrase prompt freezes the whole session watchdog** — lock
   and logoff evictions queue behind it. Prefer DPAPI enrolment for the
   resident helper, or accept that the passphrase tier weakens eviction.
5. **If the app is killed with a secret on the clipboard, the secret stays**
   until something else overwrites it. The 30 s clear lives and dies with the
   app process.
6. **`--smoke --passphrase <text>` puts the passphrase in the process list**
   (readable by any same-user process via `Win32_Process`) for the duration of
   the run. Acceptable *only* because smoke refuses stores that hold real
   secrets and is documented for throwaway stores — never point it at a real
   one, and prefer the default fixed smoke passphrase over a real one in argv.
7. **The DPAPI tier is recoverable by any same-user process** (already stated
   in RUNBOOK §7.4; repeated here because R3-H-01 makes it operational).
8. **A killed helper leaves keys in the agent** (RUNBOOK §4, unchanged); a
   *wedged* helper (R3-M-01) delays eviction indefinitely.
9. **Mutex squatting is a silent kill**: if the logon helper "runs" but no
   keys ever load, check for a rogue holder of `Local\wsecret-session`.

## 6. Fix priority

1. **R3-H-02** — add the three clipboard exclusion formats to
   `clipboard_set_text`. Cheapest fix, removes a silent, permanent leak.
2. **R3-H-01** — gate `Effect::Unlock` on a verified session state (and stop
   treating posted messages as ground truth); at minimum refuse re-push while
   the session is verifiably locked and rate-limit programmatic unlocks.
   Document what cannot be fixed.
3. **R3-M-01** — move the prompt off the message-loop thread (prompt on a
   worker, keep pumping messages; or refuse to prompt in the resident path and
   fail the unlock instead). This also fixes the startup wedge.
4. **R3-M-02** — fail closed (or at minimum warn visibly in the status bar)
   when the main window's capture exclusion read-back fails.
5. **R3-M-03 / R3-L-02** — stop re-sending the passphrase to the view on every
   render; render the reveal text from the `Zeroizing` buffer without an
   intermediate plain `String` where the toolkit allows; hand-impl `Debug` for
   `Msg` with redaction.
6. **R3-L-01** — wipe the DPAPI out-buffer (`SecureZeroMemory`-equivalent)
   before `LocalFree`.
7. L-03/L-04/L-05 as hygiene (ownership-check the Run value on uninstall;
   detect-and-warn on mutex squat; require a real button transition before
   showing the menu).

---

## Appendix — probe log (all executed on this machine)

```
# cross-store replay
$ cp storeA.unlock.dpapi storeB.unlock.dpapi; wsecret-session --once --store storeB
wsecret-session: the DPAPI unlock blob is unusable: it was sealed for a different store…  (exit 1)

# truncated / bit-flipped / empty blob
…unwrapping the store key with DPAPI: The data is invalid. (os error 13)   (exit 1)
…unwrapping the store key with DPAPI: invalid parameter… (os error -805306355)  (exit 1)
…unwrapping the store key with DPAPI: The parameter is incorrect. (os error 87) (exit 1)

# blob DACL (icacls)
OWNER RIGHTS:(F)  NT AUTHORITY\SYSTEM:(F)  BUILTIN\Administrators:(F)   # nothing else

# wrong-passphrase enrol
wsecret-session: the passphrase decrypted nothing in this store…  (exit 1, no blob written)

# autostart value read back from the registry
"C:\…\wsecret-session.exe" --store "C:\…\dir with spaces\storeA"

# forged messages from an unrelated PowerShell process (helper running, DPAPI enrolled)
PostMessage(0x02B1, w=7) -> "session event Lock: running [Evict]"; key gone from ssh-add -l
PostMessage(0x02B1, w=8) -> "unlocked with dpapi (1 key loaded)"; key back in ssh-add -l
PostMessage(0x0111, w=3) -> (nothing — WM_COMMAND is not handled)
PostMessage(0x8000, l=0x0203) -> wsecret-app.exe process created
PostMessage(0x0010) -> "shutdown: pushed 0, evicted 1"; helper exited

# message-thread wedge (passphrase tier, stdin open but silent)
startup prompt blocked 35 s; forged LOCK and WM_CLOSE posted during the block
were only processed after stdin EOF; agent state unchanged for the whole block

# argv
wsecret-app --passphrase x            -> "--passphrase is only accepted together with --smoke" (exit 2)
wsecret-session --passphrase hunter2  -> "unknown option" (no argv-secret flag exists)

# smoke baselines
SMOKE window_painted=true paint_ms=156 capture_excluded=false        # smoke skips exclusion by design
SMOKE reveal_window=guarded / reveal_hidden=focus_lost after_ms=3036 # reveal guard works

# agent left clean afterwards: only the pre-existing user key (ECDSA) remains;
# it survived every eviction the helper performed.
```
