# SEC-R5 — SSH agent + logon-helper audit (`wsecret-ssh`, `wsecret-session`)

**Scope.** `crates/wsecret-ssh` (pipe transport, `proto`, `key`, container/PEM, keygen) and
`crates/wsecret-session` (driver, `push`, `machine`, `unlock`, `sys` window/tray/flyout, `panel`,
`keys`, `autostart`), plus `wsecret-ops::{clipboard,store}` where the flyout's copy path goes. Read
against `PROJECT.md` §2.1/§3/§6, D1/D2/D3/D5/D9/D10/D14/D16/D24/D25, `SECURITY-R1/R3/R4-MERGED`,
`SSH-ON-WINDOWS.md`, `WINDOWS-MAPPING.md`. Audit only: no code changed, no dependency added.

**Method.** Review as a same-user attacker and as a hostile agent endpoint; throwaway store under
`%TEMP%` (`SECRET_NO_CONSOLE=1`, every run under `timeout`) plus one out-of-repo PowerShell driver
(window-message injection + clipboard read). My store holds no SSH key, so my probes pushed nothing
into the real `ssh-agent`. `cargo test -p wsecret-ssh -p wsecret-session` → **216 passed, 0 failed**.

**Result: 0 CRITICAL · 0 HIGH · 3 MEDIUM · 5 LOW · 1 INFO.**

| id | sev | file:line | one line |
|----|-----|-----------|----------|
| SA-1 | MEDIUM | `sys.rs:1967-2001`, `helper.rs:676-689` | the flyout obeys **posted** clicks/keypresses → any same-user process copies any entry's secret to the clipboard, even while the flyout is hidden (**TESTED**) |
| SA-2 | MEDIUM | `main.rs:431`, `helper.rs:651-663`, `unlock.rs:463-466` | the resident helper can never unlock with the passphrase tier, and its error advises a path that also fails (**TESTED**) |
| SA-3 | MEDIUM | `sys.rs:2109,2135`, `helper.rs:651-663` | the unlock path never asks whether the session really is unlocked, and WTS notifications are registered *after* the startup push |
| SA-4 | LOW | `helper.rs:746-751` | no teardown clipboard clear in the session (the app has one) → a copy made <30 s before quit/logoff outlives the process |
| SA-5 | LOW | `unlock.rs:474-477,230-243`, `helper.rs:668-674` | "the key decrypts nothing" is used as the wrong-passphrase test: it blocks enrolling an empty store (**TESTED**) and is not applied at all in the DPAPI tier |
| SA-6 | LOW | `sys.rs:2135-2136` | a failed `WTSRegisterSessionNotification` is silently ignored: no lock/logoff eviction remains, only the idle timer |
| SA-7 | LOW | `sys.rs:556-590` | the DPAPI blob has no app entropy/description: a generic same-user DPAPI scraper lifts the 32-byte store key |
| SA-8 | LOW | `sys.rs:1246` | `own_session_id().unwrap_or(0)` lets a forged `lParam = 0` pass the session check when the query fails |
| SA-9 | INFO | `helper.rs:409-427`, `sys.rs:1284-1290` | the flyout re-opens, re-scans and re-unlocks the whole store on every status change and every copy |

## SA-1 — MEDIUM — the flyout is a message-driven secret-exfiltration primitive (TESTED)
`panel_proc` acts on `WM_LBUTTONUP` (`sys.rs:1967`) and `WM_KEYDOWN`/`VK_RETURN` (`sys.rs:1990`)
with no check that the input came from the user or that the window is visible; both reach
`on_panel_copy` → `panel_secret` → `clipboard::copy` (`helper.rs:676-689`). Win32 has no message
authentication: `PostMessage` from another process delivers them with attacker-chosen `lParam`
(row) / `wParam` (key); the only precondition is `state == Unlocked`, which no message changes.
**Exploit (executed):** helper running (DPAPI tier, unlocked) and the flyout created once (one tray
click; it survives every hide) → PowerShell: `EnumWindows` → class `wsecret-session-panel` (a normal
top-level popup) → `PostMessage` `VK_DOWN`, `VK_RETURN` → the secret landed on the clipboard
(`clip_before=[SENTINEL]`, `clip_after=[hunter2]`) while the flyout was **hidden**
(`IsWindowVisible == 0`; `VK_ESCAPE` hides, never destroys). `WM_LBUTTONUP` with a crafted `y` needs
no selection state. So D24's "click to copy" is not a gate, and `README.md:54`/R4 §5.7 still say the
helper can only be made to evict or quit. The 30 s clear fires (an attacker polls). In the passphrase
tier this path fails only *accidentally* (`PromptBlocked`, SA-2).
**Fix.** Require `IsWindowVisible(panel)`, `GetForegroundWindow() == panel`, and for clicks
`WindowFromPoint(GetCursorPos()) == hwnd` + a row hit-test instead of trusting `lParam`; ignore
`WM_KEYDOWN` unless `GetFocus() == panel`; clear `PanelModel.names` on hide.
**Confidence:** high (**TESTED**). **Verify by:** replay the driver and assert nothing is copied.

## SA-2 — MEDIUM — the passphrase tier cannot unlock in the resident helper, and the error lies (TESTED)
`resident()` calls `helper.set_interactive(false)` (`main.rs:431`) **before** `run_window`, whose
`attach()` does the startup unlock (`helper.rs:651-663`); nothing sets it back. With the passphrase
tier every unlock therefore returns `PromptBlocked` (`unlock.rs:463-466`) — startup, tray "Unlock",
"Load keys" — and the message (`error.rs:106-110`) advises "use the tray's \"Unlock\" item … from a
console", which is the same blocked path. Measured: a passphrase store started `--no-tray` prints the
`PromptBlocked` text twice at startup and loads no key; `--once` (prompting enabled) works.
Consequence: `wsecret-session --passphrase` is dead and the only route to a working logon helper is
`--enrol-dpapi`, the weakest tier (README point 5).
**Fix.** Allow the prompt for the first unlock only (`set_interactive(false)` after `attach`, or a
one-shot flag) and drop the tray advice from the message.
**Confidence:** high (**TESTED**). **Verify by:** a `tests/live.rs` case that starts the resident
helper with `--passphrase` over piped stdin and asserts one key is loaded.

## SA-3 — MEDIUM — the unlock path never verifies the session is really unlocked
`session_is_locked()` is consulted only while handling `WM_WTSSESSION_CHANGE` (`sys.rs:1250`). The
startup unlock (`helper.rs:651-663`) and the tray "Unlock"/"Load keys" items never ask, and
`WTSRegisterSessionNotification` (`sys.rs:2135`) runs **after** `attach()` has unlocked and pushed
(`sys.rs:2109`). Two facets: (1) *deterministic* — any process running as the user can TerminateProcess
the helper and start its own while the workstation is locked; it DPAPI-unlocks and pushes the keys
**while locked**; (2) *race* — during the startup unlock (store scan + KDF up to the 2^24 ceiling +
push, up to seconds) a real lock produces a notification nobody is registered for, so the keys stay
loaded until the next lock/unlock or the 15 min idle timeout. The core claim ("keys exist only while
the session is unlocked", `SSH-ON-WINDOWS.md` §2) is void against stated adversary (a); even in the
DPAPI tier this replaces a hand-written push with the product's own code path.
**Fix.** (a) register WTS before `attach()`; (b) refuse/queue the startup unlock when
`session_is_locked() == Some(true)` and treat `None` as locked (fail closed, as
`accept_session_notification` already does); (c) re-check after the push and evict at once if the
session locked meanwhile.
**Confidence:** high (code; facet 1 not executed — locking the console is unsafe from an agent
shell). **Verify by:** `LockWorkStation()` on a test box: start the helper while locked → expect
"locked, 0 keys".

## SA-4 — LOW — no teardown clipboard clear in the session
`on_destroy` (`helper.rs:746-751`) evicts keys but never calls `clipboard::clear_pending`, and neither
does `MENU_QUIT`; the app does exactly that (`crates/wsecret-app/src/ui/shell.rs:1404`, R3-11). D25's
"teardown clear" holds for one binary only. Copy a secret, quit within 30 s → cleartext stays on the
clipboard indefinitely (the Win+V exclusion does not empty it).
**Fix.** One call in `on_destroy` and after `MENU_QUIT`. **Confidence:** high (grep: no session
caller). **Verify by:** copy, `WM_CLOSE`, read the clipboard from another process.

## SA-5 — LOW — "decrypts nothing" is the wrong passphrase test, and DPAPI omits it
`PassphraseProvider::unlock` treats `store.count(&key) == 0` as `WrongPassphrase`
(`unlock.rs:474-477`): on an empty store that is always true, so `--enrol-dpapi` on a fresh store
fails with "the passphrase decrypted nothing in this store" for a *correct* passphrase (tested) — the
moment users enrol. `DpapiProvider::unlock` (`unlock.rs:230-243`) has no such check at all: a blob
whose binding still matches (`master` + `opslimit`, which survive a re-key) yields a key that
decrypts nothing; the helper logs "unlocked with dpapi (0 keys)" at info level and the flyout renders
`Locked` (`helper.rs:668-674`), indistinguishable from "helper is locked". The R4-05 tamper alarm is
absent from the tier that unlocks unattended.
**Fix.** Compare with `Store::block_count()` in *both* tiers and surface it in the flyout status line.
**Confidence:** high for (a) (**TESTED**), medium for (b) (code; no re-key tool in-tree).
**Verify by:** enrol on an empty store must succeed; a fixture store re-encrypted under another
passphrase with the old blob must report the tamper wording.

## SA-6 — LOW — a failed session-notification registration is silent
`sys.rs:2135-2136` computes `registered` and only uses it at teardown: if
`WTSRegisterSessionNotification` fails, the helper runs with **no** lock/logoff/disconnect eviction
and no diagnostic — only the idle timer — while the tray says "unlocked".
**Fix.** Report it like the tray-icon failure (`on_warning`, naming the consequence); exit 1 when it
cannot be recovered. **Confidence:** high (code). **Verify by:** unit test with a stubbed failure.

## SA-7 — LOW — the DPAPI blob carries no entropy and no description
`dpapi_protect` passes `NULL` for `szDataDescr` and `pOptionalEntropy` (`sys.rs:565-580`), so a process
that enumerates `%APPDATA%\Microsoft\Protect` and calls `CryptUnprotectData` with no entropy gets the
plaintext — which here *is* the store key (plus header). Entropy is not a secret (it is in the binary)
but it makes the blob useless to generic DPAPI scrapers. Per-user scope, no
`CRYPTPROTECT_LOCAL_MACHINE` and the owner-only DACL are correct (verified with `icacls`).
**Fix.** Fixed 16-byte application entropy + a description, bump `SEALED_VERSION`, re-enrol.
**Confidence:** high (code). **Verify by:** `CryptUnprotectData` without entropy must fail.

## SA-8 — LOW — `own_session_id().unwrap_or(0)`
`sys.rs:1246` substitutes session `0` when `ProcessIdToSessionId` fails, so a notification claiming
session 0 passes the "is it our session" check. The unlock direction still needs
`locked_now == Some(false)` **and** a WTS-verified lock latch (`machine.rs:196-260`, solid), so the
residue is a spurious eviction plus a log line. **Fix.** Refuse on `None`. **Confidence:** high
(code); reachability needs a failing WTS query. **Verify by:** unit test with `own_session = 0`.

## SA-9 — INFO — the flyout re-unlocks the whole store on every status change
`WM_APP_STATUS` → `refresh_panel` → `on_panel_open` → `panel_names` (`helper.rs:409-416`) opens the
store, unwraps the DPAPI blob and scans every block on each push/evict/status update and each copy,
even while hidden. Correct (the key is dropped at once) but it multiplies key residency and lets a
running `wsecret set` race the flyout for the store. **Fix.** Refresh on show only; cache names.

## What is solid
* **The agent endpoint is not steerable and not squattable.** `agent_path()` reads `SSH_AUTH_SOCK`
  **and** `WSECRET_SSH_AUTH_SOCK` and ignores both (`agent.rs:105-113`); the default pipe needs the
  `ssh-agent` service `RUNNING` (`sys/windows.rs:283-352`); a non-default endpoint needs a
  per-invocation flag; `push::PipeAgent` hard-wires `connect_default` (D16), pinned by
  `default_path_…`, `r4_01_…`, `sec_r1_h02_the_default_endpoint_requires_the_agent_service`.
* **The pipe authorization assumption is stated and bounded** — `README.md:16-21`, D1/D2,
  `SSH-ON-WINDOWS.md` §2/§2.1, `SECURITY-R1` §4.1-2: any same-user process (and, via the
  `AU:0x12019b` pipe DACL, any authenticated account) can *use* a loaded key with no prompt, and
  eviction is the only bound. Unstated: how weak that bound is in practice (SA-3, SA-6) and that a
  hidden flyout can disclose a password (SA-1).
* **Push/evict invariants hold:** only blobs *this* process added are removed (`push.rs:196-300`);
  pre-existing keys survive; a failed removal is retried (`run_evicting`, `helper.rs:317-360`);
  `Drop` evicts as a last resort; R3-9 reconcile and R3-13 no-duplicate are pinned; double eviction
  is impossible (`mem::take` + `already_removed`); idle/lock paths are idempotent and fail-closed.
* **The state machine resists forged session messages:** an `UNLOCK` needs our session, a
  WTS-verified unlocked state and a WTS-verified lock latch (R3-H-01/R4-02); evictions always pass.
* **DPAPI handling:** `Sealed` binds `master` + `opslimit` (swapped store refused); the blob file is
  created `CREATE_NEW` with `D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)` and moved into place
  (torn-write safe, D14); DPAPI's own plaintext allocation is volatile-wiped before `LocalFree`.
* **Clipboard policy:** 30 s, SHA-1 fingerprint, constant-time compare, clears only its own text, the
  three Win+V/cloud exclusion formats, UTF-16 buffer wiped (`wsecret-ops/clipboard.rs`).
* **Memory hygiene on the key path:** request body, frame, `SshKey` (volatile `hydro_memzero`),
  `StoredKey.private_blob`, sealed plaintext are `Zeroizing`; `Debug` redacts; test fakes never print
  recorded requests; no key name or secret reaches an error or a log except `--verbose` names.
* **Hostile-agent handling:** 1 MiB frame cap before allocation, 4096-identity cap, typed errors on
  every truncation/mutation, algorithm-pinned `SIGN_RESPONSE`, bounded reads via `PeekNamedPipe`
  (writes documented unbounded). The session links no UI toolkit and no third-party crate.

## Needs proof
1. **Is the message-only tray window reachable from another process?** `FindWindowExW(HWND_MESSAGE,
   …)` returned `0` for every class from a 64-bit PowerShell probe, yet `tray_window_exists()`
   (`sys.rs:2277`, the R3-L-04 mitigation) relies on that call. Either message-only windows are not
   enumerable cross-process on this build (SA-1's *open-the-flyout* step is then unreachable and
   R3-L-04's check inert) or my probe was wrong — a 20-line Rust probe settles it.
2. **Cross-account use of a pushed key** (the `AU` DACL): reasoned only; needs a second local account.
3. **SA-3 facet 1** (keys loaded while locked): needs `LockWorkStation()` on a test box.
4. **SA-5b** (stale DPAPI blob): reasoned from `Sealed::matches`; needs a re-encrypted fixture store.
5. **Resident-helper memory once DPAPI-unlocked:** the key is re-derived per panel/copy and dropped,
   but the intermediate copies were not re-scanned (R4-06 territory).
