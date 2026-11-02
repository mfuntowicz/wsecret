# REVIEW-R3 — first-ever correctness review of `wsecret-session` and `wsecret-app`

Reviewer role: ROUND-3 CORRECTNESS (no code changed). Repo at HEAD `8445c78`.
Scope: line-by-line review of `crates/wsecret-session/src/*.rs` (14 files, ~5 400 lines incl. tests)
and `crates/wsecret-app/src/**/*.rs` (9 files, ~3 500 lines incl. tests). Nobody had reviewed these
crates before. References read first: `PROJECT.md`, `docs/V1-ACCEPTANCE.md`, `docs/DEVIATIONS.md`
(D2/D13/D16), `docs/RUNBOOK.md`, `docs/APP-UX.md`, `docs/REVIEW-R2.md`. Cross-checked the shared
prompt/line-validation code against `crates/wsecret-cli/src/term.rs` and `crates/wsecret-core`
(read-only, out of scope except where the new crates copy behaviour from them).

---

## (a) Verdict

**FIX-FIRST**

The architecture is genuinely good: the state machine and push engine are pure and testable,
eviction is by *accepted public blob* (not by name, not by intent), the DPAPI blob is bound to the
store header, the DACL is applied at file creation, and the app keeps decrypted secrets out of the
reactor state almost everywhere. But one functional break (the console passphrase prompt hashes the
line *including its CRLF*, so the interactive passphrase tier derives the wrong key every time) and
two lifecycle holes (a failed eviction is never retried and leaves keys in the machine-wide agent
while everything says "locked"; `--once` can exit with keys pushed on one error path) must be fixed
before this ships as the thing that owns SSH-key custody.

Finding counts: **0 BLOCKER · 3 MAJOR · 3 MEDIUM · 10 MINOR · 3 NIT**.

---

## (b) Findings

### MAJOR

**R3-1 — the console passphrase prompt hashes the line ending; every interactive console unlock
fails with "wrong passphrase".**
`crates/wsecret-session/src/unlock.rs:281-295` (`console_prompt`: `Ok(Zeroizing::new(line))` with
no validation/stripping), `crates/wsecret-session/src/sys.rs:900-926` (`Console::read_line`, whose
own doc says "Read one line … **including its CRLF**", returns `text.into_bytes()` raw).

`ReadConsoleW` with `ENABLE_LINE_INPUT` returns the line **including** the `\r\n` the console host
appends on Enter. The stdin path strips it via `sys::validate_line` (`sys.rs:1815`, whose comment
even says "A Windows console hands back CRLF … strip it so the same passphrase hashes identically
on both") — but the console path never calls `validate_line`. So `PassphraseProvider::unlock`
(`unlock.rs:470`) derives from `b"<passphrase>\r\n"`, `store.count(&key)? == 0`, and the user is
told `the passphrase decrypted nothing in this store; check it and try again` — for the *correct*
passphrase. Consequences: RUNBOOK §2.2's manual first-run flow and F5/F8's "unlock at logon, one
prompt with the passphrase tier" fail on any real console (the `Run`-key/autostart case gets a
console too). It was never caught because every scripted run uses `SECRET_NO_CONSOLE=1` (stdin
path) per the automation rule. The console path also skips upstream `s_input`'s `InputTooLong` /
`InvalidInput` checks that `validate_line` implements.
Minimal fix: in `console_prompt`, run `line` through `sys::validate_line(&line, max)` (mapping
`InputTooLong`/`InvalidInput`/`InputClosed`), exactly like `stdin_prompt` does; add a unit test that
feeds `b"pw\r\n"` through the strip and asserts the derived key equals the one from `b"pw"`.
Cross-crate note (out of scope, not counted): the identical unstripped pattern is in
`crates/wsecret-cli/src/term.rs:144-169` — REVIEW-R2 discussed ReadConsoleW's `\r` (R2-6) but did
not catch that the console path never strips it. Worth a follow-up round on the CLI.

**R3-2 — a failed eviction is terminal: keys can sit in the agent while the machine, the tray and
the shutdown path all say "locked" (and never retry).**
`crates/wsecret-session/src/helper.rs:244-254` (`run`), `:290-293` (UnlockFailed branch: rollback
error swallowed by `let _ = self.do_evict()`), `:326-327` (`do_evict`: `self.push.evict(...)?`
propagates *before* the `KeysEvicted` event is applied), `crates/wsecret-session/src/machine.rs:266-288`
(`UnlockFailed` and `Lock|Logoff|Disconnect|Idle` zero `keys_loaded` and set `Locked` *before* the
driver runs the evict effect).

The sequence that breaks the core invariant ("`state == Locked` ⇒ nothing we pushed is in the
agent"):

1. keys are pushed (`Unlocked { keys }`), or a partial push exists;
2. `Lock`/`Logoff`/`Idle`/`UnlockFailed` arrives → `machine.apply` sets `Locked`, `keys_loaded = 0`,
   emits `Evict`;
3. `push.evict` fails mid-batch (transport error, protocol `AgentFailure`, timeout) — failed blobs
   stay recorded in `push.pushed` (correct), but the machine has already forgotten them;
4. every later `Lock`/`Logoff`/`Idle`/`WM_DESTROY` → `machine.apply` returns **no effect**
   (`was_unlocked == false && had == 0`) → `do_evict` is never called again.

So a transient agent error during eviction leaves one or more private keys usable in the
machine-wide agent (RUNBOOK §7 residual risk 2: *any* process of any user can use them) while the
tooltip says `locked`, through Quit and process exit. The only rescues are the manual tray
"Unload keys" (which calls `do_evict` unconditionally) or a full unlock→lock cycle. The
UnlockFailed rollback (`helper.rs:293`) additionally swallows the eviction error without reporting
it, so the user is never told the rollback did not complete.
Minimal fix: make eviction unconditional wherever it is required — in `Helper::lock`, `unload_keys`
and the exit paths call `self.do_evict()` whenever `!self.push.is_empty()`, regardless of the
machine's effects (and surface its error); in `do_unlock`'s error branch, report a failed rollback
loudly (it means keys are still live).

**R3-3 — `--once` does not evict on every exit path: `print_identities` failing leaves the pushed
keys in the agent after the process exits; there is no `Drop`-guard.**
`crates/wsecret-session/src/main.rs:255-265` (`once`: `let report = helper.unlock()?; …
print_identities(&mut helper)?;  let evicted = helper.lock()?;`), and no `impl Drop for Helper`
anywhere in `crates/wsecret-session/src/helper.rs`.

`print_identities` (`main.rs:274`) fails whenever `SSH2_AGENTC_REQUEST_IDENTITIES` fails (pipe
blip, agent restarting). The `?` returns from `once()`, `main` prints the error and exits 1 —
`helper.lock()` is never reached, the keys pushed one line earlier stay in the agent, and nothing
will ever remove them (the process is gone and only this process knew the blobs). Same for a panic
between `unlock` and `lock` (no unwinding guard). The question "does `--once` evict on every exit
path including errors and panics" is therefore **no**.
Minimal fix: restructure so eviction is unconditional — `let shown = print_identities(&mut helper);
let evicted = helper.lock(); shown?; …` — and/or give `Helper` a `Drop` impl that best-effort calls
`push.evict` when non-empty (that also fixes R3-2's exit path).

### MEDIUM

**R3-4 — the DPAPI out-blob is `LocalFree`d without wiping: the 32-byte store key is left in the
freed heap block.**
`crates/wsecret-session/src/sys.rs:545-590` (`dpapi_unprotect`: `std::slice::from_raw_parts(
output.pb_data, …).to_vec()` copies the plaintext, then `LocalFree(output.pb_data.cast())` at
`sys.rs:582` releases the block *with the key material still in it*). The `Zeroizing` copy is
wiped, but DPAPI's own allocation is not, so `heap` residue of the store key survives until the
allocator reuses the block (pagefile/hiberdump exposure — the exact class of risk D4/SECURITY-R1
M-01/M-02 mitigate elsewhere). The `description` out-string is not secret; the *protect* out-blob
is ciphertext — only `dpapi_unprotect` matters.
Minimal fix: before `LocalFree`, volatile-zero `output.cb_data` bytes at `output.pb_data` (the
crate already has the pattern: `wipe_utf16` in `wsecret-app/src/sys.rs:263` / `hydro_memzero` in
core); do it on the failure path too if `pb_data` is non-null.

**R3-5 — interactive capture exclusion is fail-open and silent, and F7's "PrintWindow test" does
not exist.**
`crates/wsecret-app/src/ui/shell.rs:845-860` (`probe_window`:
`let capture_excluded = if smoke { false } else { sys::exclude_from_capture(hwnd).is_ok() };`).

If `SetWindowDisplayAffinity` (or its read-back) fails in interactive mode, the boolean is stored
in `WindowReady.capture_excluded` and then **never used** (it is only printed by the smoke path,
`shell.rs:393`). The vault goes on to show secrets in a fully capturable window with no status-bar
warning and no refusal. F7 says "screenshot protection **on**"; a silent fail-open is the wrong
default for the one window that shows `Copy secret`/`Reveal` content. Also, `V1-ACCEPTANCE.md` F7
asks for "`WDA_EXCLUDEFROMCAPTURE` asserted by a `PrintWindow` test" — no such test exists in the
repo (see §f); the "Measured" table in `APP-UX.md` §3.1 is a manual run.
Minimal fix: when `!capture_excluded && !smoke`, set a loud status/InfoBar ("screenshot protection
FAILED — secrets are capturable") or refuse to unlock; add the promised `PrintWindow`-returns-black
check as a `#[ignore]`-able live test in `wsecret-app/tests/`.

**R3-6 — messages in flight deliver decrypted secrets after "Lock vault".**
`crates/wsecret-app/src/ui/shell.rs:505-521` (`finish_reveal`: opens the reveal window for
`RevealInput { secret: SecretText, … }` unconditionally), `:454-477` (`finish_copy`: writes the
secret to the clipboard and arms the 30 s clear unconditionally), vs `:537-560` (`finish_lock`
drops the session first).

Sequence: click **Reveal…** (or **Copy secret**) → background task decrypts → click **Lock vault**
→ `Msg::Locked` processed, `session = None` → `Msg::Revealed`/`Msg::Copied` arrive and still show /
copy the secret while the app is "locked". The in-flight task also holds an `Arc<Session>` clone,
so the store key survives the lock until the task ends (bounded, but contradicts
`APP-UX.md` §4's "Lock drops the session and the key material locally **first**"). `Msg::Ticked`
and `Msg::Refreshed` are handled safely (selection cleared / names only).
Minimal fix: epoch/generation counter bumped by `finish_lock`; `finish_reveal`/`finish_copy` drop
results whose epoch ≠ current (or simply require `self.session.is_some()`).

### MINOR

**R3-7 — `<store>.unlock.dpapi` is not written atomically, and re-enrol deletes the old blob
before the new one exists.**
`crates/wsecret-session/src/sys.rs:598-660` (`write_private_file`: `remove_file` →
`CreateFileW(CREATE_NEW)` → `write_all` → `sync_all`; no temp+rename). The DACL question is fine
(see §d), but a crash between `write_all` and `sync_all` leaves a *truncated* blob at the final
path; the next logon unlock fails with `unwrapping the store key`/`wrong length` until the user
re-runs `--enrol-dpapi` (the error text does not say that — R3-16). And if the create fails after
the `remove_file`, the previous enrolment is gone. Fix: write to `<path>.tmp` (same DACL), then
`MoveFileExW(..., MOVEFILE_REPLACE_EXISTING)`; only then delete nothing.

**R3-8 — autostart: a pre-existing `Run` value named `wsecret-session` is clobbered and deleted.**
`crates/wsecret-session/src/autostart.rs:55-73` (`install_as` → `registry_set_string`, which is a
plain `RegSetValueExW` overwrite; `uninstall_value` deletes unconditionally). The quoting is
correct (see §d), but "uninstall removes exactly the value it added" is false if the value
pre-existed (e.g. an older install from another path): install overwrites it without recording
what was there, uninstall removes it even if the current data is not ours. Fix: refuse to install
when the value already exists and its data differs (or store a backup value); have uninstall only
delete when the data matches `command_line(current_exe, …)`.

**R3-9 — resident mode never notices that the agent service restarted (keys silently gone).**
`crates/wsecret-session/src/push.rs:198-226` (evict treats missing blobs as "already gone" —
correct) and `helper.rs` (nothing reconciles proactively). After `Restart-Service ssh-agent` the
helper keeps reporting `unlocked, 2 keys` while the agent holds nothing; SSH fails at auth time
with no hint, and the keys are only re-pushed on the next session-unlock/relock or manual
"Load keys". The idle `tick` (`helper.rs:230`) runs every 30 s and could cheaply call
`agent.identities()` to refresh the count. Fix: reconcile in `tick` (and fix the stale tooltip);
RUNBOOK should mention the behaviour.

**R3-10 — the TOTP tick chain multiplies: one extra task chain per `Select`/`Refresh` on the same
TOTP entry, never converging.**
`crates/wsecret-app/src/ui/shell.rs:275-297` (`schedule_tick` spawns a chain unconditionally),
`:596-608` (`apply_tick` re-arms one chain per accepted tick), `:683-710` (`Msg::Select` and
`Msg::Refreshed` both call `schedule_tick` while the old chain is still sleeping). Clicking the
same TOTP row or **Refresh** N times leaves N concurrent 1-second chains (N `totp` decrypts per
second for as long as the entry is selected), each holding an `Arc<Session>`. Not "a task per
second" of unbounded growth — the count is stable per chain — but it accumulates one chain per
interaction. Fix: a single `AtomicBool`/generation per selection; only re-arm if this chain is the
current one.

**R3-11 — app exit before the 30 s timer leaves the copied secret on the clipboard forever.**
`crates/wsecret-app/src/ui/shell.rs:454-472` (timer is a sleeping `spawn_background` task) —
nothing runs at window close to clear a pending copy (`finish_lock` even nulls `clipboard_stamp`,
though the timer itself is independent and would still clear). Close the window at t=5 s after a
copy and the secret sits on the clipboard until something else overwrites it; `APP-UX.md` §3.2's
"mitigation, not a guarantee" does not mention this case. Fix: keep the pending stamp in a
process-wide slot and run `clear_if_unchanged` once during teardown.

**R3-12 — non-wiped `String` copies of secrets are handed to the toolkit on every render, and the
passphrase travels in a plain `String` message.**
`crates/wsecret-app/src/ui/reveal.rs:217` (`self.secret.to_display_string().to_string()` — the
`Zeroizing<String>` is immediately cloned into a plain `String` owned by the `TextBlock` property
until the next diff), `crates/wsecret-app/src/ui/views.rs:63` (`PasswordBox::…password(
self.passphrase.to_string())` — the same for the *passphrase*, per frame), `shell.rs:180`-area
(`Msg::PassphraseChanged(String)` — unzeroized). The toolkit's own copies are inherent to showing
text in WinUI, but these extra Rust-side copies are avoidable residue in the process that PROJECT §3
says wipes everything. Fix: accept `Into<String>` from `Zeroizing` once per value change (cache the
rendered string in wiped state), and make `PassphraseChanged` carry `Zeroizing<String>`.

**R3-13 — `PushEngine::pushed` can hold the same blob twice after an agent restart + reload,
which makes the later evict fail spuriously and keeps a stale record.**
`crates/wsecret-session/src/push.rs:174-186` (`load` appends to `self.pushed` without checking
whether the blob is already recorded) + `:198-226` (`evict` snapshots `held` once; the duplicate
iteration finds the blob still in the snapshot and calls `remove` again → OpenSSH answers
`SSH_AGENT_FAILURE` for a missing identity → the duplicate goes to `failed`, the whole evict
returns `Err`, `pushed` keeps a stale blob). Scenario: unlock (push A) → agent restarts →
"Load keys" (re-adds A, `pushed = [A, A]`) → Lock errors and reports a failure while A is in fact
gone. Fix: skip `push` when `self.pushed.contains(blob)`, or dedupe in `evict` (track removed
blobs in a local set).

**R3-14 — `load_keys` failure leaves a partial push un-rolled-back and undercounts the tray.**
`crates/wsecret-session/src/helper.rs:201-215` + `:342-360` (`unlock_and_push`'s `push.load(...)?`
propagates a mid-batch failure without the `do_evict` rollback that `do_unlock` performs).
The blobs *are* tracked and will be evicted on the next lock (so no leak), but the machine's count
is now wrong (`KeysLoaded` is not sent) and the behaviour is inconsistent with the documented
"fail closed" rule. Fix: on error in `load_keys`, run the same `do_evict` (or send
`KeysLoaded { keys: self.push.len() }` on the error path).

**R3-15 — the "it will be echoed" warning is missing on the `SECRET_NO_CONSOLE` path.**
`crates/wsecret-session/src/unlock.rs:265-321` (`warn_fallback` is only called from the
console-*failure* fallback at `:316`; the `no_console` arm at `:313` reads stdin silently). Same
shape as REVIEW-R2's R2-4 in the CLI — a passphrase typed on a terminal that happens to have
`SECRET_NO_CONSOLE=1` is echoed into scrollback. Fix: call `warn_fallback("SECRET_NO_CONSOLE is
set")` when `io::stdin().is_terminal()` before `stdin_prompt`.

**R3-16 — a corrupt/truncated DPAPI blob produces an unactionable error and no hint of the
`--passphrase` escape.**
`crates/wsecret-session/src/unlock.rs:231-245` (`DpapiProvider::unlock` maps a read/unprotect
failure to `Error::io("reading/unwrapping the DPAPI unlock blob", …)`). Combined with R3-7's torn
write this is exactly the state a crash can produce; the logon user is stuck unless they already
know `--passphrase`. Fix: recognise unprotect/length failures as `Error::SealedBlob` with
"re-run --enrol-dpapi or use --passphrase".

### NIT

**R3-17 — tray icon is deleted after the window is destroyed in the normal Quit path.**
`crates/wsecret-session/src/sys.rs:1281-1305` (teardown `NIM_DELETE` runs after the message loop,
by which time `WM_DESTROY`→`PostQuitMessage` has already destroyed the window). Modern Explorer
drops icons whose owner window dies and the `NIM_DELETE` is keyed on the (stale) handle value, so
in practice no ghost icon — but deleting the icon inside `WM_DESTROY` before `PostQuitMessage` is
the belt-and-braces order.

**R3-18 — `Msg::Refreshed` repopulates `names` after a lock.**
`crates/wsecret-app/src/ui/shell.rs:697-712` vs `:537` (`finish_lock` clears the list; an in-flight
refresh restores it). The names are not secrets and are not rendered while `session` is `None`, so
this is state hygiene only — but it blurs "lock drops the vault".

**R3-19 — the machine has no `Unlocking` state; re-entrancy safety is an accident of the driver.**
`crates/wsecret-session/src/machine.rs:244-257` (`UnlockRequested` while a previous unlock is
in flight would return a second `Effect::Unlock`). Harmless today because every effect runs
synchronously on the window's message-loop thread (no worker threads anywhere in the crate —
verified in `sys.rs::run_window` and `helper.rs`), but the doc diagram shows "(unlocking)" as if it
were representable. Fix: a comment or a real third state before anyone adds threading.

---

## (c) The `capture_excluded=false` discrepancy — answered

**Question:** is the main/vault window actually excluded from screen capture, and is the reveal
window the only guarded one? Did the report overstate it?

**Answer: the main window *is* guarded in interactive mode; the reveal window is not the only one.
`capture_excluded=false` in a `--smoke` run is *by design* and is not evidence of a missing guard.
But the report's "capture exclusion proven" is overstated in two respects (R3-5).**

Exactly when `SetWindowDisplayAffinity` is called (evidence):

* `crates/wsecret-app/src/sys.rs:222-244` — `exclude_from_capture(hwnd)` is the only caller of
  `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)`, and it immediately reads the affinity back
  with `GetWindowDisplayAffinity` and fails unless the read-back matches.
* **Main window:** `crates/wsecret-app/src/ui/shell.rs:845-860`, `probe_window(started, smoke)` —
  a background task spawned from `Shell::create` (`shell.rs:628-631`) polls `sys::find_own_window`
  every 10 ms (10 s deadline) and calls `exclude_from_capture` the moment the window titled
  `MAIN_TITLE` is visible. **Except** `shell.rs:850-854`: when `--smoke` is set the call is
  deliberately skipped (`capture_excluded = false`) so the smoke window can be photographed in CI —
  documented in `APP-UX.md` §5.2. Your smoke line `SMOKE … capture_excluded=false` is therefore
  the expected output of that branch, not a regression. In interactive mode the exclusion runs
  before any secret can be on screen (the first screen is the unlock screen; a secret can only
  appear after a KDF unlock that necessarily post-dates the 10 ms probe loop).
* **Reveal window:** `crates/wsecret-app/src/ui/reveal.rs:96-113` — the same `exclude_from_capture`
  (set + read-back) is applied while the window shows a placeholder, and `reveal.rs:186-213` draws
  the secret **only** in the `(None, true)` (guarded) branch; on guard failure the window shows
  "Screenshot protection could not be applied, so the secret is not shown" and closes itself after
  the focus grace. This path is *stronger* than the main window's, not the only guarded one.

Where the report (`APP-UX.md` §3.1, "Measured … main window, interactive run … 0 (solid black)")
overstates: (1) the proof is a manual `PrintWindow` run — the automated `PrintWindow` test that
`V1-ACCEPTANCE.md` F7 prescribes does not exist anywhere in the repo; (2) in interactive mode a
failed `exclude_from_capture` is silently swallowed (`shell.rs:855`), so "proven" is only true for
the run that was measured — the code does not enforce or even report it (MEDIUM, R3-5).

---

## (d) State-machine invariants — what I checked and whether it holds

Checked in `machine.rs`, `helper.rs`, `push.rs` by tracing every event in the alphabet
(`UnlockRequested, SessionUnlocked, Lock, Logoff, Disconnect, Idle, Unlocked{k}, UnlockFailed,
KeysLoaded{k}, KeysEvicted`) through both the pure machine and the driver, including error paths.

| # | Invariant | Holds? | Evidence / counterexample |
|---|---|---|---|
| I1 | Idempotent unlock: two unlocks push once | **yes** | `machine.rs:250-254` (second request → no effect), `push.rs:169-186` + test `a_second_load_does_not_duplicate`; helper `a_second_unlock_does_not_push_twice` |
| I2 | Idempotent lock: two locks evict once; lock/logoff/idle while locked is a no-op success | **yes** | `machine.rs:277-288`; tests `a_double_lock_is_a_no_op_success`, `idle_while_locked_does_nothing` |
| I3 | Never drop a key that was not pushed by us | **yes** | eviction is exclusively from `PushEngine.pushed`, which records only blobs whose `add` returned `Ok` (`push.rs:182`) and skips blobs the agent already held (`push.rs:175-179`); tests `a_key_the_agent_already_holds_is_never_claimed_and_never_evicted`, live test asserts foreign keys survive |
| I4 | Partial push of N keys is rolled back on failed unlock, error surfaced | **mostly** | rollback is attempted unconditionally (`helper.rs:293`, independent of the machine's count — good) and the unlock error is surfaced (notifier + `Err`); **but** a *failed rollback* is swallowed (`let _ =`) and never retried (R3-2), and `load_keys`'s partial push is not rolled back at all (R3-14) |
| I5 | If one key of three fails to push, the other two are evicted, not silently kept | **yes (on the unlock path)** | `push.rs` stops and keeps what it pushed *so the caller can evict it*; `helper.rs` test `a_failed_push_evicts_the_partial_load_and_stays_locked` proves the eviction; on the `load_keys` path they are kept-but-tracked until the next lock (R3-14) |
| I6 | Failed unlock leaves `Locked`, `keys_loaded = 0`, and a later attempt is allowed | **yes** | `machine.rs:266-275`; test `a_failed_unlock_leaves_the_state_locked` |
| I7 | `Unlocked`/`KeysLoaded` counts track what the engine actually holds (not deltas) | **yes** | `helper.rs:281`, `:208` send `self.push.len()` (total), not `added` |
| I8 | Evict when the agent already lost the key (service restart / foreign removal) is idempotent | **yes** | `push.rs:204-207` skips absent blobs, `removed = 0`, no error; test `evict_with_partially_loaded_keys_removes_the_ones_that_are_there` |
| I9 | Logoff before unlock / disconnect / idle never unlock and never evict nothing | **yes** | `machine.rs:277-288` returns no effect when `!was_unlocked && had == 0`; covered by tests |
| I10 | **`state == Locked` ⇒ nothing we pushed is in the agent** | **NO** | R3-2: any failed `do_evict` after the machine transitioned to `Locked` leaves tracked blobs live with no retry path (including at Quit/`WM_DESTROY`); R3-3: `--once`'s `print_identities` error path exits with keys pushed and state whatever it was. Both are error-path-only, which is why the happy-path tests all pass |
| I11 | Unlock-during-evict cannot interleave | **yes (by construction)** | everything runs synchronously on the window's message-loop thread (`sys.rs::run_window` + `window_proc`); `--once` is a single thread. No worker threads in the crate (R3-19 is the caveat if that ever changes) |
| I12 | `pushed` never contains duplicates / stale blobs | **NO (edge)** | R3-13: agent restart + "Load keys" re-records the same blob; the later evict then fails spuriously on the duplicate |
| I13 | Tray/state never claims keys the machine does not count | **yes** | `status()`/`TrayStatus` read the machine; `load_keys` undercount is R3-14's edge only |

App-side "lock" coherence (not the session machine, but the same class): **NO** for in-flight
messages — R3-6.

---

## (e) Process lifecycle, DPAPI, autostart — the direct answers

1. **`--once` evict on every exit path?** No — see R3-3 (error path) and the missing `Drop` guard
   (panics included). Happy path is correct (unlock → print → `lock()` → exit).
2. **Resident + agent restart?** Keys vanish silently; helper never notices (R3-9). Eviction later
   treats them as "already gone" — correct and tested. Mutex: `CreateMutexW` handle is released by
   the kernel on *any* process death (no ownership/wait, so no abandonment semantics) —
   `sys.rs:747-785` is correct. Tray icon: `NIM_DELETE` runs on every exit path after the loop
   (`sys.rs:1292-1297`); ordering nit R3-17; no ghost icon expected on modern Explorer.
   Ctrl-C/console-close → `WM_CLOSE` → `WM_DESTROY` → `on_destroy` → `lock()` (evict) ✓.
3. **DPAPI:** `Sealed` binds header master + `opslimit` (`unlock.rs:95-150`, tested incl. the
   opslimit-mismatch case) — a borrowed blob from another store is refused ✓. Sealed file:
   **not** written atomically (R3-7). DACL: applied **at creation** (`CreateFileW` with
   `SECURITY_ATTRIBUTES` + `CREATE_NEW`, `sys.rs:626-640`) — no world-readable window ✓
   (the delete-then-create race is R3-7's usability edge, not a disclosure). Plaintext wipe:
   `Zeroizing` everywhere on the Rust side ✓, **except** DPAPI's own out-blob (R3-4).
4. **Autostart:** `Run` value is quoted correctly for both paths (`autostart.rs:40-52`; the test
   proves the `C:\Program Files\…` case and a naive-parser round trip) — no unquoted-path LPE.
   Uninstall removes the one value name (`wsecret-session`) ✓ — but a pre-existing value is not
   preserved (R3-8).
5. **App secret lifetimes:** good overall (secrets never returned to the reactor except
   `Msg::Revealed`'s `SecretText`, wiped on drop; clipboard keeps only a SHA-1 fingerprint;
   clear only on match ✓ `clipboard.rs:51-66` — verified: a foreign clipboard is left alone and
   the fingerprint comparison is constant-time). Holes: post-lock delivery (R3-6), exit before
   the timer (R3-11), toolkit `String` copies (R3-12). The TOTP chain does not leak one task per
   second unbounded, but accumulates chains (R3-10). `Msg`/state hygiene is otherwise clean.

---

## (f) Test quality

* **`wsecret-session`:** strong unit layer — `machine.rs` (19 tests), `push.rs` (13, incl. partial
  failure and retry-on-next-evict), `helper.rs` (15 end-to-end fakes), `unlock.rs` (11, incl.
  sealed-blob binding and every truncation of the sealed plaintext). **But there is no adversarial
  enumeration**: no test walks all sequences of length 3 (or 2) over the 11-event alphabet asserting
  I1–I9 mechanically — the current tests are scenario-shaped and all happy-path-or-single-fault,
  which is exactly why I10's error-path violation (R3-2) is invisible to them. Recommend a
  ~30-line exhaustive loop over `Event`×`Event`×`Event` asserting "after each eviction event,
  `keys_loaded == 0`" and "effects contain `Evict` whenever `keys_loaded > 0`", with a fake driver
  that reports `Unlocked`/`UnlockFailed` for `Effect::Unlock`.
* **Live tests** (`tests/live.rs`, 8 tests): genuinely safe and skippable — every agent test adds
  exactly one `wsecret-session-selftest-*` key with a `Drop` guard, asserts foreign keys survive,
  serialises on a mutex, skips with printed reasons; registry tests use a per-PID value name;
  DPAPI/DACL tests use temp dirs. The binary test (`the_binary_unlocks_pushes_prints_and_evicts`)
  runs the real `--once` with piped stdin and checks both output and agent state. Non-destructive ✓.
* **`wsecret-app`:** good unit tests for `vault.rs` (9, real stores in temp dirs), `secret.rs` (5),
  `clipboard.rs` (4, live-but-skippable + `CLIPBOARD_TEST_LOCK`), `sshkeys.rs` (3), `cli.rs` (5),
  `sys.rs` (2). **Everything UI is smoke-only**: `ui/shell.rs`, `ui/reveal.rs` and the window path
  of `views.rs` have *zero* tests (no `tests/` dir at all); paint, capture exclusion, focus-hide,
  TOTP ticking and the smoke knobs are only exercised by the manual `--smoke` /
  `WSECRET_SMOKE_ACTION` runs. The promised F7 `PrintWindow` test is absent (R3-5). The one
  prompt-pipeline test gap that let R3-1 through: `PassphraseProvider` is tested only through
  `FakePrompter`, which never produces a CRLF line ending.

---

## (g) Commands / method

Read every file listed in the scope above (and `wsecret-cli/src/term.rs`, `wsecret-cli/src/sys.rs`,
`wsecret-core/src/store.rs` read-only for cross-checking the shared prompt/derive code). No code
changed, no binaries driven (this round was static analysis of code paths plus the committed test
suites' claims; the R2-style live drive of the console passphrase path is the one experiment worth
running to confirm R3-1 — type the passphrase at a real `CONIN$` prompt and watch
`the passphrase decrypted nothing`).

**Model:** this session ran as the pi coding agent (harness `AI_AGENT=pi`, `PI_CODING_AGENT=true`).
`PI_MODEL` is **not** set in this environment and the harness does not expose a model identifier to
me, so I cannot state the exact model honestly beyond "self-reported pi/GPT-class"; treat any more
specific claim as unverifiable.

## (h) Priority order for the fixer

1. `R3-1` (MAJOR — the interactive passphrase tier derives the wrong key on every console unlock)
2. `R3-2` + `R3-3` (MAJOR — keys can outlive the "locked" state and the process)
3. `R3-4` (store key in freed DPAPI heap), `R3-5` (silent fail-open of screenshot protection),
   `R3-6` (secrets delivered after Lock)
4. `R3-7`/`R3-16` (blob atomicity + actionable error), `R3-13`, then the remaining MINORs/NITs.
