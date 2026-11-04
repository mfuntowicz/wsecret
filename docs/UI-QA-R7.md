# UI-QA-R7 — independent verification of the Windows Hello unlock plate (`DEVIATIONS.md` D41)

Verifier pass over the plan step 3 work ("hello-app"). Read order: `docs/WINDOWS-HELLO-PLAN.md`
step 3 (and the step table), `docs/DEVIATIONS.md` D40 / D41 / D29 (+ its amendment), `docs/RUNBOOK.md`
§5.1, `docs/APP-UX.md` §1.1 / §5.1 / §7, `docs/UI-QA-R6.md`, then the code —
`crates/wsecret-ops/src/hello.rs` (the contract), `crates/wsecret-app/src/ui/{shell,views,widgets}.rs`
+ `crates/wsecret-app/src/vault.rs` (the plate) — then `docs/evidence-ui-after/` and this pass's own
re-capture. No git command was run; no dependency was added; no `unwrap`/`expect`/`panic!` outside
`#[cfg(test)]` (grep over `vault.rs`, `shell.rs`, `views.rs`, `widgets.rs` — only `vault.rs:676`
`mod tests` and the `tests/` files hit); no secret material was printed or logged by this pass or
found in any message/`SMOKE` line. Every gate below was run by this pass on the tree as delivered
(this pass made **no code change** — see §6).

Re-capture: `docs/evidence-ui-after/r7-hello-verify/verify-hello-{usable,enrolled,gone}.png`,
fixture store `C:\Users\momo-\AppData\Local\Temp\ui-vaults\store`, passphrase `hunter2`,
`wake.ps1` → `--smoke` → `wake.ps1` → `shotbytitle.ps1 wsecret <out>` (the repo's own scripts,
`-ExecutionPolicy Bypass`), 15 s hold (`WSECRET_SMOKE_HOLD_MS=15000`) so the grab lands on the
lock screen after `WSECRET_SMOKE_ACTION=lock` returns there. All three grabs are non-black and
pixel-match the published `hello-{usable,enrolled,gone}.png` in content.

## 1. Gates (run by this pass)

| Gate | Result |
|---|---|
| `cargo test --workspace` | **PASS** — every `test result:` line `ok`, 0 failed (wsecret-app 99 unit + 5 `output` + 3 `subsystem` + 3 `ui-fixes`, wsecret-ops 37, wsecret-session 132 + integration suites, doc-tests green) |
| `cargo clippy --workspace --all-targets -- -D warnings` | **PASS** — no warning, no error |
| `cargo fmt --all --check` | **PASS** |

## 2. Contract — the plate follows `hello::status` (check 2)

| # | Check | How verified (file:line) | Result |
|---|---|---|---|
| C1 | plate renders **only** when `hello::status` says usable | `shell.rs:2124` `hello_plate` returns `Usable` iff `status.usable()` (`hello.rs:449`); a sidecar alone never shows it; tested against injected `Status` values in `shell.rs:2958` `the_plate_follows_the_injected_hello_status` (gate not proven, substituted key, foreign blob, missing/torn blob ⇒ no plate) | **PASS** |
| C2 | `WSECRET_SMOKE_HELLO=enrolled\|usable\|gone` renders as documented | `shell.rs:2144` `forced_hello_state` (`usable`→plate, `enrolled`→no plate / form exactly as it was, `gone`→key-gone line); read only under `--smoke` (`shell.rs:1712`) and it pins the state against the real probe (`shell.rs:1786`); all three states re-captured by this pass (§4) and identical to the published evidence | **PASS** |
| C3 | `WSECRET_SMOKE_ACTION=hello` runs the same pipeline as a real unlock | `shell.rs:1008` `start_hello_unlock` is the one function both paths use; smoke branches to `vault.rs:186` `hello_unlock_simulated`, both end in `Msg::Unlocked` → `finish_unlock` → `apply_unlock` (`shell.rs:1130`/`1170`); `tests/output.rs:276` pins that no new `SMOKE …` line exists (shape byte-identical) | **PASS** |
| C4 | a failure lands on the inline error line, passphrase form stays usable | `finish_unlock`'s `Err` arm (`shell.rs:1150`): `unlocking = false`, `unlock_error = Some(error)`, passphrase kept; the view renders it in `DANGER` (`views.rs:298`) and the box/`Unlock` are untouched; per-cause voice `vault.rs:196` `hello_failure` (8 causes + non-exhaustive catch-all), each naming "type the passphrase", key-loss ones naming `wsecret-session --enrol-hello`; pinned by `vault.rs:915` | **PASS** |
| C5 | the real unlock path runs off the UI thread with an HWND | `hello::unlock` (`hello.rs:615`) runs inside `context.spawn_background` (`shell.rs:1050`), `hwnd` from `sys::find_own_window` (`shell.rs:1029`), `GateCheck::RequirePerUse` only (`vault.rs:150`) | **PASS** |

## 3. Safety (check 3)

| # | Check | How verified (file:line) | Result |
|---|---|---|---|
| S1 | the Hello `StoreKey` is wiped like the passphrase path | `hello::unlock` returns `StoreKey` (a `Zeroizing<[u8; 32]>`, `wsecret-core/src/key.rs:27`) built from `Zeroizing<Vec<u8>>` plaintext (`hello.rs:1277`, `hello.rs:647`); the app stores it only in `vault.rs:33` `Session.key: StoreKey` — the same type the passphrase path uses; `StoreKey`'s `Debug` is `StoreKey(<redacted>)` | **PASS** |
| S2 | no key material in any message, error or `SMOKE` line | `hello::Error` carries static text + `ncrypt` status codes only (`hello.rs:120` docstring); `Blob`/`Enrolment` `Debug` print lengths/fingerprint only (`hello.rs:327`/`350`); `hello_failure`'s strings contain no dynamic secret; the only `println!`s are the pre-existing `SMOKE …` measurements (path, counts, ms) and `SMOKE legacy_passphrase=true` | **PASS** |
| S3 | `Lock` clears the key regardless of source | `finish_lock` (`shell.rs:1537`) drops `self.session` (⇒ `StoreKey` wipe) and clears the passphrase, whatever unlocked it; re-seeds the key-gone sentence (`shell.rs:1114`); pinned by `the_lock_screen_state_after_a_simulated_hello_unlock` (`shell.rs:3114`) | **PASS** |
| S4 | no Hello unlock without a user action | the only `Msg::HelloUnlock` sources are the plate click (`views.rs:245`) and the smoke action (`shell.rs:1993`, `input.smoke` only); start-up runs `probe_silent_unlock` (`shell.rs:2112`) which only calls `hello::status` metadata via `vault.rs:134` `hello_probe` — no prompt, no key; `the_probe_decides_the_plate_and_never_unlocks` (`shell.rs:3078`) pins it | **PASS** |
| S5 | session helper + tray flyout untouched (decision 3) | `unlock::select` (`wsecret-session/src/unlock.rs:529`) cannot return Hello — `step5_*` pins at `unlock.rs:867+`; no Hello reference anywhere in `tray.rs`; the flyout has no unlock path change | **PASS** |
| S6 | `PasswordBox` still uses D29's two-way binding | `views.rs:282` `.password(self.passphrase.to_string())` + `views.rs:287` `on_password_changed` → `Msg::PassphraseChanged(Redacted(value))`; the echo is a no-op (`shell.rs:1073` `apply_passphrase_changed`); `tests/ui-fixes.rs:122` `d29_the_password_box_stays_two_way_bound` pins one `.password(` write, the read half, and forbids `.password_optional(` | **PASS** |

## 4. Visual (check 4) — this pass's own grabs, all three states

| # | Check | Result |
|---|---|---|
| V1 | the plate reads as part of the form | **PASS** — `verify-hello-usable.png`: one quiet (subtle-resource) full-width row on the same column as the well and `Unlock`, 32 DIP (`tokens.rs:108` `CONTROL_H`), directly above the `Passphrase` label. Note: the form is 388 DIP since D31 ("the 330 cap deleted"); the plate spans exactly that column — the brief's "330 DIP form" is the pre-D31 width |
| V2 | the label is human | **PASS** — `Unlock with Windows Hello` (content *and* `automation_name`, `views.rs:248`) |
| V3 | the 'gone' state explains the fallback | **PASS** — `verify-hello-gone.png`: no plate, the inline `DANGER` line reads `Windows Hello cannot unlock this vault: the enrolled key is gone (TPM clear, PIN reset or --hello-remove). Type the passphrase — run wsecret-session --enrol-hello to enrol again.` (`shell.rs:2156`) — reason + passphrase + re-enrol, in DANGER like every other failure line |
| V4 | the 'enrolled' (hidden) state leaves the form alone | **PASS** — `verify-hello-enrolled.png`: byte-for-byte the plain form (label, well, `Unlock`), no plate, no line |
| V5 | the note rewrite is honest | **PASS** — `silent_note` (`shell.rs:2168`) says exactly the three documented cases: Hello usable → `Unlock with Windows Hello is available.`; a stale `<store>.unlock.dpapi` beside the store → named honestly (Hello enrolment deletes it, a refused one leaves it, weakest-tier consequence, `shell.rs:2187`); otherwise `No silent unlock: the passphrase is always required.` Both old lies are test-forbidden (`shell.rs:3037`). The note is a tooltip (invisible in grabs by definition) — pinned by `widgets.rs:806/817` |

## 5. Docs (check 5)

| Doc | Agrees with the code? | Notes |
|---|---|---|
| `DEVIATIONS.md` D41 | **YES** | the three-state table, the quiet-plate rule, the failure voice, the note's three cases, the smoke hooks, the 7 named tests, the file list (`sys.rs` really lost `dpapi_roundtrip_ok` + its `crypt32` decls — grep: gone) all match the tree line for line |
| `RUNBOOK.md` §5.1 | **YES** | tier description, sidecar name/location, the fallbacks table and "the logon helper is not Hello-aware" match `hello.rs` + `wsecret-session`; see O-2 for one wording nit |
| `APP-UX.md` §1.1 / §5.1 / §7 | **YES** | the Hello flow, the `hello` action and `WSECRET_SMOKE_HELLO` rows, and the rewritten silent-unlock row ("the app never unlocks itself: Hello is per-click") match `shell.rs`/`vault.rs` |
| `docs/evidence-ui-after/README.md` | **YES** | the capture commands worked verbatim for this pass; the per-file claims match the three grabs; the tooltip pins it names exist in `widgets.rs` |
| `WINDOWS-HELLO-PLAN.md` step 3 | **YES** | `done (D41)` and its "7 new tests" match D41's enumerated tests; step 6 correctly still `partial` (owner sign-off) |

## 6. Defects, fixes, and what was left

**Fixed: nothing.** This pass found no wrong visibility condition, no unclear label/tooltip, no
missing error voice and no doc/code mismatch that a small safe edit could improve — the tree as
delivered is internally consistent and matches its documentation, so no edit was made (and the
gates in §1 are the gates of exactly that tree).

Two observations, deliberately **left** (neither is a behaviour defect; both are wording/strictness
judgements inside D40's frozen `wsecret-ops` contract, which D41 pins `wsecret-app` to):

| # | Where | What | Why left |
|---|---|---|---|
| O-1 | `crates/wsecret-ops/src/hello.rs:449` `Status::usable()` | a key whose public blob cannot be exported (`KeyStatus::Present { fingerprint: None }`) passes `usable()` because the rule is `fingerprint_matches() != Some(false)` ("unknown" ⇒ not disproven), while `usable()`'s docstring and D41 say "the key matches its fingerprint". Worst case: the plate renders and the click fails with the `Ncrypt` voice ("exporting the public key failed …") + the passphrase fallback | fails **safe** — `hello::unlock` (`hello.rs:615`) strictly requires the export and the match before any prompt, so no unlock can happen on an unverified key. Changing `usable()` would alter D40's frozen status semantics (also read by `wsecret-session --hello-status`) and change when the plate appears — an owner decision, not a verifier's small fix |
| O-2 | `shell.rs:2156` `key_gone_line`, `vault.rs:203` `hello_failure(KeyGone)`, `hello.rs:161` `Error::KeyGone` | the parenthetical `"(TPM clear, PIN reset or --hello-remove)"` lists `--hello-remove` as a *cause* of the key-gone state, but `--hello-remove` also deletes the sidecar (D40), so it cannot itself leave "blob present, key gone" | the sentence mirrors D40's frozen ops-layer text exactly (one voice across app/CLI), the remedy named is correct in every case, and `RUNBOOK.md` §5.1's table lists the causes correctly. Changing the app copy alone would split the voice; changing `hello.rs` is out of scope ("D40 untouched") |

Nothing else was found: the visibility condition is exactly `hello::status`-`usable()`, the three
forced states render as documented, the smoke action is the real pipeline, failures never dead-end,
`StoreKey` is wiped on every path, no key material can reach a message or log, `Lock` clears
whichever key opened the vault, and no Hello prompt can appear without a click.

## 7. Owner must still verify on real Hello hardware (no TPM path exists in this harness)

1. A real plate click: the Windows Security dialog reads "wsecret wants to unlock your secret store"
   (`hello.rs:93` `USE_CONTEXT`); **cancelling** leaves the passphrase form usable with the
   "cancelled" sentence; **approving** opens the vault (list, vault chips, groups).
2. **Two consecutive clicks both gesture** (per-use gate, no caching) — D40 checklist 4.
3. Face auto-consent stays as documented (RUNBOOK §5.1: a gate, not biometric protection).
4. `--hello-remove` with a stale sidecar shows the 'key gone' line; `--enrol-hello` brings the plate
   back.
5. After reboot/sign-out (and after a Windows update) the gate readback still fails closed
   (D40 checklist 7).
6. The capture-exclusion eyeball on the unlock path still holds (this pass's smoke grabs show
   `capture_excluded=false`, which is the documented smoke exception, not the production path).
