# UI-AUDIT-R2 — independent re-audit of the post-audit UI fix round

**One question:** are the six findings of `docs/UI-AUDIT.md` §6 actually gone, and did the fix round
keep the security posture?

**Verdict: FIX UI** — five of the six findings are **gone** and no security invariant was weakened,
but finding 3 (*no raw paths on screen*) is only **half** closed: a path written with forward
slashes (`--store C:/Users/…/store`, or a hand-typed import path) still appears **verbatim** on the
unlock `InfoBar`. I reproduced it live and photographed it. Everything else in this round is real,
tested, and consistent with what `docs/UI-DESIGN-IMPL.md` §6 claims.

Audited tree: `HEAD 881d08b` + **uncommitted** working tree (9 modified files, `tests/ui-fixes.rs`,
3 new screenshots). Reviewer wrote **no code**; all changes were reverted/rebuilt only by running
the project's own commands. Machine: Windows 11 aarch64, ~203 % DPI, dark theme, scratch stores in
`%TEMP%` only. `ssh-add -l` = **one** key (`momo-@Morgan-RTXSpark`, ECDSA) at the start of every
measurement and again at the end; no `wsecret*` process left running.

> **Tree state pin (concurrency warning).** While this audit ran, an **unrelated crate kept being
> written into this worktree**: `apps/wsecret-vault/` (untracked, its own `[workspace]` root,
> "the root `Cargo.toml` is owned by another agent", last file mtime 10:06 — mid-audit). It is not
> a workspace member, so `cargo test --workspace` / clippy / fmt do **not** cover it, and it is not
> part of the fix round. Audited bytes, so the claims below are pinned:
> `shell.rs 8efbda38`, `views.rs 68491b18`, `widgets.rs c095b2ce`, `tokens.rs 7dffcbea`,
> `vault.rs 0b33b3b0`, `tests/output.rs da11de33`, `tests/ui-fixes.rs e77058a4` (sha-256 prefixes).

---

## 1. The six findings, one by one

| # | `UI-AUDIT.md` §6 finding | Verdict | Basis (measured unless marked *reasoned*) |
|---|---|---|---|
| 1 | Failed-unlock error vanished before it could be read | **GONE** | Live: wrong passphrase → `--smoke` → `r2-verify-fail-a.png` (error up at t≈6 s) → injected one keystroke → `r2-verify-fail-b-typed.png` (still up) → clicked the box and injected `abc` → `r2-verify-fail-c-realtyped.png` (still up, three dots in the box). Source: `apply_passphrase_changed` returns early on the echo and never touches `unlock_error`; it is cleared only by `begin_unlock_attempt` (`shell.rs:478`), `dismiss_unlock_error` (`:484`) and a successful `finish_unlock` (`:498`). `HEAD` really had the bug (`Msg::PassphraseChanged(..) => { … self.unlock_error = None }`, HEAD `shell.rs:848-851`). Test `fix1_an_echo_is_ignored_and_a_keystroke_never_clears_the_unlock_error`. |
| 2 | A plain `Enter` put the selected secret on the clipboard | **GONE** | *Structural*: `unlock_enter_accelerator` takes **no message**, so the only `Enter` binding that can exist is `Msg::Unlock` (`views.rs:41-57`); `Msg::Copy` appears only in the handler (`shell.rs:985`) and one `.on_click` (`views.rs:645`) — grep, whole crate. *Behavioural*: with a clipboard sentinel (`AUDIT_SENTINEL_R2`) and a selected entry, three injected `{ENTER}`s left the clipboard **byte-identical** (`r2-verify-enter-nocopy.png`); a real `Copy` click put `secret-value\n` on it and logged `SMOKE clipboard_cleared_at_exit=clipboard cleared (30 s)` (`r2-verify-copy-countdown.png`). *And the accelerator does fire*: a real injected `Enter` on the unlock screen with an empty box produced "enter the passphrase first", a message only `start_unlock` sets (`shell.rs:439`) — so `Enter`→Unlock works and `Enter`→Copy cannot be reached. Test `fix2_enter_is_never_bound_to_copy` (`tests/ui-fixes.rs`). `APP-UX.md` §2/§6-gap-4 now state exactly this. |
| 3 | Full paths reach the status bar / `InfoBar`s | **PARTIAL — still there for `/`-separated paths** | `w::shorten_paths` is now applied at `views.rs:142` (unlock `InfoBar`), `:174`, `:738` (SSH "last action"), `:1020` (status bar) — the *backslash* case is fixed: `--store '…\definitely-not-here\store'` renders "store" only (`r2-verify-nopath-backslash.png`). The *forward-slash* case is not: `--store 'C:/Users/…/wsec-r2…/definitely-not-here/store'` renders **`no store at C:/Users/momo-/AppData/Local/Temp/wsec-r2.H3nPqm/definitely-not-here/store — create one with \`wsecret-cli init\``** (`r2-verify-nopath.png`). Root cause: the token predicate requires `[A-Za-z]:\` or a `\\` prefix (`widgets.rs:174-200`), while `Path::display()` (`vault.rs:403`, `vault.rs:105`) prints whatever separators the caller supplied. Same hole in the app's own test helper `still_a_path` (`views.rs:1092-1099`), which repeats the backslash-only rule — so `fix3_on_screen_messages_never_carry_a_full_path` is *self-consistently* blind to it. Affected call sites: `--store <mixed separators>`, `SECRET_STORE` written POSIX-style (e.g. from Git Bash / MSYS, which is exactly how this repro got in), UNC `//host/share/store`, and a hand-typed import path in the SSH expander (*reasoned*: same helper, same `path.display()`, not separately reproduced). |
| 4 | SSH page is a content-hugging ribbon in a wide column | **GONE** | Measured off `r2-verify-ssh.png` (my own run, 2026×1391 ≈ 2.026 px/DIP): agent card, key card **and** expander all span x 443→1951 px = **744 DIP**, one left edge and one right edge. The same measurement on the pre-fix `after-ssh.png` reproduces the audit's numbers exactly (cards 546–554 DIP, expander **137 DIP**), so the delta is real and not a re-measurement artefact. Source: one `Grid` with a single STAR column, every row `Stretch`ed, `max_width(860)` kept (`views.rs:781-816`). Tests `fix4_ssh_page_content_fills_its_column`, `after-ssh-filled.png`. |
| 5 | `paint_ms` tail blew the 400 ms budget; nothing enforced it | **GONE (steady state)** | 16 runs by this reviewer, release binary, same store: **[243, 214, 211, 234, 224, 232, 223, 204, 217, 232]**, plus the `fix5` test's own in-`cargo test` batch **[266, 219, 215, 226, 223]**, plus one first-run-after-~4-min-idle **218** → min 204, median 223.5, max 266, **0/16 ≥ 400** (prev. audit: 6/29 ≥ 400, max 487). `tests/output.rs:143` now parses `paint_ms=` and asserts **`< 400` per run**, never an average. Caveat (not a defect, but the gate is weaker than it looks): the test `return`s — i.e. **passes silently** — if stderr says `WinUI 3 could not start`, so on a host without the Windows App Runtime the budget assertion evaporates. |
| 6 | `TickReport` derived `Debug` over the live TOTP code | **GONE** | Manual `Debug` on `TickReport` prints `name` + `Ok(Some(<redacted TOTP code>))` / `Ok(None)` / `Err(..)` only (`shell.rs:233-256`); `TotpSnapshot` prints `code: "<redacted>"` plus `remaining`/`period` (`vault.rs:184-194`). Tests `fix6_tick_report_debug_never_shows_the_live_totp_code`, `fix6_the_totp_snapshot_debug_never_shows_the_live_code`. Grep: no `{:?}`/`{:#?}` of either type anywhere; no `SMOKE` line carries a code or a secret. This closes the residual the previous audit filed under invariant 3 ("one `dbg!` away"). |

Findings resolved: **4 of 4 required + 1 of 2 should-fix**; the fifth (3) is half done.
The round also landed the two "cheap polish" items from `UI-AUDIT.md` §4 — the fixed-box glyph
(`w::symbol_sized`, `widgets.rs:225`) and the 28 DIP TOTP ring (`views.rs:561-570`, see §4).

---

## 2. Gate

| Gate (command) | Result | Evidence |
|---|---|---|
| `cargo test --workspace` | **PASS** | **503 passed, 0 failed**, 26 test binaries, exit 0 |
| `cargo test --workspace --release` | **PASS** | **503 passed, 0 failed**, exit 0; `fix5_paint_budget_is_enforced_under_400_ms ... ok` |
| `cargo clippy --workspace --all-targets -- -D warnings` | **PASS** | exit 0, no warning/error line |
| `cargo fmt --all --check` | **PASS** | exit 0, no diff |
| `bash scripts/smoke.sh` | **PASS** | 11 steps (`init … ssh unload (cleanup) … RESULT`), `PASS`, exit 0; agent after: exactly one key |
| `wsecret-app --smoke --store <temp> --passphrase pw` | **PASS** | exit 0; output shape unchanged and exactly 3 lines: `SMOKE unlock_ms=227 entries=3` / `SMOKE window_painted=true paint_ms=221 capture_excluded=false` / `SMOKE store=… list_query=ok entries=3 corrupt=0` |
| `paint_ms < 400` | **PASS** | 16 runs: min 204, **median 223.5**, max 266, 0 over budget (also enforced by the `fix5` test, see §1.5) |
| `cargo tree -p wsecret-app`: `windows-reactor 0.100.0`, no bare `windows` | **PASS** | `windows-reactor v0.100.0` present; packages `windows-collections/-core/-future/-link/-numerics/-reference/-result/-strings/-threading/-time v0.100.0`, `windows-reactor v0.100.0`; no `windows v0.6x` package |

Extra runs taken for §1 (scratch store, `SECRET_NO_CONSOLE=1`, explicit stdin, `timeout 30`):

```
$ WSECRET_SMOKE_ACTION=reveal … --smoke …
SMOKE unlock_ms=221 entries=3
SMOKE window_painted=true paint_ms=218 capture_excluded=false
SMOKE store=…/wsec-r2.H3nPqm/store list_query=ok entries=3 corrupt=0
SMOKE reveal_window=guarded hwnd=0x11608B6            ← SetWindowDisplayAffinity + read-back OK on this host

$ --smoke --store '<posix-style store path>' …        ← fix 3 repro (see §1.3)
SMOKE list_query=failed reason=no store at C:/Users/momo-/AppData/Local/Temp/wsec-r2.H3nPqm/definitely-not-here/store …
APP_EXIT=1
```

---

## 3. Security invariants (re-checked against the fix round)

Diff reviewed: `git diff HEAD -- crates/` = **6 files** (`ui/shell.rs`, `ui/tokens.rs`,
`ui/views.rs`, `ui/widgets.rs`, `vault.rs`, `tests/output.rs`) + 1 new test file. `sys.rs`,
`clipboard.rs`, `reveal.rs`, `secret.rs`, `sshkeys.rs`, `cli.rs`, `main.rs` and the whole
`wsecret-core` crate are **not in the diff** — the security substrate is byte-identical to the
version the previous audit cleared. No hunk in `shell.rs` touches `capture_gate`, `probe_window`,
`still_current`, `finish_lock`, `finish_copy`, `epoch` logic or `clip_serial` (grep of the diff;
the only matches are the two new `#[cfg(test)]` fixture fields).

| # | Invariant | Result | Basis |
|---|---|---|---|
| 1 | Capture exclusion fail-closed; nothing secret before affinity is applied **and read back** | **HOLDS** | `sys.rs` untouched; `capture_gate`/`probe_window` untouched; `r3_5_…` passes in the 503. Measured: `SMOKE reveal_window=guarded hwnd=0x11608B6` — `guarded` requires a successful `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` **plus** a matching read-back, so the gate path works on this host. `capture_excluded=false` in `--smoke` remains the documented constant, and every screenshot I took in smoke mode shows masked values only. |
| 2 | Clipboard still verified-clears (only if unchanged) + visible countdown that leaks nothing | **HOLDS** | `clipboard.rs` / `vault::clear_clipboard` untouched; measured Copy → `secret-value\n` → `SMOKE clipboard_cleared_at_exit=clipboard cleared (30 s)`; countdown text observed (`r2-verify-copy-countdown.png`) — a number of seconds, no value, no length. |
| 3 | No secrets in `Debug`/`Display`/logs/`Msg` | **HOLDS — strengthened** | Invariant-3 residual from the previous audit is now **closed** (§1.6). `Msg`'s redacting `Debug` unchanged; no `println!` in non-test UI code except the documented `SMOKE …` lines; grep: no formatting of `TickReport`/`TotpSnapshot`/`SecretText` by value. `vault.rs`'s diff is redaction-only (behaviour unchanged: `Clone`/`PartialEq`/`Eq` kept, `Debug` manual). |
| 4 | All vault/agent work off the UI thread | **HOLDS** | Non-test `views.rs` has **no** `std::fs`/`std::process`/`sys::`/I/O-bearing `vault::` call (the only fs hits are test helpers at `views.rs:1085+`); the new `simulate_retype` posts via `context.spawn_background`; the one removed call is a *duplicate* SSH inventory refresh on the smoke path (`shell.rs:617`), and `finish_unlock` still schedules the refresh — so a scan was removed, not an off-thread hop. |
| 5 | Reveal still hides on focus loss | **HOLDS** | `ui/reveal.rs` is not in this round's diff; measured `reveal_window=guarded`. |
| 6 | No new `unsafe`; no `unwrap`/`expect`/`panic` on UI paths | **HOLDS** | `#![deny(unsafe_code)]` (`main.rs:32`); **0** occurrences of `unsafe` under `src/ui/`; every `unwrap()/expect()` under `src/ui/` is inside a `#[cfg(test)]` module. |
| 7 | *(the previous audit's open decision)* `Enter`→Copy | **RESOLVED, and verified live** | Removed; `Enter` is bound to Unlock only and the binding is structural (§1.2). Unlike the previous round, this reviewer **could** inject keystrokes (`SendKeys` + `mouse_event` through the window's own input queue): `Enter` fired `Msg::Unlock`, three `Enter`s with a selection copied nothing. `APP-UX.md` §2/§6-gap-4 were updated to match the code — the doc/code contradiction is gone. |

Nothing in the round weakens: screenshot gate, verified clear, reveal-on-focus-loss, epoch drop
after lock, off-thread work, redaction. Net security direction of the round: **improved** (fix 2
removes an accidental-leak vector; fix 6 removes two secret-bearing `Debug` impls).

---

## 4. Visual judgement

It still reads as a modern Fluent/WinUI app — that conclusion survives the fix round, and the two
screens that were worst (`after-ssh.png`) are now clean: the SSH page has a real column with a
straight right edge, the vault detail card is coherent, the empty states ("Select an entry",
"No matches") are centred and quiet, the unlock card is properly centred with a legible error
`InfoBar`. Chips, accent-on-one-action discipline and the tall caption bar hold together.
The 28 DIP TOTP ring now reads as a gauge, not a decoration: the arc I measured spans ~180° for
"14 s left of 30 s" (≈47 %), i.e. it tracks the number beside it.

Three most visible remaining problems:

1. **A raw path can still appear on the unlock screen** (finding 3, reproduced): the `InfoBar` body
   becomes three lines of `C:/Users/momo-/AppData/Local/Temp/…`. This is the only *rule* violation
   left, it is on the first screen a user sees, and it discloses the account name.
2. **The unlock card talks to the user like a build log.** Under the passphrase field sits a
   ~40-word muted paragraph — "Silent unlock (DPAPI): no silent tier in this build — wsecret-core
   exposes none yet, so the passphrase is always required. DPAPI round-trip for this user: works;
   no wrapped key at `store-key.dpapi`" — plus an unlabelled `⚠ residual risk`. It is honest, but
   it is internal status prose at 12 DIP on the app's front door; the card also grows/shrinks by a
   line as that text and the error change, so the card visibly jumps when an unlock fails.
3. **Surfaceless chrome, still.** The command bar's magnifier is a bare glyph with no field around
   it, `⟳ Refresh` renders as an unboxed glyph + label (the fixed 20 DIP box and 32 DIP button
   height are in the source, `views.rs:277-300`, but the `Subtle` style paints no resting chrome,
   so the audit's "glyph outside the fill" wart is now **unverifiable rather than visibly fixed**),
   and the status bar's right cell is a lone text label `store` next to an unlabelled `⚠`. The
   vault list also remains bare text until a row is selected, so the left pane still reads as
   labels, not as rows.

Is any of them a blocker? **Only #1** — not because it breaks a security invariant (nothing
secret-bearing is exposed, and the window is capture-excluded when it matters), but because
`UI-DESIGN.md` §11 *binds* "no raw paths on screen" and this round's report claims it done. #2 and
#3 are polish; the product is shippable with them.

---

## 5. Documentation accuracy (`UI-DESIGN-IMPL.md` §6, evidence README)

Much improved over the previous round: the fix table names real code and real tests, the paint
numbers I re-measured match the author's (author: 190/213/239 over 29; reviewer: 204/223/243 over
10 + 266 max in-test), and `APP-UX.md` was corrected instead of being left contradicting the code.
Two statements are still wrong or over-strong:

1. `UI-DESIGN-IMPL.md` §6 row 3 — "**No raw paths on screen** … applied to the unlock `InfoBar`, the
   SSH "last action" `InfoBar` and the status bar": true of the code, **false of the effect** for
   `/`-separated paths (§1.3). The pinning test inherits the same blind spot.
2. §“Post-audit evidence", row `after-failed-unlock.png`: "`WSECRET_SMOKE_ACTION=retype` queues
   keystroke-sized `PassphraseChanged` messages **because WinUI input cannot be injected**". The
   first half is true, the justification is **false on this host** — real keystrokes *can* be
   injected (`SendKeys`/`mouse_event`), and this audit used them to prove fixes 1, 2 and 3
   behaviourally instead of by simulation. The claim understates the evidence available, not the
   product's quality. (`APP-UX.md` §6-gap-4 repeats the same over-generalisation, stated more
   softly: "keystrokes cannot be injected into WinUI from automation".)

Not checked / not claimed: that the fixed glyph no longer paints outside its hit area (source-true,
not visually provable on a `Subtle` button) and the SSH-import forward-slash case (§1.3, reasoned
from the identical helper call site, not separately reproduced on screen).

---

## 6. Verdict — **FIX UI**

Security: **not weakened, slightly improved**. All seven invariants hold; the substrate is
untouched; the round removes an accidental-leak accelerator and two secret-bearing `Debug` impls.
Five of six findings are gone with tests and measurements behind them.

**Minimum remaining set before SHIP** (1 is required; it is a ~10-line change):

1. **Finish "no raw paths on screen".** Make `w::shorten_paths` treat `/` (and mixed separators) as
   a path separator as well as `\` — the predicate in `widgets.rs:174-200` and the duplicated
   predicate in the test helper `still_a_path` (`views.rs:1092`) must both change, and
   `fix3_…` must gain a forward-slash and a `C:\a/b`-mixed case. Re-shoot `r2-verify-nopath.png`'s
   scenario as the evidence image.

Should-fix (non-blocking, cheap):

2. Compress the unlock card's DPAPI paragraph to one sentence with the detail in a tooltip, and give
   the `⚠` a label or a visible caption — it is the first screen, and it currently reads as internal
   status output.
3. Give the bare-glyph affordances a resting surface (or at least consistent hit-area padding):
   magnifier, `⟳ Refresh`, status-bar `⚠`; and a resting container for vault rows so the list reads
   as rows before selection.

---

Reviewed as: an LLM coding agent in the `pi` harness. **I cannot honestly name the model**: the
harness exposes no model identifier in this session (only `PI_CODING_AGENT`, `AI_AGENT=pi`), so I
cannot confirm which model I ran as. I also cannot confirm which model authored the fix round — its
own report says the same thing.
