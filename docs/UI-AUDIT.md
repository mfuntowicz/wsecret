# UI-AUDIT — independent review of the Fluent redesign of `crates/wsecret-app`

**One question:** did the redesign improve the UI without weakening the security posture?

**Verdict: FIX UI** — the UI is genuinely and substantially better (it now reads as a WinUI/Fluent
app, not a wireframe with rounded corners), and no security invariant was weakened. It is not
SHIP: five measured defects remain, and `docs/UI-DESIGN-IMPL.md` over-claims in six places.

Auditor scope: `crates/wsecret-app` working tree (uncommitted), `docs/UI-DESIGN.md`,
`docs/UI-DESIGN-IMPL.md`, `docs/APP-UX.md`, `docs/evidence-ui-after/`, `PROJECT.md` §3.
Reviewer did **not** write code. All measurements below were run by the reviewer on this machine
(Windows 11 aarch64, ~200 % DPI, dark theme) against **scratch stores in `%TEMP%` only**.
Baseline and final `ssh-add -l` = **one** key (`momo-@Morgan-RTXSpark`, ECDSA); no `wsecret*`
process left running.

---

## 1. Gate

| Gate (command) | Result | Evidence |
|---|---|---|
| `cargo test --workspace` | **PASS** | 496 passed, 0 failed (24 test binaries) |
| `cargo test --workspace --release` | **PASS** | 496 passed, 0 failed |
| `cargo clippy --workspace --all-targets -- -D warnings` | **PASS** | exit 0, 0 warning/error lines |
| `cargo fmt --all --check` | **PASS** | exit 0, no diff |
| `bash scripts/smoke.sh` | **PASS** | 11 steps, `=== RESULT / PASS`, scratch `SECRET_STORE`, exit 0 |
| `wsecret-app --smoke --store <temp> --passphrase pw` | **PASS with a caveat** | exit 0; lines exactly `SMOKE unlock_ms=<n> entries=3` / `SMOKE window_painted=true paint_ms=<n> capture_excluded=false` / `SMOKE store=<path> list_query=ok entries=3 corrupt=0`; **`paint_ms` ≥ 400 in 6 of 29 runs** (max 487) — see below |
| `paint_ms < 400` | **CONDITIONAL** | 29 runs: min 159, **median 188**, 6 runs over budget (438, 453, 463, 469, 471, 487) ≈ 21 % hit rate. Budget met on median, missed on the tail (worst on the first invocation after idle). `tests/output.rs` only asserts `contains("SMOKE window_painted=true")`, so the budget is not enforced by any test. |
| `cargo tree -p wsecret-app`: `windows-reactor 0.100.0`, **no** `windows` crate | **PASS** | `windows-reactor v0.100.0` present; packages are `windows-collections/-core/-future/-link/-numerics/-reactor/-reference/-result/-strings/-threading/-time v0.100.0`. No `windows v0.62` (or any bare `windows`) package. |

Extra measurements taken for §2:

```
$ WSECRET_SMOKE_ACTION=reveal … --smoke …            (reviewer run, scratch store)
SMOKE unlock_ms=490 entries=3
SMOKE window_painted=true paint_ms=487 capture_excluded=false
SMOKE store=C:/Users/…/tmp.ZSfXUaYatR/store list_query=ok entries=3 corrupt=0
SMOKE reveal_window=guarded hwnd=0x26F0610
SMOKE reveal_hidden=focus_lost after_ms=3095
exit 0
```

Note for the record: `capture_excluded=false` in smoke mode is a **constant** in
`probe_window()` (`shell.rs`), not a measurement — and on this host `sys::exclude_from_capture`
clearly *does* work (the reveal window reported `guarded`, which requires a successful
`SetWindowDisplayAffinity` **plus** read-back of `WDA_EXCLUDEFROMCAPTURE`). The evidence README's
explanation ("read-back reports RDP capture-protected mode") is therefore wrong; the honest
statement is "smoke mode deliberately skips the exclusion". This does not change any behaviour, but
it mis-explains the evidence (see §5).

---

## 2. Security invariants (measured vs reasoned)

Diff reviewed: `git diff HEAD -- crates/wsecret-app` = **4 files** (`ui/mod.rs`, `ui/reveal.rs`,
`ui/shell.rs`, `ui/views.rs`) + 2 new files (`ui/tokens.rs`, `ui/widgets.rs`). `sys.rs`,
`clipboard.rs`, `vault.rs`, `secret.rs`, `sshkeys.rs`, `cli.rs`, `main.rs` are **unmodified** —
the entire security substrate is byte-identical to the audited v1. In `shell.rs` the diff **removes
3 lines** (`SshSelect` → `SshSelectAnd`) and touches nothing in `capture_gate`, `probe_window`,
`still_current`, `finish_lock`, `finish_copy`, or the epoch/serial logic.

| # | Invariant | Result | Basis |
|---|---|---|---|
| 1 | Capture exclusion fail-closed; nothing secret before affinity is applied **and read back**; reveal window **and** detail pane both gated; screenshots not taken with the gate disabled | **HOLDS** | **Measured**: `sys::exclude_from_capture` is set→read-back→compare (`sys.rs:245-266`); `capture_gate()` refuses `Msg::Unlock` unless `capture_excluded` (unit test `r3_5_the_vault_refuses_to_unlock_without_capture_exclusion`), and it gates the *whole* vault, so TOTP codes **and** the detail pane are behind it; reveal window renders a placeholder until `RevealMsg::Guarded(Ok(..))` and closes+shows an error block on `Err` (`reveal.rs:196-230`) — reviewer run printed `reveal_window=guarded` (read-back succeeded) and `reveal_hidden=focus_lost after_ms=3095`. **Caveat**: every "after" screenshot in `docs/evidence-ui-after/` was captured in `--smoke` mode, in which `probe_window()` hard-codes `capture_excluded = false`; that exception is documented (`APP-UX` §5.2) and explicitly allowed by `UI-DESIGN.md` §9, and the shots themselves contain only masked values (the one TOTP code is the RFC 6238 fixture seed). So: gate intact, evidence captured under the documented smoke exception. |
| 2 | Clipboard still verified-clears (clear only if unchanged) + new visible countdown; countdown leaks no value; timer survives window close | **HOLDS** | `vault::clear_clipboard(&stamp)` + `clipboard.rs` unchanged (fingerprint + constant-time compare; "keep" when the clipboard moved on). New `clipboard_left: Option<u32>` is a **pure counter**, rendered as `widgets::clipboard_countdown` → `"copied — clears in N s"` / `"clearing the clipboard…"`; no secret, no length in the countdown. The countdown chain is superseded per copy (`clip_serial`) and is *presentational only*: the `ClipboardDue` chain plus `clipboard::remember_pending` / `clear_pending()` at exit are unchanged. |
| 3 | No secrets in `Debug`/`Display`/logs/`Msg` derives | **HOLDS (new code); one pre-existing residual** | `Msg` keeps its redacting `Debug` (`Msg(..)`); new state fields are `search: String` (names), `clipboard_left: u32`, `name_input/path_input` (not secrets). Grep of the new UI code: no `{:?}` of UI state, no `to_string()` on secret material except `SecretText::to_display_string()` → `Zeroizing<String>` handed to the reveal `TextBlock` (unchanged pattern), no `println!` of secrets (only the 10 documented `SMOKE …` lines). **Residual, pre-existing** (`git show HEAD` identical): `TickReport` derives `Debug` and wraps `Option<TotpSnapshot>` whose `code: String` is the live TOTP code — harmless today (nothing formats it) but it is one `dbg!` away. |
| 4 | All vault/agent work off the UI thread | **HOLDS** | `views.rs` contains no `sys::`, no `std::fs`, no I/O-bearing `vault::` call (only the pure `vault::is_totp_name`); every one of the 30 `Msg` arms in `Shell::update` either mutates state or `spawn_background`s; `view()` only formats/allocates. `Shell::create` spawns the DPAPI probe and the window probe. |
| 5 | Reveal still hides on focus loss | **HOLDS** | `reveal.rs` diff is cosmetic only (font/padding tokens, muted hint, `MONO_LARGE`). Measured: `SMOKE reveal_hidden=focus_lost after_ms=3095` (grace-period fail-closed path), 250 ms poll, `request_close()` drops `SecretText`. |
| 6 | No new `unsafe` outside `sys`; no `unwrap`/`expect`/`panic` on UI paths | **HOLDS** | `#![deny(unsafe_code)]` in `main.rs`; grep: **0** occurrences of `unsafe` under `src/ui/`; **0** `unwrap()/expect()/panic!` in non-test `src/ui/*.rs` (the two `#[cfg(test)]` modules opt out explicitly). |
| 7 | *(not on the list — flagged by this audit)* Accelerators are now wired where `APP-UX` §2/§6-gap-4 documents them as **unsupported** | **RISK** | `views.rs` now calls `.key_accelerators(...)`: **Enter → Unlock**, **Enter → Copy secret**, **Ctrl+R → Refresh**. `docs/APP-UX.md` was not updated and still says the property fails with `UnsupportedKind` and that "both accelerators were removed". Either (a) it fires: a plain **Enter** anywhere in the vault window puts the selected secret on the clipboard — including with the focus in the search box — with no button click and no Windows Hello gate; or (b) it silently fails as documented, and `UI-DESIGN.md` §4's "↑/↓/Enter supported" is unmet. Reviewer could not settle this by input injection (same limitation the author reports). This is the only *behavioural* security-relevant change in the diff and it must be decided deliberately. |

Nothing in the diff weakens: screenshot gate, focus-loss hide, verified clear, epoch-after-lock
drop, off-thread work, redaction. `git diff` of `shell.rs` deletes 3 lines, all of them the old
`SshSelect` message.

---

## 3. UX vs spec (`UI-DESIGN.md` §2–§7)

Evidence column refers to `docs/evidence-ui-after/*.png` (2026×1391 ≈ 2.03× a 1000×660 DIP window,
so DIP ≈ px/2.03) and to source lines.

| Design promise | Verdict | Evidence |
|---|---|---|
| §2 one type scale (Display 28 → Caption 11, etc.) | **IMPLEMENTED** | `tokens.rs`; screenshots show the 28 DIP unlock title, 20 DIP page titles, 14 DIP body, 11–12 DIP captions. Deviation: `Mono`/`MonoLarge` have **no monospace face** (crate exposes no font family) — size/weight only, documented. |
| §2 one spacing scale (4-base) | **IMPLEMENTED** | `SPACE_1..6,8` = 4/8/12/16/20/24/32; unit test enforces 4-base + ordering. |
| §2 radius scale (Sm 4 / Md 8 / Lg 12 / Pill) | **IMPLEMENTED** | `CornerRadius` measured from the shots: cards ≈ 24 px = 12 DIP; chips fully pill. |
| §2 elevation recipe (single card: Lg + card fill + 1 px stroke) | **IMPLEMENTED** | `widgets::card()`; every card in the shots is #323232-on-#272727 with a hairline stroke. |
| §2 semantic colour only, red note → muted + glyph | **PARTIAL** | Success green chip ✓, `SystemCritical` InfoBar ✓. But the residual-risk **sentence is gone from the screen**: it is now an unlabelled warning glyph (status bar, SSH card) and a glyph + "residual risk" caption (unlock). `APP-UX` §1 still requires that note to be *visible whenever the window is*. See §4. |
| §3 title bar: content in caption, `wsecret` + store name | **IMPLEMENTED** | `TitleBar … preferred_height(Tall)`, subtitle = `store_file_label()`; shots show `wsecret` + `store` (file name only). |
| §3 nav: 200 px rail, icon+label, accent indicator, hover, footer, Settings greyed | **PARTIAL** | Measured pane ≈ 193 DIP ✓, icons + labels ✓, 2 px accent rail on the active row ✓, Settings muted + "coming soon" tooltip ✓. Missing: Settings sits in `MenuItems`, not a footer; hover is whatever `NavigationViewItem` gives (not designed, not verifiable statically). |
| §3 command bar: Refresh (icon+tooltip), accent **Lock vault**, no visible "(Ctrl+R)" text | **IMPLEMENTED** | `Refresh` with tooltip "Refresh (Ctrl+R)", `Lock vault` accent, search icon button on the vault page. v1's visible `Refresh (Ctrl+R)` label is gone. Cosmetic wart: the Refresh glyph sits visually outside the button's fill. |
| §3 status bar: 28 px, state chip, counts, **file name only**, risk glyph | **IMPLEMENTED** | Measured 56 px = 28 DIP; `unlocked` green pill with lock glyph; "3 entries", "0 key(s) loaded"; right cell `store` + tooltip with the full path. **This promise is met for the store label** — the full path is *not* printed. |
| §4 list: title + count chip, AutoSuggestBox search w/ Ctrl+F, live filter, Esc clears | **PARTIAL** | Chip "3 entries" / "0 of 3" ✓, live filter ✓ (measured: `zzz` → "No matches"), search-icon button focuses the box ✓. **Ctrl+F does not exist** (no key binding possible) and **Esc does not clear** the filter — the clear button does. Both are deviations reported in `IMPL` §4 (Ctrl+F) / not at all (Esc). |
| §4 rows: compact 36 px, type glyph, badge for totp/ssh, hover, accent rail + fill when selected, ↑/↓/Enter | **PARTIAL** | Glyph per kind ✓ (lock/stopwatch/sync — verified rendering), `TOTP`/`SSH` chips ✓, selected row = accent rail + filled surface ✓ (measured). Row **pitch ≈ 39.5 DIP** (`ListViewItem::height(36)` + list item padding) — inside the §1 "32–40 px" principle but over the 36 px target. Hover is stock `ListView`. Enter is bound to *Copy*, not to "open" (see invariant 7). The promised TOTP micro-ring in rows is absent (spec said "optional"). |
| §4 detail: card hugging content, name + badge + meta, masked secret, Copy accent, Reveal secondary, inline clipboard countdown that fades, TOTP `MonoLarge` + ring, "Select an entry" state | **IMPLEMENTED (one exception)** | `after-select.png` / `after-totp.png`: card top-aligned and content-height ✓, masked `••••••••` (constant 8 dots, no length leak) ✓, `Copy secret` accent + `Reveal…` ✓, countdown text with `ExitTransition::fade(200 ms)` ✓, TOTP `813 980` at 28 DIP + `ProgressRing` + "15 s left of 30 s" ✓, empty state card ✓. Exception: the countdown **is never visible in practice** — it appears only after a copy, and a copy is unreachable in smoke, so it is un-evidenced; the ring renders as a 3-px arc and reads as decoration, not a countdown. |
| §4 "do not add features" | **IMPLEMENTED** | Actions are exactly Copy / Reveal (+ TOTP Copy code); no delete/edit added. |
| §5 SSH: InfoBar-style agent summary, key cards with type chip + fingerprint in Mono + status chip, one primary per card, actions, `Expander` "Add a key" with labels above, muted one-line hint, **no dead space** | **PARTIAL** | Summary row ✓ ("1 identity — 0 from this store, 1 other", adapter path truncated, risk glyph), type chip `ed25519` ✓, `loaded`/`evicted` status chip ✓ (`evicted` in `after-ssh.png`), one accent per card ✓ (Load accent only when evicted), `Expander` with real labels above fields ✓, hint is one muted line ✓. **Not met**: (a) no fingerprint — the row shows a 64-char truncated *public line* at 11 DIP (`Mono` face unavailable); (b) **dead space remains and got worse in shape** — measured: content column is 790 DIP wide, the agent card and key card are **554 DIP** (content-hugging, left-aligned) and the `Add a key` expander is **137 DIP**, so ~30 % of the column is empty and the right edge is ragged. |
| §6 unlock: centred card ≤ 420, Display title, lock glyph, store name, single passphrase field, **inline dismissible error InfoBar**, accent Unlock + Enter, muted DPAPI line | **PARTIAL (1 broken promise, measured)** | Card 400 DIP, Display title, glyph, file-name caption, `PasswordBox` (reveal mode Hidden), accent Unlock, DPAPI line with file-name-only paths ✓. **Broken**: after a *real* failed unlock the InfoBar vanishes before it can be read. Measured twice: `--smoke` against a non-existent store → at t≈6 s the card shows **no error at all** (only the empty status bar). Cause (proven by contrast): `finish_unlock` clears `self.passphrase` on failure → the reconciler pushes `""` into the `PasswordBox` → `on_password_changed` fires → `Msg::PassphraseChanged` → `self.unlock_error = None`. Control experiment: `--passphrase ""` (no echo) leaves the same InfoBar up indefinitely ("Could not unlock / enter the passphrase first") — so the widget works, the state plumbing eats it. Pre-existing, but `IMPL` §3 claims it "stays up for the next attempt", and §6 promises it. |
| §7 motion: 150–250 ms fades, `ProgressRing`, press states, no enter transitions | **PARTIAL** | Tokens 150/200 ms with a budget test ✓; the toast fades out on exit ✓; `ProgressRing` used for TOTP ✓. No enter transitions (crate has none — documented deviation). Unlock/load "busy" is a label + disabled button, not a ring as §7 implies (the ring exists only on TOTP). |

Other spec items: §2 "no ad-hoc numbers" — mostly true, but `views.rs` still contains raw values
(`36.0`, `32.0`, `20.0`, `28.0`, `420.0`, `860.0`, `200.0`) at lines 184, 226, 409, 474, 547, 760,
988, so `IMPL`'s "raw numeric style values exist only in `tokens.rs`" is false. §9 evidence: before /
after for vault (2 states + no-match), TOTP, SSH, unlock ✓, but **no shot of the empty vault**
("No secrets yet") and no shot of the failed-unlock state (which is how defect §6 above survived).

---

## 4. Visual judgement

Blunt answer: **it is a modern Fluent app now**, not a wireframe with rounded corners. The nav rail,
the tall title bar, the card recipe, the chips and the accent-on-one-action discipline give a
coherent WinUI feel; the v1 shot next to it is a different product. Density and hierarchy are real.
It is not finished.

Three most visible remaining problems:

1. **The SSH page is a left-aligned ribbon with a ragged right edge** — cards hug their content at
   554 DIP in a 790 DIP column and the expander is only 137 DIP wide, so 30 % of the page is empty
   and the three blocks end at three different x positions (`after-ssh.png`).
2. **Failure and risk are invisible.** A failed unlock shows *no* error on screen (measured), and
   the residual-risk disclosure that used to be a visible red sentence is now an unlabelled warning
   triangle whose text lives only in a tooltip (status bar + SSH card).
3. **Low-contrast, undifferentiated chrome around the primary action**: the command bar's
   search/refresh glyphs float without a button surface (Refresh's glyph sits outside its fill), the
   TOTP `ProgressRing` is a 3-px arc that reads as decoration, and the vault rows are bare text
   until selected — the list has no hovered/resting container, so the left pane reads as labels
   rather than as rows.

---

## 5. Documentation accuracy (`UI-DESIGN-IMPL.md`, evidence README)

The implementation report is broadly honest (API limits are disclosed, deviations listed) but six
statements do not match the code or the measurements:

1. §2 type table: **Subtitle "16/22", Caption "12/16"** — `tokens.rs` has Subtitle **14**, Caption
   **11** (which is what `UI-DESIGN.md` §2 asked for).
2. §2 spacing table: **"4, 8, 12, 16, 20, 24, 28, 32"** — there is no 28 token (`SPACE_7`); the
   scale is 4/8/12/16/20/24/32.
3. §4.3 "Vault list is a hand-built row list (`Button` rows)" — the code uses
   `ListView` + `ListViewItem` (`views.rs:409-430`).
4. §3 unlock InfoBar **"stays up for the next attempt"** — measured false after a failing unlock
   (see §3 table).
5. §3 "Every screen uses these tokens; raw numeric style values exist only in `tokens.rs`" — seven
   raw numbers remain in `views.rs`.
6. Claimed "+15 new tests … tokens, widgets, **search/clipboard smoke state**" — there are **17** new
   tests, all in `tokens.rs` (5) and `widgets.rs` (12); nothing tests the search state
   (`visible_names`/`count_label`) or the clipboard countdown state machine. And the evidence
   README puts `capture_gate` in `ui/mod.rs` (it is `ui/shell.rs`) and explains
   `capture_excluded=false` as a failing read-back, which it is not (the same host returns
   `reveal_window=guarded`).

---

## 6. Verdict — **FIX UI**

Security posture: **not weakened**. All six invariants hold; the security substrate is untouched;
the only behavioural change (invariant 7, accelerators) is a *decision to make*, not a hole.

**Minimum remaining set before SHIP** (ordered; 1–3 are required):

1. **Make the failed-unlock error persist** — stop `PassphraseChanged` from clearing `unlock_error`
   on the programmatic echo (e.g. clear only on user edits, or keep the passphrase box populated as
   `APP-UX` §1.1 already promises), and add the failed-unlock screenshot to
   `docs/evidence-ui-after/`.
2. **Decide the Enter/Copy accelerator** — remove `Enter` from *Copy secret* (keep it on *Unlock*;
   use a deliberate combination for copy), or state and test that accelerators are inert and drop
   them. Update `APP-UX` §2/§6-gap-4 either way: the doc and the code currently contradict.
3. **Finish the "no full paths on screen" rule** — `w::shorten_paths` is applied to exactly one
   string (the DPAPI note). Status-bar and `InfoBar` text can still carry paths from
   `vault.rs` (`describe_open` → "no store at C:\\…", `ssh_import` → "could not read C:\\…"). Apply
   the existing helper in `status_bar()` and the unlock/SSH `InfoBar` messages.
4. **Fill the SSH column** — make the page stack stretch (keep `max_width(860)`), so cards stop
   hugging content at 554 DIP and the ragged right edge disappears.
5. **Bring `paint_ms` inside budget and enforce it** — the tail (438–487 ms in ~21 % of runs) must
   come down (e.g. don't do the SSH inventory refresh on the first frame after unlock; it is
   already respawned by `run_smoke_action` *and* `finish_unlock`), and `tests/output.rs` should
   parse `paint_ms=<n>` and assert `< 400` instead of only `contains(...)`.

Should-fix (not blocking, but cheap): keep the residual-risk wording visible on at least the unlock
screen and the status bar (not tooltip-only); add the empty-vault screenshot; correct the six
`IMPL`/README statements in §5; make `views.rs` use tokens only; make `widgets::spaced()` char-safe
(it byte-slices `&code[..3]` — safe only because the TOTP path feeds 6 ASCII digits).

---

Reviewed as: an LLM coding agent in the `pi` harness. **I cannot honestly name the model**: the
harness exposes no model identifier in this session (only `PI_CODING_AGENT`, `AI_AGENT`), so I
cannot confirm which model I ran as.