# UI-DESIGN-IMPL — how the Fluent redesign was implemented

Companion to `docs/UI-DESIGN.md`. Records what was actually built in
`crates/wsecret-app/src/ui/`, which design promises map to which code, the
empirical `windows-reactor 0.100.0` API reality check behind those choices,
and the honest limitations.

Source of truth for styling: `crates/wsecret-app/src/ui/tokens.rs` (the only
place where raw type/spacing/radius values live). Composition:
`crates/wsecret-app/src/ui/widgets.rs`; screens: `views.rs` (+ `reveal.rs`,
`shell.rs` for state).

## 1. API reality check (empirical, not documentation-based)

Every claim below was verified by building/running
`spike/ui-probe/fluent-probe` against `windows-reactor 0.100.0` on this
machine (aarch64 Windows, ~200 % DPI). Captures are in
`spike/ui-probe/evidence/api-check/`.

| Question | Result | Consequence for the app |
|---|---|---|
| `CommandBar` + `AppBarButton` in `PrimaryCommands` | **Process-fatal**: silent crash (exit 127, no message). Bisect: `cmdbar-bare` (CommandBar alone) fine; any `AppBarButton` content crashes | Command bar is **hand-rolled** from `Button`s + `FontIcon`s in a `StackPanel` |
| `FontIcon::glyph("&#xE72E;")` MDL2 code points | ✅ renders | All icons are MDL2 `FontIcon` glyphs (lock E72E, stopwatch E916, sync E895, warning E7BA) |
| `TextBlock` with a glyph code point in `.text()` | ❌ tofu box | Never used; glyphs always via `FontIcon` |
| `SymbolIcon` | ✅ works (its built-in enum has no Lock/TOTP/Sync entries that fit) | Used only where the enum fits; mostly `FontIcon` |
| Font family (`FontFamily`, `font_family`) | **No such API** in the crate (checked `Element`/`LayoutControl`/all setters) | Mono roles (`Mono`, `MonoLarge`) are size/weight only — documented deviation |
| `font_size` / `font_weight` | ✅ work | Type scale is real |
| `NavigationView` + `NavigationViewItem` (+ selection) | ✅ | Vault / SSH keys / Settings shell |
| `AutoSuggestBox` (`text`, `placeholder_text`, `on_text_changed`) | ✅ | Search box; text round-trips through the keyed reconciler |
| `ListView` | ✅ (used in the probe) | Vault list **is** a `ListView` of `ListViewItem` rows (36 px row, type glyph + type chip inside each row's `Grid`) — the keyed reconciler keeps row identity across filtering |
| `InfoBar` | ✅ | Unlock errors (closable) |
| `Expander` | ✅ | "Add a key" panel |
| `ProgressRing` | ✅ | TOTP countdown ring |
| `Border` + `corner_radius` + `background` | ✅ | The single elevation recipe (`widgets::card`) |
| `TitleBar` (tall) + caption strings | ✅ | Title: `wsecret`, subtitle: store **file name** (never a path) |
| Key accelerators (`KeyAccelerators`, `key("Enter")` etc.) | ✅ wired (post-audit fix 2) | The pinned toolkit binds whole keys only: **`Enter` = Unlock** (unlock screen) and **`Ctrl+R` = Refresh** (page grid) are the only bindings. **Copy is mouse-only by design** (`docs/APP-UX.md` §2) — a keystroke that silently writes secret material to the clipboard is an accidental-leak vector. **Ctrl+F is not possible**: no `Key::F` + modifier mapping was usable, and there is no built-in "focus search" shortcut. Instead the search icon button focuses the `AutoSuggestBox` via `ElementRef::request_focus` (tested at the API level) |
| `ExitTransition::fade(Duration)` | ✅ works | Clipboard countdown text fades out; `opacity_transition` on cards |
| Enter transitions | **None in the crate** | Screens appear instantly; only exits animate |
| `ContentDialog`, `PasswordBox`, `CheckBox`, `ProgressBar`, `InfoBar` severity | ✅ (probe) | Available; PasswordBox is the unlock field |

Runtime-drive limitation: keystrokes could not be delivered to the WinUI
input stack from automation (`SendKeys` is foreground-locked;
`PostMessageW`/`SendMessageW` of `WM_KEYDOWN`/`WM_CHAR` do not reach WinUI's
input sink). So accelerators are verified at the API/wiring level only;
mouse/automation paths (smoke actions) cover the behaviour end to end.

## 2. Design tokens as implemented (`ui/tokens.rs`)

| Token | Value (DIP / weight; the pinned toolkit drives line height) |
|---|---|
| Display | 28 / SemiBold |
| Title | 20 / SemiBold |
| Subtitle | 14 / SemiBold |
| Body | 14 / Regular |
| BodyStrong | 14 / SemiBold |
| BodySmall | 12 / Regular |
| Caption | 11 / Regular |
| Mono / MonoLarge | 13 Regular & 28 SemiBold (see font note above) |
| Space 1…8 | 4, 8, 12, 16, 20, 24, 32 px |
| Radius Sm / Md / Lg / Pill | 4 / 8 / 12 / 999 px |
| Elevation | one recipe: `Lg` radius + theme `CardBackground` + 1 px `CardStroke` |
| Motion fast / standard | 150 ms / 200 ms |
| Fixed control metrics | `BUTTON_HEIGHT` 32 px, `ICON_SIZE` 20 px (`tokens.rs`) |
| Colours | theme brushes only (`ThemeBrush` enum) — no hardcoded palette |

Every screen uses these tokens. Besides them, `views.rs` still carries seven
layout literals (status bar 28, nav pane 200, row height 36, search box 32,
unlock card 420, SSH page cap 860, window size 1000×660) — the audit measured
them (`UI-AUDIT.md` §3); they are named here rather than tokenised.

## 3. What each screen implements

* **Unlock**: centred card (radius Lg, single elevation), Display title,
  store caption = file name, masked `PasswordBox` (reveal hidden), inline
  closable `InfoBar` for errors that **persists across retyping** (post-audit
  fix 1 — cleared only on success, dismiss, or a new attempt), Unlock on
  Enter, factual silent-unlock/DPAPI note (**paths shortened to file names**
  on screen), residual-risk glyph with the full note in a tooltip.
* **Shell**: tall `TitleBar` (`wsecret` + store file name), left
  `NavigationView` (Vault, SSH keys, Settings-muted), 28 px status bar
  (session chip — colour + icon + word, entry count, clipboard/load state,
  `store` file name right-aligned, risk glyph with tooltip).
* **Vault**: `AutoSuggestBox` live search (focus via the search icon), count
  chip ("3 entries" / "0 of 3"), 36 px rows with type glyphs and type chips
  (Password/TOTP/SSH), selected row = accent bar + surface, two dedicated
  empty states ("vault empty" / "No matches"), corrupt-store warning inline
  with the count (never an empty list).
* **Detail**: card hugs its content (top-aligned), name + type chip, kind
  line, masked secret (`••••••••`, never auto-shown), Copy secret
  (accent) with live clipboard countdown that fades on clear, Reveal…
  (capture-excluded window, focus-loss hide — unchanged security logic),
  TOTP `MonoLarge` code + `ProgressRing` countdown, policy note.
* **SSH keys**: agent summary card (identity counts with correct plurals,
  agent endpoint, risk glyph), key cards with type chip, fingerprint
  shortened, state chip (loaded/unloaded/error + "evicted"), Load/Unload/
  Export public with exactly one primary per card, and an `Expander`
  "Add a key" for the add path. Post-audit fix 4: every block is a stretched
  row of a single `Grid` STAR column — the content fills the column (capped
  at 860 DIP), no ragged right edge.
* **Reveal** (`reveal.rs`): cosmetic update only (token type scale, glyph,
  "capture excluded" chip). The capture-exclusion gate, focus-loss hide and
  redacted text are untouched (`ui/reveal.rs` keeps its SECURITY-R3 notes).

## 4. Explicit deviations from UI-DESIGN.md

1. **Mono roles have no distinct font** — the crate exposes no font-family
   API. TOTP codes/keys are distinguished by size/weight only.
2. **Ctrl+F shortcut** — replaced by the search icon button focusing the
   search box (see table above).
3. **`ListView` rows** — the vault list uses `ListView` + `ListViewItem` (a
   fixed 36 px row with type chip and glyph inside each row's `Grid`).
4. **Command bar** is a custom `StackPanel` of `Button`s because the
   `CommandBar` widget crashes the process (see table).
5. **No enter transitions** — the crate has exit transitions only.

Nothing else in `docs/UI-DESIGN.md` is knowingly unimplemented.

## 5. Screenshots / evidence

`docs/evidence-ui-after/` holds before (v1 app) and after (this redesign)
screenshots with a `README.md` describing the capture method. The after
screenshots were captured from the real app in `--smoke` mode with
`WSECRET_SMOKE_HOLD_MS` and `WSECRET_SMOKE_ACTION` (states: unlock, vault
empty, selected, TOTP, no-match, SSH, locked) via
`spike/ui-probe/shotbytitle.ps1` (PrintWindow). Screenshots never contain
secret values: the detail pane masks, and the one TOTP code shown comes from
the RFC test-vector seed in the scratch demo store.

The post-audit captures (`after-failed-unlock.png`, `after-ssh-filled.png`,
`after-totp-ring.png`) are described in §6 below.

## 6. Post-audit fixes (`docs/UI-AUDIT.md` §6, `docs/UI-DESIGN.md` §11)

The minimum fix set from the audit, implemented exactly as §11 binds. Each fix
names the code that carries it and the test that pins it.

| # | Fix | Where | Pinned by |
|---|---|---|---|
| 1 | **Failed-unlock error persists.** `Msg::PassphraseChanged` returns early on the `PasswordBox` echo round-trip (payload == current passphrase) and never clears `unlock_error` — only a successful unlock, `DismissUnlockError`, or the start of a new attempt may clear it | `ui/shell.rs` `apply_passphrase_changed` / `begin_unlock_attempt` / `dismiss_unlock_error` | `fix1_an_echo_is_ignored_and_a_keystroke_never_clears_the_unlock_error` |
| 2 | **`Enter` never copies a secret.** The `Msg::Copy` accelerator is gone; the only `Enter` binding is Unlock and it is structural (`unlock_enter_accelerator` takes no message). Copy is a deliberate click | `ui/views.rs` | `fix2_enter_is_never_bound_to_copy` (`tests/ui-fixes.rs`) |
| 3 | **No raw paths on screen.** `w::shorten_paths` is applied to the unlock `InfoBar`, the SSH "last action" `InfoBar` and the status bar; the full note (with the path) is a tooltip away | `ui/views.rs` | `fix3_on_screen_messages_never_carry_a_full_path` (real `vault.rs` messages through the helper) |
| 4 | **SSH column fills its width.** The page content is rows of one `Grid` STAR column (max 860 DIP), each row explicitly stretched — the hugging stack that left ~30 % dead space is gone | `ui/views.rs` `ssh_page` | `fix4_ssh_page_content_fills_its_column` + `after-ssh-filled.png` |
| 5 | **Paint budget enforced.** `tests/output.rs` parses `paint_ms` and asserts `< 400` on every one of 5 sequential smoke runs; the duplicate SSH inventory refresh on the smoke `ssh` action is gone | `tests/output.rs`, `ui/shell.rs` | `fix5_paint_budget_is_enforced_under_400_ms` |
| 6 | **`TickReport` no longer derives `Debug` over the live TOTP code.** It and `TotpSnapshot` have manual redacting `Debug` impls (like `SecretText`/`Redacted`/`Msg`) | `ui/shell.rs`, `vault.rs` | `fix6_tick_report_debug_never_shows_the_live_totp_code`, `fix6_the_totp_snapshot_debug_never_shows_the_live_code` |

Plus the two cheap polish fixes the audit named (§4): the command-bar glyph is
a fixed 20 DIP box centred in a 32 DIP button (it used to paint outside the
button's fill), and the TOTP `ProgressRing` is sized to the `MonoLarge` rhythm
(28 DIP) so the arc reads as a countdown, not decoration — both visible in
`after-totp-ring.png`.

### Measured paint distribution (fix 5)

The audit measured `paint_ms` ≥ 400 in 6/29 runs (min 159, median 188,
max 487), worst on the first invocation after idle — a cold-start tail
(Windows App Runtime / cache warm-up) amplified by harness contention, not
by work the app does before first paint (the two start-up probes are already
off-thread and the initial view is the unlock card).

This machine, 29 sequential runs immediately after a release build:
**min 190 / median 213 / max 239** — 0/29 over budget.
The `fix5` test's own 5-run batch (measured inside `cargo test`):
**[214, 228, 208, 221, 226]** (min 208 / median 221 / max 228).
The assertion is per-run and strict — `paint_ms < 400` on every run of the
batch, ~1.7× headroom at the median — not an average that a tail could hide
behind. If a future cold-start tail ever breaches it, the fix is to make the
app faster, not the assertion weaker.

### Post-audit evidence

| File | Shows |
|---|---|
| `after-failed-unlock.png` | the failed-unlock error state (fix 1): wrong passphrase → `InfoBar` visible and still up after retyping (the passphrase box shows the retyped characters as dots; `WSECRET_SMOKE_ACTION=retype` queues keystroke-sized `PassphraseChanged` messages because WinUI input cannot be injected), no raw paths in the DPAPI note (fix 3) |
| `after-ssh-filled.png` | the fixed SSH page (fix 4): agent card, key card and expander all flush to the column edge; the Refresh glyph sits inside its button (polish) |
| `after-totp-ring.png` | TOTP detail: live code + the 28 DIP countdown ring and full Refresh glyph (polish) |
