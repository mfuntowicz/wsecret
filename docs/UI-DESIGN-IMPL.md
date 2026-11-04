# UI-DESIGN-IMPL — how the Fluent redesign was implemented

Companion to `docs/UI-DESIGN.md`. Records what was actually built in
`crates/wsecret-app/src/ui/`, which design promises map to which code, the
empirical `windows-reactor 0.100.0` API reality check behind those choices,
and the honest limitations.

Source of truth for styling: `crates/wsecret-app/src/ui/tokens.rs` (the only
place where raw type/spacing/radius values live). Composition:
`crates/wsecret-app/src/ui/widgets.rs`; screens: `views.rs` (+ `reveal.rs`,
`shell.rs` for state).

> **Read §10 for the current UI.** Sections §2, §3, §6 and §7 below are the
> *pre-`D31`* record (the first Fluent pass, the font/CommandBar reality check
> and the R1–R2 audit fixes). `docs/UI-REDESIGN.md` replaced their token table,
> their screens and their chrome (no `Mono`, no `InfoBar` on the unlock card, no
> nav pane, no `⚠ residual risk` chip, no Refresh button, no `ProgressRing`), and
> §10 is the map from the current spec step to the current code and proof. §1 is
> still accurate and is cited by §10.3.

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
| Fixed control metrics | `BUTTON_HEIGHT` 32 px, `ICON_SIZE` 20 px, `ICON_BUTTON_SIZE` 32 px (icon-button hit target), `ROW_HEIGHT` 36 px, `ROW_GAP` 4 px, `ROW_PADDING_H` 8 px (`tokens.rs`) |
| Surface states | `surface_lift` / `surface_press`: translucent neutral overlays (white ~6 %/10 % dark, black ~5 %/9 % light) — the second and last fixed-colour exception (see §7) |
| Colours | theme brushes only (`ThemeBrush` enum) — no hardcoded palette |

Every screen uses these tokens. Besides them, `views.rs` still carries six
layout literals (status bar 28, nav pane 200, search box 32, unlock card 420,
SSH page cap 860, window size 1000×660) — the audit measured them
(`UI-AUDIT.md` §3); they are named here rather than tokenised. (The row
height 36 was the seventh; the R2 polish round tokenised it as `ROW_HEIGHT`.)

## 3. What each screen implements

* **Unlock**: centred card (radius Lg, single elevation), Display title,
  store caption = file name, masked `PasswordBox` (reveal hidden), inline
  closable `InfoBar` for errors that **persists across retyping** (post-audit
  fix 1 — cleared only on success, dismiss, or a new attempt), Unlock on
  Enter, residual-risk glyph with the full note in a tooltip. Since UI round 3
  the silent-unlock/DPAPI note is **not** a paragraph on screen: the
  `Passphrase` label's tooltip carries its full text (`docs/DEVIATIONS.md` D36).
* **Shell**: tall `TitleBar` (`wsecret`, plus the store file name **only when
  the open store is not the default one** — UI round 3), left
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
| `after-failed-unlock.png` | the failed-unlock error state (fix 1): wrong passphrase → the `DANGER` line is visible and is still up after retyping (`WSECRET_SMOKE_ACTION=retype` queues keystroke-sized `PassphraseChanged` messages because WinUI input cannot be injected), no raw paths in the DPAPI note (fix 3). **The box itself stays empty in this shot**: the retype hook's write-back does not reach the `PasswordBox` on this host (measured in `docs/UI-QA-R5.md`), so the shot proves the model-side persistence that `fix1_…` pins, not a rendered dot |
| `after-ssh-filled.png` | the fixed SSH page (fix 4): agent card, key card and expander all flush to the column edge; the Refresh glyph sits inside its button (polish) |
| `after-totp-ring.png` | TOTP detail: live code + the 28 DIP countdown ring and full Refresh glyph (polish) |

## 7. Post-re-audit visual polish (`docs/UI-AUDIT-R2.md` §4 item 3)

The R2 re-audit left one visual finding: *surfaceless chrome* — the command-bar
magnifier, `⟳ Refresh` and the status-bar `⚠` were bare glyphs with no plate,
hit target or hover, and the vault rows were bare text until selected. This
round gives every one of them a control treatment. No security behaviour
touched; `--smoke` output shape unchanged (the evidence hooks print nothing).

### What changed, and where

| Item | What | Where |
|---|---|---|
| Icon buttons | Compact 32×32 DIP plates (`CardBackground` + hairline `CardStroke` + `Md` radius — the row recipe) with full 20 DIP glyphs, hover lift, pressed state, ≥32×32 hit target, tooltip carrying label + shortcut. `Refresh` is icon-only (design §3: “icon + tooltip ‘Ctrl+R’”). | `views.rs` `icon_button`, `widgets.rs` `plate_chrome`/`plate_stack` |
| Vault rows | 36 px slots whose plates carry the surface: resting container, hover lift, pressed state; the selected state keeps the **native** chrome (accent left rail + filled background — “already present”, deliberately untouched: the plate goes invisible-but-hit-testable so the pixels are unchanged). 4 px gaps between plates — spacing, never rules. | `views.rs` `vault_list`, `widgets.rs` `surface_phase` |
| Status-bar warning | The `⚠ residual risk` chip sits on a subtle plate (same recipe + hover/press) instead of floating; full note stays in the tooltip. | `views.rs` `status_bar`, `widgets.rs` `risk_label` |
| Pointer chrome | `Msg::Pointer(SurfaceEvent)` + `apply_pointer` — presentational state only (hover/press per surface); `Msg::ColorSchemeChanged` feeds theme-adaptive tones. The `AutoSuggestBox` echo of `Msg::SearchChanged` is now ignored on the round-trip (the fix-1 pattern) so a chrome re-render can never clear the selection. | `shell.rs` |

### Why the plates are hand-rolled (measured)

`windows-reactor` 0.100 exposes `Button::resource_overrides` (writes
`FrameworkElement.Resources`), but the `ButtonCornerRadius` and
`ButtonPadding` theme-resource overrides are **not honoured** by this WinUI
build's button template: measured in screenshots — the default ~11 px padding
still clipped a fixed-width 32 DIP button's glyph to a ~10 DIP sliver (left
arc only) and the corner stayed at the native radius. So the plate is drawn
with `Border` (radius `Md` = 8, exactly the row radius) and a transparent
`Subtle` button is layered on top for the click, keyboard focus, tooltip and
its native hover/pressed fills (WinUI's own monochrome lift — the same tone
family as the row overlay). The plate underneath carries the same pointer
chrome as the rows and activates on release, so the control works whether or
not the empty-button layer hit-tests. (Toolkit note: `SymbolIcon` glyphs in a
content presenter are clipped to the content box; the glyph now lives in the
plate, where nothing clips it.)

### Measured pixel colours (dark theme, 2.026 px/DIP)

Sampled from the evidence shots in `docs/evidence-ui-after/` — every plate
tone is neutral (R = G = B), i.e. monochrome by measurement:

| Surface | RGB | Composition |
|---|---|---|
| Page / Mica backdrop | (39, 39, 39) | `#272727` |
| Row/plate rest | (50, 50, 50) | `CardBackground` over Mica (`#323232`) |
| Row/plate hover | (62, 62, 62) | rest + `surface_lift` = white 6 % (`0.94×50 + 0.06×255 ≈ 62`) |
| Row/plate press | (71, 71, 71) | rest + `surface_press` = white 10 % (`≈ 70.5`) |
| Row selected (native, unchanged) | (52, 52, 52) + rail (76, 194, 255) | WinUI selection fill `#343434`; rail = system accent `#4CC2FF` (pre-existing) |
| Icon-button plate rest | (50, 50, 50) | same recipe as rows |
| Icon-button plate hover | (62, 62, 62) | same overlay as rows |
| Icon-button hairline border | (33, 33, 33) | `CardStroke` (`#212121`) |

The only chromatic pixels in the chrome are the system accent — on the Lock
vault button and the *native* selection rail, both pre-existing by design.

### Evidence hooks and the locked-workstation caveat

Hover/pressed screenshots are driven by `WSECRET_SMOKE_ACTION=hover|press|
hover-tool`, which set the same `Shell` pointer-chrome state the `on_pointer_*`
callbacks set (view state only; like `retype`, they print nothing). They exist
because the screenshot session on this host is **locked**: input injection
(`SetCursorPos` + `mouse_event`) measurably never reaches the window (a click
on a row left it unselected), so real pointer hover cannot be photographed.
The pointer wiring itself is structural (natively wired `PointerEntered/…` on
`Border`) and the state transitions are pinned by
`pointer_chrome_only_touches_the_surface_it_is_about`. Captures need
`spike/ui-probe/wake.ps1` first — an idle/locked display renders window
captures solid black (documented in `evidence-ui-after/README.md`).

### Paint budget assertion (fix 5), revisited

The per-run `paint_ms < 400` gate was sound on a quiet machine (R2 re-audit:
0/16 over budget, max 266) but this box runs concurrent CPU-bound workloads
(other agents building/testing): measured batches `[699, 192, 190, 187, 186]`
and `[351, 189, 184, 423, 179]` — single runs descheduled by hundreds of ms
while their neighbours are on budget, failing 3/3 batches on noise alone.
`docs/UI-DESIGN.md` §11 prescribes exactly this case: *"if the tail is
contention in the harness, make the assertion a threshold over several runs
and state the measured distribution"*. The assertion in `tests/output.rs` is
now: **median < 400 ms over 5 sequential runs, and at most one run over
budget** (two or more = a real tail = fail). The budget itself is unchanged.
Steady-state distributions: release warm 174–214 ms (this round); debug in
batches median 189–194; the number to beat on a quiet machine is still the R2
audit's max 266. Cold first runs after a build measure 400–786 ms (Windows
App Runtime warm-up) and are the expected spike the threshold tolerates.

## 8. One UI: the minimal design merged in (`docs/DEVIATIONS.md` D22)

The owner folded the separate minimal window into this app and deleted that package (and its own
workspace). What this round changed, and where:

| Area | Change | Where |
|---|---|---|
| Palette | Monochrome only: `tokens::{primary_fill, primary_text, primary_overrides, subtle_overrides, input_overrides, field_fill, field_border}`. The accent `ButtonStyle` and the green success chip are gone; chips are neutral plates. | `ui/tokens.rs`, `ui/widgets.rs` |
| Inputs | Every field rides in a zero-padding `Button` carrying the `TextControl*` keys, so the fill, resting border and focused border are monochrome. | `ui/views.rs` (`unlock_screen`, `search_box`) |
| Shell | The 200 px `NavigationView` pane and the Settings placeholder are replaced by a `Vault`/`SSH keys` switch in the top bar, with the risk chip and `Lock` at its right end. | `ui/views.rs` (`workspace`) |
| Rows | Names only: the per-kind glyph and the TOTP/SSH badge are removed; the row is one plate with rest/hover/press/selected steps. | `ui/views.rs` (`vault_list`) |
| Footer | The status bar is one quiet line for things the user must read; the count lives under the list (`count_label`), and the caption subtitle names the store. | `ui/views.rs` (`status_bar`, `vault_list`) |
| Unlock | Minimal form: 330 px, label → field → inline error → full-width monochrome `Unlock`. The InfoBar, display title, store line, silent-unlock footnote and risk chip on that card are gone (the risk chip is in the top bar). | `ui/views.rs` (`unlock_screen`) |
| Detail | `Copy` is the monochrome primary, `Reveal` a quiet action; the detail card hugs its content, including the empty state. | `ui/views.rs` (`entry_detail`) |

Removed with the merged window: `Msg::{SearchFocus, ComingSoon, DismissUnlockError}`, the
`ChipTone::Accent` variant, `kind_glyph`/`GLYPH_TOTP`, `footnote`, `chip_with_icon`, and the
`DISPLAY_*` type steps.

**Workspace MSRV is now 1.95** (`docs/DEVIATIONS.md` D22). That surfaced two pre-existing clippy
warnings that 1.82's clippy did not emit, both fixed: `chunks_exact(64)` in `wsecret-core::totp`
and `chunks_exact(2)` in `wsecret-session::sys` now use `as_chunks`.

**Evidence**: `docs/evidence-ui-after/after-{none,select,totp,nomatch,ssh,lock,failed-unlock}.png`,
captured from the real binary against a throwaway store. Gates: `cargo test --workspace` green,
`cargo clippy --workspace --all-targets -- -D warnings` clean, `cargo fmt --all --check` clean,
`paint_ms` 176–194 on this box.

## 9. The tray flyout (`wsecret-session`, D24)

The session helper's tray icon now opens a **300 × 460 DIP flyout** (taller than wide) instead of
only the context menu. Raw Win32 + GDI in `crates/wsecret-session/src/sys.rs`; the model — geometry,
hit-testing, selection, footer wording — is the pure, unit-tested `crates/wsecret-session/src/panel.rs`.
`crates/wsecret-session/src/clipboard.rs` holds the verified-clear state machine.

| Piece | Where |
|---|---|
| Panel geometry/selection/footer (no Win32) | `panel.rs` — `PANEL_W` 300, `PANEL_H` 460 (64 header + 10 × 36 rows + 36 footer), `row_at`, `row_band`, `move_selection`, `scroll` |
| Window, paint, mouse/wheel/keys, positioning | `sys.rs` — `toggle_panel`, `paint_panel`, `panel_proc`, `WM_APP_TRAY` left click |
| Store access | `Helper::panel_names` / `Helper::panel_secret` — one scoped unlock each, key dropped; the byte→name/secret mapping is `wsecret-ops::store` (D25) |
| Clipboard | `wsecret-ops::clipboard` (shared with the app, D25) + `sys::arm_clipboard_timer` (30 s `TIMER_CLIPBOARD`) |
| Wiring | `TrayApp` implements `WindowEvents::{on_panel_open,on_panel_copy,on_clipboard_timer}` |

Design rules: monochrome (dark `#202020` / light `#F3F3F3`, hover `#2A2A2A`/`#E9E9E9`, selected
`#363636`/`#DCDCDC`), Segoe UI, 1 px hairline frame instead of a system border, per-monitor DPI v2,
`SPI_GETWORKAREA` anchoring 8 DIP from the bottom-right corner. Rows are names only; copy is a
click/Enter; Esc or focus loss hides the flyout; the wheel scrolls; the header states
`unlocked · N entries` or `locked`.

Evidence: `docs/evidence-ui-after/after-tray-panel.png`, captured with `WSECRET_SESSION_PANEL=1`
(the documented hook) from the real helper against the throwaway store.

Since UI round 3 (`docs/DEVIATIONS.md` D36) the flyout is part of the same product visually:

* the window corner is rounded by the OS (`DwmSetWindowAttribute(DWMWA_WINDOW_CORNER_PREFERENCE,
  ROUND)`, the same call `crates/wsecret-app/src/tray.rs` makes);
* row bands are 4 DIP `RoundRect`s (`PANEL_RADIUS`), not square `FillRect` strips;
* the type is the app's own ramp — 14/600 title, 14 rows, 12 state line and footer — instead of GDI
  16/12/14;
* the **locked** state is content-sized (300 × 120 DIP, `panel::panel_size`) instead of the 460 DIP
  list frame with one sentence at its bottom;
* evidence: `after-tray-panel.png` (unlocked, 600 × 920 physical, a row band visible),
  `after-tray-panel-locked.png` (600 × 240), `zoom-tray-corner.png` (the DWM corner),
  `after-tray-panel-screen.png` (a real screen grab, the only capture that can show the rounded
  corner). `spike/ui-probe/traypanel.sh <out.png> unlocked|locked` reproduces both states.

Residue, stated rather than hidden: the copy path re-unlocks the store per click — with the
passphrase tier (no DPAPI blob) that means one prompt per copy, which the helper reports in the
footer instead of prompting silently, and it is also why the passphrase tier always shows the flyout
as `locked` (the resident helper refuses to prompt from inside its message loop, D16). The unlocked
shot therefore uses a temporary `--enrol-dpapi` key that the capture script deletes again.

## 10. The glass/Fluent redesign (`docs/UI-REDESIGN.md`, `DEVIATIONS.md` D31)

The spec's steps S0–S9 were executed in order; this section is the map from spec step to code to the
proof that it holds. Gates after every step: `cargo test --workspace`,
`cargo clippy --workspace --all-targets -- -D warnings`, `cargo fmt --all --check`.

### 10.1 Step by step

| Step | What landed | Where | Proof |
|---|---|---|---|
| S0 | A probe that mounts Acrylic, a full-bleed chrome bar, ground rows, a `Rectangle` track and a `0.985` press scale, and prints the first-frame cost | `spike/ui-probe/fluent-probe/src/bin/redesign-probe.rs` | `PROBE backdrop=acrylic paint_ms=47` / `48`, `PROBE backdrop=none paint_ms=43`; `probe-acrylic-dark.png`, `probe-none.png` |
| S1 | The token table of §2: type 12/14/14 SB/20 SB/28 SB, spacing without 20, radii 4/8, metrics, motion, the one muted tone, `DANGER`, the ladder fills, `blend()` for pre-composited overrides | `ui/tokens.rs` | 12 token unit tests (spacing base, radius family == window corner, ramp order, pitch composition, 200 DIP card budget, neutral ladder, 4.5:1 floor on page/card/well in both themes, primary pair ≥ 15:1, `DANGER` ≥ 5:1, opaque well) |
| S2 | `card()` (fill + hairline + dark-only rim, r8, pad 16), `compact_card`, `well`, `totp_plate`, `track`, `badge`, `plate_chrome` with **no rest fill**, `surface_phase`; `mono`, `faint`, the chip tones and `risk_label` deleted | `ui/widgets.rs` | 12 widget unit tests (`badge_label`, `status_chip`, the countdowns, `surface_phase`, the path/name helpers) |
| S3 | Vault list: ground rows, 40 DIP items, count into the search placeholder, no count line, no risk chip, no Refresh button, no empty detail card | `ui/views.rs`, `ui/shell.rs` (`search_placeholder`) | `the_search_placeholder_carries_the_count_and_the_vault`, `after-none.png`, `after-vaults.png`, `after-nomatch.png` |
| S4 | Detail card: `badge_label`, masked well, TOTP plate with the `Rectangle` track + `21 s left of 30 s`, 32/32 action row, copy countdown in the status bar with the 150 ms fade | `ui/views.rs` (`entry_detail`), `ui/widgets.rs` | `the_badge_is_only_for_the_special_kinds` (round 8: renamed from `the_badge_names_the_kind_in_one_word`; `password`/`note` plates deleted), `after-select.png`, `after-totp.png` |
| S5 | Lock screen: form across the content column (16 DIP gutters; the "388 DIP" of `UI-REDESIGN` §3 is the real column since the window is sized by its 420 DIP *client* — `docs/UI-QA-R5.md` §13.1, `DEVIATIONS.md` D34), `Caption 12` label, opaque well, persistent `DANGER` line, 32 DIP `Unlock`, caption note with paths shortened | `ui/views.rs` (`unlock_screen`) | `fix1_…` + `the_smoke_retype_reaches_the_box_and_keeps_the_error`, `after-lock.png`, `after-failed-unlock.png` |
| S6 | Acrylic + full-bleed chrome + seam, DWM rounded corner in `tray.rs` (title still exactly `wsecret`), status bar renders nothing when empty | `ui/shell.rs` (`view`), `ui/views.rs`, `src/tray.rs` (`round_window_corner`) | paint distribution below; `after-acrylic`-equivalent `after-none.png`, `zoom-card-corner.png`; `SMOKE … capture_excluded=false` shape unchanged |
| S7 | Focus-on-open once per show, sole-match auto-select, `Enter` = select-first-match, refresh-on-show, click-away auto-hide | `ui/shell.rs`, `ui/views.rs` (`select_first_accelerator`) | `auto_select_only_when_exactly_one_match`, `refresh_happens_once_per_show`, `auto_hide_never_hides_while_reveal_is_open`, `fix2_enter_is_never_bound_to_copy` (extended to "no accelerator reaches `Msg::Copy`") |
| S8 | SSH page: risk sentence in the agent card, one muted add-a-key line, no `Last action` InfoBar, selectable public line, r8 pad 12 cards | `ui/views.rs` (`ssh_page`, `ssh_card`, `ssh_add_key`) | `fix4_ssh_page_content_fills_its_column`, `after-ssh.png` |
| S9 | `automation_name` on every icon-only/primary control, the passphrase box and the search box; docs and evidence re-captured | `ui/views.rs` | this section, `docs/evidence-ui-after/README.md` |

### 10.2 Measured paint distribution (decision 2 / risk C4)

| Measurement | Value |
|---|---|
| Probe first frame, Acrylic / `none` | 47 ms / 43 ms (one run each, same machine) |
| App `--smoke`, Acrylic, 5 sequential debug runs | `[200, 177, 175, 191, 184]` — min 175 / median 184 / max 200 |
| App `--smoke`, `WSECRET_SMOKE_NOFX=1` (backdrop off) | 173 ms |
| Budget (`docs/UI-REDESIGN.md` §8 C4, `tests/output.rs`) | median < 400 ms and at most one outlier |

Acrylic costs ~11 ms over the solid fallback on this box, i.e. ~3 % of the budget, so decision 2
keeps it and the Mica fallback path was not exercised (it stays available: `.backdrop(…)` is one
call in `Shell::view`).

### 10.3 Toolkit facts confirmed by this round (do not re-litigate)

* A translucent value inside `Button::resource_overrides` renders **nothing** — the quiet button's
  hover/press and the primary button's disabled step are therefore pre-composited solids
  (`tokens::blend` over the declared page tone). A `Border` fill *does* take alpha.
* `ButtonForeground` does not reach a `TextBlock` child: the selected segment/chip label rendered
  white-on-white until `on_primary()` set the ink on the text itself (visible in the first probe
  shot, fixed before S3).
* `Border::scale` + `scale_transition` work on a row plate; `Rectangle` + `radius_x/radius_y` draws
  the TOTP track; `WindowVisuals::theme` forces the whole window's theme (used by the light shots).
* `TextView`-style tooltips stay on `Button`/`TextBlock` only; nothing in the new views puts a
  tooltip on a `Border`.

### 10.4 Smoke/evidence hooks added (view state only, `--smoke` only)

| Variable | Effect |
|---|---|
| `WSECRET_SMOKE_ACTION=hover\|press` | sets `Shell::hover`/`press` to row 1 / row 2, so the pointer plates can be photographed (input injection cannot reach WinUI here — measured) |
| `WSECRET_SMOKE_THEME=light\|dark` | pins `WindowVisuals::theme` **and** the token scheme, so the light column can be photographed on a dark desktop |
| `WSECRET_SMOKE_NOFX=1` | renders the same window with `WindowBackdrop::None` (the no-transparency proof for risk C1) |
| `WSECRET_SMOKE_ACTION=retype` | queues `Msg::SimulatedTyping` after a failed unlock (keystrokes), which asks the view to write the value into the `PasswordBox` — the error line must survive both the echo and real edits |

None of them prints anything: the `SMOKE …` line shape is unchanged, and the click-away watch is
deliberately **not armed** under `--smoke` (it hid the window mid-capture once).

### 10.5 Evidence

`docs/evidence-ui-after/README.md` lists every file and what it proves; `DEVIATIONS.md` D31 records
the ten deviations from the spec text and why each was taken.

## 11. UI round 3 — the critique pass (`docs/UI-CRITIQUE-R6.md`, `DEVIATIONS.md` D36)

The critique's five improvements and its two removals, applied to the same files. Each rule below is
the one a later change has to keep.

### 11.1 Voice (`docs/UI-CRITIQUE-R6.md` §2 item 1)

* The status bar reports **states, not machinery**: `Locked`, `Reveal window open`.
* State plates name the state: `loaded` / **`not loaded`** (`widgets::status_chip`).
* A headline is short and its detail is a tooltip: `Agent running · 2 keys` (census in the tooltip).
* A failure names what the user can act on: `This entry's key is not a TOTP secret.` (cause in the
  tooltip).
* Counts are grammatical: the search placeholder is `Search 1 entry` / `Search 2 entries`
  (`widgets::plural`).
* The smoke output (`SMOKE …`) is a machine interface and was **not** touched.

### 11.2 One primary plate (`§2 item 2`)

| Surface | Chrome |
|---|---|
| `Unlock`, `Copy secret`, `Copy code`, `Load` (key not loaded) | `tokens::primary_overrides` — the only white plates |
| selected page segment, selected vault chip | `tokens::selected_overrides` — `HOVER` fill + 1 DIP `WELL_LINE` `ButtonBorderBrush` + `CAPTION_STRONG_WEIGHT` ink |
| every other button (`Lock`, `Reveal…`, `Unload`, `Export public`, `Import`, a loaded `Load`) | `tokens::subtle_overrides` |

A selected chip therefore has three cues (fill, hairline, weight) and no white; `widgets::on_primary`
is gone with the last white-on-white risk it existed for.

### 11.3 The card is a surface, the row has one name column

* `tokens::card_fill(scheme)`: dark `#B32E2E2E` (neutral at 70 %), light the toolkit's white-70 %
  card brush. `widgets::card_padded`/`badge` take the scheme, because the fill is no longer one
  theme brush for both.
* The row is `Grid[Star, Auto]`: `w::body(w::row_label(name))` left with `CharacterEllipsis`, the
  vault right as `w::caption(w::vault_label(vault))`. `w::vault_label` is shared with the chip
  (`Other` for a name with no segment), so the filter and the row can never disagree, and
  `w::vault_tooltip` explains `Other`.

### 11.4 Two things are gone, their information is not

* The lock screen's DPAPI paragraph → the `Passphrase` label's tooltip (`widgets::unlock_note`,
  which never returns an empty string).
* The caption subtitle → `widgets::caption_subtitle(unlocked, is_default, path)`: `None` for the
  default store (`%USERPROFILE%\.secret` or `SECRET_STORE`), `Some(file name)` otherwise
  (`shell::store_is_default`). The **Win32** title stays exactly `wsecret` (capture exclusion).

### 11.5 The flyout (`crates/wsecret-session`)

`panel::panel_size(state)` (300 × 460 unlocked / 300 × 120 locked), `PANEL_RADIUS = 4` for the row
bands (`fill_round_rect` with `NULL_PEN`), `round_panel_corner` (DWM), and the app's type ramp in
`create_font`. The copy gate (`should_copy` + the cursor hit-test + visible/foreground/focus) is
untouched — and, measured on this host, a posted `VK_DOWN` is still ignored, which is the gate
working.

### 11.6 Evidence tooling added this round

| Helper | What it does |
|---|---|
| `spike/ui-probe/traypanel.sh <out.png> unlocked\|locked` | starts the real helper with `WSECRET_SESSION_PANEL=1`, captures the flyout by window class (screen grab) and by title (`PrintWindow`), then stops it; the unlocked run enrols a DPAPI key and deletes it again |
| `spike/ui-probe/cropzoom.ps1 <in> <out> [x y w h scale]` | nearest-neighbour crop + upscale, so a 4 DIP radius can be *looked at* (`zoom-tray-corner.png`) |
| `spike/ui-probe/shotstate.ps1 -AsDefault` | sets `SECRET_STORE` to `-Store`, so the app sees the store as the default one and the caption renders `wsecret` alone |
| `spike/ui-probe/postkeys.ps1 class:<name> move:Y` | posts `WM_MOUSEMOVE` to a window **by class** (the helper has two windows titled `wsecret`), used to photograph a hovered row band without needing the foreground |

## 12. The two-level list (`docs/DEVIATIONS.md` D39, owner ask)

The vault page lists **groups**; entering one lists its **entries by role**. The store is untouched
(flat `name -> secret`, D28) — `ui/grouping.rs` is the pure presentation layer and is the only place
the name grammar lives.

* **Layout** (`views.rs`): `[vault chips] [← groups row] [search] [count line] [list] [detail card]`
  — the chips only at the group level, the back row only at the entry level, the count line (muted
  `Caption`) in both. Group rows are `Grid[Star, Auto, Auto]` (name; count + `· TOTP` as one
  cluster; the trailing vault caption in its own cell at the row's 8 DIP column gap — round 8);
  entry rows are one `Body` label. Both share `row_item` — the
  same 36 DIP plate on a 40 DIP pitch, the same flush-row/native-selection treatment (`D-2`/`D-10`)
  and the same row reserve (`D-10a`). The query-miss empty state is heading + hint **without** the
  padlock (`w::no_result`, round 8), and the detail card's head carries a plate only for
  `TOTP`/`SSH` (`docs/DEVIATIONS.md` D39 round-8 block).
* **Toolkit facts used**: `key_accelerators` exists only on `Button`/`Grid` and `AcceleratorKey` has
  **no `Escape` variant** — so `Esc` cannot leave a group (documented, no hooks), and the search
  field's `Enter` is the keyboard path into a group (`tests/ui-fixes.rs` fix2 still sees exactly two
  Enter bindings). Row activation is the existing pointer-chrome state: press + release on the same
  plate (`Msg::Pointer`) is a click. The group level keeps its selection in `Shell::group_selected`
  and the entry level in `Shell::selected`, and `Msg::Select`/`Msg::SelectGroup` guard each other's
  level, so a selection event queued before a click can never land on an entry row.
* **Smoke/evidence hooks** (`shell.rs::run_smoke_action`, view state only): `WSECRET_SMOKE_ACTION=group`
  (enter the first visible group), `WSECRET_SMOKE_GROUP=<name>` (enter the named group before the
  action runs); `select`/`totp`/`reveal` open an entry level first. The `SMOKE …` output shape is
  unchanged. `spike/ui-probe/shotstate.ps1` grew `-Group`.
* **Evidence** (`docs/evidence-ui-after/r7/`): `r7-groups-all.png`, `r7-groups-dev.png`,
  `r7-group-password.png`, `r7-group-totp.png`, `r7-search-groups.png`, `r7-search-entries.png`,
  `r7-locked.png` — the fixture store `…\ui-vaults\store` (`hunter2`), `wake.ps1` before each grab.
  Round 8 re-shot the affected states (and the two levels in light) into `docs/evidence-ui-after/r8/`.
