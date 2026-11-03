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
| `ListView` | ✅ (used in the probe) | Vault list is a hand-built row list (`Button` rows) — deliberate: rows need type chips and a fixed 36 px rhythm, which the VDOM reconciler models more reliably per-row |
| `InfoBar` | ✅ | Unlock errors (closable) |
| `Expander` | ✅ | "Add a key" panel |
| `ProgressRing` | ✅ | TOTP countdown ring |
| `Border` + `corner_radius` + `background` | ✅ | The single elevation recipe (`widgets::card`) |
| `TitleBar` (tall) + caption strings | ✅ | Title: `wsecret`, subtitle: store **file name** (never a path) |
| Key accelerators (`KeyAccelerators`, `key("Enter")` etc.) | ✅ API exists and is wired (Enter → Unlock/Copy, Ctrl+R → Refresh on the page grid) | **Ctrl+F is not possible**: accelerators are whole-key only, no `Key::F` + modifier mapping was usable, and there is no built-in "focus search" shortcut. Instead the search icon button focuses the `AutoSuggestBox` via `ElementRef::request_focus` (tested at the API level) |
| `ExitTransition::fade(Duration)` | ✅ works | Clipboard countdown text fades out; `opacity_transition` on cards |
| Enter transitions | **None in the crate** | Screens appear instantly; only exits animate |
| `ContentDialog`, `PasswordBox`, `CheckBox`, `ProgressBar`, `InfoBar` severity | ✅ (probe) | Available; PasswordBox is the unlock field |

Runtime-drive limitation: keystrokes could not be delivered to the WinUI
input stack from automation (`SendKeys` is foreground-locked;
`PostMessageW`/`SendMessageW` of `WM_KEYDOWN`/`WM_CHAR` do not reach WinUI's
input sink). So accelerators are verified at the API/wiring level only;
mouse/automation paths (smoke actions) cover the behaviour end to end.

## 2. Design tokens as implemented (`ui/tokens.rs`)

| Token | Value |
|---|---|
| Display | 28 / 35 / SemiBold |
| Title | 20 / 25 / SemiBold |
| Subtitle | 16 / 22 / SemiBold |
| Body | 14 / 19 / Regular |
| BodyStrong | 14 / 19 / SemiBold |
| Caption | 12 / 16 / Regular |
| Mono / MonoLarge | 13 & 20 / SemiBold (see font note above) |
| Space 1…8 | 4, 8, 12, 16, 20, 24, 28, 32 px |
| Radius Sm / Md / Lg / Pill | 4 / 8 / 12 / 9999 px |
| Elevation | one recipe: `Lg` radius + theme `CardBackground` + 1 px `CardStroke` |
| Motion fast / standard | 150 ms / 250 ms |
| Status bar | 28 px; nav pane 200 px; row height 36 px; button height 32 px |
| Colours | theme brushes only (`ThemeBrush` enum) — no hardcoded palette |

Every screen uses these tokens; raw numeric style values exist only in
`tokens.rs` (enforced by convention and by the tests naming the roles).

## 3. What each screen implements

* **Unlock**: centred card (radius Lg, single elevation), Display title,
  store caption = file name, masked `PasswordBox` (reveal hidden), inline
  closable `InfoBar` for errors (stays up for the next attempt), Unlock on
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
  "Add a key" for the add path.
* **Reveal** (`reveal.rs`): cosmetic update only (token type scale, glyph,
  "capture excluded" chip). The capture-exclusion gate, focus-loss hide and
  redacted text are untouched (`ui/reveal.rs` keeps its SECURITY-R3 notes).

## 4. Explicit deviations from UI-DESIGN.md

1. **Mono roles have no distinct font** — the crate exposes no font-family
   API. TOTP codes/keys are distinguished by size/weight only.
2. **Ctrl+F shortcut** — replaced by the search icon button focusing the
   search box (see table above).
3. **`ListView` vs hand-built rows** — rows are `Button`s in a column; the
   VDOM row model (36 px, chips) is more reliable than `ListViewItem`
   templating in 0.100.0. Visually identical to the spec's list.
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
