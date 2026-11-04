# UI-PROPOSAL-FLUENT — native-correctness pass on the tray bar (design only, no code)

Scope: `crates/wsecret-app` (WinUI 3, `windows-reactor =0.100.0`), honouring `DEVIATIONS.md` D22 (one
UI, monochrome first), D26 (420 DIP tray bar), no new dependency, no secret printed. Every element /
property below **exists** in `…/windows-reactor-0.100.0/src/generated.rs` / `src/element.rs`; what does
not exist is listed as dropped in §6.

**Thesis.** Win11 does not look modern because of blur; it looks modern because of *consistency* — one
material, one radius family, one 4 DIP grid, one type ramp, one 32 DIP control, state visible without
colour. This proposal replaces flat monochrome with **Fluent layering** (Acrylic + translucent card
fills) inside D22's neutral palette. The one chromatic pixel stays the one the **OS** owns: the native
`ListView` selection rail (6.39:1 dark / 5.48:1 light) — specced as the selected state, not fought.

## 1. Material (glass, named exactly)

| Layer | Element / property | Value | Why |
|---|---|---|---|
| Window | `.backdrop(WindowBackdrop::Acrylic)` (today `Mica`) | `DesktopAcrylicBackdrop`, exists | Acrylic is the **tray/flyout material**: it blurs what is behind. Mica samples the *wallpaper*, which reads wrong over another app |
| Page | paint nothing (no `SolidBackground`) | effective `#272727` / `#F3F3F3` | measured, `UI-DESIGN-IMPL.md` §7 |
| Card, row, plate | `Border` `.background(ThemeBrush::CardBackground)` + `.border_brush(ThemeBrush::CardStroke)` + `border_thickness(1)` | `CardBackgroundFillColorDefault` `#0DFFFFFF` / `#B3FFFFFF`; `CardStrokeColorDefault` `#19000000` / `#0F000000` | translucency composites on the *element property* (measured: 50 over 39) |
| Reveal window | `.backdrop(WindowBackdrop::None)` + solid page | — | the one window showing a value must not depend on the wallpaper for contrast |
| Depth | **no shadow exists** (`Brush = Theme \| Solid`, no blur brush) → depth = translucency + 1 DIP stroke | — | §6.1 |

## 2. Tokens (`ui/tokens.rs`)

### 2.1 Colour, alpha explicit

| token | dark | light | maps to |
|---|---|---|---|
| `TEXT` | `#FFFFFF` | `#E4000000` | `ThemeBrush::PrimaryText` / `TextFillColorPrimary` |
| `TEXT2` | `PrimaryText` @ **0.62** | idem | `TextFillColorSecondary` — **5.98 / 6.17, AA pass** |
| `DANGER` | `ThemeBrush::SystemCritical` `#FF99A4` | `#C42B1C` | **6.32 / 5.47** |
| `PRIMARY_FILL` / `ON_PRIMARY` | `#F2F2F2` / `#1B1B1B` | `#1B1B1B` / `#FFFFFF` | `ButtonBackground` / `ButtonForeground` (D22 pair, 15.4:1) |
| `PRIMARY_HOVER` / `PRESS` | `#FFFFFF` / `#E0E0E0` | `#000000` / `#3A3A3A` | `ButtonBackgroundPointerOver` / `Pressed` — **solid hex, never alpha (§6.4)** |
| `FIELD_FILL` / `STROKE` | `#262626` / `#3A3A3A` | `#FBFBFB` / `#C9C9C9` | `TextControlBackground*` / `TextControlBorderBrush*`; focused stroke → `PRIMARY_FILL` |
| `HOVER_LIFT` | `#FFFFFF` @6 % `0x0F` | `#000000` @5 % `0x0D` | `Border::background` → 62 / 238 |
| `PRESS_TONE` | `#FFFFFF` @10 % `0x1A` | `#000000` @9 % `0x17` | `Border::background` → 71 / 228 |
| accent | `#4CC2FF` rail | `#0067C0` rail | **native selection only** (no `ThemeBrush::Accent` in our chrome) |

### 2.2 Radius, metrics, spacing

| token | value | element / property |
|---|---|---|
| `R_CONTROL` | **4** | `Border::corner_radius` on button plates, field wrappers, row plates, chips. `ButtonCornerRadius` is ignored by this template (measured) → Border draws the corner, the `Button` on top is transparent + zero-padded |
| `R_SURFACE` | **8** | cards, detail/agent card, expander, and the **window** via `DwmSetWindowAttribute(DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND)` in `tray.rs` (owns the HWND) — one radius for window + card = concentric |
| `R_PILL` | 999 | the two badges only (entry type, agent state) |
| `CONTROL_H` | **32** | `Button::height`, `PasswordBox`, `AutoSuggestBox`, chips (delete the 40 DIP Unlock) |
| `ROW_H` / `GAP` | 40 / 4 (plate 36) | `ListViewItem::height(40)` wrapping a 36 DIP 4-radius plate — Win11 `ListViewItem` MinHeight 40 keeps the hit target |
| `ICON` | 20 in 32×32 | `SymbolIcon::width/height` (`FontIcon` has no size property) |
| `CARD_MAX` | 220 | `ScrollViewer::max_height` (unchanged, D26) |
| spacing | **4, 8, 12, 16, 24, 32** | delete 20; gutters 16 h / 12 v, block gap 12, row inset 8 |

### 2.3 Type ramp (Segoe UI Variable — size + weight only; no `LineHeight`, no font family)

| role | size / weight | replaces |
|---|---|---|
| `Title` | 28 / SemiBold | `MONO_LARGE` (live TOTP code) |
| `Subtitle` | 20 / SemiBold | detail entry name (was 14) |
| `BodyStrong` | 14 / SemiBold | card headings, empty-state heading |
| `Body` | 14 / Regular | rows, field text, buttons, mask |
| `Caption` / `CaptionStrong` | 12 / Regular · 12 / SemiBold | replaces 11 (`CAPTION_SIZE`); labels, meta, status, badges, page switch |
| delete | `Mono`, `MonoLarge` | there is no monospace (§6.8) |

### 2.4 Motion

`FAST 150` / `STANDARD 200`, never >250: `Border::opacity_transition`, `Border::scale` + `scale_transition` (press 0.98), `ExitTransition::fade` (clipboard countdown). **No enter transition exists** — screens appear instantly, so do not design an entrance.

## 3. Screens at 420 DIP (content 388)

```text
UNLOCK  (48 caption + centred form)                VAULT LIST ("All" selected)
┌────────────────────────────────────┐             ┌────────────────────────────────────┐
│ wsecret                     12 Cap │ 48          │ wsecret · store        12/12 Caps  │ 48
├────────────────────────────────────┤             ├────────────────────────────────────┤
│                                    │             │ [Vault][SSH keys]       ⓘ    [Lock]│ 32
│  Passphrase                 12 T2  │             │ ┌─────┐┌─────┐┌────────┐  gap 4     │
│  ┌──────────────────────────────┐  │             │ │ All ││ Dev ││Private │   32 chip   │
│  │ ••••••••••    32  #262626 r4 │  │             │ └─────┘└─────┘└────────┘             │
│  └──────────────────────────────┘  │             │ ┌────────────────────────┐┌────┐     │
│  ⚠ none of the 234 entries decrypt │             │ │ Search key names   32  ││ ⟳  │     │
│    with that passphrase    12 CRIT │             │ └────────────────────────┘└────┘     │
│  ┌──────────────────────────────┐  │             │ ┌────────────────────────────┐  ▍sel│
│  │            Unlock      32    │  │             │ │ Dev · github        40     │      │
│  └──────────────────────────────┘  │             │ ├────────────────────────────┤      │
│                                    │             │ │ Dev · deploy               │      │
│  store · DPAPI unlock not enrolled │             │ │   … native ListView + rail │      │
│                          12 T2     │             │ ├────────────────────────────┤      │
└────────────────────────────────────┘             │ │ 234 entries · 0 unreadable │      │
 fields stretch to 388 (delete 330 cap)            │ └────────────────────────────┘      │
 selected chip = PRIMARY_FILL + ON_PRIMARY         │ detail card r8, max 220 · footer 24 │
```

```text
DETAIL — password                  DETAIL — TOTP                    SSH PAGE
┌──────────────────────────┐       ┌──────────────────────────┐      ┌──────────────────────┐
│ github            Sub 20 │       │ totp32/Dev/github Sub 20 │      │ 3 identities — 1 from│
│ [password] 12 pill       │       │ [TOTP] 12 pill           │      │ this store, 2 other  │
│ Password entry     12 T2 │       │ 30 s window        12 T2 │      │ \\.\pipe\openssh… 12│
│ ••••••••••••       Body  │       ├──────────────────────────┤      ├──────────────────────┤
├──────────────────────────┤       │   123 456        Title 28│      │ github  [ed25519]    │
│ ┌──────────┐┌───────────┐│       │ ████████░░░░░░    21 s   │      │ SHA256:…xyz 14  sel  │
│ │Copy secret││  Reveal…  ││       ├──────────────────────────┤      │       [loaded][Unload]│
│ └──────────┘└───────────┘│       │ ┌─────────┐┌───────────┐ │      ├──────────────────────┤
│ copied — clears in 28 s  │       │ │Copy code││  Reveal…  │ │      │ ▸ Add a key (Expander)│
└──────────────────────────┘       └─┴─────────┴┴───────────┴─┘      └──────────────────────┘
 mask is Body + not selectable      countdown = 4 DIP track          public line selectable
 Copy = PRIMARY_FILL, Reveal quiet  (CardStroke) + fill Rectangle    (is_text_selection_enabled)
 one 32 DIP action row, gap 8       + "21 s" — never ProgressRing     32 DIP, gap 8
```

**Error / empty states** (one line of chrome each, never a red paragraph): unlock failure =
`SystemCritical` 12 under the field, persists across retyping (D29/fix 1), no paths on screen;
store busy = `InfoBar(Error)`, closable; `N undecryptable` = ⚠ `FontIcon E7BA` + `TEXT2` caption; agent
unreachable = `InfoBar(Error)` + `is_enabled(false)` on Load/Unload; `no matches` / empty vault = 20 DIP
glyph + `BodyStrong` + `TEXT2` hint, centred; capture-exclusion refused = `InfoBar(Error)`, unlock blocked.

## 4. State matrix (exact tones, dark / light)

| surface | rest | hover | press | keyboard focus | disabled | selected |
|---|---|---|---|---|---|---|
| Row 36, r4 | `CardBackground` 50/251 | 62/238 | 71/228 | **native** item rect (not recolourable) | n/a | **native** `#343434` + rail 76,194,255 / 0,103,192 |
| Icon button 32, r4 | 50/251 | 62/238 | 71/228 | outer `PRIMARY_FILL`, inner `ON_PRIMARY` via `FocusStrokeColor{Outer,Inner}Brush` (Button only) | glyph @0.36 = 3.07:1, no plate | n/a |
| Primary button 32, r4 | `#F2F2F2`/`#1B1B1B` | `#FFFFFF`/`#000000` | `#E0E0E0`/`#3A3A3A` | same ring | fill + label @0.36 | n/a |
| Quiet button 32, r4 | transparent | overlay → 62/238 | → 71/228 | same ring | label @0.36 | n/a |
| Text field 32, r4 | fill + 1 stroke | +1 stroke step | same | stroke → `PRIMARY_FILL`; target `TextControlBorderThemeThicknessFocused (1,1,1,2)` for the Win11 bottom rule (§6.14) | fill/stroke @0.36 | n/a |
| Chip 32, r4 | `TEXT2`, no plate | 62/238 | 71/228 | ring | — | `PRIMARY_FILL` + `ON_PRIMARY` |
| Card r8 | `CardBackground` + stroke | +1 stroke step | — | — | — | — |

Hover ≠ press ≠ selected by fill only (1.20 / 1.15 steps — WinUI's own ramp); no layout change.

## 5. Delete from today's UI

1. `RADIUS_LG = 12` → 8 (`widgets::card`, SSH cards, detail card).
2. `FAINT_OPACITY = 0.45` — **measured 3.34:1 in light at 12 DIP, fails AA**; hints use `TEXT2`.
3. `CAPTION_SIZE = 11` → 12; the `Mono`/`MonoLarge` roles and their "monospace" comments.
4. The top-bar `⚠ residual risk` chip (~90 DIP of a 420 DIP bar for a static sentence) → one `ⓘ` 32 DIP icon button; the full sentence moves to the SSH page, where the risk lives.
5. Double chrome on the selected row (our plate + native rail): plate goes flat, the rail is the state.
6. The 330 DIP unlock max-width and `Thickness::uniform(SPACE_8)` → full width, 16/12 gutters.
7. The 40 DIP `Unlock` height → 32; `ChipTone::{Success, Muted}` (two tones that render identically) → one.
8. `Mica` on the tray bar → `Acrylic`; `SPACE_5 = 20`; the SSH "Last action" `InfoBar` (transient → 24 DIP status line); `StatusChip` wording that duplicates the count line.
9. `mono()` at 13 DIP → `Body` 14; public key/fingerprint lines become selectable text.

## 6. Risks, mapped to the measured landmines

1. **No blur brush, no shadow** (`Brush` is `Theme\|Solid`). "Add a blur" is **dropped**; glass = `WindowBackdrop::Acrylic` + translucent `CardBackground`, nothing deeper is implementable.
2. **`CommandBar` + `AppBarButton` is process-fatal** → top bar stays hand-built `Button`s. `SelectorBar`/`SelectorBarItem` *do* exist with `on_selected_text_changed`: **probe in `spike/ui-probe` first**, keep the two-`Button` switch as fallback.
3. **`resource_overrides` is `Button`-only.** `Border`/`Grid`/`ListView`/`ListViewItem` accept only `Theme(ThemeBrush)` or `Solid(Color)` → no list skin beyond the row interior.
4. **Translucent overrides render nothing** → every override colour in §2.1 is solid hex; alpha only on `Border::background`, `Border::opacity`, `TextBlock::opacity`.
5. **`ProgressRing` is accent-only, no foreground setter** (same for `ProgressBar`) → the TOTP countdown is `Rectangle` track + fill + text.
6. **The `ListView` rail cannot be recoloured**, and 0.100 has **no `ItemClick`/`ItemInvoked` on `ListView`** (only `on_selection_changed`), so `SelectionMode::None` makes rows inert. Keep `Single`, spec the rail as the accent, delete our duplicate fill; arrows stay native.
7. **`.tooltip()` on a `Border` is `StructureUnsupported`** (crashes the next render) → tooltips only on `Button`, `TextBlock`, `InfoBar`, `AutoSuggestBox`, never on a wrapper plate.
8. **No font family.** Segoe UI Variable is size+weight only: no optical size, no tabular figures, no
   mono. The ramp in §2.3 is the honest maximum; "mono at 13 DIP that renders proportional" is a lie
   in the token file.
9. **No focus events** (`GotFocus`/`LostFocus` are raw-bindings only) → focus visuals are native and
   recolourable only via `FocusStrokeColor*Brush` on a `Button`. Everything focusable must therefore
   be a native control: today's risk chip and row plates are `Border` + pointer handlers (mouse-only).
10. **Accessibility gap (new finding):** `AutomationExt::automation_name/id/heading_level` exists and is unused — the icon-only Refresh/ⓘ/Lock buttons and the `PasswordBox` have a tooltip but no accessible name. Add names; no visual change.
11. **D22/D29 passphrase defect**: any new field must keep `password_optional` (write only when the *model* changed) — a render echoing the box's own text resets the caret and eats keystrokes.
12. **`Enter` policy**: no `Copy` accelerator (D22/`UI-DESIGN.md` §11). `AcceleratorKey` offers only `R`, numpad keys, `Enter` — no `F`, no arrows, no `Esc`, so no tooltip may promise one.
13. **Theme parity**: schemes arrive via `on_color_scheme` → `Msg::ColorSchemeChanged`; every token must stay a function of `ColorScheme` — one hard-coded hex breaks light/dark, and §7 E1 is the gate.
14. **`TextControlBorderThemeThicknessFocused` is expected to be ignored** (like `ButtonCornerRadius`, measured). Probe it; otherwise fall back to the focused *colour* only and record it in `UI-DESIGN-IMPL.md`.
15. **Capture-exclusion coupling**: DWM calls in `tray.rs` must not change the window title (`wsecret`) — `sys::find_own_window` finds the HWND by exact title; a wrong title fails closed and the app refuses to unlock.

## 7. Evidence to capture (`docs/evidence-ui-after/`)

| # | shot | proves |
|---|---|---|
| E1 | every screen in both themes (evidence hook `WSECRET_SMOKE_THEME` → `WindowVisuals::theme`) | dark/light parity, no hard-coded ink |
| E2 | 200 % zoom of a card corner and a row corner | 8 / 4 DIP radii actually painted |
| E3 | Acrylic over a bright and a dark wallpaper | the material is real, not a flat fill |
| E4 | same window with **Transparency effects off** | solid fallback still passes contrast |
| E5 | 8 sequential Tab-walk shots (unlock: field → Unlock; workspace: switch → ⓘ → Lock → search → row 1) | focus order = visual order, ring visible each step |
| E6 | selected row zoom | the rail is the only chromatic pixel |
| E7 | hover / press / disabled trio for an icon button and a row (existing `WSECRET_SMOKE_ACTION=hover\|press`) | §4 tones, measured |
| E8 | SSH page with a focused field | the 2 DIP bottom rule, or its documented absence |
| E9 | reveal window | solid: no glass, no desktop bleed-through |
| E10 | pixel-sample table in the README (format of `UI-DESIGN-IMPL.md` §7) | §2.1/§4 numbers are measured, not asserted |

Capture rules unchanged: `--smoke` only (interactive runs are capture-excluded),
`spike/ui-probe/wake.ps1` first, throwaway store, nothing secret on screen.

## 8. Out of scope (owner decisions)

Accent primary buttons (D22 keeps monochrome; `AccentFillColorDefault` `#4CC2FF`/`#0067C0` with a white/black label is 5.67:1 and available — not proposed), `SelectorBar`/`NavigationView` adoption, and a Windows Hello gate on Copy/Reveal.
