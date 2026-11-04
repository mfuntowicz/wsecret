# UI-REDESIGN — the decided spec (glass + Fluent + Win11, at 420 DIP)

Reducer: `docs/UI-PROPOSAL-FLUENT.md` + `docs/UI-PROPOSAL-GLASS.md` + `docs/UI-PROPOSAL-UX.md`,
judged against `windows-reactor =0.100.0` (paths verified in the pinned crate), D22 (monochrome
first), D24, D26 (420 DIP tray bar), D28 (vaults), D29 (passphrase path). **This file wins** where the
proposals disagree; every number here is the number to implement. No new dependency, no behaviour
change to capture exclusion / clipboard / reveal.

## 1. Decisions (contested point → choice → why)

| # | Point | Decision | Why (one sentence) |
|---|---|---|---|
| 1 | Glass vs flat | **Glass, and only from the window**: `WindowBackdrop::Acrylic` + an alpha ladder of `Border` fills. No blur brush, no per-panel frost. | Acrylic is the Win11 *panel/flyout* material (this is a tray bar, D26), and it is the only blur the toolkit can express. |
| 2 | Material fallback | Acrylic; if step S0 measures `paint_ms` median ≥ 400 or the light capture fails §8 C1, ship **Mica** — nothing else in this spec changes. | Both backdrops only shift the page by ±3/255, so the token table survives the swap. |
| 3 | How many elevations | **Two** (`E0` sheet, `E1` card) **+ one recess** (`R`). Rows are *ground*, not an elevation. | Three-plus levels over a ±3/255 backdrop read as muddy grey (measured `#23201A` page vs `#302D27` plate = same elevation). |
| 4 | Shadow / halo | `E1` = fill + 1 DIP hairline + **one** 1 DIP top rim (dark theme only). **No 3-ring halo.** | Nested translucent rings band at 1 px and cost 3 extra `Border`s per surface for 1–2/255 of depth. |
| 5 | Vault chips | Keep today's hand-built `Button` plates (r4, 32 DIP). **Do not adopt `SelectorBar`.** | It exists in the crate but `CommandBar` also existed and was process-fatal; a probe is not worth a new control for one row of filter chips. |
| 6 | Detail-card cap | **200 DIP** (was 220) and **no card at all until a row is selected**. | Deleting the empty card and the "kind" sentence frees ~100 DIP of list; the tallest card (TOTP) composes to 190 DIP (16+26+20+12+56+12+32+16), so 200 never clips. |
| 7 | Motion | Two durations: **press 120 ms** (`Border::scale(0.985)` + `scale_transition`), **exit fade 150 ms**. Nothing else moves. | Colour cannot be animated and there are no enter transitions, so any third duration is unobservable. |
| 8 | Radius family | **4** (controls, rows, chips, fields) and **8** (cards, well, window corner). Pill and 12 are deleted. | Win11 concentric rule: the window corner is 8, so the largest in-window radius must be 8 too. |
| 9 | Type ramp | 12 / 14 / 14 SB / 20 SB / 28 SB. `Mono` and `MonoLarge` are **deleted**. | The crate has no font family, so "monospace" was a lie in the token file; size+weight is the honest maximum. |
| 10 | Selected row | Native `ListView` `Single` stays, plus the native accent rail. Our duplicate selected fill is deleted. | The rail cannot be recoloured and deleting it would cost ↑/↓; it is the one chromatic pixel and it is the *OS's*. |
| 11 | Range of chromatic ink | One exception: `SystemCritical` on the failed-unlock line and on a capture-guard refusal. Everything else stays monochrome (D22). | "Did it work?" must answer in one glance and only failure needs a colour. |
| 12 | `⚠ residual risk` chip | **Deleted.** The sentence moves to the SSH agent card, and its clipboard half into the `Copy secret` tooltip. | 90 DIP of a 420 DIP bar for a static sentence is the worst real estate in the app. |
| 13 | Refresh button | **Deleted.** Refresh once per show (not per render) + `Ctrl+R`. | The bar is shown dozens of times a day; a manual refresh button is a UI for a bug. |
| 14 | TOTP countdown | `Rectangle` track (4 DIP, r2) + fill + the `21 s` caption. **No `ProgressRing`/`ProgressBar`.** | Both are accent-only with no foreground setter, so they cannot exist in a monochrome UI. |
| 15 | Secondary text | **One** muted tone (`opacity 0.62`); `FAINT_OPACITY 0.45` is deleted. | 0.45 measures 4.08:1 dark / 3.34:1 light — a fail, and two greys fight. |
| 16 | Dismissal | Click-away auto-hide (250 ms `GetForegroundWindow` poll, the `reveal.rs` pattern). | `Escape` is not in `AcceleratorKey`, and a flyout that cannot be dismissed is not Win11. |
| 17 | Copy countdown | Lives in the **28 DIP status bar**, not inside the card. | One line, always visible, and it cannot push the card past its 200 DIP cap. |

**Explicitly rejected — the toolkit cannot render it (measured landmines):**

* `CommandBar` + `AppBarButton` → process-fatal crash: the top bar stays hand-built `Button`s.
* Translucent value inside `resource_overrides` → renders **nothing**: overrides are always solid hex;
  alpha lives only on `Border::background`, `Border::opacity`, `TextBlock::opacity`.
* `resource_overrides` exists on `Button` **only**: no list/row skin — row chrome is a `Border`.
* `ProgressRing` / `ProgressBar` are accent-only → replaced by a `Rectangle` (decision 14).
* `ListView` rail is not recolourable and there is no `ItemClick` → selection stays `Single`.
* `.tooltip()` on a `Border` is `StructureUnsupported` (crashes the next render) → tooltips only on
  `Button`, `TextBlock`, `InfoBar`, `AutoSuggestBox`.
* Drop shadow / `ThemeShadow` / gradient / acrylic *brush* → the §3 alpha ladder + one rim is the whole
  depth vocabulary. Nothing can be drawn outside the client area.
* Focus ring / `Escape` / `F1` / `Ctrl+F` are not bindable (`AcceleratorKey` = `R`, numpad, `Enter`) →
  §6 is the truth; focus-on-open replaces `Ctrl+F`.
* No enter transition, no easing, no colour animation, no reduced-motion signal → §1.7 plus §5.
* No high-contrast signal (`ColorScheme` = `Light | Dark`) → state is never carried by tint alone.

## 2. Tokens (`crates/wsecret-app/src/ui/tokens.rs`; dark / light)

Alpha is written `0xAA` (first byte of `Color::argb`). "Carried by" is the exact element + property.

| Token | Dark | Light | Carried by |
|---|---|---|---|
| `TEXT` | `ThemeBrush::PrimaryText` `#FFFFFF` | same brush `#1A1A1A` | `TextBlock::foreground(ThemeBrush::PrimaryText)` |
| `TEXT_MUTED` | PrimaryText @ **0.62** (`0x9E`) | idem | `TextBlock::opacity(0.62)` — measured 6.1:1 on a card, 7.0:1 on the sheet |
| `DANGER` | `ThemeBrush::SystemCritical` `#FF99A4` | `#C42B1C` | `TextBlock::foreground` — 6.32 / 5.47:1 |
| `PRIMARY_FILL` / `ON_PRIMARY` | `#F2F2F2` / `#1B1B1B` | `#1B1B1B` / `#FFFFFF` | `Button::resource_overrides` (`ButtonBackground`, `ButtonForeground`) — 15.4:1 |
| `PRIMARY_HOVER` / `PRESS` | `#FFFFFF` / `#E0E0E0` | `#000000` / `#3A3A3A` | same keys, `*PointerOver` / `*Pressed` |
| `CARD` | `#0DFFFFFF` (white 5 %) / composite `#302D27` | `#B3FFFFFF` (white 70 %) → `#FBFBFB` | `Border::background(ThemeBrush::CardBackground)` |
| `CARD_LINE` | `#19000000` | `#0F000000` | `Border::border_brush(ThemeBrush::CardStroke)` + `border_thickness(1)` |
| `RIM` (top only) | `#24FFFFFF` (white 14 %) | *not emitted* | inner `Border::border_thickness(0,1,0,0)` + `border_brush(Solid)` |
| `CHROME` | `#08FFFFFF` (white 3 %) | `#06000000` (black 2.4 %) | `Border::background(Solid)` on the bar, full-bleed |
| `SEAM` | `#4D000000` (black 30 %) | `#1A000000` | `Border::border_thickness(0,0,0,1)` + `border_brush(Solid)` |
| `WELL` (recess, **opaque**) | `#1A1A1A` | `#EAEAEA` | `Border::background(Solid)` — field, secret well, TOTP plate. 17.4:1 / 14.5:1 |
| `WELL_LINE` | `#3A3A3A` | `#C9C9C9` | `Border::border_thickness(1)` + `border_brush(Solid)`; focused → `PRIMARY_FILL` |
| `HOVER` | `#0FFFFFFF` (white 6 %) → `#3B3830` over card | `#0D000000` (black 5 %) | `Border::background(Brush::Solid)` on the plate |
| `PRESS` | `#1AFFFFFF` (white 10 %) | `#17000000` (black 9 %) | idem (keeps today's measured 62 / 71 tones) |
| `TRACK` (TOTP) | `#19FFFFFF` | `#0F000000` | `Rectangle::fill(Solid)` + `r2`, height 4 |
| accent | `#4CC2FF` | `#0067C0` | **native selection rail only** — never authored by us |
| disabled | label @ `0.36` | idem | `Button::resource_overrides` *Disabled keys + `TextBlock::opacity` (exempt from 4.5:1) |

| Metric | Value | Carried by |
|---|---|---|
| `R_CONTROL` / `R_SURFACE` | **4** / **8** | `Border::corner_radius`; window corner = `DwmSetWindowAttribute(DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND)` in `tray.rs` |
| `CONTROL_H` | **32** | `Button::height`, `PasswordBox::height`, `AutoSuggestBox` wrapper, chips, icon buttons (40 DIP `Unlock` deleted) |
| `ROW_PITCH` / `ROW_PLATE` | **40** / **36** | `ListViewItem::height(40)` wrapping a 36 DIP r4 plate (Win11 `ListViewItem` MinHeight = 40) |
| `ICON` | **20** in a 32 box | `FontIcon` (no size property) inside the 32 DIP `Border` |
| `DETAIL_MAX_HEIGHT` | **200** | `ScrollViewer::max_height` |
| spacing | **4, 8, 12, 16, 24, 32** (20 deleted) | gutter 16 h / 12 v, block gap 12, card pad 16, action gap 8 |
| type steps | `Caption` 12, `Body` 14, `BodyStrong` 14 SB, `Subtitle` 20 SB, `Title` 28 SB | `TextBlock::font_size` / `font_weight` |
| `MOTION_PRESS` / `MOTION_FADE` | **120 ms** / **150 ms** | `Border::scale` + `scale_transition`; `ExitTransition::fade` |
| press scale | **0.985** | `Border::scale` on the plate (buttons, row plates, chips — never on a well) |

## 3. Screens at 420 DIP (content = 388 after 16 DIP gutters)

*The 420 DIP is the **client** area: `tray::place_bottom_right` adds the measured OS frame around it
(`DEVIATIONS.md` D34). Every HTML-like sketch below is therefore a client-area sketch.*

```text
UNLOCK — no card, opaque well         VAULT LIST — "All"; 413 DIP of list = 10 rows when nothing is selected
┌ 420 ───────────────────────────────┐   ┌ 420 ──────────────────────────────────────────────┐
│ wsecret          TitleBar Tall 48  │   │ wsecret · store           TitleBar Tall 48         │
├────────────────────────────────────┤   ├───────────────────────────────────────────────────┤
│ 12 v                               │   │ 12 v                                              │
│ Passphrase              Caption 12 │   │ ┌────────┐┌──────────┐            ┌────────────┐   │
│ 8                                  │   │ │ Vault  ││ SSH keys │            │   Lock     │   │
│ ┌────────────────────────────────┐ │   │ └────────┘└──────────┘            └────────────┘   │
│ │ ••••••••   32  r4 WELL opaque  │ │   │  gap 8 · 32 DIP · selected = PRIMARY pair         │
│ └────────────────────────────────┘ │   │ 12                                                │
│ 8                                  │   │ (All)  (Dev)  (Private)  (Games)   32 r4, gap 4  │
│ ⚠ none of the 234 entries decrypt  │   │ 8      only if ≥ 2 vaults; label ≤ 12 chars      │
│   with that passphrase  12 DANGER  │   │ ┌──────────────────────────────────────────────┐ │
│ 12                                 │   │ │ ⌕ Search 234 entries      32  r4 WELL        │ │
│ ┌────────────────────────────────┐ │   │ └──────────────────────────────────────────────┘ │
│ │          Unlock         32     │ │   │ 8                                                │
│ └────────────────────────────────┘ │   │▎Dev   github                            40 pitch  │
│ 16                                 │   │  Dev   deploy                           40        │
│ unlock tier note      Caption 12   │   │  Private  gmail                         40        │
│ form centred vertically if no error│   │  …                                   STAR       │
├────────────────────────────────────┤   │ 8                                                │
│ status 28 — only when non-empty    │   │ ┌ detail card r8, pad 16, max 200 ─────────────┐  │
└────────────────────────────────────┘   │ │ github                           Subtitle 20  │  │
 330 DIP cap deleted; Unlock is 388      │ │ [password]  Caption 12 on a r4 plate          │  │
                                          │ │ ┌──────────────────────────────────────────┐ │  │
                                          │ │ │ ••••••••            32  r4 WELL opaque   │ │  │
                                          │ │ └──────────────────────────────────────────┘ │  │
                                          │ │ 12                                            │  │
                                          │ │ [Copy secret 32] [Reveal… 32]  gap 8          │  │
                                          │ └───────────────────────────────────────────────┘  │
                                          ├───────────────────────────────────────────────────┤
                                          │ copied — clears in 28 s       status 28, Cap 12   │
                                          └───────────────────────────────────────────────────┘
  Vault filtered ("Dev"): same chip row, the vault caption leaves the rows and the placeholder
  becomes `Search 3 of 234 · Dev`. Nothing else moves.
```

```text
DETAIL — password            DETAIL — TOTP                    DETAIL — notes-only
┌ r8 pad 16, 388 ─────────┐  ┌ r8 pad 16, 388 ────────────┐  ┌ r8 pad 16, 388 ────────────┐
│ github       Sub 20     │  │ GitHub · TOTP   Sub 20      │  │ gmail/notes      Sub 20     │
│ [password] 12 r4 plate  │  │ [TOTP] 12 r4 plate          │  │ [note] 12 r4 plate          │
│ ┌─────────────────────┐ │  │ 12                          │  │ ┌─────────────────────────┐ │
│ │ ••••••••  32 WELL   │ │  │ ┌ r8 WELL, h 56 ───────────┐│  │ │ ••••••••  32 WELL       │ │
│ └─────────────────────┘ │  │ │  123 456      Title 28    ││  │ └─────────────────────────┘ │
│ 12                      │  │ │  ▬▬▬▬▬▬░░░░  4 track r2   ││  │ 8  the mask is fixed at 8   │
│ [Copy secret][Reveal…]  │  │ │  21 s left of 30 s  Cap 12││  │ [Copy secret][Reveal…]      │
│ 32 + 32, gap 8          │  │ └───────────────────────────┘│  │ 32 + 32, gap 8              │
│ (no "kind" line: the    │  │ 12                           │  │ the note is one secret:     │
│  badge already says it) │  │ [Copy code 32][Reveal… 32]   │  │ Copy copies all of it      │
└─────────────────────────┘  └──────────────────────────────┘  └─────────────────────────────┘
```

```text
SSH PAGE
┌ 420 ─────────────────────────────────────────────────────┐
│ wsecret · store                        TitleBar Tall 48    │
├───────────────────────────────────────────────────────────┤
│ 12 v                                                      │
│ ┌ agent card r8 pad 16 ──────────────────────────────────┐│
│ │ 3 identities — 1 from this store, 2 others   Body 14   ││
│ │ \\.\pipe\openssh-…            Caption 12 muted         ││
│ │ note: same-user processes can use the agent silently   ││
│ │                               Caption 12 muted, wraps  ││
│ └────────────────────────────────────────────────────────┘│
│ 12                                                        │
│ ┌ key card r8 pad 12 ────────────────────────────────────┐│
│ │ github                           [loaded] 12 r4 plate  ││
│ │ ed25519   SHA256:…xyz   12 muted · selectable text     ││
│ │ 8                                                      ││
│ │ [Load 32] [Unload 32] [Export public 32]  gap 8        ││
│ └────────────────────────────────────────────────────────┘│
│ 12                                                        │
│ ▸ Add a key      32 header, Expander full-bleed r8        │
├───────────────────────────────────────────────────────────┤
│ status 28 — only when non-empty                            │
└───────────────────────────────────────────────────────────┘
 No `Last action` InfoBar, no page title, no three-paragraph hint: one muted line each.
```

**Empty / first-run / error states** — one heading (20 SB) + one muted hint (14), centred, never a box:

| State | Line 1 (20 SB) | Line 2 (14 muted) |
|---|---|---|
| no vault on this PC | `No vault on this PC` | `Create one in Windows Terminal: wsecret init. Then click the tray icon again.` |
| vault empty | `Nothing stored yet` | `Add one with wsecret set in Windows Terminal.` |
| no matches | `No entry matches “zzz”` | `Clear the search box to see all 234.` |
| nothing selected | *(no card at all — the list takes the height)* | — |
| unreadable entries | *(muted fragment in the count slot)* `234 entries · 2 unreadable` + tooltip | — |
| wrong passphrase | `⚠ none of the 234 entries in store decrypt with that passphrase: it is wrong, or this store was written with a different one.` (12 `DANGER`, wraps, persists — D29) | — |
| store held by a CLI (D10) | status line, `Unlock` stays enabled, passphrase kept | — |
| agent not running | `The OpenSSH agent is not running.` (Body 14) | `Start it once with Start-Service ssh-agent (admin), then press Ctrl+R.` — `Load`/`Unload` disabled, `Export public` enabled |
| TOTP seed unreadable | `This code cannot be generated: <reason>.` in the well, `Copy code` disabled | — |
| capture guard refused | existing sentence **verbatim**, unlock blocked, `DANGER` | — |

## 4. State matrix (tones; dark / light)

| Surface | rest | hover | press | keyboard focus | disabled | selected |
|---|---|---|---|---|---|---|
| Row plate 36 r4 | **no fill** (ground) | `HOVER` → 62 | `PRESS` → 71 + `scale 0.985` | native item rect (not recolourable — spec it, do not paint it) | n/a | native fill `#343434` + accent rail (the only chromatic ink) |
| Text button 32 r4 (quiet) | transparent | `HOVER` | `PRESS` | `FocusStrokeColorOuter/InnerBrush` (`Button` only) | label @0.36 | n/a |
| Primary button 32 r4 | `PRIMARY_FILL`/`ON_PRIMARY` | `PRIMARY_HOVER` | `PRESS` tone | same ring | fill+label @0.36 | n/a |
| Chip 32 r4 | `TEXT_MUTED` text, no plate | `HOVER` | `PRESS` | ring | — | `PRIMARY_FILL` + `ON_PRIMARY` |
| Field / well 32 r4 | `WELL` + `WELL_LINE` | same (never lifts) | same | `WELL_LINE` → `PRIMARY_FILL` | fill+text @0.36 | text selection native |
| Card r8 | `CARD` + `CARD_LINE` + `RIM` | — | — | — | — | — |

Rules: hover ≠ press by fill only (1.20 / 1.15 steps, no layout change); **no state is carried by
tint alone** (each keeps a weight, a glyph or a ring, because there is no high-contrast signal);
a well never scales, never lifts and never receives an overlay.

## 5. Keyboard map

| Key | Where | Action |
|---|---|---|
| `Tab` / `Shift+Tab` | everywhere | native traversal — the visual order is the focus order |
| `Enter` | unlock | `Unlock` (structural: `unlock_enter_accelerator` takes no message) |
| `Enter` | vault, query non-empty | **select the first match** (moves the card up; never copies) |
| `Enter` / `Space` | focused control | native activation (deliberate: the user tabbed there) |
| `↑` / `↓` | vault list | native selection, card follows (the reason `Single` stays) |
| `Ctrl+R` | workspace | refresh (redundant with refresh-on-show, kept for scripts) |
| `Ctrl+C` | in a field | copies the *search text* only; masks, TOTP digits and key values are `is_text_selection_enabled(false)` — public-key lines **are** selectable |
| `Esc` / `F1` / `Ctrl+F` | — | **cannot be bound**; dismissal = click-away auto-hide + tray icon, help = tooltips, search is focused on show |

**Mouse-only by policy:** `Copy secret`, `Copy code`, `Reveal…`, `Load`, `Unload`, `Generate`,
`Import`, `Export public`, `Lock`. One rule generates it: nothing that writes secret material to the
clipboard or hands a key to the agent is reachable by an accelerator, a double-click, or a hover
affordance — the only path is a labelled button (pointer click, or deliberate Tab+`Enter`).
Sole-match auto-select only ever moves the *selection*; it never decrypts into the clipboard.

## 6. Implementation plan (each step is shippable and independently verifiable)

Gates are identical every step: `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`,
`cargo fmt --all --check`; every shot is captured from the real binary in `--smoke` mode.

| # | Step | Extra gate | Shot that proves it |
|---|---|---|---|
| S0 | **Probe only** in `spike/ui-probe`: `WindowBackdrop::Acrylic`, a full-bleed chrome bar, a row with no rest fill, a `Rectangle` track, one `Border::scale` press. Decide decision 2 here. | 5-run `paint_ms` median < 400 (`tests/output.rs` shape) | `probe-acrylic-bright.png`, `probe-acrylic-dark.png` |
| S1 | `tokens.rs` becomes §2: radius 4/8, type ramp 12/14/20/28, `MOTION_PRESS/FADE`, `WELL`/`CHROME`/`SEAM`/`RIM`/`TRACK`, `ROW_PITCH 40`, `DETAIL_MAX_HEIGHT 200`; delete `FAINT_OPACITY`, `MONO*`, `SPACE_5`, `RADIUS_PILL`, `RADIUS_LG`. Rewrite the token unit tests to assert the new relationships (monotone scales, one 4.5:1 floor per tone pair). | `cargo test -p wsecret-app` (token tests) | none — the unit tests are the proof |
| S2 | `widgets.rs`: `card()` = fill + hairline + dark-only rim, r8, pad 16; `plate_chrome` row rest = transparent; delete `mono`, `faint`, `chip` tones (one tone), `risk_label`; add `well()` and `track(remaining, period)`. | token/widget tests green | `after-select.png` |
| S3 | `views.rs` vault list: no rest fill, `ListViewItem` 40, count into the search placeholder (and `N of M · Vault` into the toolbar row's right end when filtered), delete the count line, the risk chip, the Refresh button and the empty detail card; `DETAIL_MAX_HEIGHT` 200. | `fix3_on_screen_messages_never_carry_a_full_path` still green | `after-none.png`, `after-vaults.png`, `after-nomatch.png` |
| S4 | Detail card: `badge_label(name)` (`password`/`TOTP`/`SSH`/`note` + unit test), masked well, TOTP well with `Rectangle` track + `21 s left of 30 s`, action row 32/32 gap 8; the copy countdown moves to the status bar with the 150 ms exit fade. | `cargo test -p wsecret-app` badge test | `after-select.png`, `after-totp.png` |
| S5 | Lock screen: 388-wide form (330 cap deleted), `WELL` field, `DANGER` error that persists across retyping, `Unlock` 32, note in `Caption 12`. **`password_optional` / `passphrase_reported` untouched (D29).** | `fix1_an_echo_is_ignored_and_a_keystroke_never_clears_the_unlock_error` | `after-lock.png`, `after-failed-unlock.png` (with `WSECRET_SMOKE_ACTION=retype`) |
| S6 | Chrome: Acrylic (or Mica per S0), full-bleed `CHROME` bar + `SEAM`, DWM round in `tray.rs` (**window title stays exactly `wsecret`**), status bar renders nothing when empty. | `paint_ms` median gate; title-lookup smoke run exits 0 | `after-acrylic-bright.png`, `zoom-card-corner.png` |
| S7 | Behaviour: focus-on-open (`request_focus` once per show NOT per render), sole-match auto-select, `Enter` = select-first-match, refresh-on-show, click-away auto-hide. | new tests: `auto_select_only_when_exactly_one_match`, `enter_selects_the_first_match_and_never_copies` (extend `fix2` to "no accelerator maps to `Msg::Copy`"), `auto_hide_never_hides_while_reveal_is_open`, `refresh_happens_once_per_show` | `ux-copy.png`, `ux-totp.png` |
| S8 | SSH page: agent card carries the risk sentence, one muted add-key line, no `Last action` InfoBar, selectable key line, cards r8 pad 12. | `fix4_ssh_page_content_fills_its_column` | `after-ssh.png` |
| S9 | a11y + sweep: `automation_name` on every icon-only button, the `PasswordBox` and the search box; re-capture §7; update `docs/UI-DESIGN-IMPL.md` §2/§7 and `docs/evidence-ui-after/README.md`. | all three gates + `SMOKE` line shape unchanged | §7 matrix |

## 7. Evidence (`docs/evidence-ui-after/`)

**Must be re-captured:** `after-none`, `after-vaults`, `after-select`, `after-totp`, `after-nomatch`,
`after-ssh`, `after-lock`, `after-failed-unlock`, `r2-verify-locked`, `r2-verify-ssh` (+`.png`);
`after-tray-panel.png` only to confirm the D24 flyout is *not* affected. **Keep:** `before-*.png`,
`r2-verify-enter-*` / `r2-verify-copy-countdown` (behaviour, not skin).

**New shots worth taking:** `after-acrylic-bright.png` + `after-acrylic-dark.png` (material over two
wallpapers), `after-nofx.png` (transparency effects off — the solid fallback), `after-light-*.png`
(one per screen, the light token column), `zoom-card-corner.png` + `zoom-row-corner.png` (200 %: 8 and 4
DIP radii, the seam, the rim), `hover-press-disabled.png` (trio per §4), `focus-walk-1..5.png`
(unlock field → Unlock; switch → Lock → search → row 1), `totp-track-3-phases.png` (24 s / 12 s / 2 s),
`state-montage.png` (four §3 states in one declared montage), `reveal-flat.png`.
Capture rules unchanged: `wake.ps1` first, `--smoke` only, throwaway store, no secret on screen.

## 8. Risks and how to check them

| # | Risk | Check |
|---|---|---|
| C1 | **Lock-screen contrast** over an arbitrary wallpaper (Acrylic/Mica shifts the page). | The field is `WELL` **opaque** `#1A1A1A` (17.4:1 for the dots) and no glass is inside it; sample the capture ≥2 DIP from each edge, recompute composited pairs (`TEXT_MUTED` on `CARD` ≥ 4.5:1), and keep `after-nofx.png` as the no-transparency proof. |
| C2 | Secret text readability (secret, TOTP) after the skin change. | Secrets only ever sit on `WELL` (opaque, ≥ 15:1, no rim/tint crossing the glyphs, no transition, no animation). Pixel-sample the glyph background in `after-totp.png`; `DANGER` only on the error line, never on a secret. |
| C3 | **Capture exclusion regressed** by the DWM/backdrop work. | `capture_gate` still runs before any secret renders and is fail-closed; the smoke output's `capture_excluded` / `reveal_window=guarded` lines are unchanged; `MAIN_TITLE` stays exactly `wsecret` (a wrong title makes the exclusion fail-closed and blocks unlock — assert with one smoke run). Reveal window keeps `WindowBackdrop::None` and zero glass. |
| C4 | Paint budget: Acrylic + rim/seam `Border`s. | 5-run `paint_ms` batch, **median < 400 and at most one outlier**; if it regresses, drop Acrylic → Mica (decision 2) before touching the token table. |
| C5 | Rows without a rest fill become hard to scan. | Selection stays native (rail + fill), hover is 6 %; prove with `after-none.png` + `zoom-row-corner.png`; if a 40-row scan reads flat, raise hover to 8 % — one token, no layout change. |
| C6 | These amend D22 (row fill, one colour, `SystemCritical`) — an owner call. | Decisions 3, 10, 11 are the amendments, listed here so review can reject them in one place; the risk sentence must exist in the SSH card **and** the `Copy` tooltip before S2 merges. |
