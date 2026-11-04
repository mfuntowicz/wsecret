# Design proposal — glass & depth (`wsecret-app`, windows-reactor =0.100.0)

Design document only: **no code, no dependency, no behaviour change.** Honours `DEVIATIONS.md` D22
(monochrome minimal), D24 (tray flyout), D26 (tray bar), D28 (vaults), D29 (passphrase path); two places
revise D22, flagged **[AMEND]** — owner sign-off required. Owner ask: modern, glassmorphism, Fluent,
Win11, simple, fresh. This says what "glass" can *honestly* mean here.

## 0. The pixels we actually have (measured)

Decoded from `docs/evidence-ui-after/after-select.png` (real binary, dark theme, 200 % DPI, 2.026 px/DIP):

| Element | RGB | Reading |
|---|---|---|
| page / Mica backdrop | **(35,32,26)** `#23201A` | warm cast ±9 across channels → Mica **is** bleeding, but only ±3/255 luminance |
| row plate rest, detail card | (48,45,39) `#302D27` | both = backdrop + **white 6 %** (`CardBackground`) → same elevation, nothing floats |
| selection / field | (52,52,52) + rail (76,194,255); field `#262626` | rail is accent, not recolourable (D22); the field is the only thing that reads recessed |

1. Real blur would be near-invisible at 420 DIP, so *simulating* glass loses almost no expressiveness —
   and there is **no depth hierarchy today** (rows, card, chrome all +13): stacked flat blocks, not a sheet.
2. **Alpha on a `Border` brush works; alpha in a resource override does not.** `surface_lift`
   (`argb(0x0F,FF,FF,FF)`) measures 50 → 62 (UI-DESIGN-IMPL §7); only `ResourceOverrides` /
   `ResourceValue::Color` drops it (`tokens.rs:221`). The ladder is therefore **authored in alpha** —
   that is what makes it glass and not paint: the page's own warmth survives every layer.

## 1. The rule: elevation up is chrome, elevation down is secrets
Above the page (+): chrome, cards, pointer states — translucent white/black over Mica + a hairline. Below
the page (−, "recess"): anything holding or showing secret material — passphrase field, masked secret,
TOTP plate, reveal window — **opaque, darker than the page, no halo/rim/translucency**. Glass where the
eye relaxes, matte where it must read: that asymmetry is the design and the a11y story.

## 2. Elevation scale (window / card / row)

| Level | Meaning | Fill | Hairline | Shadow | Radius |
|---|---|---|---|---|---|
| **E0** sheet | the window | none — Mica paints | 1 DIP inner rim (§4) | none (outside is DWM's) | system 8 |
| **E1** card | the *one* floating object: detail card, unlock form, SSH cards | +6 % white / light 70 % white | 1 DIP round + 1 DIP **top rim** brighter | 3-ring halo | 16/14/12 nested |
| **E1′** chrome | top bar, chips row | +3 % white | 1 DIP **seam** on bottom edge | none | 0, full-bleed |
| **E2** row | list rows, chips, icon plates | **0 at rest** **[AMEND]** | none at rest | never | 8 |
| **R** recess | passphrase field, secret well, TOTP plate | −22 % black, **opaque** | 1 DIP top inner line, darker | never | 8 |

**[AMEND] D22 row recipe.** Every row carries a resting 6 % plate today (9 visible pills in the shot):
**no resting fill**; hover +5 %, press +8.5 %, selected = the native fill + rail we cannot change. The
biggest visual change, and it creates the hierarchy — one raised object (the card), rows as ground.

## 3. Faking glass — exact element stacks

`Brush` is `Theme(ThemeBrush) | Solid(Color)`: **solid only — no gradients, no acrylic brush, no
ThemeShadow** (`element.rs:268`). Per-side `border_thickness` *is* honoured (`native/winui/generated.rs:1001`):
the only way to draw a one-sided rim.

```
E1 card, outermost first, every layer a Border:
halo3  bg argb(0x08,00,00,00)  radius 16  pad 2   translucent black ring
halo2  bg argb(0x0F,00,00,00)  radius 14  pad 2   "soft" shadow, banded on purpose
halo1  bg argb(0x1A,00,00,00)  radius 13  pad 1   contact darkening
rim    bg transparent          radius 12          border_thickness(0,1,0,0) + white 14 %  ← light from above
card   bg white 6 %            radius 12          border_thickness(1) + hairline white 10 %, pad 16
```

E1′ chrome: full-bleed (negative `margin` is legal — `margin` asserts *finite* only, `element.rs:2366`;
`Border::padding` asserts non-negative), fill white 3 %, `border_thickness(0,0,0,1)` seam black 30 % —
the seam makes the bar a *different plane*; a gradient fade under it is impossible (§10). R recess: opaque
`#1B1914` + `border_thickness(1,0,0,0)` dark 30 % top line, never a theme brush.

## 4. The tray-bar edge must read as floating

Nothing can be drawn outside the window (`WindowVisuals` exposes only `backdrop`, `client_size`,
`constraints`, `icon`, `theme` — no shadow, no region), so float is faked *inside* the 420 × 60 % sheet:

1. **Mica stays the material** — the workspace keeps no background (already true); an opaque
   `SolidBackground` would erase the ±3 cast and turn the app into a black rectangle.
2. **Inner rim, 1 DIP, direction-lit** (2 `Border`s, transparent bg): top+left `(1,1,0,0)` white 12 %,
   bottom+right `(0,0,1,1)` black 18 %.
3. **Chrome bar full-bleeds** to the edge (content stays inset 16 DIP): a bar stopping 16 DIP short reads
   as a card, one touching the edge as part of the window. Keep the tall caption but **verify
   `TitleBar`'s background is transparent** so the tint runs behind it unbroken.

## 5. The detail card must read as floating
* Inset it **4 DIP narrower than the list** (card = column − 8, rows full width) so page tone and halo
  show on all sides — an object, not a panel. The halo lives **inside** the `ScrollViewer` cap: raise
  `DETAIL_MAX_HEIGHT` 220 → 228, or the bottom ring clips. At 100 % DPI use 2 rings, not 3 (2 DIP steps
  band at 1 px).
* One bright 1 DIP top rim is the entire glass tell — no sheen, no gradient (§10). Never `tooltip()` a
  halo/rim `Border`: `Border` tooltips are `StructureUnsupported` (measured, D26) — tooltips on `Button`.

## 6. Where glass is a liability — do not

| Surface | Rule | Why |
|---|---|---|
| **Lock screen field + unlock error** | opaque recess well `#1B1914`, no halo/rim/translucency/motion; error is E0 text with no exit fade. The card *around* it may be E1 — the field may not | typed dots must stay legible over any wallpaper; the error must not look like it is leaving (`UI-DESIGN.md` §11) |
| **TOTP code / masked secret** | opaque recess plate, no hairline crossing the glyphs, no fade on change; secret text ≥ 0.9 opacity | white on well = **17.6:1** dark / 14.1:1 light; a bright wallpaper can eat the 13.7:1 a 6 % card gives |
| **Reveal window** | flat opaque, **zero glass** | the one window rendering plaintext; exclusion is fail-closed, chrome must not invite screenshot reading |
| **Vault captions (`All` mode)** | caption is text, never a chip on a plate | two low-contrast greys fighting |

Floor: **4.5:1 for anything ≤ 14 DIP.** Measured: `faint` at 0.45 = **4.08:1** dark, **3.34:1** light
on a card — both fail, hence 0.55 / 0.58 in §7.

## 7. Tokens (dark / light): alpha plus the hex it composites to

Dark backdrop **measured** `#23201A`; light **assumed** `#F3F3F3` (D24 flyout tone) — verify with one light
capture. The "→ hex" columns double as the opaque fallback palette (§10).

| Token | Dark | → hex | Light | → hex | Toolkit mapping |
|---|---|---|---|---|---|
| `sheet` | — | `#23201A` | — | `#F3F3F3` | no background; `WindowVisuals::backdrop(Mica)` (already, `shell.rs:1252`) |
| `chrome` | white 3 % | `#2A2721` | black 2.5 % | `#EDEDED` | `Border::background(Solid(argb(a,FF,FF,FF)))` |
| `seam` | black 30 % | `#181612` | black 10 % | `#DBDBDB` | `border_thickness(0,0,0,1)` + `border_brush(Solid)` |
| `card` | white 6 % | `#302D28` | white 70 % | `#FBFBFB` | `background`; replaces `ThemeBrush::CardBackground` (same tone, now explicit per level) |
| `card.hairline` / `.rim` | white 10 % / 14 % | `#393631` / `#423F3A` | black 8 % / white 95 % | `#E0E0E0` / `#FEFEFE` | inner `Border`s: `border_thickness(1)` all round, plus `(0,1,0,0)` top rim |
| `halo.1/.2/.3` | black 10/6/3 % | `#201D17`… | black 5/3/1.5 % | `#E7E7E7`… | 3 nested `Border`s, radii 16/14/13 |
| `row.hover` | white 5 % (0x0D) | `#2E2B25` | black 4 % | `#E9E9E9` | `tokens::surface_lift`, retuned 0x0F→0x0D |
| `row.press` | white 8.5 % (0x16) | `#36332D` | black 7 % | `#E2E2E2` | `surface_press`, retuned 0x1A→0x16 |
| `well` | black 22 %, a=FF | `#1B1914` | black 5 %, a=FF | `#E7E7E7` | recess: field / secret / TOTP |
| `well.line` | black 30 % | `#181612` | black 10 % | `#DBDBDB` | `border_thickness(1,0,0,0)` top inner line |
| `text.primary` | `#FFFFFF` | 16.2 page | `#1A1A1A` | 15.7 page | `ThemeBrush::PrimaryText` (keep) |
| `text.muted` | white 62 % (0x9E) | 7.0 page / 5.9 card | black 62 % | 6.0 / 6.5 | `TextBlock::foreground(Solid(argb))`, **not** `.opacity()` |
| `text.faint` | white 55 % (0x8C) | 5.8 / **4.9** | black 58 % | 4.4 / **5.3** | count line, hints |

Primary button pair (`#F2F2F2`/`#1B1B1B`, inverted in light) is unchanged. State never rides on tint alone —
every state keeps a hairline, a weight or a glyph — and the crate surfaces **no high-contrast signal**
(`ColorScheme` = `Light | Dark`), so HC can only be avoided by construction, not switched to.

## 8. ASCII map — vault page, layers annotated

```
╔══════════════════════════════════════════════════════════╗ ← DWM hairline + 8 DIP rounding (system, not ours)
║  Vault  SSH keys          ⚠ residual risk      [ Lock ]  ║  E1′ chrome 3 % full-bleed; Lock = primary pair
║──────────────────────────────────────────────────────────║ ← seam 1 DIP black 30 % (plane boundary)
║  (All) (Private) (Dev) (Games)          ← E2, no fill    ║
║  [ ⌕ Search key names              ]  [ ⟳ ] ← E2 plates  ║  hover +5 %, press +8.5 %
║   Private   gmail          ← E0 text, NO plate at rest   ║
║  ▎Private   gmail/notes    ← native fill + accent rail   ║  only non-neutral pixel (D22 residue)
║   Dev       github · TOTP ······  ← 2 DIP countdown rule ║  steps 1×/s, never animates
║   9 entries                        ← text.faint 4.9:1    ║
║   ┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓   ║ ← halo1 ring (black 10 %)
║   ┃▲ rim white 14 %, 1 DIP, top only                 ┃   ║ ← E1 card, 4 DIP inset vs rows
║   ┃ Private/gmail                      (password)    ┃   ║
║   ┃ ▓▓▓▓▓▓▓▓▓▓▓▓ ← R recess: OPAQUE #1B1914         ┃   ║ ← secret: no glass, ≥14:1
║   ┃ [ Copy secret ]   Reveal…                        ┃   ║
║   ┗━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┛   ║
╚══════════════════════════════════════════════════════════╝
```

## 9. Motion

Available: `Border::opacity_transition(Duration)`, `Border::scale` + `scale_transition`,
`ExitTransition::fade(Duration)` anywhere. **No enter transitions, no colour animation, no easing
control** (`ExitTransition` is fade-only, `element.rs:2152`).

| What | Motion | Token |
|---|---|---|
| plate hover / press fill | colour step only — not animatable; keep the step ≤ 5 % so the instant jump is imperceptible (5 % = 13/255) | — |
| button / row press | `scale(0.985)` + `scale_transition`: 90 ms in, 150 ms out | `MOTION_PRESS` 90 |
| inline note leaving (clipboard countdown, corrupt note) | `exit_transition(ExitTransition::fade(120 ms))` | `MOTION_FAST` 150 (existing) |
| detail card content swap | **nothing** — no enter transition exists; instant is also the honest tool behaviour | — |
| TOTP digits | **never**; the countdown is a 2 DIP rule stepping 1×/s | — |
| lock / unlock, reveal window, idle loops | instant / none — locking must look immediate, the reveal window never animates, no idle loop except `ProgressRing` (20 DIP, accent-only) during off-thread work | — |

Caps: nothing over 200 ms; no opacity animation on secret text; no scale on the well; all durations
≤ 150 ms, so ignoring reduced-motion (not exposed) is harmless.

## 10. What this costs

| Wanted | Reality | What we ship instead |
|---|---|---|
| real per-panel frost | no `AcrylicBrush`; `WindowBackdrop::Acrylic` is whole-window only and would blur the desktop behind every glyph (plus paint cost) | keep **Mica**; glass = the alpha ladder — visually close, since the backdrop contributes ±3/255 here (§0) |
| drop shadow / `ThemeShadow` | no shadow type, no blur radius, no clip/geometry brush | 3 nested translucent `Border` rings (~3 extra elements per floating surface), or the §7 opaque hexes (within 1–2/255) |
| gradient: fade under the chrome bar, sheen, rim gradient | `Brush = Theme \| Solid` only | one bright 1 DIP top rim + one 1 DIP seam. The chrome bar has a **hard edge** — accepted; Win11 layers use 1 px seams too |
| rim light *and* shadow on one element | one `border_brush` per `Border` | two nested `Border`s with per-side thickness (legal, `generated.rs:1001`) |
| recolour selection rail / TOTP ring | not exposed (D22 residue, measured) | the accent stays the *only* chromatic pixel; halos/rims strictly neutral, so the eye reads one colour source |
| animated or eased transitions; tooltip on a decorative `Border` | duration-only opacity/scale on `Border`, exit-only views; `Border` tooltips are `StructureUnsupported` | small colour steps, no easing claims; tooltips on the `Button` layer only |
| shadow *outside* the window; high contrast | nothing draws past the client area; `ColorScheme` = `Light \| Dark` only | direction-lit inner rim (§4) + the 8 DIP screen gap; state never carried by tint, opaque palette is a one-token switch |

**Budget risk:** ~5 extra `Border`s per floating surface (detail card, unlock form, SSH cards) — fine against
today's `paint_ms` median 208–228 (cap 400), but **measure it, don't assume**: one 5-run smoke batch
before/after, medians compared. **Restraint is part of the design:** exactly *one* glass object per screen —
more translucency over a ±3/255 backdrop reads as muddy grey, not depth.

**Verification for the implementer:** sample captures ≥ 2 DIP from any edge against the §7 "→ hex"
columns (±3/255 drift); recompute contrast on *composited* pairs (muted ≥ 4.5:1 on page/card/hover, TOTP
≥ 14:1 on the well); re-run the 5-run `paint_ms` batch (`tests/output.rs`: median < 400, ≤1 over) with the
halos on; one light capture to replace the assumed `#F3F3F3`.
