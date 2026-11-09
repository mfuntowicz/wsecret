# Passwords prototype — initial visual specification

Status: initial authoritative visual/API contract for the Rust + WinUI 3
prototype. Implementation: `crates/wsecret-app/src/ui/passwords/design/`.
Toolkit: `windows-reactor =0.100.0`. Light theme only; there is no dark palette.

The design module imports no app model, store, reducer, service, or sibling view.
All interactive controls accept `IntoUnitCallback` /
`IntoPayloadCallback<String>`, so a sibling can pass either a closure or
`ViewContext::callback(...)` without adapting its message type here.

## 1. Module map and selection entry points

| Module | Responsibility |
|---|---|
| `design::tokens` | Colors, spacing, radii, type sizes/weights, dimensions, elevation values |
| `design::palette` | `MaterialPreference`, complete `Palette`, window-backdrop selection |
| `design::motion` | 120/160/180 ms motion and reduced-motion selection |
| `design::typography` | Named `TextBlock` roles and heading levels |
| `design::glyphs` | Fluent code points and native `FontIcon` construction |
| `design::controls` | Surfaces, tiles, actions, rows, credential display and editor fields |

```rust
use windows_reactor::WindowVisuals;
use super::design::{MaterialPreference, Motion, Palette};

let palette = Palette::select(MaterialPreference::Normal);
let motion = Motion::select(reduced_motion); // supplied by the coordinator
let visuals = WindowVisuals::new().backdrop(palette.window_backdrop());
```

`MaterialPreference` variants:

| Variant | Content colors | Window backdrop | When to use |
|---|---|---|---|
| `Normal` | Standard pearl/porcelain | `WindowBackdrop::Mica` | Mica and transparency are available |
| `Opaque` | Exactly the same standard colors | `WindowBackdrop::None` | Mica unavailable, transparency reduced/off, or deterministic screenshots |
| `ContrastSafe` | Centralized light black/white/yellow fallback | `WindowBackdrop::None` | Contrast fallback requested or system contrast colors cannot be consumed |

Public palette API:

```rust
pub const fn Palette::select(preference: MaterialPreference) -> Palette;
pub const fn Palette::window_backdrop(&self) -> WindowBackdrop;
pub const fn Palette::is_contrast_safe(&self) -> bool;
```

`Palette::default()` is `Normal`; `MaterialPreference::default()` is also
`Normal`. Do not infer a palette from vault or navigation state.

### Material boundary

Mica is requested **once**, at the native window backdrop. Content panes use
`content_surface`/`detail_surface`; cards, fields and tiles are opaque. There is
no arbitrary per-element Mica/Acrylic and no acrylic credential card. Acrylic,
if later needed for a transient flyout, remains a transient-surface decision,
not a content token. `Opaque` and `ContrastSafe` must always produce a solid
result even when the OS cannot provide a backdrop.

Official platform references:

- [System backdrops — Mica and Acrylic](https://learn.microsoft.com/en-us/windows/apps/develop/ui/system-backdrops)
- [High-contrast themes](https://learn.microsoft.com/en-us/windows/apps/design/accessibility/high-contrast-themes)
- [Title bar customization](https://learn.microsoft.com/en-us/windows/apps/develop/title-bar?tabs=winui3)

The pinned Reactor API does not expose high-contrast detection or
`SystemColor*` brushes. `ContrastSafe` is therefore a deterministic,
contrast-safe **fallback**, not a claim to reproduce a user's custom High
Contrast colors. The coordinator owns platform detection and selects the
preference. It likewise owns reduced-motion detection and passes its boolean to
`Motion::select`.

## 2. Color resources

### 2.1 Public standard constants (`design::tokens`)

| Constant | Value | `Palette` field / use |
|---|---:|---|
| `COLOR_CONTENT` | `#F8F7F5` | `content` |
| `COLOR_PORCELAIN` | `#FCFBFA` | `porcelain` |
| `COLOR_PRIMARY_TEXT` | `#1B1B1F` | `primary_text` |
| `COLOR_SECONDARY_TEXT` | `#62636D` | `secondary_text` |
| `COLOR_ACCENT` | `#0078D4` | `accent`, selected-row border |
| `COLOR_SELECTED` | `#DFEAFC` | `selected` |
| `COLOR_BORDER` | `#DCDDE4` | `border` |
| `COLOR_INPUT_BORDER` | `#8D8F98` | `input_border`; 3.12:1 on porcelain, 3.01:1 on content |
| `COLOR_HOVER` | `#F0EFEC` | `hover` |
| `COLOR_PRESSED` | `#E7E5E1` | `pressed` |
| `COLOR_SELECTED_HOVER` | `#D3E3F8` | `selected_hover` |
| `COLOR_SELECTED_PRESSED` | `#C5D8F0` | `selected_pressed` |
| `COLOR_ACCENT_HOVER` | `#106EBE` | `accent_hover` |
| `COLOR_ACCENT_PRESSED` | `#005A9E` | `accent_pressed` |
| `COLOR_ON_ACCENT` | `#FFFFFF` | `on_accent` |
| `COLOR_DISABLED_FILL` | `#F0EFEC` | `disabled_fill` |
| `COLOR_DISABLED_TEXT` | `#8B8C94` | `disabled_text` |
| `COLOR_FOCUS_OUTER` | `#1B1B1F` | `focus_outer` |
| `COLOR_FOCUS_INNER` | `#FFFFFF` | `focus_inner` |
| `COLOR_ERROR` | `#C42B1C` | `error` |
| `COLOR_SUCCESS` | `#0F7B0F` | `success` |
| `COLOR_WARNING` | `#8A5A00` | `warning` |
| `COLOR_SCRIM` | `#66000000` | `scrim` |
| `COLOR_TRANSPARENT` | `#00000000` | Transparent rest plate / primary border |

### 2.2 Complete palette fields

These are the only colors controls consume. Normal and Opaque use the standard
column. ContrastSafe values are centralized inside `Palette::select`; sibling
views must use fields, not copy these literals.

| `Palette` field | Normal / Opaque | ContrastSafe |
|---|---:|---:|
| `content` | `#F8F7F5` | `#FFFFFF` |
| `porcelain` | `#FCFBFA` | `#FFFFFF` |
| `primary_text` | `#1B1B1F` | `#000000` |
| `secondary_text` | `#62636D` | `#000000` |
| `accent` | `#0078D4` | `#000000` |
| `selected` | `#DFEAFC` | `#FFE100` |
| `border` | `#DCDDE4` | `#000000` |
| `input_border` | `#8D8F98` | `#000000` |
| `hover` | `#F0EFEC` | `#E7E7E7` |
| `pressed` | `#E7E5E1` | `#C7C7C7` |
| `selected_hover` | `#D3E3F8` | `#F2D000` |
| `selected_pressed` | `#C5D8F0` | `#E6C200` |
| `accent_hover` | `#106EBE` | `#262626` |
| `accent_pressed` | `#005A9E` | `#404040` |
| `on_accent` | `#FFFFFF` | `#FFFFFF` |
| `disabled_fill` | `#F0EFEC` | `#FFFFFF` |
| `disabled_text` | `#8B8C94` | `#5A5A5A` |
| `focus_outer` | `#1B1B1F` | `#000000` |
| `focus_inner` | `#FFFFFF` | `#FFFFFF` |
| `error` | `#C42B1C` | `#A80000` |
| `success` | `#0F7B0F` | `#006600` |
| `warning` | `#8A5A00` | `#6A4E00` |
| `scrim` | `#66000000` | `#80000000` |
| `preference` | `Normal` or `Opaque` | `ContrastSafe` |

## 3. Geometry and layout tokens

All dimensions are DIP. DPI scaling belongs to WinUI; do not convert these to
screenshot pixels without recording display scale.

### 3.1 Spacing and radii

| Constants | DIP | Use |
|---|---:|---|
| `SPACE_1` | 4 | Fine internal gaps |
| `SPACE_2` | 8 | Label/control and compact action gaps |
| `SPACE_3` | 12 | Row/icon gaps, input padding |
| `SPACE_4` | 16 | Standard action padding and component gaps |
| `SPACE_5` | 20 | Larger component separation |
| `SPACE_6` | 24 | Card padding / section gaps |
| `SPACE_8` | 32 | Detail outer padding |
| `SPACING_SCALE` | `[4, 8, 12, 16, 20, 24, 32]` | Exhaustive ordered scale |

| Constant | DIP | Use |
|---|---:|---|
| `RADIUS_CARD` | 16 | Porcelain panel/card |
| `RADIUS_TILE` | 14 | 56/88 icon tile |
| `RADIUS_INPUT` | 12 | Text/password/credential field |
| `RADIUS_BUTTON` | 10 | Actions, navigation/vault rows, badges |

### 3.2 Control and window dimensions

| Constant | DIP/value | Meaning |
|---|---:|---|
| `TITLE_BAR_HEIGHT` | 52 | Native system-caption/title treatment; never imitation caption buttons |
| `CONTROL_HEIGHT` | 44 | Search/text/password input and labelled actions |
| `ICON_ACTION_SIZE` | 44 | Square icon-only action |
| `NAVIGATION_ROW_HEIGHT` | 48 | Navigation row; compact hit target is also 48 wide |
| `VAULT_ROW_HEIGHT` | 84 | Vault list row |
| `LIST_TILE_SIZE` | 56 | List icon tile, square |
| `HERO_TILE_SIZE` | 88 | Detail hero tile, square |
| `BADGE_HEIGHT` | 24 | Collection/status badge |
| `CARD_PADDING` | 24 | Porcelain panel padding |
| `DETAIL_OUTER_PADDING` | 32 | Detail pane padding |
| `ACTION_GLYPH_BOX` | 20 | Action/navigation glyph layout box |
| `TILE_GLYPH_BOX` | 24 | List-tile glyph layout box |
| `HERO_GLYPH_BOX` | 32 | Hero-tile glyph layout box |
| `BORDER_WIDTH` | 1 | Standard hairline |
| `FOCUS_RING_WIDTH` | 2 | Focus comparison target; native template owns rendered thickness |
| `SELECTION_BORDER_WIDTH` | 1 | Selected-row border target |
| `DISABLED_CONTENT_OPACITY` | 0.55 | Whole-content disabled treatment for composed vault rows |
| `COMPACT_RAIL_WIDTH` | 72 | Medium/narrow icon rail |
| `COMPACT_LIST_WIDTH` | 320 | Medium fixed list width |
| `MIN_WINDOW_WIDTH` | 720 | Minimum client width |
| `MIN_WINDOW_HEIGHT` | 640 | Minimum client height |
| `WIDE_LAYOUT_MIN_WIDTH` | 1280 | Full three-pane threshold |
| `MEDIUM_LAYOUT_MIN_WIDTH` | 1040 | Compact-rail + list + detail threshold |
| `NAVIGATION_PANE_WEIGHT` | 22 | Wide navigation proportion |
| `LIST_PANE_WEIGHT` | 29 | Wide list proportion |
| `DETAIL_PANE_WEIGHT` | 49 | Wide detail proportion |

Wide is 22/29/49 at 1280+, medium is a 72 DIP rail + 320 DIP list + remaining
detail at 1040–1279, and narrow is a compact rail plus one content pane below
1040. Selection may open detail with Back in narrow mode; the shell owns that
reducer and retains state.

### 3.3 Shallow elevation

`Elevation` is `{ offset_y: f64, blur: f64, color: Color }`.
`CARD_ELEVATION` is `offset_y=2`, `blur=8`, `color=#0A000000`.
Reactor 0.100 exposes no shadow property. These values are the visual comparison
specification, **not** a claim that a native blur is rendered. The implemented
`porcelain_panel` fallback is opaque porcelain + one 1 DIP border + r16, with no
fake multi-ring shadow.

## 4. Typography

Family constants:

- `FONT_FAMILY_UI = "Segoe UI Variable"`
- `FONT_FAMILY_UI_FALLBACK = "Segoe UI"`
- `FONT_FAMILY_ICONS = "Segoe Fluent Icons"`

Reactor 0.100 exposes text size and weight but no `FontFamily` setter. The family
names are platform tokens; native text inherits the system family and `FontIcon`
provides its icon family. Do not simulate icons with text or emoji.

Weight constants are `WEIGHT_REGULAR = FontWeight::NORMAL` and
`WEIGHT_SEMIBOLD = FontWeight::SEMI_BOLD`.

| Constant | DIP |
|---|---:|
| `DETAIL_TITLE_SIZE` | 32 |
| `PANE_HEADING_SIZE` | 28 |
| `SECTION_HEADING_SIZE` | 20 |
| `VALUE_SIZE` | 16 |
| `BODY_SIZE` | 16 |
| `NAVIGATION_SIZE` | 16 |
| `ACTION_SIZE` | 16 |
| `SECONDARY_SIZE` | 14 |
| `LABEL_SIZE` | 13 |
| `METADATA_SIZE` | 12 |
| `TYPE_RAMP` | `[32, 28, 20, 16, 14, 13, 12]` |

Every helper has the form
`pub fn role(palette: &Palette, text: impl Into<String>) -> TextBlock`:

| Function | Role | Automation heading |
|---|---|---|
| `typography::detail_title` | 32 semibold primary | Level 1 |
| `typography::pane_heading` | 28 semibold primary | Level 2 |
| `typography::section_heading` | 20 semibold primary | Level 3 |
| `typography::value` | 16 regular primary | — |
| `typography::body` | 16 regular primary | — |
| `typography::body_strong` | 16 semibold primary | — |
| `typography::navigation` | 16 regular primary | — |
| `typography::navigation_selected` | 16 semibold primary | — |
| `typography::action` | 16 semibold primary; action controls recolor as needed | — |
| `typography::secondary` | 14 regular secondary | — |
| `typography::field_label` | 13 semibold primary | — |
| `typography::metadata` | 12 regular secondary | — |
| `typography::badge` | 12 semibold primary | — |
| `typography::error` | 13 regular `palette.error` | — |
| `typography::success` | 13 regular `palette.success` | — |
| `typography::warning` | 13 regular `palette.warning` | — |

The returned `TextBlock` may still receive wrapping, trimming, alignment and
text-selection settings. TextBox/PasswordBox font size/family are native in this
toolkit; their visible labels use this ramp.

## 5. Motion

Constants in `design::motion`:

| Constant | Value | Role |
|---|---:|---|
| `PRESS_DURATION_MS` | 120 ms | Press/scale |
| `STATE_DURATION_MS` | 160 ms | Hover/opacity/state change |
| `EXIT_DURATION_MS` | 180 ms | Exit fade |
| `PRESS_SCALE` | 0.985 | Maximum subtle press shrink; never shrink a field |

API:

```rust
pub struct Motion {
    pub press: Option<Duration>,
    pub state: Option<Duration>,
    pub exit: Option<Duration>,
}
pub const fn Motion::select(reduced_motion: bool) -> Motion;
pub fn Motion::exit_transition(self) -> Option<ExitTransition>;
```

Normal selects `Some(120/160/180 ms)` respectively. Reduced motion selects
`None` for all three; it does not substitute a nominal zero-duration animation.
`Motion::default()` is normal motion, so production code should make the
platform choice explicitly. Border `opacity_transition`/`scale_transition` can
consume `motion.state`/`motion.press`. Apply `exit_transition()` only when it
returns `Some`.

## 6. Fluent glyph resources

Use `glyphs::icon(code, GlyphSize::Action|Tile|Hero) -> View`.
`GlyphSize::dip()` returns 20/24/32 respectively. The result is a native
`FontIcon`, centered in that layout box. Reactor's `FontIcon` exposes glyph and
layout but no font-size or foreground setter; the box does not claim to rescale
the native glyph. Button glyphs inherit native button state foreground; tile
glyphs use native inherited foreground.

| Constant | Code point | Prototype meaning |
|---|---:|---|
| `ALL_ITEMS` | E8FD | All items |
| `FAVORITE` | E734 | Favorite outline |
| `FAVORITE_FILLED` | E735 | Favorite filled |
| `PASSKEY` | E8D7 | Key/passkey |
| `PASSWORD`, `LOCK` | E72E | Password/locked |
| `SECURE_NOTE` | E8A6 | Secure note |
| `DOCUMENT` | E8A5 | Generic document |
| `PERSONAL`, `PROFILE` | E77B | Personal/profile |
| `WORK` | E821 | Work collection |
| `VAULT` | EA18 | Vault/security |
| `HEALTH` | E95E | Vault health |
| `SETTINGS` | E713 | Settings |
| `SEARCH` | E721 | Search |
| `ADD` | E710 | New item |
| `MORE` | E712 | Overflow |
| `EDIT` | E70F | Edit |
| `WEBSITE` | E774 | Website |
| `OPEN_IN_NEW_WINDOW` | E8A7 | Open website externally |
| `COPY` | E8C8 | Copy |
| `SHOW` | E890 | Reveal |
| `HIDE` | ED1A | Hide |
| `BACK` | E72B | Narrow detail Back |
| `SAVE` | E74E | Save |
| `CANCEL`, `CLOSE` | E711 | Cancel/close |
| `DELETE` | E74D | Delete |
| `UNLOCK` | E785 | Demo unlock |
| `CHEVRON_DOWN` | E70D | Expand/vault switcher |
| `CHEVRON_RIGHT` | E76C | Navigate forward |
| `CHECK` | E73E | Confirmation |
| `INFO` | E946 | Information/simulated status |
| `WARNING` | E7BA | Warning |
| `ERROR` | E783 | Error |
| `FILTER` | E71C | Filter |
| `SORT` | E8CB | Sort |
| `REFRESH` | E72C | Refresh |
| `MAIL` | E715 | Work email |
| `CLOUD` | E753 | Cloud storage |
| `CODE` | E943 | Developer account |
| `WIFI` | E701 | Home Wi-Fi |
| `AIRPLANE` | E709 | Travel account |
| `HOME` | E80F | Home/personal item |
| `SIGN_IN` | E8AC | Simulated passkey Sign in |
| `SWITCH` | E8AB | Vault switcher |
| `CLOCK` | E917 | Auto-lock/recent |
| `HISTORY` | E81C | Recently used/updated |
| `FOLDER` | E8B7 | Collection |

No sibling should introduce a code point for these concepts ad hoc. Add a newly
required concept to `glyphs.rs` and this table rather than scattering literals.

## 7. Reusable control API

All functions are in `design::controls` unless stated otherwise. `View`,
`IntoUnitCallback`, `IntoPayloadCallback`, and `PasswordRevealMode` are Reactor
types. No function reads or writes selection, drafts, store data, or services.

### 7.1 Surfaces, badges and tiles

```rust
pub fn content_surface(palette: &Palette, content: impl Into<View>) -> View;
pub fn detail_surface(palette: &Palette, content: impl Into<View>) -> View;
pub fn porcelain_panel(palette: &Palette, content: impl Into<View>) -> View;
pub fn badge(palette: &Palette, label: &str) -> View;

pub enum IconTileSize { List, Hero }
pub const fn IconTileSize::dip(self) -> f64;
pub fn icon_tile(
    palette: &Palette,
    size: IconTileSize,
    glyph: &str,
    accessible_name: &str,
) -> View;
```

- `content_surface`: opaque `palette.content`, caller-owned padding.
- `detail_surface`: opaque `palette.content`, 32 DIP padding.
- `porcelain_panel`: opaque porcelain, r16, 24 padding, 1 DIP border.
- `badge`: 24 high, r10, 8 horizontal padding, 12 semibold.
- `icon_tile(List)`: 56 square; `icon_tile(Hero)`: 88 square. Both are opaque
  porcelain r14 with a hairline. The accessible name describes the represented
  item/type, not the shape of the icon.

### 7.2 Actions

```rust
pub fn primary_action(
    palette: &Palette,
    label: &str,
    enabled: bool,
    on_click: impl IntoUnitCallback,
) -> View;

pub fn secondary_action(
    palette: &Palette,
    label: &str,
    enabled: bool,
    on_click: impl IntoUnitCallback,
) -> View;

// Focus-aware variants used for dialog invocation/restoration:
pub fn primary_action_with_ref(..., reference: &ElementRef<Button>, ...) -> View;
pub fn secondary_action_with_ref(..., reference: &ElementRef<Button>, ...) -> View;

pub fn icon_action(
    palette: &Palette,
    glyph: &str,
    accessible_name: &str,
    tooltip: &str,
    enabled: bool,
    on_click: impl IntoUnitCallback,
) -> View;
```

Labelled actions are 44 high with 16 DIP horizontal content padding and 16
semibold labels. Primary is saturated blue with white text; secondary is
porcelain with primary text and a border. `icon_action` is 44×44 and requires
both an Automation name and tooltip. `enabled=false` sets native `IsEnabled`,
suppresses invocation and selects explicit disabled colors.

### 7.3 Navigation and vault rows

```rust
pub fn navigation_row(
    palette: &Palette,
    glyph: &str,
    label: &str,
    selected: bool,
    enabled: bool,
    compact: bool,
    trailing: Option<View>,
    on_click: impl IntoUnitCallback,
) -> View;

pub fn vault_row(
    palette: &Palette,
    leading: View,
    content: View,
    trailing: Option<View>,
    selected: bool,
    enabled: bool,
    accessible_name: &str,
    on_click: impl IntoUnitCallback,
) -> View;
```

`navigation_row` is 48 high. Full mode is glyph + label + optional trailing
view; compact mode is a centered 48-wide glyph-only hit target and ignores the
trailing view. Both modes retain name and tooltip. Use `Some(badge(...))` for a
count or `None` for no trailing content.

`vault_row` is 84 high, with Auto/Star/Auto columns and 12 DIP gaps. Standard
composition is `leading=icon_tile(List)`, `content=a vertical title/subtitle
StackPanel`, and `trailing=Some(badge(...))` or `None`. Its Automation name must
identify the item. Disabled composed content uses opacity 0.55 in addition to
native disabled behavior.

Selection is **not** focus. Selected rows have pale fill + accent border +
semibold navigation label where applicable. Keyboard focus is the native
two-color ring. A selected row does not synthesize a focus ring, and moving
keyboard focus does not set `selected`.

### 7.4 Credential display and editor inputs

```rust
pub fn credential_field(
    palette: &Palette,
    label: &str,
    value: &str,
    revealed: bool,
    trailing: Option<View>,
) -> View;

pub fn text_field(
    palette: &Palette,
    label: &str,
    value: &str,
    placeholder: &str,
    error: Option<&str>,
    enabled: bool,
    on_text_changed: impl IntoPayloadCallback<String>,
) -> View;

// Same contract as text_field, plus a native focus reference:
pub fn text_field_with_ref(..., reference: &ElementRef<TextBox>, ...) -> View;

pub fn password_field(
    palette: &Palette,
    label: &str,
    value: &str,
    placeholder: &str,
    reveal_mode: PasswordRevealMode,
    error: Option<&str>,
    enabled: bool,
    on_password_changed: impl IntoPayloadCallback<String>,
) -> View;
```

`credential_field` is a read-only 13 DIP label plus an opaque r12 value well,
minimum 44 high, with Star/Auto value/action columns. When `revealed=false`, it
renders `tokens::MASKED_VALUE` (`••••••••`) and exposes “value hidden” to
Automation; the supplied value is neither rendered nor placed in the Automation
name. The mask reveals no credential length. Hidden values are not text
selectable. Revealed values are selectable. Use trailing `icon_action`s for
copy/reveal/open; compose multiple actions into one `View` first.

`text_field`/`password_field` provide a visible label, 44 DIP controlled native
input and optional wrapping error. The input Automation name includes the error
when present; the error also has its own explicit Automation name. The toolkit
has no DescribedBy property, so this is the accessible association fallback.
Callers must update the draft in every change callback to preserve controlled
text/caret behavior. Owners reset password value/reveal on selection and lock.

The fields use native TextBox/PasswordBox controls directly inside a
noninteractive Border. There is no parent Button in the input path, so each editor
has one native edit-focus stop and the platform owns its border, focus, selection,
and disabled visuals.

## 8. Visual state recipes

All Button resources are constructed centrally in `controls.rs`; siblings use
controls rather than assembling `ResourceOverrides` themselves.

| State | Primary | Secondary | Navigation/vault unselected | Navigation/vault selected |
|---|---|---|---|---|
| Normal | `accent` / `on_accent` | `porcelain`, `border`, primary text | Transparent plate, primary text | `selected`, `accent` border, primary text |
| Hover | `accent_hover` | `hover` | `hover` | `selected_hover` |
| Pressed | `accent_pressed` | `pressed` | `pressed` | `selected_pressed` |
| Disabled | `disabled_fill` / `disabled_text` | `disabled_fill` / `disabled_text` | Normal plate + disabled text | Selected plate/border + disabled text |
| Keyboard focus | Native `focus_outer` + `focus_inner` ring | Same | Same | Same; independent of selected fill |

Icon actions use the unselected navigation recipe in a 44 square. Selected
navigation also gains semibold label weight, so selection is not carried by tint
alone. Disabled means native non-invokable, not merely a gray paint job.

Field states:

| State | Background | Border | Text/placeholder |
|---|---|---|---|
| Normal | `porcelain` | `input_border` | Primary / secondary |
| Pointer over | `hover` | `secondary_text` | Primary / secondary |
| Focused | `porcelain` | `accent` | Primary / secondary |
| Disabled | `disabled_fill` | `border` | Disabled / disabled |

The host also supplies the common outer/inner focus colors. Native text
selection remains independent of field focus.

Resource keys used by the implementation are `ControlCornerRadius`,
`ButtonPadding`, `ButtonBorderThemeThickness`,
`FocusStrokeColorOuterBrush`, `FocusStrokeColorInnerBrush`;
`ButtonBackground`, `ButtonBackgroundPointerOver`,
`ButtonBackgroundPressed`, `ButtonBackgroundDisabled`;
`ButtonForeground`, `ButtonForegroundPointerOver`,
`ButtonForegroundPressed`, `ButtonForegroundDisabled`;
`ButtonBorderBrush`, `ButtonBorderBrushPointerOver`,
`ButtonBorderBrushPressed`, `ButtonBorderBrushDisabled`.
Native TextBox/PasswordBox styles supply input colors and focus visuals directly;
there is no `input_resources` Button workaround.

## 9. Composition examples

These examples use a sibling's own `Msg` and `ViewContext`; those types are not
imported by design. `palette` and `context` come from the sibling view.

### Compact navigation with an accessible name and count

```rust
let all_items = controls::navigation_row(
    &palette,
    glyphs::ALL_ITEMS,
    "All items",
    selected_filter_is_all,
    true,
    compact_rail,
    Some(controls::badge(&palette, &all_count.to_string())),
    context.callback(|()| Msg::ShowAllItems),
);
```

### Vault row

```rust
let leading = controls::icon_tile(
    &palette,
    controls::IconTileSize::List,
    glyphs::MAIL,
    "Work email, password item",
);
let text = StackPanel::new()
    .spacing(tokens::SPACE_1)
    .children((
        typography::body_strong(&palette, "Work email"),
        typography::secondary(&palette, "alex@example.com"),
    ));
let row = controls::vault_row(
    &palette,
    leading,
    text,
    Some(controls::badge(&palette, "Work")),
    selected_id == Some(1),
    true,
    "Work email, alex@example.com, Work",
    context.callback(|()| Msg::SelectItem(1)),
);
```

### Detail hero and credential with a copy action

```rust
let hero = controls::icon_tile(
    &palette,
    controls::IconTileSize::Hero,
    glyphs::MAIL,
    "Work email",
);
let copy = controls::icon_action(
    &palette,
    glyphs::COPY,
    "Copy username",
    "Copy username",
    true,
    context.callback(|()| Msg::CopyUsername),
);
let username = controls::credential_field(
    &palette,
    "Username",
    "alex@example.com",
    true,
    Some(copy),
);
let card = controls::porcelain_panel(
    &palette,
    StackPanel::new().spacing(tokens::SPACE_4).children((hero, username)),
);
```

### Editor field

```rust
let title = controls::text_field(
    &palette,
    "Title",
    draft_title,
    "Required",
    title_error,
    true,
    context.callback(|value: String| Msg::TitleChanged(value)),
);
let save = controls::primary_action(
    &palette,
    "Save",
    title_error.is_none(),
    context.callback(|()| Msg::SaveItem),
);
let cancel = controls::secondary_action(
    &palette,
    "Cancel",
    true,
    context.callback(|()| Msg::CancelEdit),
);
```

### Window material

```rust
context.window_visuals(
    WindowVisuals::new().backdrop(palette.window_backdrop()),
);
```

Only the shell/coordinator declares window visuals. The 52 DIP title treatment
must use the native system caption implementation; the design module provides
no imitation minimize/maximize/close controls.

## 10. Toolkit limits that affect integration

1. **Platform preferences are inputs.** Reactor 0.100 has no reduced-motion or
   high-contrast observation API here. Coordinator supplies reduced motion and
   chooses `Normal`/`Opaque`/`ContrastSafe`; ContrastSafe does not reproduce
   custom system High Contrast colors.
2. **One backdrop only.** Use `Palette::window_backdrop()` at the window. Do not
   attempt arbitrary per-element blur.
3. **No font-family setter.** Native text uses the system family; the Segoe UI
   Variable/Segoe UI constants document the required family/fallback.
4. **Limited FontIcon styling.** Glyph layout boxes are supported; explicit
   glyph font size and foreground are not. No TextBlock glyphs or emoji.
5. **Button-only resource overrides.** Labelled/icon actions use centralized
   Button resources; inputs use their native Fluent edit styles and other surfaces
   use Border brushes directly.
6. **No native shadow property.** Card elevation is represented by the opaque
   fill/hairline fallback and the explicit comparison tokens.
7. **Accessibility association is limited.** Name/id/heading level are exposed,
   DescribedBy is not. Input names include errors, icon actions require names
   and tooltips, and selection never substitutes for keyboard focus.
8. **Native caption remains external.** Shell/coordinator owns the 52 DIP native
   title bar and all platform preference detection.
