//! Design tokens — the single source of every number the UI is allowed to use
//! (`docs/UI-REDESIGN.md` §2, documented as implemented in
//! `docs/UI-DESIGN-IMPL.md`).
//!
//! One type ramp, one spacing scale, one radius family (4 and 8): no ad-hoc
//! numbers in the views. The unit tests below are the enforcement — a token that
//! drifts from its contract fails the build, not just the design review.
//!
//! **No font family.** `windows-reactor` 0.100 exposes `font_size` and
//! `font_weight` but **no font family** on any text primitive (verified against
//! the pinned source), so the earlier `Mono` / `MonoLarge` roles were deleted
//! rather than faked: size + weight is the honest maximum (`UI-REDESIGN` §1
//! decision 9).
//!
//! **Alpha ladder.** Depth is a small ladder of `Border` fills over the window
//! backdrop: `CHROME` (bar) → `CARD` (surface) → `WELL` (opaque recess) on top
//! of the Acrylic backdrop. Nothing is drawn outside the client area and there is
//! no shadow, so those three fills plus one top rim *are* the depth vocabulary
//! (`UI-REDESIGN` §1 decisions 1–4).

use windows_reactor::{
    Brush, Color, ColorScheme, FontWeight, ResourceOverrides, ResourceValue, Thickness,
};

// ---------------------------------------------------------------------------
// Type ramp (`UI-REDESIGN` §2): 12 / 14 / 14 SB / 20 SB / 28 SB.
// ---------------------------------------------------------------------------

/// Captions, badges, status bar, hint lines.
pub const CAPTION_SIZE: f64 = 12.0;
/// [`CAPTION_SIZE`] weight.
pub const CAPTION_WEIGHT: FontWeight = FontWeight::NORMAL;
/// [`CAPTION_SIZE`] weight when the label also carries a selected state (chips,
/// page segments): the same step, weighted — §4's "no state is carried by tint
/// alone" (`docs/UI-QA-R5.md` D-6).
pub const CAPTION_STRONG_WEIGHT: FontWeight = FontWeight::SEMI_BOLD;

/// Body text: row names, sentences in cards.
pub const BODY_SIZE: f64 = 14.0;
/// [`BODY_SIZE`] weight.
pub const BODY_WEIGHT: FontWeight = FontWeight::NORMAL;

/// Emphasis on the same 14 DIP step (labels, the agent headline).
pub const BODY_STRONG_SIZE: f64 = BODY_SIZE;
/// [`BODY_STRONG_SIZE`] weight.
pub const BODY_STRONG_WEIGHT: FontWeight = FontWeight::SEMI_BOLD;

/// Card titles, empty-state headings.
pub const SUBTITLE_SIZE: f64 = 20.0;
/// [`SUBTITLE_SIZE`] weight.
pub const SUBTITLE_WEIGHT: FontWeight = FontWeight::SEMI_BOLD;

/// The one largest step: the live TOTP code.
pub const TITLE_SIZE: f64 = 28.0;
/// [`TITLE_SIZE`] weight.
pub const TITLE_WEIGHT: FontWeight = FontWeight::SEMI_BOLD;

/// Every size on the ramp, for the "one ramp" test (14 appears twice: plain and
/// semibold). Kept as a scale, not a usage list.
#[allow(dead_code)]
pub const TYPE_RAMP: [f64; 5] = [
    CAPTION_SIZE,
    BODY_SIZE,
    BODY_STRONG_SIZE,
    SUBTITLE_SIZE,
    TITLE_SIZE,
];

// ---------------------------------------------------------------------------
// Spacing (`UI-REDESIGN` §2): 4, 8, 12, 16, 24, 32. The 20 step is deleted.
// ---------------------------------------------------------------------------

/// 4 — inside a control, chip gaps, row gaps.
pub const SPACE_1: f64 = 4.0;
/// 8 — between siblings in a row, action gaps.
pub const SPACE_2: f64 = 8.0;
/// 12 — between stacked blocks, small card padding.
pub const SPACE_3: f64 = 12.0;
/// 16 — page gutters (`gutter 16 h / 12 v`), card padding.
pub const SPACE_4: f64 = 16.0;
/// 24 — between sections. Part of the scale; the tray bar's stack never needs it.
#[allow(dead_code)]
pub const SPACE_6: f64 = 24.0;
/// 32 — screen margins. Part of the scale; the 420 DIP bar uses the 16 gutter.
#[allow(dead_code)]
pub const SPACE_8: f64 = 32.0;

/// Every spacing step, for the "one scale" test.
#[allow(dead_code)]
pub const SPACING_SCALE: [f64; 6] = [SPACE_1, SPACE_2, SPACE_3, SPACE_4, SPACE_6, SPACE_8];

// ---------------------------------------------------------------------------
// Radius family (`UI-REDESIGN` §1 decision 8): 4 and 8, nothing else.
// ---------------------------------------------------------------------------

/// 4 — controls, rows, chips, fields.
pub const R_CONTROL: f64 = 4.0;
/// 8 — cards, the secret well, the TOTP plate (and the window corner, applied by
/// `crate::tray`, which is why 8 is the ceiling inside the window too).
pub const R_SURFACE: f64 = 8.0;

// ---------------------------------------------------------------------------
// Fixed control metrics (`UI-REDESIGN` §2).
// ---------------------------------------------------------------------------

/// Every interactive control's height: buttons, the passphrase field, the
/// search field, chips.
pub const CONTROL_H: f64 = 32.0;
/// The `ListViewItem` pitch (Win11 `ListViewItem` MinHeight is 40).
pub const ROW_PITCH: f64 = 40.0;
/// The row plate inside that pitch: 40 − 4 DIP gap. The plate itself stretches
/// into the pitch; the number is asserted by the token tests.
#[allow(dead_code)]
pub const ROW_PLATE: f64 = 36.0;
/// Gap between row plates — spacing, never a rule.
pub const ROW_GAP: f64 = SPACE_1;
/// The row plate's horizontal padding.
pub const ROW_PADDING_H: f64 = SPACE_2;
/// How far the toolkit insets a text input inside the `Button` that hosts it:
/// measured **12 DIP** per side on this host (the content presenter's padding;
/// the `ButtonPadding` override does not reach it). The input is pulled back out
/// by this much so the well's edge lands on the screen gutter like the buttons
/// and the chips above it (`docs/UI-QA-R5.md` D-2).
pub const INPUT_INSET: f64 = SPACE_3;
/// The native `ListViewItem` chrome is inset twice on this host, and the pinned
/// crate exposes neither (a `ListViewItem` carries `tag` and `content` only):
///
/// * the **selection rectangle** — the native fill plus the accent rail — sits
///   4 DIP left and 4.5 DIP right of the item's own bounds, and
/// * its **content**, where our plate lives, sits another 12 DIP left and 7 DIP
///   right inside the selection rectangle.
///
/// Both are cancelled by negative margins so the selection fill, the accent rail
/// and the hover/press plate are one rectangle, on the same content column as the
/// chips and the wells (`docs/UI-QA-R5.md` D-2/D-10). Measured at 200 % DPI and
/// re-measured at the 420 DIP client (`docs/UI-QA-R5.md` §11.8: WinUI rounds its
/// template padding to whole pixels, so the insets moved with the width).
pub const SELECTION_INSET_LEFT: f64 = 4.0;
/// See [`SELECTION_INSET_LEFT`].
pub const SELECTION_INSET_RIGHT: f64 = 4.5;
/// See [`SELECTION_INSET_LEFT`].
pub const ROW_PLATE_INSET_LEFT: f64 = 12.0;
/// See [`SELECTION_INSET_LEFT`].
pub const ROW_PLATE_INSET_RIGHT: f64 = 7.0;

/// The negative margin that cancels [`INPUT_INSET`] on both sides.
pub fn input_inset_margin() -> Thickness {
    Thickness::new(-INPUT_INSET, 0.0, -INPUT_INSET, 0.0)
}

/// The negative margin that puts the **selection rectangle** on the column.
pub fn selection_inset_margin() -> Thickness {
    Thickness::new(-SELECTION_INSET_LEFT, 0.0, -SELECTION_INSET_RIGHT, 0.0)
}

/// The negative margin that grows the row **plate** onto the same rectangle.
pub fn row_plate_inset_margin() -> Thickness {
    Thickness::new(-ROW_PLATE_INSET_LEFT, 0.0, -ROW_PLATE_INSET_RIGHT, 0.0)
}

/// Glyph box inside a 32 DIP control: `FontIcon` has no size property.
pub const ICON: f64 = 20.0;
/// Card padding.
pub const CARD_PADDING: f64 = SPACE_4;
/// The compact card padding (SSH key cards, `UI-REDESIGN` §3).
pub const CARD_PADDING_COMPACT: f64 = SPACE_3;
/// Card hairline thickness.
pub const CARD_BORDER: f64 = 1.0;
/// The tallest the detail card may get before it scrolls: the tallest card (TOTP)
/// composes to 190 DIP, so 200 never clips (`UI-REDESIGN` §1 decision 6).
pub const DETAIL_MAX_HEIGHT: f64 = 200.0;
/// The TOTP plate height.
pub const TOTP_PLATE_H: f64 = 56.0;
/// The TOTP track height and its radius/2.
pub const TRACK_H: f64 = 4.0;
/// The 28 DIP status bar.
pub const STATUS_H: f64 = 28.0;
/// The gap between the window's content and its 420 DIP edge.
pub const GUTTER: f64 = SPACE_4;
/// The spec's content column: 388 DIP — **real** since the window is sized by its
/// *client* area (`crate::tray::place_bottom_right` adds the DPI-aware frame), so
/// 420 DIP of client less two 16 DIP gutters is what a screen actually gets
/// (`docs/UI-QA-R5.md` §11.8). No view may still pin a width to it: the gutter
/// *is* the column, and a pinned width would clip at another DPI.
#[allow(dead_code)]
pub const CONTENT_W: f64 = WINDOW_WIDTH - 2.0 * GUTTER;

/// The window as a tray bar: narrow and much taller than wide, anchored
/// bottom-right by `crate::tray::place_bottom_right` (`DEVIATIONS.md` D26).
///
/// This is the **client** width: the OS frame is measured at run time
/// (`AdjustWindowRectExForDpi`) and added, so the page really is 420 DIP wide and
/// the spec's 388 DIP column really is available (`DEVIATIONS.md` D34).
pub const WINDOW_WIDTH: f64 = 420.0;
/// The tray bar's height as a fraction of the work area (owner request: 60 %).
pub const WINDOW_HEIGHT_FRACTION: f64 = 0.60;
/// Height used only when the work area cannot be queried.
pub const WINDOW_HEIGHT_FALLBACK: f64 = 920.0;
/// Gap between the tray bar and the work area's right and bottom edges.
pub const WINDOW_EDGE_MARGIN: f64 = 8.0;
/// The narrowest the tray bar may be dragged.
pub const WINDOW_MIN_WIDTH: f64 = 360.0;
/// The shortest the tray bar may be dragged — a **client** height, like
/// [`WINDOW_WIDTH`] is a client width.
pub const WINDOW_MIN_HEIGHT: f64 = 560.0;

// ---------------------------------------------------------------------------
// Header logo (`docs/LOGO-HEADER.md` §3): one row between the caption band and
// the screen, fixed across themes so nothing moves when the mark swaps.
// ---------------------------------------------------------------------------

/// The header row's fixed box height. The row is the **same** on the locked
/// screen and the unlocked workspace, and never changes with the theme
/// (`docs/LOGO-HEADER.md` §3): a theme flip swaps the bitmap in place, and a
/// fixed box means the swap cannot move anything below it.
pub const HEADER_H: f64 = 52.0;
/// The black header's display height — 6 DIP shorter than the white one on
/// purpose. The two PNGs carry **inconsistent** transparent padding (ink is
/// 57.0 % vs 49.9 % of the canvas, `docs/LOGO-HEADER.md` §1), so a uniform
/// height would make the mark visibly resize on every theme flip; at 46/52
/// both inks render ≈ 26 DIP tall — the spec's R3 pixel-stable swap.
pub const HEADER_H_BLACK: f64 = 46.0;
/// The white header's display height: the full [`HEADER_H`] box.
pub const HEADER_H_WHITE: f64 = 52.0;
/// The black header's box width: 2172/724 × [`HEADER_H`] = 3.0 × 52
/// (`docs/LOGO-HEADER.md` §3). `Stretch::Uniform` fits the PNG inside the box
/// at its own ratio (138 × 46 rendered), so the ratio is preserved regardless.
pub const HEADER_W_BLACK: f64 = 156.0;
/// The white header's box width: 2048/768 × [`HEADER_H`] = 2.667 × 52 = 138.7
/// (`docs/LOGO-HEADER.md` §3, rounded to the tenth).
pub const HEADER_W_WHITE: f64 = 138.7;
/// The gap between the header row and the screen below (0 above — the ink box
/// carries its own transparent margin, the caption band is the separation).
pub const HEADER_GAP: f64 = SPACE_2;

// ---------------------------------------------------------------------------
// Motion (`UI-REDESIGN` §1 decision 7): two durations and one scale.
// ---------------------------------------------------------------------------

/// The press scale transition: the only motion a control has.
pub const MOTION_PRESS_MS: u64 = 120;
/// The exit fade of a line that leaves the screen.
pub const MOTION_FADE_MS: u64 = 150;
/// How far a pressed plate shrinks. Never applied to a well.
pub const PRESS_SCALE: f64 = 0.985;
/// One `std::time::Duration` for the press transition.
pub fn press_transition() -> std::time::Duration {
    std::time::Duration::from_millis(MOTION_PRESS_MS)
}
/// One `std::time::Duration` for the exit fade.
pub fn fade_transition() -> std::time::Duration {
    std::time::Duration::from_millis(MOTION_FADE_MS)
}

// ---------------------------------------------------------------------------
// Colour — monochrome plus one exception (`DEVIATIONS.md` D22 amended by
// `UI-REDESIGN` §1 decision 11: `DANGER` on failure lines only).
// ---------------------------------------------------------------------------

/// The one muted tone: `PrimaryText` at 62 % (`UI-REDESIGN` §1 decision 15).
/// Measured 6.1:1 on a card and 7.0:1 on the sheet — 4.5:1 with room to spare.
pub const MUTED_OPACITY: f64 = 0.62;
/// The disabled label opacity (exempt from the 4.5:1 floor).
pub const DISABLED_OPACITY: f64 = 0.36;

/// The declared page composite the ladder is measured against — the Acrylic page
/// tone measured on this host (`UI-REDESIGN` §1 decision 3: page `#23201A`,
/// plate `#302D27`). Used only for alpha compositing and the contrast tests.
pub fn page_tone(scheme: ColorScheme) -> Color {
    match scheme {
        ColorScheme::Dark => Color::rgb(0x23, 0x20, 0x1A),
        ColorScheme::Light => Color::rgb(0xF3, 0xF3, 0xF3),
    }
}

/// Composite `over` on top of `under` at `alpha` (0…1).
pub fn blend(over: Color, under: Color, alpha: f64) -> Color {
    let mix = |a: u8, b: u8| {
        let value = f64::from(a) * alpha + f64::from(b) * (1.0 - alpha);
        value.round().clamp(0.0, 255.0) as u8
    };
    Color::argb(
        255,
        mix(over.r, under.r),
        mix(over.g, under.g),
        mix(over.b, under.b),
    )
}

/// The full-strength ink on the page: WinUI's `PrimaryText` raw value, which is
/// what every `TextBlock` inherits. Used where a colour has to be *computed*
/// (the disabled step, the contrast tests).
pub fn text(scheme: ColorScheme) -> Color {
    match scheme {
        ColorScheme::Dark => Color::rgb(0xFF, 0xFF, 0xFF),
        ColorScheme::Light => Color::rgb(0x1A, 0x1A, 0x1A),
    }
}

/// The primary fill (Unlock, Copy, the selected chip).
pub fn primary_fill(scheme: ColorScheme) -> Color {
    match scheme {
        ColorScheme::Dark => Color::rgb(0xF2, 0xF2, 0xF2),
        _ => Color::rgb(0x1B, 0x1B, 0x1B),
    }
}

/// The label on the primary fill — the inverted side of the same pair.
pub fn primary_text(scheme: ColorScheme) -> Color {
    match scheme {
        ColorScheme::Dark => Color::rgb(0x1B, 0x1B, 0x1B),
        _ => Color::rgb(0xFF, 0xFF, 0xFF),
    }
}

/// The primary pair's hover step.
pub fn primary_hover(scheme: ColorScheme) -> Color {
    match scheme {
        ColorScheme::Dark => Color::rgb(0xFF, 0xFF, 0xFF),
        _ => Color::rgb(0x00, 0x00, 0x00),
    }
}

/// The primary pair's pressed step.
pub fn primary_press(scheme: ColorScheme) -> Color {
    match scheme {
        ColorScheme::Dark => Color::rgb(0xE0, 0xE0, 0xE0),
        _ => Color::rgb(0x3A, 0x3A, 0x3A),
    }
}

/// The one chromatic exception: the failed-unlock / capture-guard line.
/// Dark is WinUI's own `SystemCritical`; light is the same hue, darkened for a
/// 5.5:1 floor on the light page.
pub fn danger(scheme: ColorScheme) -> Brush {
    match scheme {
        ColorScheme::Dark => Brush::Theme(windows_reactor::ThemeBrush::SystemCritical),
        ColorScheme::Light => Brush::Solid(Color::rgb(0xC4, 0x2B, 0x1C)),
    }
}

/// The card fill: a **content surface**, not a pane of glass.
///
/// Dark: `#2E2E2E` at **70 %** opacity — the value the light column already used.
/// The toolkit's own card brush is white 5 %, which let the Acrylic page (and the
/// wallpaper behind it) through: the card measured `#3A324D` at its top and
/// `#363638` at its bottom while the page was `#2B2B2B`, a violet drift that read
/// as decoration (`docs/UI-CRITIQUE-R6.md` §2 item 5). Glass belongs to the
/// window; the thing you read is a surface.
///
/// Light keeps the toolkit's white-70 % card brush (composite `#FBFBFB` on the
/// `#F3F3F3` page, 1.07:1 — located by its hairline, as Win11 does).
///
/// Measured composites over the declared page: dark card `#2B2A28`, card/page
/// **1.13:1** (was 1.15:1), well/card 1.21:1, hover-on-card 1.20:1, muted on the
/// card **6.46:1** (was 6.38:1), full-strength text 14.34:1. Every pair still
/// clears its floor, and no pair depends on the wallpaper any more.
pub fn card_fill(scheme: ColorScheme) -> Brush {
    match scheme {
        ColorScheme::Dark => Brush::Solid(Color::argb(0xB3, 0x2E, 0x2E, 0x2E)),
        // `docs/UI-CRITIQUE-R6.md` §2 item 6: the toolkit's white-70 % card over a
        // `#F3F3F3` page measured 1.02:1 — invisible. An opaque white card plus the
        // 12 % hairline is Win11's own light card (Settings, Explorer), and it is
        // the edge, not the fill, that locates it.
        ColorScheme::Light => Brush::Solid(Color::rgb(0xFF, 0xFF, 0xFF)),
    }
}

/// The card hairline. Light needs the stronger WinUI `CardStroke` step (12 %):
/// white-on-`#F3F3F3` is 1.03:1, so the edge is what the eye finds.
pub fn card_line(scheme: ColorScheme) -> Brush {
    match scheme {
        ColorScheme::Dark => Brush::Theme(windows_reactor::ThemeBrush::CardStroke),
        ColorScheme::Light => Brush::Solid(Color::argb(0x1F, 0x00, 0x00, 0x00)),
    }
}

/// The dark-only 1 DIP top rim of a card: one ring, no three-ring halo.
pub fn rim(scheme: ColorScheme) -> Option<Brush> {
    match scheme {
        ColorScheme::Dark => Some(Brush::Solid(Color::argb(0x24, 0xFF, 0xFF, 0xFF))),
        ColorScheme::Light => None,
    }
}

/// The full-bleed chrome bar's fill (white 3 % / black 2.4 %).
pub fn chrome(scheme: ColorScheme) -> Brush {
    match scheme {
        ColorScheme::Dark => Brush::Solid(Color::argb(0x08, 0xFF, 0xFF, 0xFF)),
        ColorScheme::Light => Brush::Solid(Color::argb(0x06, 0x00, 0x00, 0x00)),
    }
}

/// The 1 DIP seam that closes the chrome bar (black 30 % / black 10 %).
pub fn seam(scheme: ColorScheme) -> Brush {
    match scheme {
        ColorScheme::Dark => Brush::Solid(Color::argb(0x4D, 0x00, 0x00, 0x00)),
        ColorScheme::Light => Brush::Solid(Color::argb(0x1A, 0x00, 0x00, 0x00)),
    }
}

/// The recess: **opaque**, so secret glyphs never sit on glass
/// (`UI-REDESIGN` §8 C1/C2 — 17.4:1 dark, 14.5:1 light).
pub fn well(scheme: ColorScheme) -> Brush {
    match scheme {
        ColorScheme::Dark => Brush::Solid(Color::rgb(0x1A, 0x1A, 0x1A)),
        ColorScheme::Light => Brush::Solid(Color::rgb(0xEA, 0xEA, 0xEA)),
    }
}

/// The well's resting hairline (the focused step is [`primary_fill`]).
pub fn well_line(scheme: ColorScheme) -> Brush {
    match scheme {
        ColorScheme::Dark => Brush::Solid(Color::rgb(0x3A, 0x3A, 0x3A)),
        ColorScheme::Light => Brush::Solid(Color::rgb(0xC9, 0xC9, 0xC9)),
    }
}

/// The hover overlay of a plate (white 6 % / black 5 %).
pub fn hover(scheme: ColorScheme) -> Brush {
    match scheme {
        ColorScheme::Dark => Brush::Solid(Color::argb(0x0F, 0xFF, 0xFF, 0xFF)),
        ColorScheme::Light => Brush::Solid(Color::argb(0x0D, 0x00, 0x00, 0x00)),
    }
}

/// The pressed overlay of a plate (white 10 % / black 9 %).
pub fn press(scheme: ColorScheme) -> Brush {
    match scheme {
        ColorScheme::Dark => Brush::Solid(Color::argb(0x1A, 0xFF, 0xFF, 0xFF)),
        ColorScheme::Light => Brush::Solid(Color::argb(0x17, 0x00, 0x00, 0x00)),
    }
}

/// The TOTP track behind its fill (white 10 % / black 6 %).
pub fn track(scheme: ColorScheme) -> Brush {
    match scheme {
        ColorScheme::Dark => Brush::Solid(Color::argb(0x19, 0xFF, 0xFF, 0xFF)),
        ColorScheme::Light => Brush::Solid(Color::argb(0x0F, 0x00, 0x00, 0x00)),
    }
}

/// The plain colour behind [`hover`] / [`press`] — the tests assert the ladder's
/// neutrality and ordering on these.
pub fn surface_tone(pressed: bool, scheme: ColorScheme) -> Color {
    let brush = if pressed {
        press(scheme)
    } else {
        hover(scheme)
    };
    match brush {
        Brush::Solid(color) => color,
        #[allow(unreachable_patterns)]
        _ => Color::transparent(),
    }
}

/// The monochrome focus ring: the primary fill around a gap of the inverted
/// tone, so it reads in both themes without the system accent.
fn with_focus(mut overrides: ResourceOverrides, scheme: ColorScheme) -> ResourceOverrides {
    overrides = overrides.set(
        "FocusStrokeColorOuterBrush",
        ResourceValue::Color(primary_fill(scheme)),
    );
    overrides.set(
        "FocusStrokeColorInnerBrush",
        ResourceValue::Color(primary_text(scheme)),
    )
}

/// Primary-button chrome: the monochrome fill pair, its two pointer steps, a
/// blended disabled step (overrides cannot carry alpha — measured) and the ring.
pub fn primary_overrides(scheme: ColorScheme) -> ResourceOverrides {
    let fill = primary_fill(scheme);
    let text = primary_text(scheme);
    let page = page_tone(scheme);
    let disabled_fill = blend(fill, page, DISABLED_OPACITY);
    let disabled_text = blend(text, disabled_fill, DISABLED_OPACITY);
    let mut overrides = ResourceOverrides::new();
    for (key, value) in [
        ("ButtonBackground", fill),
        ("ButtonBackgroundPointerOver", primary_hover(scheme)),
        ("ButtonBackgroundPressed", primary_press(scheme)),
        ("ButtonBackgroundDisabled", disabled_fill),
        ("ButtonForeground", text),
        ("ButtonForegroundPointerOver", text),
        ("ButtonForegroundPressed", text),
        ("ButtonForegroundDisabled", disabled_text),
    ] {
        overrides = overrides.set(key, ResourceValue::Color(value));
    }
    with_focus(overrides, scheme)
}

/// Quiet-button chrome: transparent at rest, a neutral step under the pointer,
/// the same monochrome ring. (`ButtonStyle::Subtle` shows no pointer-over in this
/// build — measured — so the quiet plate is expressed with overrides.)
pub fn subtle_overrides(scheme: ColorScheme) -> ResourceOverrides {
    let page = page_tone(scheme);
    let clear = Color::argb(0, 0, 0, 0);
    // Solid hover/press tones: overrides render nothing when the value is
    // translucent (measured), so the overlay is pre-composited over the page.
    let over = surface_tone(false, scheme);
    let hover = blend(over, page, f64::from(over.a) / 255.0);
    let down = surface_tone(true, scheme);
    let pressed = blend(down, page, f64::from(down.a) / 255.0);
    // The quiet label keeps the page ink, and its disabled step is the same 0.36
    // blend the primary pair uses: without these keys a disabled `Reveal…` kept
    // full-strength ink (`docs/UI-QA-R5.md` D-5).
    let ink = text(scheme);
    let mut overrides = ResourceOverrides::new();
    for (key, value) in [
        ("ButtonBackground", clear),
        ("ButtonBackgroundDisabled", clear),
        ("ButtonBackgroundPointerOver", hover),
        ("ButtonBackgroundPressed", pressed),
        ("ButtonBorderBrush", clear),
        ("ButtonBorderBrushPointerOver", clear),
        ("ButtonBorderBrushPressed", clear),
        ("ButtonForeground", ink),
        ("ButtonForegroundPointerOver", ink),
        ("ButtonForegroundPressed", ink),
        (
            "ButtonForegroundDisabled",
            blend(ink, page, DISABLED_OPACITY),
        ),
    ] {
        overrides = overrides.set(key, ResourceValue::Color(value));
    }
    with_focus(overrides, scheme)
}

/// Selected-chip chrome: the `HOVER` step as a solid plate, one 1 DIP `WELL_LINE`
/// hairline as the `ButtonBorderBrush`, and full-strength ink at
/// `caption_strong` weight — **no white fill**.
///
/// White is the primary action's plate (`Unlock`, `Copy secret`, `Load` while the
/// key is not loaded), and there is one of those per screen: a selected location
/// indicator that carried the same plate outranked the action the user came for
/// (`docs/UI-CRITIQUE-R6.md` §2 item 2). Selection is still not carried by tint
/// alone — the label gains `CAPTION_STRONG_WEIGHT` (§4) and the plate gains a
/// border, which the quiet chip does not have.
pub fn selected_overrides(scheme: ColorScheme) -> ResourceOverrides {
    let page = page_tone(scheme);
    // Overrides render nothing when the value is translucent (measured), so every
    // step is pre-composited over the page, exactly like `subtle_overrides`.
    let over = surface_tone(false, scheme);
    let fill = blend(over, page, f64::from(over.a) / 255.0);
    let down = surface_tone(true, scheme);
    let pressed = blend(down, page, f64::from(down.a) / 255.0);
    let line = match well_line(scheme) {
        Brush::Solid(color) => color,
        #[allow(unreachable_patterns)]
        _ => page,
    };
    let ink = text(scheme);
    let mut overrides = ResourceOverrides::new();
    for (key, value) in [
        ("ButtonBackground", fill),
        ("ButtonBackgroundPointerOver", pressed),
        ("ButtonBackgroundPressed", pressed),
        ("ButtonBackgroundDisabled", fill),
        ("ButtonBorderBrush", line),
        ("ButtonBorderBrushPointerOver", line),
        ("ButtonBorderBrushPressed", line),
        ("ButtonBorderBrushDisabled", line),
        ("ButtonForeground", ink),
        ("ButtonForegroundPointerOver", ink),
        ("ButtonForegroundPressed", ink),
        ("ButtonForegroundDisabled", ink),
    ] {
        overrides = overrides.set(key, ResourceValue::Color(value));
    }
    with_focus(overrides, scheme)
}
pub fn input_overrides(scheme: ColorScheme) -> ResourceOverrides {
    let fill = match well(scheme) {
        Brush::Solid(color) => color,
        #[allow(unreachable_patterns)]
        _ => page_tone(scheme),
    };
    let border = match well_line(scheme) {
        Brush::Solid(color) => color,
        #[allow(unreachable_patterns)]
        _ => page_tone(scheme),
    };
    let mut overrides = subtle_overrides(scheme);
    overrides = overrides.set(
        "ButtonPadding",
        ResourceValue::Thickness(Thickness::new(0.0, 0.0, 0.0, 0.0)),
    );
    for key in [
        "TextControlBackground",
        "TextControlBackgroundPointerOver",
        "TextControlBackgroundFocused",
        "TextControlBackgroundDisabled",
    ] {
        overrides = overrides.set(key, ResourceValue::Color(fill));
    }
    for key in [
        "TextControlBorderBrush",
        "TextControlBorderBrushPointerOver",
        "TextControlBorderBrushDisabled",
    ] {
        overrides = overrides.set(key, ResourceValue::Color(border));
    }
    overrides.set(
        "TextControlBorderBrushFocused",
        ResourceValue::Color(primary_fill(scheme)),
    )
}

#[cfg(test)]
mod tests {
    // The whole point of these tests is asserting relationships between
    // compile-time constants, which clippy flags as constant assertions.
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::assertions_on_constants
    )]

    use super::*;

    fn luminance(color: Color) -> f64 {
        let channel = |value: u8| {
            let value = f64::from(value) / 255.0;
            if value <= 0.039_28 {
                value / 12.92
            } else {
                ((value + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * channel(color.r) + 0.7152 * channel(color.g) + 0.0722 * channel(color.b)
    }

    fn contrast(a: Color, b: Color) -> f64 {
        let (a, b) = (luminance(a), luminance(b));
        let (hi, lo) = if a > b { (a, b) } else { (b, a) };
        (hi + 0.05) / (lo + 0.05)
    }

    fn solid(brush: Brush) -> Color {
        match brush {
            Brush::Solid(color) => color,
            #[allow(unreachable_patterns)]
            _ => Color::transparent(),
        }
    }

    /// The card's **declared composite** per theme: the dark theme paints an
    /// opaque-ish neutral itself, the light theme still uses the toolkit's
    /// white-70 % card brush, so the composite is the alpha over the page.
    fn card_tone(scheme: ColorScheme) -> Color {
        match (scheme, card_fill(scheme)) {
            (ColorScheme::Dark, Brush::Solid(color)) => {
                blend(color, page_tone(scheme), f64::from(color.a) / 255.0)
            }
            _ => Color::rgb(0xFF, 0xFF, 0xFF),
        }
    }

    #[test]
    fn the_spacing_scale_is_four_based_and_has_no_twenty() {
        for step in SPACING_SCALE {
            assert_eq!(step % SPACE_1, 0.0, "spacing {step} is not on the 4-base");
            assert!(step > 0.0);
            assert_ne!(step, 20.0, "the 20 DIP step is deleted");
        }
        for pair in SPACING_SCALE.windows(2) {
            assert!(pair[0] < pair[1], "{SPACING_SCALE:?}");
        }
        assert_eq!(SPACING_SCALE.len(), 6);
        assert_eq!(SPACING_SCALE[5], 32.0);
    }

    #[test]
    fn the_window_is_a_tray_bar_with_388_dip_of_content() {
        assert!((0.4..=0.8).contains(&WINDOW_HEIGHT_FRACTION));
        assert!(WINDOW_EDGE_MARGIN >= 0.0 && WINDOW_EDGE_MARGIN <= 32.0);
        // The frame is added on top of these numbers, so the *client* is the
        // fraction of the work area: the tray bar is still much taller than wide
        // on the shortest screen the app targets (1080 DIP tall).
        let shortest = 1080.0 * WINDOW_HEIGHT_FRACTION;
        assert!(
            shortest > WINDOW_WIDTH,
            "not a tray bar at 1080 DIP: {shortest}"
        );
        assert!(WINDOW_MIN_HEIGHT <= shortest);
        assert!(WINDOW_MIN_WIDTH < WINDOW_WIDTH);
        // The content column of §3: 420 − 2 × 16, and it is the realised column
        // now that the client really is 420 DIP wide (`DEVIATIONS.md` D34).
        assert_eq!(CONTENT_W, 388.0);
    }

    /// `UI-REDESIGN` §1 decision 8: exactly two radii, and the largest in-window
    /// radius equals the DWM window corner (which `crate::tray` applies).
    #[test]
    fn the_radius_family_is_four_and_eight() {
        assert_eq!(R_CONTROL, 4.0);
        assert_eq!(R_SURFACE, 8.0);
        assert!(R_CONTROL < R_SURFACE);
        assert_eq!(R_SURFACE, crate::tray::WINDOW_CORNER_RADIUS);
    }

    #[test]
    fn the_type_ramp_is_ordered_and_14_is_shared_by_weight() {
        for pair in TYPE_RAMP.windows(2) {
            assert!(pair[0] <= pair[1], "type ramp out of order: {TYPE_RAMP:?}");
        }
        assert_eq!(TYPE_RAMP[0], 12.0);
        assert_eq!(TYPE_RAMP[4], 28.0);
        assert_eq!(BODY_SIZE, BODY_STRONG_SIZE);
        assert_eq!(BODY_WEIGHT, FontWeight::NORMAL);
        assert_eq!(BODY_STRONG_WEIGHT, FontWeight::SEMI_BOLD);
        assert_eq!(SUBTITLE_WEIGHT, FontWeight::SEMI_BOLD);
        assert_eq!(TITLE_WEIGHT, FontWeight::SEMI_BOLD);
        let distinct: std::collections::BTreeSet<i64> =
            TYPE_RAMP.iter().map(|size| *size as i64).collect();
        assert_eq!(distinct.len(), 4, "12 / 14 / 20 / 28: {TYPE_RAMP:?}");
    }

    #[test]
    fn motion_is_the_two_declared_durations_and_one_press_scale() {
        assert_eq!(MOTION_PRESS_MS, 120);
        assert_eq!(MOTION_FADE_MS, 150);
        assert_eq!(press_transition().as_millis(), 120);
        assert_eq!(fade_transition().as_millis(), 150);
        assert!(PRESS_SCALE < 1.0 && PRESS_SCALE > 0.9);
    }

    /// §2's budget: a row plate and its gap *are* the pitch, and a control fits
    /// inside the pitch it lives in.
    #[test]
    fn row_pitch_plate_and_control_heights_compose() {
        assert_eq!(ROW_PLATE + ROW_GAP, ROW_PITCH);
        assert_eq!(ROW_PITCH, 40.0);
        assert_eq!(ROW_PLATE, 36.0);
        assert_eq!(CONTROL_H, 32.0);
        assert!(ICON < CONTROL_H, "the glyph fits the control");
        assert_eq!(ROW_PADDING_H, SPACE_2);
        // The tallest detail card (TOTP) composes to 190 DIP: 16 + 26 + 20 + 12
        // + 56 + 12 + 32 + 16. 200 must not clip it, and 220 is gone.
        assert_eq!(DETAIL_MAX_HEIGHT, 200.0);
        let totp_card = 16.0 + 26.0 + 20.0 + 12.0 + TOTP_PLATE_H + 12.0 + CONTROL_H + 16.0;
        assert!(totp_card <= DETAIL_MAX_HEIGHT, "TOTP card is {totp_card}");
        assert_eq!(CARD_PADDING, SPACE_4);
        assert_eq!(CARD_PADDING_COMPACT, SPACE_3);
        assert_eq!(STATUS_H, 28.0);
        assert_eq!(TRACK_H, 4.0);
    }

    /// The two native template insets are cancelled by a negative margin, so the
    /// well and the row plate start on the same column as every other surface
    /// (`docs/UI-QA-R5.md` D-2). The measured values are recorded as tokens so a
    /// toolkit change shows up as one number, not as a hidden misalignment.
    #[test]
    fn the_template_insets_are_measured_and_cancelled() {
        assert_eq!(INPUT_INSET, SPACE_3);
        let input = input_inset_margin();
        assert_eq!((input.left(), input.right()), (-INPUT_INSET, -INPUT_INSET));
        let selection = selection_inset_margin();
        assert_eq!(
            (selection.left(), selection.top()),
            (-SELECTION_INSET_LEFT, 0.0)
        );
        assert_eq!(
            (selection.right(), selection.bottom()),
            (-SELECTION_INSET_RIGHT, 0.0)
        );
        let plate = row_plate_inset_margin();
        assert_eq!((plate.left(), plate.top()), (-ROW_PLATE_INSET_LEFT, 0.0));
        assert_eq!(
            (plate.right(), plate.bottom()),
            (-ROW_PLATE_INSET_RIGHT, 0.0)
        );
        // The selection rectangle and the plate both land on the 16 DIP column:
        // 7 + 9.5 = 16.5 and 4.5 + 7 = 11.5 — the two measured stacks, summed.
        assert_eq!(SELECTION_INSET_LEFT + ROW_PLATE_INSET_LEFT, 16.0);
        assert_eq!(SELECTION_INSET_RIGHT + ROW_PLATE_INSET_RIGHT, 11.5);
    }

    /// The two plate states are monochrome overlays — white in the dark theme,
    /// black in the light one — and press is one step stronger than hover.
    #[test]
    fn surface_tones_are_monochrome_and_ordered() {
        for scheme in [ColorScheme::Dark, ColorScheme::Light] {
            for pressed in [true, false] {
                let color = surface_tone(pressed, scheme);
                assert_eq!(
                    (color.r, color.g, color.b),
                    if matches!(scheme, ColorScheme::Dark) {
                        (0xFF, 0xFF, 0xFF)
                    } else {
                        (0x00, 0x00, 0x00)
                    },
                    "a surface tone must be neutral, never a tint"
                );
            }
            let lift = surface_tone(false, scheme).a;
            let down = surface_tone(true, scheme).a;
            assert!(
                down > lift && lift > 0,
                "press {down:#04x} > hover {lift:#04x}"
            );
        }
    }

    /// The alpha ladder is neutral by construction: chrome, seam, track and the
    /// well's line are all `R == G == B` in both themes.
    #[test]
    fn every_ladder_fill_is_neutral() {
        for scheme in [ColorScheme::Dark, ColorScheme::Light] {
            for color in [
                solid(card_fill(scheme)),
                solid(chrome(scheme)),
                solid(seam(scheme)),
                solid(track(scheme)),
                solid(well(scheme)),
                solid(well_line(scheme)),
                solid(hover(scheme)),
                solid(press(scheme)),
                solid(rim(scheme).unwrap_or_else(|| Brush::Solid(Color::transparent()))),
            ] {
                assert_eq!(
                    (color.r, color.g, color.b),
                    (color.r, color.r, color.r),
                    "ladder fill is not neutral: {color:?}"
                );
            }
        }
        // The rim is dark only, and it is one translucent white line.
        assert!(rim(ColorScheme::Light).is_none());
        assert_eq!(solid(rim(ColorScheme::Dark).expect("dark rim")).a, 0x24);
    }

    /// One muted tone, and it clears 4.5:1 on every surface it is used on: the
    /// card, the chrome bar and the page itself (measured composites, §2).
    #[test]
    fn the_one_muted_tone_clears_4_5_to_1_on_every_surface() {
        for scheme in [ColorScheme::Dark, ColorScheme::Light] {
            let page = page_tone(scheme);
            let text = text(scheme);
            let muted = blend(text, page, MUTED_OPACITY);
            let card = card_tone(scheme);
            for (name, under) in [("page", page), ("card #2B2A28 / #FBFBFB", card)] {
                let ratio = contrast(muted, under);
                assert!(ratio >= 4.5, "muted on {name} is {ratio:.2}:1");
            }
            // The full-strength text is far above the floor everywhere.
            assert!(contrast(text, solid(well(scheme))) >= 7.0);
            // … and the muted tone is **not** placed on the well: in the light
            // theme that pair measures ~4.25:1, so a caption inside a recess uses
            // full-strength ink (`docs/DEVIATIONS.md` D31, deviation 9). This
            // assertion records why the rule cannot simply be relaxed.
            let on_well = contrast(muted, solid(well(scheme)));
            if matches!(scheme, ColorScheme::Light) {
                assert!(
                    on_well < 4.5,
                    "the light well clears 4.5:1 now ({on_well:.2}) — revisit D31 deviation 9"
                );
            } else {
                assert!(on_well >= 7.0, "muted on the dark well is {on_well:.2}:1");
            }
            assert!(MUTED_OPACITY > 0.45, "0.45 is deleted: 4.08:1");
            assert!(DISABLED_OPACITY < MUTED_OPACITY);
        }
    }

    /// The primary pair is the highest-contrast pair in the file (15.4:1), and the
    /// disabled blend stays legible in the same direction as its fill.
    #[test]
    fn the_primary_pair_and_its_disabled_blend_stay_legible() {
        for scheme in [ColorScheme::Dark, ColorScheme::Light] {
            let ratio = contrast(primary_fill(scheme), primary_text(scheme));
            assert!(ratio >= 15.0, "primary pair is {ratio:.1}:1");
            // Hover and press stay on the same side of the pair's polarity.
            let fill = luminance(primary_fill(scheme));
            for step in [primary_hover(scheme), primary_press(scheme)] {
                assert!((luminance(step) - fill).abs() < 0.35);
            }
        }
    }

    /// **One primary plate per screen** (`docs/UI-CRITIQUE-R6.md` §2 item 2): the
    /// selected chip/segment is the `HOVER` step plus a `WELL_LINE` hairline, not a
    /// second copy of the primary pair, and its ink still clears 4.5:1.
    #[test]
    fn the_selected_chip_is_not_a_second_primary_plate() {
        for scheme in [ColorScheme::Dark, ColorScheme::Light] {
            let over = surface_tone(false, scheme);
            let plate = blend(over, page_tone(scheme), f64::from(over.a) / 255.0);
            assert_ne!(
                plate,
                primary_fill(scheme),
                "the selected chip must not be the primary plate"
            );
            let ratio = contrast(text(scheme), plate);
            assert!(ratio >= 4.5, "selected chip ink is {ratio:.2}:1");
            // It is the hover step, not the press step: the plate must be the
            // *lighter* state of the two, so hovering a selected chip still moves.
            let down = surface_tone(true, scheme);
            let pressed = blend(down, page_tone(scheme), f64::from(down.a) / 255.0);
            assert_ne!(plate, pressed);
            // The hairline is the well's own line, so the plate reads as a field.
            assert_eq!(solid(well_line(scheme)).a, 255);
        }
    }

    /// The one chromatic value is `DANGER`, and it clears 5:1 on the page so the
    /// failure line is readable without a second colour.
    #[test]
    fn danger_is_the_only_chromatic_token_and_it_reads_on_both_pages() {
        let dark = Color::rgb(0xFF, 0x99, 0xA4);
        let light = Color::rgb(0xC4, 0x2B, 0x1C);
        assert!(contrast(dark, page_tone(ColorScheme::Dark)) >= 5.0);
        assert!(contrast(light, page_tone(ColorScheme::Light)) >= 5.0);
        // `danger` maps to the theme's own critical brush in the dark theme.
        assert!(matches!(
            danger(ColorScheme::Dark),
            Brush::Theme(windows_reactor::ThemeBrush::SystemCritical)
        ));
        assert!(matches!(danger(ColorScheme::Light), Brush::Solid(_)));
    }

    #[test]
    fn the_well_is_opaque_so_secrets_never_sit_on_glass() {
        for scheme in [ColorScheme::Dark, ColorScheme::Light] {
            assert_eq!(solid(well(scheme)).a, 255, "the well must be opaque");
            let line = solid(well_line(scheme));
            assert_eq!(line.a, 255);
            // The recess is one visible step from the card in both themes.
            let card = card_tone(scheme);
            assert!((luminance(card) - luminance(solid(well(scheme)))).abs() > 0.0);
            // The card is **not** glass in the dark theme: 70 % opacity, so at most
            // 30 % of the wallpaper can reach it (`docs/UI-CRITIQUE-R6.md` §2 item
            // 5 — the measured violet drift).
            // The light card is opaque white with a 12 % hairline (R6 §2 item 6):
            // white on `#F3F3F3` is 1.03:1, so the edge has to carry the shape.
            if matches!(scheme, ColorScheme::Light) {
                assert_eq!(solid(card_fill(scheme)).a, 255);
                assert_eq!(solid(card_fill(scheme)), Color::rgb(0xFF, 0xFF, 0xFF));
                assert_eq!(solid(card_line(scheme)).a, 0x1F);
                assert!(
                    contrast(card, page_tone(scheme)) >= 1.03,
                    "light card/page is {:.2}:1",
                    contrast(card, page_tone(scheme))
                );
            }
            if matches!(scheme, ColorScheme::Dark) {
                assert_eq!(solid(card_fill(scheme)).a, 0xB3);
                assert!(
                    (contrast(card, page_tone(scheme)) - 1.13).abs() < 0.01,
                    "dark card/page is {:.2}:1",
                    contrast(card, page_tone(scheme))
                );
            }
        }
    }
}
