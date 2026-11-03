//! Design tokens — the single source of every number the UI is allowed to use
//! (`docs/UI-DESIGN.md` §2, documented as implemented in `docs/UI-DESIGN-IMPL.md`).
//!
//! One type scale, one spacing scale, one radius scale: no ad-hoc numbers in the
//! views. The unit tests below are the enforcement — a token that drifts from its
//! contract fails the build, not just the design review.
//!
//! **Fonts:** `windows-reactor` 0.100 exposes `font_size` and `font_weight` but
//! **no font family** on any text primitive (verified against the pinned source
//! and a rendering probe, `docs/UI-DESIGN-IMPL.md` §2), so the `Mono` / `MonoLarge`
//! roles of the spec cannot literally select a monospace face. Their identity is
//! carried by size + weight + tabular spacing instead, and the limitation is
//! recorded rather than faked.

use windows_reactor::{Brush, Color, FontWeight};

// ---------------------------------------------------------------------------
// Type scale (`docs/UI-DESIGN.md` §2). Sizes in DIPs.
//
// The scale is a contract, not a usage list: some steps exist to keep the
// ladder complete and are referenced by the tests below (and by the next
// screen), so dead-code linting is disabled per item on purpose.
// ---------------------------------------------------------------------------

/// Unlock-screen title.
pub const DISPLAY_SIZE: f64 = 28.0;
/// [`DISPLAY_SIZE`] weight.
pub const DISPLAY_WEIGHT: FontWeight = FontWeight::SEMI_BOLD;

/// Page title.
pub const TITLE_SIZE: f64 = 20.0;
/// [`TITLE_SIZE`] weight.
pub const TITLE_WEIGHT: FontWeight = FontWeight::SEMI_BOLD;

/// Section headers, entry name in the detail pane.
pub const SUBTITLE_SIZE: f64 = 14.0;
/// [`SUBTITLE_SIZE`] weight.
pub const SUBTITLE_WEIGHT: FontWeight = FontWeight::SEMI_BOLD;

/// List row names, primary text.
pub const BODY_SIZE: f64 = 14.0;
/// [`BODY_SIZE`] weight.
pub const BODY_WEIGHT: FontWeight = FontWeight::NORMAL;

/// Secondary text, meta rows.
pub const BODY_SMALL_SIZE: f64 = 12.0;
/// [`BODY_SMALL_SIZE`] weight.
pub const BODY_SMALL_WEIGHT: FontWeight = FontWeight::NORMAL;

/// Badges, status bar, hints.
pub const CAPTION_SIZE: f64 = 11.0;
/// [`CAPTION_SIZE`] weight.
pub const CAPTION_WEIGHT: FontWeight = FontWeight::NORMAL;

/// TOTP code, fingerprints, public keys (spec: monospace; see the font note above).
pub const MONO_SIZE: f64 = 13.0;
/// [`MONO_SIZE`] weight.
pub const MONO_WEIGHT: FontWeight = FontWeight::NORMAL;

/// The live TOTP code (spec: monospace; see the font note above).
pub const MONO_LARGE_SIZE: f64 = 28.0;
/// [`MONO_LARGE_SIZE`] weight.
pub const MONO_LARGE_WEIGHT: FontWeight = FontWeight::SEMI_BOLD;

/// Every size on the type scale, for the "one scale" test.
#[allow(dead_code)]
pub const TYPE_SCALE: [f64; 6] = [
    CAPTION_SIZE,
    BODY_SMALL_SIZE,
    MONO_SIZE,
    BODY_SIZE,
    SUBTITLE_SIZE,
    TITLE_SIZE,
];

// ---------------------------------------------------------------------------
// Spacing (`docs/UI-DESIGN.md` §2): a 4-base scale. Every margin, padding and
// gap in the UI is one of these.
// ---------------------------------------------------------------------------

/// 4 — hairline gaps inside chips and rows.
pub const SPACE_1: f64 = 4.0;
/// 8 — between siblings in a row.
pub const SPACE_2: f64 = 8.0;
/// 12 — between stacked blocks.
pub const SPACE_3: f64 = 12.0;
/// 16 — card padding, page gutters.
pub const SPACE_4: f64 = 16.0;
/// 20 — window edge padding.
#[allow(dead_code)]
pub const SPACE_5: f64 = 20.0;
/// 24 — between sections.
#[allow(dead_code)]
pub const SPACE_6: f64 = 24.0;
/// 32 — screen margins (unlock card, empty states).
pub const SPACE_8: f64 = 32.0;

// ---------------------------------------------------------------------------
// Fixed control metrics (`docs/UI-DESIGN.md` §3) — the numbers the layout
// needs beyond the scales above.
// ---------------------------------------------------------------------------

/// Command-bar button height (so the chrome contains its glyph).
pub const BUTTON_HEIGHT: f64 = 32.0;
/// Command-bar glyph box. `SymbolIcon` draws at its natural ~20 DIP and the
/// pinned toolkit exposes no icon `font_size`, so the box matches the natural
/// glyph (a smaller box clips it) and the button chrome contains it.
pub const ICON_SIZE: f64 = 20.0;

/// Every spacing step, for the "one scale" test.
#[allow(dead_code)]
pub const SPACING_SCALE: [f64; 7] = [
    SPACE_1, SPACE_2, SPACE_3, SPACE_4, SPACE_5, SPACE_6, SPACE_8,
];

// ---------------------------------------------------------------------------
// Radius (`docs/UI-DESIGN.md` §2).
// ---------------------------------------------------------------------------

/// 4 — inputs, chips.
#[allow(dead_code)]
pub const RADIUS_SM: f64 = 4.0;
/// 8 — buttons, rows.
pub const RADIUS_MD: f64 = 8.0;
/// 12 — cards, panes.
pub const RADIUS_LG: f64 = 12.0;
/// Pill (fully rounded) — badges, status chips.
pub const RADIUS_PILL: f64 = 999.0;

// ---------------------------------------------------------------------------
// Elevation — the single card recipe (`docs/UI-DESIGN.md` §2).
// ---------------------------------------------------------------------------

/// Card border thickness (1 px hairline).
pub const CARD_BORDER: f64 = 1.0;
/// Card corner radius.
pub const CARD_RADIUS: f64 = RADIUS_LG;
/// Card padding.
pub const CARD_PADDING: f64 = SPACE_4;
// The card background is `ThemeBrush::CardBackground`, which WinUI already
// paints semi-transparently over the Mica backdrop — the spec's "60–70 %
// opacity" recipe needs no extra alpha here.

/// Hover raise: the card/row border contrast change, in ms (transition token).
#[allow(dead_code)]
pub const MOTION_FAST_MS: u64 = 150;
/// Detail-pane change and inline toasts, in ms (never over 250 ms).
pub const MOTION_SLOW_MS: u64 = 200;

// ---------------------------------------------------------------------------
// Colour.
//
// System theme brushes are used wherever one exists (`ThemeBrush`: Accent,
// PrimaryText, CardBackground, CardStroke, SystemCritical, …). The pinned
// toolkit has **no** secondary-text brush and no success/warning brushes
// (`docs/UI-DESIGN-IMPL.md` §2), so the three semantic colours below are the
// one place a fixed colour is allowed. Muted text is theme text at reduced
// opacity — no colour constant at all.
// ---------------------------------------------------------------------------

/// Success (status chip `loaded`). The other semantic tones need no constant:
/// error is the `SystemCritical` theme brush (native `InfoBar`), and the
/// residual-risk glyph is *muted by design* — and `FontIcon` glyphs cannot be
/// tinted in the pinned toolkit anyway (`docs/UI-DESIGN-IMPL.md` §2).
pub const SUCCESS: Color = Color::rgb(0x6C, 0xC6, 0x4F);
/// Warning (amber) — kept for the semantic palette table; see the note above.
#[allow(dead_code)]
pub const WARNING: Color = Color::rgb(0xFC, 0xE1, 0x00);
/// Muted text opacity applied to `ThemeBrush::PrimaryText` (secondary text).
pub const MUTED_OPACITY: f64 = 0.62;
/// Even quieter (hints inside cards).
pub const FAINT_OPACITY: f64 = 0.45;

/// The success brush for chips.
pub fn success_brush() -> Brush {
    Brush::Solid(SUCCESS)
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

    #[test]
    fn the_spacing_scale_is_four_based() {
        for step in SPACING_SCALE {
            assert_eq!(step % SPACE_1, 0.0, "spacing {step} is not on the 4-base");
            assert!(step > 0.0);
        }
        // Strictly increasing, no gaps invented between 1 and 6, 8 follows 6.
        for pair in SPACING_SCALE.windows(2) {
            assert!(pair[0] < pair[1]);
        }
        assert_eq!(SPACING_SCALE.len(), 7);
    }

    #[test]
    fn the_radius_scale_is_ordered_and_cards_use_the_large_radius() {
        assert!(RADIUS_SM < RADIUS_MD);
        assert!(RADIUS_MD < RADIUS_LG);
        assert!(RADIUS_LG < RADIUS_PILL);
        assert_eq!(CARD_RADIUS, RADIUS_LG);
        assert_eq!(CARD_PADDING, SPACE_4);
    }

    #[test]
    fn the_type_scale_is_ordered_and_weight_separates_shared_steps() {
        // Non-decreasing: Body and Subtitle deliberately share the 14 DIP step
        // (weight separates them), everything else is a distinct step.
        for pair in TYPE_SCALE.windows(2) {
            assert!(
                pair[0] <= pair[1],
                "type scale out of order: {TYPE_SCALE:?}"
            );
        }
        let distinct: std::collections::BTreeSet<i64> =
            TYPE_SCALE.iter().map(|size| *size as i64).collect();
        assert_eq!(distinct.len(), 5, "five distinct sizes in {TYPE_SCALE:?}");
        // The display and mono-large roles share the top size by design.
        assert_eq!(DISPLAY_SIZE, MONO_LARGE_SIZE);
        // Body and Subtitle share the 14 DIP step (weight separates them).
        assert_eq!(BODY_SIZE, SUBTITLE_SIZE);
        assert_eq!(SUBTITLE_WEIGHT, FontWeight::SEMI_BOLD);
        assert_eq!(BODY_WEIGHT, FontWeight::NORMAL);
    }

    #[test]
    fn motion_stays_within_the_design_budget() {
        assert!(MOTION_FAST_MS > 0);
        assert!(MOTION_SLOW_MS >= MOTION_FAST_MS);
        assert!(MOTION_SLOW_MS <= 250, "no motion over 250 ms (design §7)");
    }

    #[test]
    fn muted_text_is_opacity_not_a_hard_coded_colour() {
        assert!(MUTED_OPACITY > 0.0 && MUTED_OPACITY < 1.0);
        assert!(FAINT_OPACITY > 0.0 && FAINT_OPACITY < MUTED_OPACITY);
    }
}
