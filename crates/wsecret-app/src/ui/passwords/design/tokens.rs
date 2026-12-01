//! Device-independent visual tokens. All lengths are DIPs, not pixels.

use windows_reactor::{Color, FontWeight};

// ---------------------------------------------------------------------------
// Light palette. State and semantic colors live here as well so view modules
// never need to invent a color. Palette selection is in `palette`.
// ---------------------------------------------------------------------------

pub const COLOR_CONTENT: Color = Color::rgb(0xF8, 0xF7, 0xF5);
pub const COLOR_PORCELAIN: Color = Color::rgb(0xFC, 0xFB, 0xFA);
pub const COLOR_PRIMARY_TEXT: Color = Color::rgb(0x1B, 0x1B, 0x1F);
pub const COLOR_SECONDARY_TEXT: Color = Color::rgb(0x62, 0x63, 0x6D);
pub const COLOR_ACCENT: Color = Color::rgb(0x00, 0x78, 0xD4);
pub const COLOR_SELECTED: Color = Color::rgb(0xDF, 0xEA, 0xFC);
pub const COLOR_BORDER: Color = Color::rgb(0xDC, 0xDD, 0xE4);
/// Interactive field boundary: 3.12:1 on porcelain and 3.01:1 on content.
pub const COLOR_INPUT_BORDER: Color = Color::rgb(0x8D, 0x8F, 0x98);

pub const COLOR_HOVER: Color = Color::rgb(0xF0, 0xEF, 0xEC);
pub const COLOR_PRESSED: Color = Color::rgb(0xE7, 0xE5, 0xE1);
pub const COLOR_SELECTED_HOVER: Color = Color::rgb(0xD3, 0xE3, 0xF8);
pub const COLOR_SELECTED_PRESSED: Color = Color::rgb(0xC5, 0xD8, 0xF0);
pub const COLOR_ACCENT_HOVER: Color = Color::rgb(0x10, 0x6E, 0xBE);
pub const COLOR_ACCENT_PRESSED: Color = Color::rgb(0x00, 0x5A, 0x9E);
pub const COLOR_ON_ACCENT: Color = Color::rgb(0xFF, 0xFF, 0xFF);
pub const COLOR_DISABLED_FILL: Color = Color::rgb(0xF0, 0xEF, 0xEC);
pub const COLOR_DISABLED_TEXT: Color = Color::rgb(0x65, 0x68, 0x70);
pub const COLOR_FOCUS_OUTER: Color = COLOR_PRIMARY_TEXT;
pub const COLOR_FOCUS_INNER: Color = Color::rgb(0xFF, 0xFF, 0xFF);
pub const COLOR_ERROR: Color = Color::rgb(0xC4, 0x2B, 0x1C);
pub const COLOR_SUCCESS: Color = Color::rgb(0x0F, 0x7B, 0x0F);
pub const COLOR_WARNING: Color = Color::rgb(0x8A, 0x5A, 0x00);
pub const COLOR_SCRIM: Color = Color::argb(0x66, 0x00, 0x00, 0x00);
pub const COLOR_TRANSPARENT: Color = Color::transparent();

// ---------------------------------------------------------------------------
// Dark palette: opaque smoky surfaces, satin charcoal controls, and one muted
// blue accent family. Every interactive state is pre-composited: native WinUI
// resource overrides are unreliable with translucent custom brushes.
// ---------------------------------------------------------------------------

pub const DARK_COLOR_CONTENT: Color = Color::rgb(0x19, 0x1C, 0x23);
pub const DARK_COLOR_NAVIGATION: Color = Color::rgb(0x20, 0x23, 0x32);
pub const DARK_COLOR_LIST: Color = Color::rgb(0x20, 0x23, 0x29);
pub const DARK_COLOR_DETAIL: Color = Color::rgb(0x24, 0x26, 0x2B);
pub const DARK_COLOR_PORCELAIN: Color = Color::rgb(0x2C, 0x2F, 0x35);
pub const DARK_COLOR_ICON_TILE: Color = Color::rgb(0x34, 0x38, 0x40);
pub const DARK_COLOR_PRIMARY_TEXT: Color = Color::rgb(0xF2, 0xF3, 0xF5);
pub const DARK_COLOR_SECONDARY_TEXT: Color = Color::rgb(0xB4, 0xB9, 0xC4);
pub const DARK_COLOR_ACCENT: Color = Color::rgb(0x77, 0xB9, 0xFF);
pub const DARK_COLOR_SELECTED: Color = Color::rgb(0x29, 0x3F, 0x5D);
pub const DARK_COLOR_BORDER: Color = Color::rgb(0x42, 0x46, 0x4E);
pub const DARK_COLOR_DIVIDER: Color = Color::rgb(0x3A, 0x3E, 0x46);
/// Interactive field boundary: 3.15:1 on porcelain and 3.69:1 on the list.
pub const DARK_COLOR_INPUT_BORDER: Color = Color::rgb(0x74, 0x7B, 0x87);

pub const DARK_COLOR_HOVER: Color = Color::rgb(0x30, 0x34, 0x3B);
pub const DARK_COLOR_PRESSED: Color = Color::rgb(0x38, 0x3D, 0x45);
pub const DARK_COLOR_SELECTED_HOVER: Color = Color::rgb(0x2D, 0x48, 0x5F);
pub const DARK_COLOR_SELECTED_PRESSED: Color = Color::rgb(0x24, 0x34, 0x4B);
pub const DARK_COLOR_ACCENT_HOVER: Color = Color::rgb(0x8A, 0xB8, 0xE2);
pub const DARK_COLOR_ACCENT_PRESSED: Color = Color::rgb(0x64, 0x96, 0xC4);
pub const DARK_COLOR_ON_ACCENT: Color = Color::rgb(0x10, 0x1C, 0x28);
pub const DARK_COLOR_PRIMARY_ACTION: Color = Color::rgb(0x00, 0x67, 0xC0);
pub const DARK_COLOR_PRIMARY_ACTION_HOVER: Color = Color::rgb(0x10, 0x75, 0xCC);
pub const DARK_COLOR_PRIMARY_ACTION_PRESSED: Color = Color::rgb(0x00, 0x5A, 0x9E);
pub const DARK_COLOR_ON_PRIMARY_ACTION: Color = Color::rgb(0xFF, 0xFF, 0xFF);
pub const DARK_COLOR_DISABLED_FILL: Color = Color::rgb(0x29, 0x2C, 0x31);
pub const DARK_COLOR_DISABLED_TEXT: Color = Color::rgb(0xA0, 0xA4, 0xAD);
pub const DARK_COLOR_FOCUS_OUTER: Color = Color::rgb(0xA8, 0xD2, 0xFF);
pub const DARK_COLOR_FOCUS_INNER: Color = DARK_COLOR_CONTENT;
pub const DARK_COLOR_ERROR: Color = Color::rgb(0xF2, 0xA0, 0xA5);
pub const DARK_COLOR_SUCCESS: Color = Color::rgb(0x9D, 0xCD, 0xA0);
pub const DARK_COLOR_WARNING: Color = Color::rgb(0xE6, 0xC2, 0x7A);
pub const DARK_COLOR_SCRIM: Color = Color::argb(0x99, 0x08, 0x0B, 0x10);
/// A restrained cool tint over the native compact-window Mica.
pub const QUICK_COLOR_GLASS: Color = Color::argb(0x38, 0x15, 0x25, 0x40);
pub const QUICK_COLOR_CONTROL: Color = Color::argb(0x10, 0xEF, 0xF5, 0xFF);
pub const QUICK_COLOR_SELECTED: Color = Color::argb(0x3D, 0x6E, 0x89, 0xB1);
pub const QUICK_COLOR_SELECTED_HOVER: Color = Color::argb(0x4C, 0x6E, 0x89, 0xB1);
/// Alpha for dark navigation/title brushes over Mica. Content and cards never use it.
pub const DARK_CHROME_GLASS_ALPHA: u8 = 0xE0;

// ---------------------------------------------------------------------------
// Spacing: the complete 4-based scale used by the prototype.
// ---------------------------------------------------------------------------

pub const SPACE_1: f64 = 4.0;
pub const SPACE_2: f64 = 8.0;
pub const SPACE_3: f64 = 12.0;
pub const SPACE_4: f64 = 16.0;
pub const SPACE_5: f64 = 20.0;
pub const SPACE_6: f64 = 24.0;
pub const SPACE_8: f64 = 32.0;
pub const SPACING_SCALE: [f64; 7] = [
    SPACE_1, SPACE_2, SPACE_3, SPACE_4, SPACE_5, SPACE_6, SPACE_8,
];

// ---------------------------------------------------------------------------
// Radii: card / tile / input / button. A badge uses the button radius.
// ---------------------------------------------------------------------------

pub const RADIUS_CARD: f64 = 16.0;
pub const RADIUS_TILE: f64 = 14.0;
pub const RADIUS_ROW: f64 = 12.0;
pub const RADIUS_INPUT: f64 = 12.0;
pub const RADIUS_BUTTON: f64 = 10.0;

// ---------------------------------------------------------------------------
// Typography. The pinned toolkit exposes size and weight, not FontFamily; the
// family names are declarative platform tokens and native controls inherit the
// system family. `FontIcon` supplies the icon family itself.
// ---------------------------------------------------------------------------

pub const FONT_FAMILY_UI: &str = "Segoe UI Variable";
pub const FONT_FAMILY_UI_FALLBACK: &str = "Segoe UI";
pub const FONT_FAMILY_ICONS: &str = "Segoe Fluent Icons";

pub const DETAIL_TITLE_SIZE: f64 = 32.0;
pub const PANE_HEADING_SIZE: f64 = 28.0;
pub const SECTION_HEADING_SIZE: f64 = 20.0;
pub const VALUE_SIZE: f64 = 16.0;
pub const BODY_SIZE: f64 = 16.0;
pub const NAVIGATION_SIZE: f64 = 16.0;
pub const ACTION_SIZE: f64 = 16.0;
pub const SECONDARY_SIZE: f64 = 14.0;
pub const LABEL_SIZE: f64 = 13.0;
pub const METADATA_SIZE: f64 = 12.0;
pub const TYPE_RAMP: [f64; 7] = [
    DETAIL_TITLE_SIZE,
    PANE_HEADING_SIZE,
    SECTION_HEADING_SIZE,
    BODY_SIZE,
    SECONDARY_SIZE,
    LABEL_SIZE,
    METADATA_SIZE,
];

pub const WEIGHT_REGULAR: FontWeight = FontWeight::NORMAL;
pub const WEIGHT_SEMIBOLD: FontWeight = FontWeight::SEMI_BOLD;

// ---------------------------------------------------------------------------
// Control and pane metrics.
// ---------------------------------------------------------------------------

pub const TITLE_BAR_HEIGHT: f64 = 52.0;
pub const CONTROL_HEIGHT: f64 = 44.0;
pub const ICON_ACTION_SIZE: f64 = 44.0;
pub const NAVIGATION_ROW_HEIGHT: f64 = 48.0;
/// Two-line record/folder rows in the container detail remain compact while
/// their trailing actions retain the full 44 DIP hit target.
pub const COMPACT_ROW_HEIGHT: f64 = 64.0;
pub const VAULT_ROW_HEIGHT: f64 = 84.0;
pub const COMPACT_TILE_SIZE: f64 = 40.0;
pub const LIST_TILE_SIZE: f64 = 56.0;
pub const HERO_TILE_SIZE: f64 = 88.0;
pub const BADGE_HEIGHT: f64 = 24.0;
pub const CARD_PADDING: f64 = SPACE_6;
pub const DETAIL_OUTER_PADDING: f64 = SPACE_8;
pub const ACTION_GLYPH_BOX: f64 = 20.0;
pub const TILE_GLYPH_BOX: f64 = 24.0;
pub const HERO_GLYPH_BOX: f64 = 32.0;
pub const BORDER_WIDTH: f64 = 1.0;
pub const FOCUS_RING_WIDTH: f64 = 2.0;
pub const SELECTION_BORDER_WIDTH: f64 = 1.0;

pub const COMPACT_RAIL_WIDTH: f64 = 72.0;
pub const COMPACT_LIST_WIDTH: f64 = 320.0;
pub const MIN_WINDOW_WIDTH: f64 = 720.0;
pub const MIN_WINDOW_HEIGHT: f64 = 640.0;
pub const WIDE_LAYOUT_MIN_WIDTH: f64 = 1280.0;
pub const MEDIUM_LAYOUT_MIN_WIDTH: f64 = 1040.0;
pub const UNLOCK_CARD_WIDTH: f64 = 500.0;
pub const NAVIGATION_PANE_WEIGHT: f64 = 20.0;
pub const LIST_PANE_WEIGHT: f64 = 29.0;
pub const DETAIL_PANE_WEIGHT: f64 = 49.0;

// ---------------------------------------------------------------------------
// Shallow card elevation. windows-reactor 0.100 has no shadow property; these
// values define the visual comparison target, while `porcelain_panel` uses the
// supported opaque fill + one hairline fallback without drawing a fake blur.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Elevation {
    pub offset_y: f64,
    pub blur: f64,
    pub color: Color,
}

pub const CARD_ELEVATION: Elevation = Elevation {
    offset_y: 2.0,
    blur: 8.0,
    color: Color::argb(0x0A, 0x00, 0x00, 0x00),
};

/// Fixed mask for a hidden credential; it deliberately reveals no length.
pub const MASKED_VALUE: &str = "••••••••";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spacing_stays_on_the_four_dip_grid() {
        assert!(SPACING_SCALE.iter().all(|step| *step % SPACE_1 == 0.0));
        assert!(SPACING_SCALE.windows(2).all(|pair| pair[0] < pair[1]));
    }

    #[test]
    fn required_dimensions_are_exact() {
        assert_eq!(
            (COMPACT_TILE_SIZE, LIST_TILE_SIZE, HERO_TILE_SIZE),
            (40.0, 56.0, 88.0)
        );
        assert_eq!(
            (NAVIGATION_ROW_HEIGHT, COMPACT_ROW_HEIGHT, VAULT_ROW_HEIGHT),
            (48.0, 64.0, 84.0)
        );
        assert_eq!((CONTROL_HEIGHT, CARD_PADDING), (44.0, 24.0));
        assert_eq!(DETAIL_OUTER_PADDING, 32.0);
    }
}
