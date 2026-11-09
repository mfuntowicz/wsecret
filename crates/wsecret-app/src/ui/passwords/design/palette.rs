//! Theme, palette, and native material fallback selection.

use windows_reactor::{Color, ColorScheme, WindowBackdrop};

use super::tokens::*;

/// Visual environment selected by the coordinator from prototype preferences
/// and platform capabilities. This is independent of app/vault state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MaterialPreference {
    /// Permit Mica at the single native window-backdrop boundary.
    #[default]
    Normal,
    /// Disable backdrop material and paint the selected theme palette opaquely.
    /// Use this when Mica is unavailable or transparency is reduced.
    Opaque,
    /// Disable backdrop material and use the deterministic light, high-contrast
    /// fallback below when system contrast colors cannot be consumed.
    ContrastSafe,
}

/// Application appearance independent of native material availability. The
/// ordering is also the settings ComboBox ordering.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ThemePreference {
    #[default]
    System,
    Dark,
    Light,
}

impl ThemePreference {
    pub const ALL: [Self; 3] = [Self::System, Self::Dark, Self::Light];

    pub const fn label(self) -> &'static str {
        match self {
            Self::System => "System",
            Self::Dark => "Dark",
            Self::Light => "Light",
        }
    }

    pub const fn index(self) -> usize {
        match self {
            Self::System => 0,
            Self::Dark => 1,
            Self::Light => 2,
        }
    }

    pub fn from_index(index: usize) -> Option<Self> {
        Self::ALL.get(index).copied()
    }

    /// Resolve the preference to the effective Dark or Light palette. The dark
    /// palette is only the deterministic fallback before a native event arrives.
    pub const fn resolve(self, system: ColorScheme) -> Self {
        match self {
            Self::System => match system {
                ColorScheme::Dark => Self::Dark,
                ColorScheme::Light => Self::Light,
            },
            Self::Dark | Self::Light => self,
        }
    }
}

/// All colors available to reusable views. Normal and Opaque share the same
/// opaque palette within a theme; only `navigation_fill` adds dark smoky glass
/// when Mica is enabled. Content, cards, and tiles always remain opaque.
/// ContrastSafe always uses the deterministic light fallback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Palette {
    pub preference: MaterialPreference,
    pub theme: ThemePreference,
    /// Opaque foundation/general content fallback.
    pub content: Color,
    /// Opaque navigation/title tint; use `navigation_fill` for the material-aware brush.
    pub navigation: Color,
    pub list: Color,
    pub detail: Color,
    pub porcelain: Color,
    pub icon_tile: Color,
    pub primary_text: Color,
    pub secondary_text: Color,
    pub accent: Color,
    pub selected: Color,
    pub border: Color,
    pub divider: Color,
    pub input_border: Color,
    pub hover: Color,
    pub pressed: Color,
    pub selected_hover: Color,
    pub selected_pressed: Color,
    pub accent_hover: Color,
    pub accent_pressed: Color,
    pub on_accent: Color,
    pub primary_action: Color,
    pub primary_action_hover: Color,
    pub primary_action_pressed: Color,
    pub on_primary_action: Color,
    pub disabled_fill: Color,
    pub disabled_text: Color,
    pub focus_outer: Color,
    pub focus_inner: Color,
    pub error: Color,
    pub success: Color,
    pub warning: Color,
    pub scrim: Color,
}

impl Palette {
    /// Preserves the original light and deterministic high-contrast selection.
    /// New consumers should normally call [`Palette::for_theme`].
    pub const fn select(preference: MaterialPreference) -> Self {
        match preference {
            MaterialPreference::Normal | MaterialPreference::Opaque => Self::standard(preference),
            MaterialPreference::ContrastSafe => Self::contrast_safe(),
        }
    }

    /// Selects an appearance while retaining the independent material choice.
    /// High contrast takes precedence over Dark so its fallback never becomes
    /// a lower-contrast custom dark theme.
    pub const fn for_theme(preference: MaterialPreference, theme: ThemePreference) -> Self {
        match (preference, theme) {
            (MaterialPreference::ContrastSafe, _) => Self::contrast_safe(),
            (
                MaterialPreference::Normal | MaterialPreference::Opaque,
                ThemePreference::System | ThemePreference::Dark,
            ) => Self::dark(preference),
            (MaterialPreference::Normal | MaterialPreference::Opaque, ThemePreference::Light) => {
                Self::standard(preference)
            }
        }
    }

    const fn standard(preference: MaterialPreference) -> Self {
        Self {
            preference,
            theme: ThemePreference::Light,
            content: COLOR_CONTENT,
            navigation: COLOR_CONTENT,
            list: COLOR_CONTENT,
            detail: COLOR_CONTENT,
            porcelain: COLOR_PORCELAIN,
            icon_tile: COLOR_PORCELAIN,
            primary_text: COLOR_PRIMARY_TEXT,
            secondary_text: COLOR_SECONDARY_TEXT,
            accent: COLOR_ACCENT,
            selected: COLOR_SELECTED,
            border: COLOR_BORDER,
            divider: COLOR_BORDER,
            input_border: COLOR_INPUT_BORDER,
            hover: COLOR_HOVER,
            pressed: COLOR_PRESSED,
            selected_hover: COLOR_SELECTED_HOVER,
            selected_pressed: COLOR_SELECTED_PRESSED,
            accent_hover: COLOR_ACCENT_HOVER,
            accent_pressed: COLOR_ACCENT_PRESSED,
            on_accent: COLOR_ON_ACCENT,
            primary_action: COLOR_ACCENT,
            primary_action_hover: COLOR_ACCENT_HOVER,
            primary_action_pressed: COLOR_ACCENT_PRESSED,
            on_primary_action: COLOR_ON_ACCENT,
            disabled_fill: COLOR_DISABLED_FILL,
            disabled_text: COLOR_DISABLED_TEXT,
            focus_outer: COLOR_FOCUS_OUTER,
            focus_inner: COLOR_FOCUS_INNER,
            error: COLOR_ERROR,
            success: COLOR_SUCCESS,
            warning: COLOR_WARNING,
            scrim: COLOR_SCRIM,
        }
    }

    const fn dark(preference: MaterialPreference) -> Self {
        Self {
            preference,
            theme: ThemePreference::Dark,
            content: DARK_COLOR_CONTENT,
            navigation: DARK_COLOR_NAVIGATION,
            list: DARK_COLOR_LIST,
            detail: DARK_COLOR_DETAIL,
            porcelain: DARK_COLOR_PORCELAIN,
            icon_tile: DARK_COLOR_ICON_TILE,
            primary_text: DARK_COLOR_PRIMARY_TEXT,
            secondary_text: DARK_COLOR_SECONDARY_TEXT,
            accent: DARK_COLOR_ACCENT,
            selected: DARK_COLOR_SELECTED,
            border: DARK_COLOR_BORDER,
            divider: DARK_COLOR_DIVIDER,
            input_border: DARK_COLOR_INPUT_BORDER,
            hover: DARK_COLOR_HOVER,
            pressed: DARK_COLOR_PRESSED,
            selected_hover: DARK_COLOR_SELECTED_HOVER,
            selected_pressed: DARK_COLOR_SELECTED_PRESSED,
            accent_hover: DARK_COLOR_ACCENT_HOVER,
            accent_pressed: DARK_COLOR_ACCENT_PRESSED,
            on_accent: DARK_COLOR_ON_ACCENT,
            primary_action: DARK_COLOR_PRIMARY_ACTION,
            primary_action_hover: DARK_COLOR_PRIMARY_ACTION_HOVER,
            primary_action_pressed: DARK_COLOR_PRIMARY_ACTION_PRESSED,
            on_primary_action: DARK_COLOR_ON_PRIMARY_ACTION,
            disabled_fill: DARK_COLOR_DISABLED_FILL,
            disabled_text: DARK_COLOR_DISABLED_TEXT,
            focus_outer: DARK_COLOR_FOCUS_OUTER,
            focus_inner: DARK_COLOR_FOCUS_INNER,
            error: DARK_COLOR_ERROR,
            success: DARK_COLOR_SUCCESS,
            warning: DARK_COLOR_WARNING,
            scrim: DARK_COLOR_SCRIM,
        }
    }

    /// A light fallback, not a claim to reproduce a user-selected High
    /// Contrast theme. The pinned toolkit exposes neither contrast detection
    /// nor SystemColor* brushes; the coordinator must select this preference.
    const fn contrast_safe() -> Self {
        Self {
            preference: MaterialPreference::ContrastSafe,
            theme: ThemePreference::Light,
            content: Color::rgb(0xFF, 0xFF, 0xFF),
            navigation: Color::rgb(0xFF, 0xFF, 0xFF),
            list: Color::rgb(0xFF, 0xFF, 0xFF),
            detail: Color::rgb(0xFF, 0xFF, 0xFF),
            porcelain: Color::rgb(0xFF, 0xFF, 0xFF),
            icon_tile: Color::rgb(0xFF, 0xFF, 0xFF),
            primary_text: Color::rgb(0x00, 0x00, 0x00),
            secondary_text: Color::rgb(0x00, 0x00, 0x00),
            accent: Color::rgb(0x00, 0x00, 0x00),
            selected: Color::rgb(0xFF, 0xE1, 0x00),
            border: Color::rgb(0x00, 0x00, 0x00),
            divider: Color::rgb(0x00, 0x00, 0x00),
            input_border: Color::rgb(0x00, 0x00, 0x00),
            hover: Color::rgb(0xE7, 0xE7, 0xE7),
            pressed: Color::rgb(0xC7, 0xC7, 0xC7),
            selected_hover: Color::rgb(0xF2, 0xD0, 0x00),
            selected_pressed: Color::rgb(0xE6, 0xC2, 0x00),
            accent_hover: Color::rgb(0x26, 0x26, 0x26),
            accent_pressed: Color::rgb(0x40, 0x40, 0x40),
            on_accent: Color::rgb(0xFF, 0xFF, 0xFF),
            primary_action: Color::rgb(0x00, 0x00, 0x00),
            primary_action_hover: Color::rgb(0x26, 0x26, 0x26),
            primary_action_pressed: Color::rgb(0x40, 0x40, 0x40),
            on_primary_action: Color::rgb(0xFF, 0xFF, 0xFF),
            disabled_fill: Color::rgb(0xFF, 0xFF, 0xFF),
            disabled_text: Color::rgb(0x5A, 0x5A, 0x5A),
            focus_outer: Color::rgb(0x00, 0x00, 0x00),
            focus_inner: Color::rgb(0xFF, 0xFF, 0xFF),
            error: Color::rgb(0xA8, 0x00, 0x00),
            success: Color::rgb(0x00, 0x66, 0x00),
            warning: Color::rgb(0x6A, 0x4E, 0x00),
            scrim: Color::argb(0x80, 0x00, 0x00, 0x00),
        }
    }

    /// Material-aware navigation/title brush. Normal Dark uses a translucent
    /// smoky tint over the single Mica window backdrop; Opaque, Light, and
    /// ContrastSafe retain their stable opaque navigation color.
    pub const fn navigation_fill(&self) -> Color {
        match (self.preference, self.theme) {
            (MaterialPreference::Normal, ThemePreference::Dark) => Color::argb(
                DARK_CHROME_GLASS_ALPHA,
                self.navigation.r,
                self.navigation.g,
                self.navigation.b,
            ),
            _ => self.navigation,
        }
    }

    /// The only backdrop request a sibling shell needs. Apply it with
    /// `WindowVisuals::backdrop` once; never attempt backdrop brushes on cards.
    pub const fn window_backdrop(&self) -> WindowBackdrop {
        match self.preference {
            MaterialPreference::Normal => WindowBackdrop::Mica,
            MaterialPreference::Opaque | MaterialPreference::ContrastSafe => WindowBackdrop::None,
        }
    }

    pub const fn is_contrast_safe(&self) -> bool {
        matches!(self.preference, MaterialPreference::ContrastSafe)
    }
}

impl Default for Palette {
    fn default() -> Self {
        Self::for_theme(MaterialPreference::Normal, ThemePreference::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn luminance(color: Color) -> f64 {
        let channel = |value: u8| {
            let value = f64::from(value) / 255.0;
            if value <= 0.040_45 {
                value / 12.92
            } else {
                ((value + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * channel(color.r) + 0.7152 * channel(color.g) + 0.0722 * channel(color.b)
    }

    fn contrast(a: Color, b: Color) -> f64 {
        let (a, b) = (luminance(a), luminance(b));
        let (high, low) = if a > b { (a, b) } else { (b, a) };
        (high + 0.05) / (low + 0.05)
    }

    #[test]
    fn theme_preference_maps_directly_to_combo_box_indices() {
        assert_eq!(ThemePreference::default(), ThemePreference::System);
        assert_eq!(
            ThemePreference::ALL,
            [
                ThemePreference::System,
                ThemePreference::Dark,
                ThemePreference::Light,
            ]
        );
        for theme in ThemePreference::ALL {
            assert_eq!(ThemePreference::from_index(theme.index()), Some(theme));
        }
        assert_eq!(ThemePreference::System.label(), "System");
        assert_eq!(ThemePreference::Dark.label(), "Dark");
        assert_eq!(ThemePreference::Light.label(), "Light");
        assert_eq!(
            ThemePreference::from_index(ThemePreference::ALL.len()),
            None
        );
    }

    #[test]
    fn system_preference_resolves_to_the_windows_scheme() {
        assert_eq!(
            ThemePreference::System.resolve(ColorScheme::Dark),
            ThemePreference::Dark
        );
        assert_eq!(
            ThemePreference::System.resolve(ColorScheme::Light),
            ThemePreference::Light
        );
        for preference in [ThemePreference::Dark, ThemePreference::Light] {
            assert_eq!(preference.resolve(ColorScheme::Dark), preference);
            assert_eq!(preference.resolve(ColorScheme::Light), preference);
        }
    }

    #[test]
    fn light_selection_delegates_to_the_original_palette() {
        for material in [
            MaterialPreference::Normal,
            MaterialPreference::Opaque,
            MaterialPreference::ContrastSafe,
        ] {
            let original = Palette::select(material);
            assert_eq!(original.theme, ThemePreference::Light);
            assert_eq!(
                Palette::for_theme(material, ThemePreference::Light),
                original
            );
        }
    }

    #[test]
    fn opaque_changes_material_not_the_colors() {
        for theme in ThemePreference::ALL {
            let normal = Palette::for_theme(MaterialPreference::Normal, theme);
            let opaque = Palette::for_theme(MaterialPreference::Opaque, theme);
            assert_eq!(normal.theme, theme.resolve(ColorScheme::Dark));
            assert_eq!(opaque.theme, theme.resolve(ColorScheme::Dark));
            assert_eq!(normal.content, opaque.content);
            assert_eq!(normal.navigation, opaque.navigation);
            assert_eq!(normal.list, opaque.list);
            assert_eq!(normal.detail, opaque.detail);
            assert_eq!(normal.porcelain, opaque.porcelain);
            assert_eq!(normal.icon_tile, opaque.icon_tile);
            assert_eq!(normal.divider, opaque.divider);
            assert_eq!(normal.accent, opaque.accent);
            assert_eq!(normal.primary_action, opaque.primary_action);
            assert_eq!(normal.window_backdrop(), WindowBackdrop::Mica);
            assert_eq!(opaque.window_backdrop(), WindowBackdrop::None);
        }
    }

    #[test]
    fn dark_palette_avoids_pure_black() {
        let palette = Palette::for_theme(MaterialPreference::Normal, ThemePreference::Dark);
        assert_eq!(palette.theme, ThemePreference::Dark);
        assert_ne!(palette.content, Color::rgb(0x00, 0x00, 0x00));
        assert_ne!(palette.porcelain, Color::rgb(0x00, 0x00, 0x00));
        assert!(palette.accent.b > palette.accent.g);
        assert!(palette.accent.g > palette.accent.r);
        assert_ne!(palette.selected, palette.hover);
        assert_ne!(palette.selected_hover, palette.selected_pressed);
    }

    #[test]
    fn dark_text_states_and_focus_are_legible() {
        let palette = Palette::for_theme(MaterialPreference::Normal, ThemePreference::Dark);
        for surface in [
            palette.content,
            palette.navigation,
            palette.list,
            palette.detail,
            palette.porcelain,
            palette.icon_tile,
        ] {
            assert!(contrast(palette.primary_text, surface) >= 4.5);
            assert!(contrast(palette.secondary_text, surface) >= 4.5);
            assert!(contrast(palette.error, surface) >= 4.5);
            assert!(contrast(palette.focus_outer, surface) >= 3.0);
        }
        for surface in [
            palette.content,
            palette.list,
            palette.detail,
            palette.porcelain,
        ] {
            assert!(contrast(palette.input_border, surface) >= 3.0);
        }
        for accent in [palette.accent, palette.accent_hover, palette.accent_pressed] {
            assert!(contrast(palette.on_accent, accent) >= 4.5);
        }
        for fill in [
            palette.hover,
            palette.pressed,
            palette.selected,
            palette.selected_hover,
            palette.selected_pressed,
        ] {
            assert!(contrast(palette.primary_text, fill) >= 4.5);
            assert!(contrast(palette.secondary_text, fill) >= 4.5);
        }
        assert!(contrast(palette.disabled_text, palette.disabled_fill) >= 4.5);
    }

    #[test]
    fn dark_surfaces_are_opaque_and_hierarchical() {
        let palette = Palette::for_theme(MaterialPreference::Normal, ThemePreference::Dark);
        let surfaces = [
            palette.content,
            palette.navigation,
            palette.list,
            palette.detail,
            palette.porcelain,
            palette.icon_tile,
        ];
        for surface in surfaces {
            assert_eq!(surface.a, 0xFF);
        }
        for (index, left) in surfaces.iter().enumerate() {
            for right in &surfaces[index + 1..] {
                assert_ne!(left, right);
            }
        }
        let content_elevation = [
            palette.content,
            palette.list,
            palette.detail,
            palette.porcelain,
            palette.icon_tile,
        ];
        for pair in content_elevation.windows(2) {
            assert!(luminance(pair[0]) < luminance(pair[1]));
        }
    }

    #[test]
    fn smoky_glass_is_limited_to_normal_dark_chrome() {
        for material in [
            MaterialPreference::Normal,
            MaterialPreference::Opaque,
            MaterialPreference::ContrastSafe,
        ] {
            for theme in ThemePreference::ALL {
                let palette = Palette::for_theme(material, theme);
                let fill = palette.navigation_fill();
                if material == MaterialPreference::Normal && palette.theme == ThemePreference::Dark
                {
                    assert!(fill.a > 0 && fill.a < 0xFF);
                    assert_eq!(
                        (fill.r, fill.g, fill.b),
                        (
                            palette.navigation.r,
                            palette.navigation.g,
                            palette.navigation.b,
                        )
                    );
                } else {
                    assert_eq!(fill, palette.navigation);
                }
                for surface in [
                    palette.content,
                    palette.list,
                    palette.detail,
                    palette.porcelain,
                    palette.icon_tile,
                ] {
                    assert_eq!(surface.a, 0xFF);
                }
            }
        }
    }

    #[test]
    fn selected_state_is_more_prominent_than_hover() {
        for palette in [
            Palette::for_theme(MaterialPreference::Normal, ThemePreference::Dark),
            Palette::for_theme(MaterialPreference::Normal, ThemePreference::Light),
            Palette::select(MaterialPreference::ContrastSafe),
        ] {
            for surface in [palette.list, palette.navigation] {
                assert!(contrast(palette.selected, surface) > contrast(palette.hover, surface));
            }
            for fill in [
                palette.selected,
                palette.selected_hover,
                palette.selected_pressed,
            ] {
                assert!(contrast(palette.primary_text, fill) >= 4.5);
                assert!(contrast(palette.focus_outer, fill) >= 3.0);
            }
            assert!(contrast(palette.secondary_text, palette.selected) >= 4.5);
            assert_ne!(palette.selected_hover, palette.hover);
            assert_ne!(palette.selected_pressed, palette.pressed);
        }
    }

    #[test]
    fn primary_action_states_are_legible_in_every_theme() {
        for palette in [
            Palette::for_theme(MaterialPreference::Normal, ThemePreference::Dark),
            Palette::for_theme(MaterialPreference::Normal, ThemePreference::Light),
            Palette::select(MaterialPreference::ContrastSafe),
        ] {
            for fill in [
                palette.primary_action,
                palette.primary_action_hover,
                palette.primary_action_pressed,
            ] {
                assert!(contrast(palette.on_primary_action, fill) >= 4.5);
            }
            assert!(contrast(palette.disabled_text, palette.disabled_fill) >= 4.5);
        }
    }

    #[test]
    fn contrast_fallback_is_opaque_and_overrides_dark() {
        let palette = Palette::for_theme(MaterialPreference::ContrastSafe, ThemePreference::Dark);
        assert_eq!(palette, Palette::select(MaterialPreference::ContrastSafe));
        assert_eq!(palette.theme, ThemePreference::Light);
        assert!(palette.is_contrast_safe());
        assert_eq!(palette.window_backdrop(), WindowBackdrop::None);
        assert_ne!(palette.selected, palette.hover);
        assert_ne!(palette.focus_outer, palette.selected);
        assert!(contrast(palette.primary_text, palette.content) >= 7.0);
        assert!(contrast(palette.secondary_text, palette.porcelain) >= 7.0);
        assert!(contrast(palette.on_accent, palette.accent) >= 7.0);
        assert!(contrast(palette.disabled_text, palette.disabled_fill) >= 4.5);
    }
}
