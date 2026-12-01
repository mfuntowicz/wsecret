//! Native WinUI title treatment. System caption buttons remain owned by Windows.

use windows_reactor::{
    AutomationExt, Border, ChildrenControl, ColorScheme, ContentControl, FontWeight, Grid,
    HorizontalAlignment, LayoutControl, Orientation, StackPanel, TextBlock, Thickness, TitleBar,
    VerticalAlignment, View, WindowTitleBarHeight,
};

use crate::ui::{
    passwords::design::{glyphs, tokens, Palette, ThemePreference},
    widgets,
};

use super::state::WINDOW_TITLE;

fn color_scheme(palette: &Palette) -> ColorScheme {
    match palette.theme {
        ThemePreference::System | ThemePreference::Dark => ColorScheme::Dark,
        ThemePreference::Light => ColorScheme::Light,
    }
}

pub(crate) fn title_bar(palette: &Palette, _width: f64) -> View {
    // Full-window centering, independent of native caption-button insets.
    let surface = windows_reactor::Border::new()
        .height(tokens::TITLE_BAR_HEIGHT)
        .background(palette.navigation)
        .automation_id("app-logo")
        .automation_name(WINDOW_TITLE)
        .content(widgets::header(color_scheme(palette)));
    let native = TitleBar::new()
        .title("")
        .preferred_height(WindowTitleBarHeight::Standard)
        .height(tokens::TITLE_BAR_HEIGHT);
    windows_reactor::Grid::new()
        .height(tokens::TITLE_BAR_HEIGHT)
        .children((surface, native))
}

/// Keep the same native title bar mounted on both locked and unlocked surfaces.
pub(crate) fn quick_title_bar(palette: &Palette, show_brand: bool) -> View {
    const CAPTION_HEIGHT: f64 = 42.0;
    let band_height = if show_brand { CAPTION_HEIGHT } else { 60.0 };

    let brand = if show_brand {
        Border::new()
            .height(CAPTION_HEIGHT)
            .padding(Thickness::new(21.0, 0.0, 0.0, 0.0))
            .horizontal_alignment(HorizontalAlignment::Left)
            .vertical_alignment(VerticalAlignment::Top)
            .automation_id("app-logo")
            .automation_name("wsecret quick search")
            .content(
                StackPanel::new()
                    .orientation(Orientation::Horizontal)
                    .spacing(11.0)
                    .vertical_alignment(VerticalAlignment::Center)
                    .children((
                        glyphs::icon(glyphs::LOCK, glyphs::GlyphSize::Action),
                        TextBlock::new()
                            .text("wsecret")
                            .font_size(16.0)
                            .foreground(palette.primary_text)
                            .font_weight(FontWeight::SEMI_BOLD)
                            .vertical_alignment(VerticalAlignment::Center),
                    )),
            )
    } else {
        View::empty()
    };
    // Keep the decorative brand out of the TitleBar's interactive slots, so
    // the whole band remains draggable and Windows draws the only captions.
    // Tall is the closest native caption-button size to the compact band.
    let native = TitleBar::new()
        .title("")
        .preferred_height(WindowTitleBarHeight::Tall)
        .height(band_height);
    Grid::new()
        .height(band_height)
        .children((Border::new().content(brand), native))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::passwords::design::MaterialPreference;

    #[test]
    fn packaged_logo_scheme_tracks_the_effective_palette_theme() {
        for (material, theme, expected) in [
            (
                MaterialPreference::Normal,
                ThemePreference::Dark,
                ColorScheme::Dark,
            ),
            (
                MaterialPreference::Normal,
                ThemePreference::Light,
                ColorScheme::Light,
            ),
            (
                MaterialPreference::ContrastSafe,
                ThemePreference::Dark,
                ColorScheme::Light,
            ),
        ] {
            let palette = Palette::for_theme(material, theme);
            assert_eq!(color_scheme(&palette), expected);
        }
    }
}
