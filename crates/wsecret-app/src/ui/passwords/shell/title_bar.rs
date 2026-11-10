//! Native WinUI title treatment. System caption buttons remain owned by Windows.

use windows_reactor::{
    AutomationExt, ChildrenControl, ColorScheme, ContentControl, LayoutControl,
    TitleBar, View, WindowTitleBarHeight,
};

use crate::ui::{
    passwords::design::{tokens, Palette, ThemePreference},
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
