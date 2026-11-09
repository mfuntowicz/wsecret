//! Native WinUI title treatment. System caption buttons remain owned by Windows.

use windows_reactor::{
    AutomationExt, CanvasChildExt, ChildrenControl, ColorScheme, ContentControl, LayoutControl,
    SlotView, SlotsControl, TitleBar, TitleBarSlot, View, WindowTitleBarHeight,
};

use crate::ui::{
    passwords::design::{controls, tokens, Palette, ThemePreference},
    widgets,
};

use super::state::WINDOW_TITLE;

fn color_scheme(palette: &Palette) -> ColorScheme {
    match palette.theme {
        ThemePreference::System | ThemePreference::Dark => ColorScheme::Dark,
        ThemePreference::Light => ColorScheme::Light,
    }
}

pub(crate) fn title_bar(palette: &Palette, width: f64) -> View {
    let identity = widgets::header(color_scheme(palette));

    let identity_width = width * 0.75;
    let surface = windows_reactor::Border::new()
        .width(identity_width)
        .height(tokens::TITLE_BAR_HEIGHT)
        .automation_id("app-logo")
        .automation_name(WINDOW_TITLE)
        .content(controls::title_bar_surface(palette, identity));
    let caption_background = windows_reactor::Canvas::new()
        .width(0.0)
        .height(tokens::TITLE_BAR_HEIGHT)
        .children((windows_reactor::Border::new()
            .canvas_left(0.0)
            .width(width * 0.5)
            .height(tokens::TITLE_BAR_HEIGHT)
            .content(controls::title_bar_surface(palette, View::empty())),));
    TitleBar::new()
        .title("")
        .preferred_height(WindowTitleBarHeight::Standard)
        .height(tokens::TITLE_BAR_HEIGHT)
        .slots([
            SlotView::new(TitleBarSlot::Content, surface),
            SlotView::new(TitleBarSlot::RightHeader, caption_background),
        ])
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
