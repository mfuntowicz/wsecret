//! Native WinUI title treatment. System caption buttons remain owned by Windows.

use windows_reactor::{
    AutomationExt, Button, ChildrenControl, Color, ColorScheme, ContentControl, IntoUnitCallback,
    LayoutControl, ResourceOverrides, TitleBar, TooltipExt, View, ViewContext,
    WindowTitleBarHeight,
};

use crate::ui::{
    passwords::design::{glyphs, tokens, typography, Palette, ThemePreference},
    widgets,
};

use super::state::WINDOW_TITLE;
use crate::ui::passwords::app::{Msg as RootMsg, PasswordsApp};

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
fn caption_glyph(code: &str) -> View {
    windows_reactor::Border::new()
        .width(28.0)
        .height(28.0)
        .content(
            windows_reactor::Border::new()
                .width(24.0)
                .height(24.0)
                .horizontal_alignment(windows_reactor::HorizontalAlignment::Left)
                .vertical_alignment(windows_reactor::VerticalAlignment::Top)
                .scale(1.15)
                .content(glyphs::icon(code, glyphs::GlyphSize::Tile)),
        )
        .into()
}

fn caption_button(
    palette: &Palette,
    glyph: &str,
    name: &str,
    tooltip: &str,
    on_click: impl IntoUnitCallback,
) -> View {
    let resources = ResourceOverrides::new()
        .set(
            "ControlCornerRadius",
            windows_reactor::CornerRadius::uniform(4.0),
        )
        .set("ButtonPadding", windows_reactor::Thickness::uniform(0.0))
        .set(
            "ButtonBorderThemeThickness",
            windows_reactor::Thickness::uniform(0.0),
        )
        .set("ButtonBackground", Color::transparent())
        .set("ButtonBackgroundPointerOver", palette.hover)
        .set("ButtonBackgroundPressed", palette.pressed)
        .set("ButtonBorderBrush", Color::transparent())
        .set("ButtonBorderBrushPointerOver", Color::transparent())
        .set("ButtonBorderBrushPressed", Color::transparent())
        .set("FocusStrokeColorOuterBrush", palette.focus_outer)
        .set("FocusStrokeColorInnerBrush", palette.focus_inner);
    Button::new()
        .resource_overrides(resources)
        .width(48.0)
        .height(48.0)
        .horizontal_content_alignment(windows_reactor::HorizontalAlignment::Center)
        .vertical_content_alignment(windows_reactor::VerticalAlignment::Center)
        .automation_name(name)
        .on_click(on_click)
        .content(caption_glyph(glyph))
        .tooltip(tooltip)
}

/// Same native TitleBar identity as the full vault shell, with the brand
/// aligned to the compact palette's left edge instead of the full-window center.
pub(crate) fn quick_title_bar(palette: &Palette, context: &mut ViewContext<PasswordsApp>) -> View {
    const HEIGHT: f64 = 64.0;
    let lock = windows_reactor::Border::new()
        .width(30.0)
        .height(30.0)
        .content(
            windows_reactor::Border::new()
                .width(24.0)
                .height(24.0)
                .horizontal_alignment(windows_reactor::HorizontalAlignment::Left)
                .vertical_alignment(windows_reactor::VerticalAlignment::Top)
                .scale(1.25)
                .content(glyphs::icon(glyphs::LOCK, glyphs::GlyphSize::Tile)),
        );
    let glass = if palette.preference == crate::ui::passwords::design::MaterialPreference::Normal
        && palette.theme == ThemePreference::Dark
    {
        tokens::QUICK_COLOR_GLASS
    } else {
        palette.navigation
    };
    let background = windows_reactor::Border::new()
        .height(HEIGHT)
        .background(glass);
    let brand = windows_reactor::Border::new()
        .height(HEIGHT)
        .padding(windows_reactor::Thickness::new(24.0, 0.0, 24.0, 0.0))
        .horizontal_alignment(windows_reactor::HorizontalAlignment::Left)
        .automation_id("app-logo")
        .automation_name("wsecret quick search")
        .content(
            windows_reactor::StackPanel::new()
                .orientation(windows_reactor::Orientation::Horizontal)
                .spacing(tokens::SPACE_2)
                .horizontal_alignment(windows_reactor::HorizontalAlignment::Left)
                .children((
                    lock,
                    typography::body_strong(palette, "wsecret")
                        .font_size(16.0)
                        .vertical_alignment(windows_reactor::VerticalAlignment::Center),
                )),
        );
    let captions = windows_reactor::Border::new()
        .height(HEIGHT)
        .horizontal_alignment(windows_reactor::HorizontalAlignment::Right)
        .content(
            windows_reactor::StackPanel::new()
                .orientation(windows_reactor::Orientation::Horizontal)
                .children((
                    caption_button(
                        palette,
                        glyphs::MINIMIZE,
                        "Minimize quick search",
                        "Minimize",
                        context.callback(|()| RootMsg::QuickMinimize),
                    ),
                    caption_button(
                        palette,
                        glyphs::MAXIMIZE,
                        "Maximize or restore quick search",
                        "Maximize or restore",
                        context.callback(|()| RootMsg::QuickMaximize),
                    ),
                    caption_button(
                        palette,
                        glyphs::CLOSE,
                        "Close quick search",
                        "Close quick search",
                        context.callback(|()| RootMsg::QuickToggle),
                    ),
                )),
        );
    let native = TitleBar::new()
        .title("")
        .preferred_height(WindowTitleBarHeight::Standard)
        .height(HEIGHT);
    windows_reactor::Grid::new()
        .height(HEIGHT)
        .children((background, native, brand, captions))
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
