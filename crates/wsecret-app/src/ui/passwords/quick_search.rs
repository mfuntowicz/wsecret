//! Compact native quick-search palette and its deterministic selection model.
//!
//! Result rows contain presentation metadata and stable record IDs only. Secret
//! values, usernames, websites, and one-time codes are never put in the view or
//! its accessibility names.

use windows_reactor::{
    AcceleratorKey, AcceleratorModifiers, AutomationExt, Border, Button, ChildrenControl, Color,
    ContentControl, CornerRadius, ElementRef, Grid, GridChildExt, GridLength, HorizontalAlignment,
    KeyAccelerator, KeyAccelerators, KeyedView, LayoutControl, ResourceOverrides, ScrollViewer,
    StackPanel, TextBlock, TextBox, TextTrimming, Thickness, TooltipExt, VerticalAlignment, View,
    ViewContext,
};

use super::{
    app::{Msg, PasswordsApp},
    contracts::VaultItemId,
    design::{glyphs, tokens, MaterialPreference, Palette, ThemePreference},
    hierarchy::{HierarchyNode, NodeId, VaultKey},
};

pub const QUICK_WINDOW_WIDTH: f64 = 858.0;
pub const QUICK_WINDOW_HEIGHT: f64 = 580.0;
const RESULT_HEIGHT: f64 = 94.0;
const RESULTS_VIEWPORT_HEIGHT: f64 = 8.0 + 3.0 * RESULT_HEIGHT;
const SEARCH_TEXT_SCALE: f64 = 1.35;
const SEARCH_INPUT_HEIGHT: f64 = 44.0;
const PAGE_STEP: usize = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuickAction {
    CopyPassword,
    CopyCode,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Navigation {
    Previous,
    Next,
    PagePrevious,
    PageNext,
    First,
    Last,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuickKey {
    Close,
    Navigate(Navigation),
    Action(QuickAction),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResultIcon {
    Password,
    Passkey,
    SecureNote,
    Code,
    Folder,
}

#[derive(Clone, Debug)]
pub struct QuickResult {
    pub id: NodeId,
    pub title: String,
    pub context: String,
    pub password_record: Option<VaultItemId>,
    pub code_record: Option<VaultItemId>,
    pub icon: ResultIcon,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QuickCommand {
    CopyPassword(VaultItemId),
    CopyCode(VaultItemId),
}

#[derive(Debug, Default)]
pub struct QuickSearchState {
    results: Vec<QuickResult>,
    selected: Option<NodeId>,
    hovered: Option<NodeId>,
}

impl QuickSearchState {
    pub fn clear(&mut self) {
        self.results.clear();
        self.selected = None;
        self.hovered = None;
    }

    pub fn results(&self) -> &[QuickResult] {
        &self.results
    }

    pub fn replace_results(&mut self, results: Vec<QuickResult>) {
        let selected = self
            .selected
            .take()
            .filter(|selected| results.iter().any(|result| &result.id == selected))
            .or_else(|| results.first().map(|result| result.id.clone()));
        self.hovered = self
            .hovered
            .take()
            .filter(|hovered| results.iter().any(|result| &result.id == hovered));
        self.results = results;
        self.selected = selected;
    }

    pub fn selected(&self) -> Option<&QuickResult> {
        let selected = self.selected.as_ref()?;
        self.results.iter().find(|result| &result.id == selected)
    }

    pub fn selected_index(&self) -> Option<usize> {
        let selected = self.selected.as_ref()?;
        self.results
            .iter()
            .position(|result| &result.id == selected)
    }

    pub fn select_node(&mut self, id: &NodeId) -> bool {
        if !self.results.iter().any(|result| &result.id == id) {
            return false;
        }
        self.selected = Some(id.clone());
        true
    }

    pub fn set_hovered(&mut self, id: &NodeId, hovered: bool) {
        if hovered {
            if self.hovered.as_ref() != Some(id)
                && self.results.iter().any(|result| &result.id == id)
            {
                self.hovered = Some(id.clone());
            }
        } else if self.hovered.as_ref() == Some(id) {
            self.hovered = None;
        }
    }

    pub fn is_hovered(&self, id: &NodeId) -> bool {
        self.hovered.as_ref() == Some(id)
    }

    pub fn navigate(&mut self, navigation: Navigation) {
        if self.results.is_empty() {
            self.selected = None;
            return;
        }
        let last = self.results.len() - 1;
        let current = self.selected_index().unwrap_or(0);
        let next = match navigation {
            Navigation::Previous => current.saturating_sub(1),
            Navigation::Next => (current + 1).min(last),
            Navigation::PagePrevious => current.saturating_sub(PAGE_STEP),
            Navigation::PageNext => (current + PAGE_STEP).min(last),
            Navigation::First => 0,
            Navigation::Last => last,
        };
        self.selected = Some(self.results[next].id.clone());
    }

    pub fn command(&self, action: QuickAction) -> Option<QuickCommand> {
        let selected = self.selected()?;
        match action {
            QuickAction::CopyPassword => selected.password_record.map(QuickCommand::CopyPassword),
            QuickAction::CopyCode => selected.code_record.map(QuickCommand::CopyCode),
        }
    }
}

/// Human-readable vault and ancestor labels, never record values.
pub fn result_context(vault: &VaultKey, breadcrumbs: &[HierarchyNode]) -> String {
    let mut parts = vec![match vault {
        VaultKey::Default => "Default",
        VaultKey::Named(name) => name.as_str(),
    }];
    if let Some((_, ancestors)) = breadcrumbs.split_last() {
        parts.extend(
            ancestors
                .iter()
                .filter(|node| !(node.virtual_node && node.label == "Ungrouped"))
                .map(|node| node.label.as_str()),
        );
    }
    parts.join(" › ")
}

fn text(palette: &Palette, value: impl Into<String>, size: f64, strong: bool) -> TextBlock {
    TextBlock::new()
        .text(value)
        .font_size(size)
        .font_weight(if strong {
            tokens::WEIGHT_SEMIBOLD
        } else {
            tokens::WEIGHT_REGULAR
        })
        .foreground(palette.primary_text)
}

fn quick_accent(palette: &Palette) -> Color {
    if palette.preference == MaterialPreference::ContrastSafe {
        palette.accent
    } else {
        Color::rgb(0x4C, 0xC2, 0xFF)
    }
}

/// Blend the native Mica wallpaper blur through a shared smoky tint.
/// Opaque and high-contrast modes retain their deterministic solid fallback.
fn canvas_fill(palette: &Palette) -> Color {
    if palette.preference == MaterialPreference::Normal && palette.theme == ThemePreference::Dark {
        tokens::QUICK_COLOR_GLASS
    } else {
        palette.content
    }
}

/// Scale a real native glyph without substituting text or emoji for FontIcon.
fn scaled_glyph(code: &str, scale: f64) -> View {
    let layout_side = glyphs::GlyphSize::Tile.dip();
    Border::new()
        .width(layout_side * scale)
        .height(layout_side * scale)
        .content(
            Border::new()
                .width(layout_side)
                .height(layout_side)
                .horizontal_alignment(HorizontalAlignment::Left)
                .vertical_alignment(VerticalAlignment::Top)
                .scale(scale)
                .content(glyphs::icon(code, glyphs::GlyphSize::Tile)),
        )
        .into()
}

fn search_field(
    palette: &Palette,
    query: &str,
    input_reference: &ElementRef<TextBox>,
    viewport_width: f64,
    context: &mut ViewContext<PasswordsApp>,
) -> View {
    // Reactor 0.100 has no TextBox FontSize property, but Border::scale is a
    // native composition transform. Scaling the actual editable control (not a
    // mirrored TextBlock) preserves typing, caret, selection, focus, automation,
    // and pointer hit-testing while scaling native 14 DIP text to about 21 DIP.
    let text_width =
        (viewport_width.min(QUICK_WINDOW_WIDTH) - 120.0).max(120.0) / SEARCH_TEXT_SCALE;
    let input = TextBox::new()
        .element_ref(input_reference)
        .height(SEARCH_INPUT_HEIGHT)
        .horizontal_alignment(HorizontalAlignment::Stretch)
        .vertical_alignment(VerticalAlignment::Center)
        .background(palette.porcelain)
        .border_brush(Color::transparent())
        .border_thickness(Thickness::uniform(0.0))
        .accepts_return(false)
        .text(query)
        .placeholder_text("Search all vaults")
        .automation_id("quick-search-input")
        .automation_name("Quick search all vaults")
        .on_text_changed(context.callback(Msg::QuickSearch));
    let scaled_input = Border::new()
        .width(text_width)
        .height(SEARCH_INPUT_HEIGHT)
        .horizontal_alignment(HorizontalAlignment::Left)
        .vertical_alignment(VerticalAlignment::Top)
        .scale(SEARCH_TEXT_SCALE)
        .content(input);
    let field = Grid::new()
        .columns([GridLength::Pixel(52.0), GridLength::STAR])
        .children((
            Border::new()
                .grid_column(0)
                .vertical_alignment(VerticalAlignment::Center)
                .horizontal_alignment(HorizontalAlignment::Center)
                .content(scaled_glyph(glyphs::SEARCH, 1.25)),
            Border::new()
                .grid_column(1)
                .height(SEARCH_INPUT_HEIGHT * SEARCH_TEXT_SCALE)
                .content(scaled_input),
        ));
    let well = Border::new()
        .grid_row(0)
        .height(61.0)
        .background(palette.porcelain)
        .border_brush(palette.border)
        .border_thickness(Thickness::uniform(1.0))
        .corner_radius(CornerRadius::uniform(8.0))
        .content(field);
    Grid::new()
        .rows([GridLength::STAR, GridLength::Pixel(2.0)])
        .key_accelerators(KeyAccelerators::new([
            KeyAccelerator::new(
                AcceleratorKey::Enter,
                AcceleratorModifiers::None,
                context.callback(|()| Msg::QuickAction(QuickAction::CopyPassword)),
            ),
            KeyAccelerator::new(
                AcceleratorKey::Enter,
                AcceleratorModifiers::Control,
                context.callback(|()| Msg::QuickAction(QuickAction::CopyCode)),
            ),
        ]))
        .children((
            well,
            Border::new()
                .grid_row(1)
                .height(2.0)
                .background(quick_accent(palette)),
        ))
        .into()
}

fn result_resources(palette: &Palette, selected: bool) -> ResourceOverrides {
    ResourceOverrides::new()
        .set(
            "ControlCornerRadius",
            CornerRadius::uniform(tokens::RADIUS_ROW),
        )
        .set("ButtonPadding", Thickness::new(50.0, 0.0, 50.0, 0.0))
        .set("ButtonBorderThemeThickness", Thickness::uniform(0.0))
        .set("ButtonBackground", Color::transparent())
        .set(
            "ButtonBackgroundPointerOver",
            if selected {
                Color::transparent()
            } else {
                palette.hover
            },
        )
        .set("ButtonBackgroundPressed", Color::transparent())
        .set("ButtonForeground", palette.primary_text)
        .set("ButtonForegroundPointerOver", palette.primary_text)
        .set("ButtonForegroundPressed", palette.primary_text)
        .set("ButtonBorderBrush", Color::transparent())
        .set("ButtonBorderBrushPointerOver", Color::transparent())
        .set("ButtonBorderBrushPressed", Color::transparent())
        .set("FocusStrokeColorOuterBrush", palette.focus_outer)
        .set("FocusStrokeColorInnerBrush", palette.focus_inner)
}

fn row_fill(palette: &Palette, selected: bool, hovered: bool) -> Color {
    let contrast_safe = palette.preference == MaterialPreference::ContrastSafe;
    match (selected, hovered) {
        (true, true) => {
            if contrast_safe {
                palette.selected_hover
            } else {
                Color::rgb(0x3B, 0x44, 0x54)
            }
        }
        (true, false) => {
            if contrast_safe {
                palette.selected
            } else {
                Color::rgb(0x34, 0x3B, 0x49)
            }
        }
        (false, true) => palette.hover,
        (false, false) => Color::transparent(),
    }
}

fn result_row(
    palette: &Palette,
    result: &QuickResult,
    selected: bool,
    hovered: bool,
    context: &mut ViewContext<PasswordsApp>,
) -> View {
    let glyph = match result.icon {
        ResultIcon::Password => glyphs::PASSWORD,
        ResultIcon::Passkey => glyphs::PASSKEY,
        ResultIcon::SecureNote => glyphs::SECURE_NOTE,
        ResultIcon::Code => glyphs::CODE,
        ResultIcon::Folder => glyphs::FOLDER,
    };
    let accessible_name = format!(
        "{}, {}{}",
        result.title,
        result.context,
        if selected { ", selected" } else { "" }
    );
    let id = result.id.clone();
    let pressed = id.clone();
    let moved = id.clone();
    let entered = id.clone();
    let exited = id.clone();
    let button = Button::new()
        .resource_overrides(result_resources(palette, selected))
        .height(RESULT_HEIGHT)
        .horizontal_alignment(HorizontalAlignment::Stretch)
        .horizontal_content_alignment(HorizontalAlignment::Stretch)
        .vertical_content_alignment(VerticalAlignment::Center)
        .automation_name(accessible_name)
        .on_click(context.callback(move |()| Msg::QuickChoose(id.clone())))
        .content(
            Grid::new()
                .columns([GridLength::Pixel(56.0), GridLength::STAR])
                .column_spacing(44.0)
                .children((
                    Border::new()
                        .grid_column(0)
                        .width(48.0)
                        .height(48.0)
                        .vertical_alignment(VerticalAlignment::Center)
                        .horizontal_alignment(HorizontalAlignment::Center)
                        .content(scaled_glyph(glyph, 2.0)),
                    Border::new()
                        .grid_column(1)
                        .vertical_alignment(VerticalAlignment::Center)
                        .content(
                            StackPanel::new().spacing(5.0).children((
                                text(palette, &result.title, 18.0, true)
                                    .text_trimming(TextTrimming::CharacterEllipsis),
                                TextBlock::new()
                                    .text(&result.context)
                                    .font_size(15.0)
                                    .foreground(palette.secondary_text)
                                    .text_trimming(TextTrimming::CharacterEllipsis),
                            )),
                        ),
                )),
        )
        .tooltip(result.title.clone());
    // WinUI Buttons mark pointer input handled before an ancestor Border sees
    // it. This transparent native input surface tracks the same row bounds and
    // routes presses to the real selection message; the Button remains the
    // keyboard/accessibility action underneath.
    let interaction = Border::new()
        .background(Color::transparent())
        .on_pointer_pressed(context.callback(move |_| Msg::QuickChoose(pressed.clone())))
        .on_pointer_moved(context.callback(move |_| Msg::QuickHover(moved.clone(), true)))
        .on_pointer_entered(context.callback(move |_| Msg::QuickHover(entered.clone(), true)))
        .on_pointer_exited(context.callback(move |_| Msg::QuickHover(exited.clone(), false)));
    Border::new()
        .height(RESULT_HEIGHT)
        .margin(Thickness::new(18.0, 0.0, 18.0, 0.0))
        .background(row_fill(palette, selected, hovered))
        .corner_radius(CornerRadius::uniform(tokens::RADIUS_BUTTON))
        .content(Grid::new().children((button, interaction)))
        .into()
}

fn results_view(
    palette: &Palette,
    state: &QuickSearchState,
    context: &mut ViewContext<PasswordsApp>,
) -> View {
    if state.results().is_empty() {
        return Border::new()
            .height(RESULTS_VIEWPORT_HEIGHT)
            .background(canvas_fill(palette))
            .vertical_alignment(VerticalAlignment::Center)
            .content(
                StackPanel::new()
                    .spacing(8.0)
                    .horizontal_alignment(HorizontalAlignment::Center)
                    .children((
                        text(palette, "No matching entries", 24.0, true),
                        TextBlock::new()
                            .text("Try another title, vault, username, or website.")
                            .font_size(16.0)
                            .foreground(palette.secondary_text),
                    )),
            )
            .into();
    }
    let selected_index = state.selected_index();
    let rows = state
        .results()
        .iter()
        .enumerate()
        .map(|(index, result)| {
            let row = result_row(
                palette,
                result,
                Some(index) == selected_index,
                state.is_hovered(&result.id),
                context,
            );
            KeyedView::new(format!("quick-result-{}", result.id.0), row)
        })
        .collect::<Vec<_>>();
    Border::new()
        .height(RESULTS_VIEWPORT_HEIGHT)
        .background(canvas_fill(palette))
        .padding(Thickness::new(0.0, 8.0, 0.0, 0.0))
        .content(
            ScrollViewer::new()
                .automation_name("Quick search results")
                .content(StackPanel::new().keyed_children(rows)),
        )
        .into()
}

fn shortcut(
    palette: &Palette,
    key: &str,
    label: &str,
    enabled: bool,
    action: QuickAction,
    context: &mut ViewContext<PasswordsApp>,
) -> View {
    let foreground = if enabled {
        palette.primary_text
    } else {
        palette.disabled_text
    };
    let resources = ResourceOverrides::new()
        .set("ControlCornerRadius", CornerRadius::uniform(6.0))
        .set("ButtonPadding", Thickness::new(10.0, 0.0, 10.0, 0.0))
        .set("ButtonBorderThemeThickness", Thickness::uniform(0.0))
        .set("ButtonBackground", Color::transparent())
        .set("ButtonBackgroundPointerOver", palette.hover)
        .set("ButtonBackgroundPressed", palette.pressed)
        .set("ButtonBackgroundDisabled", Color::transparent())
        .set("ButtonBorderBrush", Color::transparent())
        .set("ButtonBorderBrushPointerOver", Color::transparent())
        .set("ButtonBorderBrushPressed", Color::transparent())
        .set("ButtonBorderBrushDisabled", Color::transparent())
        .set("FocusStrokeColorOuterBrush", palette.focus_outer)
        .set("FocusStrokeColorInnerBrush", palette.focus_inner);
    Button::new()
        .resource_overrides(resources)
        .height(48.0)
        .horizontal_alignment(HorizontalAlignment::Center)
        .vertical_content_alignment(VerticalAlignment::Center)
        .is_enabled(enabled)
        .automation_name(format!("{label}, {key}"))
        .on_click(context.callback(move |()| Msg::QuickAction(action)))
        .content(
            StackPanel::new()
                .orientation(windows_reactor::Orientation::Horizontal)
                .spacing(12.0)
                .children((
                    Border::new()
                        .height(26.0)
                        .background(if enabled {
                            palette.porcelain
                        } else {
                            palette.disabled_fill
                        })
                        .border_brush(if palette.preference == MaterialPreference::ContrastSafe {
                            palette.input_border
                        } else {
                            Color::rgb(0x56, 0x5E, 0x6B)
                        })
                        .border_thickness(Thickness::uniform(1.0))
                        .corner_radius(CornerRadius::uniform(6.0))
                        .padding(Thickness::new(16.0, 0.0, 16.0, 0.0))
                        .content(
                            TextBlock::new()
                                .text(key)
                                .font_size(14.0)
                                .foreground(foreground)
                                .vertical_alignment(VerticalAlignment::Center),
                        ),
                    TextBlock::new()
                        .text(label)
                        .font_size(15.0)
                        .foreground(foreground)
                        .vertical_alignment(VerticalAlignment::Center),
                )),
        )
        .tooltip(format!("{label} for selected result ({key})"))
}

#[allow(clippy::too_many_arguments)]
pub fn view(
    state: &QuickSearchState,
    input: &ElementRef<TextBox>,
    query: &str,
    viewport_width: f64,
    material: MaterialPreference,
    hotkey_failed: bool,
    keyboard_failed: bool,
    notice: Option<&str>,
    error: Option<&str>,
    context: &mut ViewContext<PasswordsApp>,
) -> View {
    let theme = if material == MaterialPreference::ContrastSafe {
        ThemePreference::Light
    } else {
        ThemePreference::Dark
    };
    let palette = Palette::for_theme(material, theme);
    let mut warnings = Vec::new();
    if hotkey_failed {
        warnings.push(KeyedView::new(
            "hotkey-warning",
            TextBlock::new()
                .text("Alt+Shift+P is unavailable. Use Close to dismiss quick search.")
                .font_size(12.0)
                .foreground(palette.warning),
        ));
    }
    if keyboard_failed {
        warnings.push(KeyedView::new(
            "keyboard-warning",
            TextBlock::new()
                .text("Some palette keys are unavailable. Enter and Ctrl+Enter work in the search field; pointer and footer actions remain available.")
                .font_size(12.0)
                .foreground(palette.warning)
                .text_wrapping(windows_reactor::TextWrapping::Wrap),
        ));
    }
    let search = search_field(&palette, query, input, viewport_width, context);
    let search_section = if warnings.is_empty() {
        search
    } else {
        StackPanel::new()
            .spacing(8.0)
            .keyed_children(std::iter::once(KeyedView::new("search", search)).chain(warnings))
            .into()
    };

    let selected = state.selected();
    let shortcuts = Grid::new()
        .columns([GridLength::STAR, GridLength::STAR, GridLength::STAR])
        .children((
            Border::new().grid_column(0).content(shortcut(
                &palette,
                "Enter",
                "Copy password",
                selected.is_some_and(|result| result.password_record.is_some()),
                QuickAction::CopyPassword,
                context,
            )),
            Border::new().grid_column(1).content(shortcut(
                &palette,
                "Ctrl+Enter",
                "Copy code",
                selected.is_some_and(|result| result.code_record.is_some()),
                QuickAction::CopyCode,
                context,
            )),
        ));
    let status = error
        .map(|message| (message, true))
        .or(notice.map(|message| (message, false)));
    let footer = if let Some((message, is_error)) = status {
        StackPanel::new().spacing(4.0).children((
            TextBlock::new()
                .text(message)
                .font_size(13.0)
                .foreground(if is_error {
                    palette.error
                } else {
                    palette.success
                })
                .horizontal_alignment(HorizontalAlignment::Center),
            shortcuts,
        ))
    } else {
        shortcuts
    };

    Border::new()
        .background(canvas_fill(&palette))
        .content(
            Grid::new()
                .rows([GridLength::Auto, GridLength::Auto, GridLength::Auto])
                .children((
                    Border::new()
                        .grid_row(0)
                        .padding(Thickness::new(30.0, 11.0, 30.0, 24.0))
                        .content(search_section),
                    Border::new()
                        .grid_row(1)
                        .content(results_view(&palette, state, context)),
                    Border::new()
                        .grid_row(2)
                        .margin(Thickness::new(0.0, 9.0, 0.0, 0.0))
                        .background(canvas_fill(&palette))
                        .border_brush(palette.divider)
                        .border_thickness(Thickness::new(0.0, 1.0, 0.0, 0.0))
                        .padding(Thickness::new(16.0, 12.0, 16.0, 48.0))
                        .content(footer),
                )),
        )
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(id: &str) -> HierarchyNode {
        HierarchyNode {
            id: NodeId(id.to_string()),
            label: id.to_string(),
            parent: None,
            children: Vec::new(),
            record: None,
            source_path: None,
            vault: VaultKey::Default,
            virtual_node: true,
            direct_records: 0,
            recursive_records: 1,
            direct_folders: 0,
        }
    }

    fn result(id: &str, password: Option<u64>, code: Option<u64>) -> QuickResult {
        QuickResult {
            id: NodeId(id.to_string()),
            title: id.to_string(),
            context: "Default".to_string(),
            password_record: password,
            code_record: code,
            icon: ResultIcon::Password,
        }
    }

    #[test]
    fn mica_canvas_uses_shared_tint_only_with_native_dark_material() {
        let normal = Palette::for_theme(MaterialPreference::Normal, ThemePreference::Dark);
        assert_eq!(canvas_fill(&normal), tokens::QUICK_COLOR_GLASS);
        let opaque = Palette::for_theme(MaterialPreference::Opaque, ThemePreference::Dark);
        assert_eq!(canvas_fill(&opaque), opaque.content);
        let contrast = Palette::for_theme(MaterialPreference::ContrastSafe, ThemePreference::Light);
        assert_eq!(canvas_fill(&contrast), contrast.content);
        assert_eq!(glyphs::SEARCH, "\u{E721}");
    }

    #[test]
    fn hover_tracks_enter_exit_and_result_replacement() {
        let mut state = QuickSearchState::default();
        state.replace_results(vec![
            result("alpha", Some(1), None),
            result("beta", Some(2), None),
        ]);
        state.set_hovered(&NodeId("beta".to_string()), true);
        assert!(state.is_hovered(&NodeId("beta".to_string())));
        state.set_hovered(&NodeId("alpha".to_string()), true);
        state.set_hovered(&NodeId("beta".to_string()), false);
        assert!(state.is_hovered(&NodeId("alpha".to_string())));
        state.set_hovered(&NodeId("missing".to_string()), true);
        assert!(state.is_hovered(&NodeId("alpha".to_string())));
        state.replace_results(vec![result("gamma", Some(3), None)]);
        assert!(!state.is_hovered(&NodeId("alpha".to_string())));
    }

    #[test]
    fn replacement_preserves_a_visible_selection_and_empty_clears_it() {
        let mut state = QuickSearchState::default();
        state.replace_results(vec![
            result("alpha", Some(1), None),
            result("beta", Some(2), None),
        ]);
        assert_eq!(state.selected().unwrap().title, "alpha");
        assert!(state.select_node(&NodeId("beta".to_string())));

        state.replace_results(vec![
            result("alpha", Some(1), None),
            result("beta", Some(2), None),
        ]);
        assert_eq!(state.selected().unwrap().title, "beta");
        state.replace_results(vec![result("gamma", Some(3), None)]);
        assert_eq!(state.selected().unwrap().title, "gamma");
        state.replace_results(Vec::new());
        assert!(state.selected().is_none());
        assert_eq!(state.selected_index(), None);
    }

    #[test]
    fn navigation_clamps_at_boundaries_and_supports_pages_and_ends() {
        let mut state = QuickSearchState::default();
        state.replace_results(
            (0..12)
                .map(|index| result(&format!("item-{index}"), Some(index), None))
                .collect(),
        );
        state.navigate(Navigation::Previous);
        assert_eq!(state.selected_index(), Some(0));
        state.navigate(Navigation::Next);
        assert_eq!(state.selected_index(), Some(1));
        state.navigate(Navigation::PageNext);
        assert_eq!(state.selected_index(), Some(6));
        state.navigate(Navigation::PagePrevious);
        assert_eq!(state.selected_index(), Some(1));
        state.navigate(Navigation::Last);
        assert_eq!(state.selected_index(), Some(11));
        state.navigate(Navigation::Next);
        assert_eq!(state.selected_index(), Some(11));
        state.navigate(Navigation::First);
        assert_eq!(state.selected_index(), Some(0));
        state.navigate(Navigation::PageNext);
        state.navigate(Navigation::PageNext);
        assert_eq!(state.selected_index(), Some(10));
    }

    #[test]
    fn actions_use_only_the_selected_results_real_targets() {
        let mut state = QuickSearchState::default();
        state.replace_results(vec![
            result("password", Some(41), Some(42)),
            result("passkey", None, None),
        ]);
        assert_eq!(
            state.command(QuickAction::CopyPassword),
            Some(QuickCommand::CopyPassword(41))
        );
        assert_eq!(
            state.command(QuickAction::CopyCode),
            Some(QuickCommand::CopyCode(42))
        );
        assert!(state.select_node(&NodeId("passkey".to_string())));
        assert_eq!(state.command(QuickAction::CopyPassword), None);
        assert_eq!(state.command(QuickAction::CopyCode), None);
    }

    #[test]
    fn result_context_has_vault_and_ancestors_but_no_record_payload() {
        let mut root = node("Work");
        root.virtual_node = true;
        let mut selected = node("GitHub");
        selected.record = Some(7);
        selected.source_path = Some("Work/GitHub/password".to_string());
        selected.virtual_node = false;
        let context = result_context(&VaultKey::Default, &[root, selected]);
        assert_eq!(context, "Default › Work");
        assert!(!context.contains("password"));
    }
}
