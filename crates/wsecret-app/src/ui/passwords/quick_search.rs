//! Compact native quick-search palette and its deterministic selection model.
//!
//! Result rows contain presentation metadata and stable record IDs only. Secret
//! values, usernames, stored URLs, and one-time codes stay out of the view and
//! its accessibility names. The optional icon source is a sanitized favicon URL.

use windows_reactor::{
    AcceleratorKey, AcceleratorModifiers, AutomationExt, Border, Button, ChildrenControl, Color,
    Component, ComponentContext, ContentControl, CornerRadius, ElementRef, Grid, GridChildExt,
    GridLength, HorizontalAlignment, Image, KeyAccelerator, KeyAccelerators, KeyedView,
    LayoutControl, ResourceOverrides, ScrollBarVisibility, ScrollViewer, StackPanel, Stretch,
    TextBlock, TextBox, TextTrimming, TextWrapping, Thickness, TooltipExt, VerticalAlignment, View,
    ViewContext,
};

use super::{
    app::{Msg, PasswordsApp},
    contracts::VaultItemId,
    design::{glyphs, tokens, MaterialPreference, Palette, ThemePreference},
    hierarchy::{HierarchyNode, NodeId, VaultKey},
};

pub const QUICK_WINDOW_WIDTH: f64 = 620.0;
pub const QUICK_WINDOW_HEIGHT: f64 = 420.0;
const SEARCH_INSET: f64 = 19.0;
const SEARCH_HEIGHT: f64 = 49.0;
const SEARCH_RADIUS: f64 = 8.0;
const RESULT_INSET: f64 = 12.0;
const RESULT_HEIGHT: f64 = 67.0;
const RESULT_RADIUS: f64 = 8.0;
const FAVICON_SIZE: f64 = 32.0;
const PAGE_STEP: usize = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuickAction {
    CopyPassword,
    CopyCode,
    OpenWebsite,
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
    /// Only the sanitized HTTPS icon URL, never the stored website value.
    pub favicon: Option<String>,
    pub can_open_website: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QuickCommand {
    CopyPassword(VaultItemId),
    CopyCode(VaultItemId),
    OpenWebsite(NodeId),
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
            QuickAction::OpenWebsite => selected
                .can_open_website
                .then(|| QuickCommand::OpenWebsite(selected.id.clone())),
        }
    }
}

/// Human-readable vault and ancestor labels, never record values.
pub fn result_context(vault: &VaultKey, breadcrumbs: &[&HierarchyNode]) -> String {
    let mut context = match vault {
        VaultKey::Default => "Default",
        VaultKey::Named(name) => name.as_str(),
    }
    .to_owned();
    if let Some((_, ancestors)) = breadcrumbs.split_last() {
        for node in ancestors
            .iter()
            .filter(|node| !(node.virtual_node && node.label == "Ungrouped"))
        {
            context.push_str(" › ");
            context.push_str(&node.label);
        }
    }
    context
}

fn heading(palette: &Palette, value: impl Into<String>, size: f64) -> TextBlock {
    TextBlock::new()
        .text(value)
        .font_size(size)
        .font_weight(tokens::WEIGHT_SEMIBOLD)
        .foreground(palette.primary_text)
}

fn control_fill(palette: &Palette) -> Color {
    if palette.preference == MaterialPreference::Normal {
        tokens::QUICK_COLOR_CONTROL
    } else {
        palette.porcelain
    }
}

fn search_resources(palette: &Palette) -> ResourceOverrides {
    let mut resources = ResourceOverrides::new()
        .set("ButtonBorderThemeThickness", Thickness::uniform(0.0))
        .set("ButtonBackground", Color::transparent())
        .set("ButtonBackgroundPointerOver", Color::transparent())
        .set("ButtonBackgroundPressed", Color::transparent())
        .set("ButtonBorderBrush", Color::transparent())
        .set("ButtonBorderBrushPointerOver", Color::transparent())
        .set("ButtonBorderBrushPressed", Color::transparent())
        .set("ButtonForeground", palette.primary_text)
        .set("ButtonForegroundPointerOver", palette.primary_text)
        .set("ButtonForegroundPressed", palette.primary_text)
        .set("FocusStrokeColorOuterBrush", palette.focus_outer)
        .set("FocusStrokeColorInnerBrush", palette.focus_inner)
        .set("ControlCornerRadius", CornerRadius::uniform(SEARCH_RADIUS))
        .set("TextControlBorderThemeThickness", Thickness::uniform(0.0))
        .set(
            "TextControlBorderThemeThicknessFocused",
            Thickness::uniform(0.0),
        )
        .set("TextControlBorderBrush", Color::transparent())
        .set("TextControlBorderBrushPointerOver", Color::transparent())
        .set("TextControlBorderBrushFocused", Color::transparent())
        .set("TextControlBorderBrushDisabled", Color::transparent())
        .set("TextControlBackground", Color::transparent())
        .set("TextControlBackgroundPointerOver", Color::transparent())
        .set("TextControlBackgroundFocused", Color::transparent())
        .set("TextControlForeground", palette.primary_text)
        .set("TextControlForegroundPointerOver", palette.primary_text)
        .set("TextControlForegroundFocused", palette.primary_text)
        .set("TextControlPlaceholderForeground", palette.secondary_text)
        .set(
            "TextControlPlaceholderForegroundPointerOver",
            palette.secondary_text,
        )
        .set(
            "TextControlPlaceholderForegroundFocused",
            palette.secondary_text,
        );
    if palette.is_contrast_safe() {
        resources = resources
            .set("TextControlBorderBrushFocused", palette.focus_outer)
            .set("TextControlButtonForeground", palette.secondary_text)
            .set(
                "TextControlButtonForegroundPointerOver",
                palette.primary_text,
            )
            .set("TextControlButtonForegroundPressed", palette.primary_text)
            .set("TextControlButtonBackgroundPointerOver", palette.hover)
            .set("TextControlButtonBackgroundPressed", palette.pressed);
    }
    resources
}

fn search_field(
    palette: &Palette,
    query: &str,
    input_reference: &ElementRef<TextBox>,
    context: &mut ViewContext<PasswordsApp>,
) -> View {
    let corner = CornerRadius::uniform(SEARCH_RADIUS);
    let input = TextBox::new()
        .element_ref(input_reference)
        .height(39.0)
        .margin(Thickness::new(0.0, 0.0, 5.0, 0.0))
        .grid_column(1)
        .vertical_alignment(VerticalAlignment::Center)
        .background(Color::transparent())
        .border_brush(Color::transparent())
        .border_thickness(Thickness::uniform(0.0))
        .accepts_return(false)
        .text(query)
        .placeholder_text("Search all vaults")
        .automation_id("quick-search-input")
        .automation_name("Quick search all vaults")
        .on_text_changed(context.callback(Msg::QuickSearch));
    // Local resources set the native editor's colors. Actual layout leaves
    // room for the leading icon without scaling the editor or its clear button.
    let focus = input_reference.clone();
    Button::new()
        .resource_overrides(search_resources(palette))
        .horizontal_alignment(HorizontalAlignment::Stretch)
        .horizontal_content_alignment(HorizontalAlignment::Stretch)
        .automation_name("Focus search")
        .on_click(move || {
            let _ = focus.request_focus();
        })
        .content(
            Grid::new()
                .height(SEARCH_HEIGHT)
                .columns([GridLength::Pixel(48.0), GridLength::STAR])
                .margin(crate::ui::tokens::input_inset_margin())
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
                    Border::new()
                        .grid_column_span(2)
                        .corner_radius(corner)
                        .border_brush(if palette.is_contrast_safe() {
                            palette.input_border
                        } else {
                            palette.border
                        })
                        .border_thickness(Thickness::uniform(1.0))
                        .background(control_fill(palette)),
                    Border::new()
                        .margin(Thickness::new(6.0, 0.0, 0.0, 0.0))
                        .vertical_alignment(VerticalAlignment::Center)
                        .horizontal_alignment(HorizontalAlignment::Center)
                        .content(glyphs::icon(glyphs::SEARCH, glyphs::GlyphSize::Action)),
                    input,
                )),
        )
}

fn result_resources(palette: &Palette) -> ResourceOverrides {
    ResourceOverrides::new()
        .set("ControlCornerRadius", CornerRadius::uniform(RESULT_RADIUS))
        .set("ButtonPadding", Thickness::uniform(0.0))
        .set("ButtonBorderThemeThickness", Thickness::uniform(0.0))
        .set("ButtonBackground", Color::transparent())
        .set("ButtonBackgroundPointerOver", Color::transparent())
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
    match (palette.preference, selected, hovered) {
        (_, false, false) => Color::transparent(),
        (MaterialPreference::Normal, false, true) => control_fill(palette),
        (MaterialPreference::Normal, true, false) => tokens::QUICK_COLOR_SELECTED,
        (MaterialPreference::Normal, true, true) => tokens::QUICK_COLOR_SELECTED_HOVER,
        (_, false, true) => palette.hover,
        (_, true, false) => palette.selected,
        (_, true, true) => palette.selected_hover,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FaviconLoad {
    Loading,
    Opened,
    Failed,
}

struct Favicon(FaviconLoad);

impl Component for Favicon {
    type Input = (String, &'static str);
    type Message = FaviconLoad;

    fn create(_input: &Self::Input, _context: &ComponentContext<Self>) -> Self {
        Self(FaviconLoad::Loading)
    }

    fn update(&mut self, message: Self::Message, _context: &ComponentContext<Self>) {
        self.0 = message;
    }

    fn view(&self, (url, glyph): &Self::Input, context: &mut ViewContext<Self>) -> View {
        let fallback = || glyphs::icon(glyph, glyphs::GlyphSize::Tile);
        if self.0 == FaviconLoad::Failed {
            return fallback();
        }
        let Ok(image) = Image::new().source(url) else {
            return fallback();
        };
        let opened = self.0 == FaviconLoad::Opened;
        // Keep the native image mounted across success, but never paint the
        // fallback through transparent pixels in a loaded site icon.
        Grid::new().children((
            // Transparent dark favicons need a readable backing on Mica.
            Border::new()
                .width(FAVICON_SIZE + 4.0)
                .height(FAVICON_SIZE + 4.0)
                .horizontal_alignment(HorizontalAlignment::Center)
                .vertical_alignment(VerticalAlignment::Center)
                .corner_radius(CornerRadius::uniform(7.0))
                .background(Color::argb(0x9C, 0xD5, 0xDC, 0xE5))
                .opacity(if opened { 1.0 } else { 0.0 }),
            image
                .width(FAVICON_SIZE)
                .height(FAVICON_SIZE)
                .stretch(Some(Stretch::Uniform))
                .horizontal_alignment(HorizontalAlignment::Center)
                .vertical_alignment(VerticalAlignment::Center)
                .opacity(if opened { 1.0 } else { 0.0 })
                .on_opened(context.callback(|()| FaviconLoad::Opened))
                .on_failed(context.callback(|()| FaviconLoad::Failed)),
            if opened { View::empty() } else { fallback() },
        ))
    }
}

fn result_icon(result: &QuickResult, glyph: &'static str) -> View {
    let Some(url) = &result.favicon else {
        return glyphs::icon(glyph, glyphs::GlyphSize::Tile);
    };
    // The source is part of the child's identity, so changes retire the old
    // load state and callbacks even when the result keeps its node ID.
    View::keyed_fragment([KeyedView::new(
        url.as_str(),
        View::component::<Favicon>((url.clone(), glyph)),
    )])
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
        .resource_overrides(result_resources(palette))
        .min_height(RESULT_HEIGHT)
        .horizontal_alignment(HorizontalAlignment::Stretch)
        .horizontal_content_alignment(HorizontalAlignment::Stretch)
        .vertical_content_alignment(VerticalAlignment::Center)
        .automation_name(accessible_name)
        .on_click(context.callback(move |()| Msg::QuickChoose(id.clone())))
        .content(
            Grid::new()
                .columns([GridLength::Pixel(40.0), GridLength::STAR])
                .margin(Thickness::new(24.0, 6.0, 12.0, 6.0))
                .column_spacing(18.0)
                .children((
                    Border::new()
                        .grid_column(0)
                        .vertical_alignment(VerticalAlignment::Center)
                        .horizontal_alignment(HorizontalAlignment::Center)
                        .content(result_icon(result, glyph)),
                    Border::new()
                        .grid_column(1)
                        .vertical_alignment(VerticalAlignment::Center)
                        .content(
                            StackPanel::new().children((
                                heading(palette, &result.title, 19.0)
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
        .margin(Thickness::new(RESULT_INSET, 0.0, RESULT_INSET, 0.0))
        .background(row_fill(palette, selected, hovered))
        .corner_radius(CornerRadius::uniform(RESULT_RADIUS))
        .content(Grid::new().children((button, interaction)))
}

fn results_view(
    palette: &Palette,
    state: &QuickSearchState,
    context: &mut ViewContext<PasswordsApp>,
) -> View {
    if state.results().is_empty() {
        return Border::new()
            .padding(Thickness::new(SEARCH_INSET, 0.0, SEARCH_INSET, 0.0))
            .vertical_alignment(VerticalAlignment::Center)
            .content(
                StackPanel::new()
                    .spacing(4.0)
                    .horizontal_alignment(HorizontalAlignment::Center)
                    .children((
                        heading(palette, "No matching entries", 16.0)
                            .text_wrapping(TextWrapping::Wrap),
                        TextBlock::new()
                            .text("Try another title, vault, username, or website.")
                            .font_size(14.0)
                            .foreground(palette.secondary_text)
                            .text_wrapping(TextWrapping::Wrap),
                    )),
            );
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
    ScrollViewer::new()
        .max_height(3.0 * RESULT_HEIGHT)
        .vertical_alignment(VerticalAlignment::Top)
        .horizontal_scroll_bar_visibility(ScrollBarVisibility::Disabled)
        .vertical_scroll_bar_visibility(ScrollBarVisibility::Auto)
        .automation_name("Quick search results")
        .content(StackPanel::new().keyed_children(rows))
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
        .set("ControlCornerRadius", CornerRadius::uniform(8.0))
        .set("ButtonPadding", Thickness::new(12.0, 6.0, 12.0, 6.0))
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
        .height(52.0)
        .min_width(176.0)
        .horizontal_alignment(HorizontalAlignment::Stretch)
        .vertical_alignment(VerticalAlignment::Stretch)
        .vertical_content_alignment(VerticalAlignment::Center)
        .is_enabled(enabled)
        .automation_name(format!("{label}, {key}"))
        .on_click(context.callback(move |()| Msg::QuickAction(action)))
        .content(
            Grid::new()
                .columns([GridLength::Auto, GridLength::STAR])
                .column_spacing(8.0)
                .children((
                    Border::new()
                        .grid_column(0)
                        .min_height(28.0)
                        .background(control_fill(palette))
                        .border_brush(palette.border)
                        .border_thickness(Thickness::uniform(1.0))
                        .corner_radius(CornerRadius::uniform(6.0))
                        .padding(Thickness::new(7.0, 1.0, 7.0, 1.0))
                        .content(
                            TextBlock::new()
                                .text(key)
                                .font_size(14.0)
                                .foreground(foreground)
                                .vertical_alignment(VerticalAlignment::Center),
                        ),
                    TextBlock::new()
                        .grid_column(1)
                        .text(label)
                        .font_size(15.0)
                        .foreground(foreground)
                        .text_wrapping(TextWrapping::WrapWholeWords)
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
    let mut search_section = vec![KeyedView::new(
        "search",
        search_field(&palette, query, input, context),
    )];
    if hotkey_failed {
        search_section.push(KeyedView::new(
            "hotkey-warning",
            TextBlock::new()
                .text("Alt+Shift+P is unavailable. Use Close to dismiss quick search.")
                .font_size(14.0)
                .foreground(palette.warning)
                .text_wrapping(TextWrapping::Wrap),
        ));
    }
    if keyboard_failed {
        search_section.push(KeyedView::new(
            "keyboard-warning",
            TextBlock::new()
                .text("Some palette keys are unavailable. Enter and Ctrl+Enter work in the search field; use the footer to open a website.")
                .font_size(14.0)
                .foreground(palette.warning)
                .text_wrapping(TextWrapping::Wrap),
        ));
    }

    let selected = state.selected();
    let shortcuts = Grid::new()
        .columns([GridLength::STAR, GridLength::STAR, GridLength::STAR])
        .rows([GridLength::Pixel(52.0)])
        .children((
            Border::new().grid_column(0).grid_row(0).content(shortcut(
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
            Border::new().grid_column(2).content(shortcut(
                &palette,
                "Ctrl+O",
                "Open website",
                selected.is_some_and(|result| result.can_open_website),
                QuickAction::OpenWebsite,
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
                .font_size(14.0)
                .foreground(if is_error {
                    palette.error
                } else {
                    palette.success
                })
                .text_wrapping(TextWrapping::Wrap)
                .horizontal_alignment(HorizontalAlignment::Center),
            shortcuts,
        ))
    } else {
        shortcuts
    };

    Grid::new()
        .rows([GridLength::Auto, GridLength::STAR, GridLength::Auto])
        .children((
            Border::new()
                .grid_row(0)
                // Account for 5/6 DIP of native Button presenter padding.
                .padding(Thickness::new(SEARCH_INSET, 7.0, SEARCH_INSET, 14.0))
                .content(
                    StackPanel::new()
                        .spacing(8.0)
                        .keyed_children(search_section),
                ),
            Border::new()
                .grid_row(1)
                .content(results_view(&palette, state, context)),
            Border::new()
                .grid_row(2)
                .border_brush(palette.divider)
                .border_thickness(Thickness::new(0.0, 1.0, 0.0, 0.0))
                .padding(Thickness::new(12.0, 12.0, 12.0, 12.0))
                .content(footer),
        ))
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
            favicon: None,
            can_open_website: false,
        }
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
        assert_eq!(state.command(QuickAction::OpenWebsite), None);
        let mut website_result = result("password", Some(41), Some(42));
        website_result.can_open_website = true;
        state.replace_results(vec![website_result, result("passkey", None, None)]);
        assert_eq!(
            state.command(QuickAction::CopyPassword),
            Some(QuickCommand::CopyPassword(41))
        );
        assert_eq!(
            state.command(QuickAction::CopyCode),
            Some(QuickCommand::CopyCode(42))
        );
        assert_eq!(
            state.command(QuickAction::OpenWebsite),
            Some(QuickCommand::OpenWebsite(NodeId("password".to_owned())))
        );
        assert!(state.select_node(&NodeId("passkey".to_string())));
        assert_eq!(state.command(QuickAction::CopyPassword), None);
        assert_eq!(state.command(QuickAction::CopyCode), None);
        assert_eq!(state.command(QuickAction::OpenWebsite), None);
    }

    #[test]
    fn result_context_has_vault_and_ancestors_but_no_record_payload() {
        let mut root = node("Work");
        root.virtual_node = true;
        let mut selected = node("GitHub");
        selected.record = Some(7);
        selected.source_path = Some("Work/GitHub/password".to_string());
        selected.virtual_node = false;
        let context = result_context(&VaultKey::Default, &[&root, &selected]);
        assert_eq!(context, "Default › Work");
        assert!(!context.contains("password"));
    }
}
