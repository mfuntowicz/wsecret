//! Reusable `View`-producing controls with no dependency on prototype state.
//! Callbacks use Reactor's conversion traits, so both plain closures and
//! `ViewContext::callback` results can be supplied by sibling modules.

use windows_reactor::{
    AutomationExt, Border, Button, ChildrenControl, Color, ContentControl, CornerRadius,
    ElementRef, Grid, GridChildExt, GridLength, HorizontalAlignment, IntoPayloadCallback,
    IntoUnitCallback, KeyAccelerators, LayoutControl, Orientation, PasswordBox, PasswordRevealMode,
    ResourceOverrides, StackPanel, TextBox, TextTrimming, TextWrapping, Thickness, TooltipExt,
    VerticalAlignment, View,
};

use super::{
    glyphs::{self, GlyphSize},
    palette::{Palette, ThemePreference},
    tokens, typography,
};

fn shaped_resources(palette: &Palette, radius: f64, padding: Thickness) -> ResourceOverrides {
    ResourceOverrides::new()
        .set("ControlCornerRadius", CornerRadius::uniform(radius))
        .set("ButtonPadding", padding)
        .set(
            "ButtonBorderThemeThickness",
            Thickness::uniform(tokens::BORDER_WIDTH),
        )
        .set("FocusStrokeColorOuterBrush", palette.focus_outer)
        .set("FocusStrokeColorInnerBrush", palette.focus_inner)
}

fn color_resources<const N: usize>(
    mut resources: ResourceOverrides,
    values: [(&str, Color); N],
) -> ResourceOverrides {
    for (key, value) in values {
        resources = resources.set(key, value);
    }
    resources
}

fn primary_resources(palette: &Palette) -> ResourceOverrides {
    color_resources(
        shaped_resources(
            palette,
            tokens::RADIUS_BUTTON,
            Thickness::new(tokens::SPACE_4, 0.0, tokens::SPACE_4, 0.0),
        ),
        [
            ("ButtonBackground", palette.primary_action),
            ("ButtonBackgroundPointerOver", palette.primary_action_hover),
            ("ButtonBackgroundPressed", palette.primary_action_pressed),
            ("ButtonBackgroundDisabled", palette.disabled_fill),
            ("ButtonForeground", palette.on_primary_action),
            ("ButtonForegroundPointerOver", palette.on_primary_action),
            ("ButtonForegroundPressed", palette.on_primary_action),
            ("ButtonForegroundDisabled", palette.disabled_text),
            ("ButtonBorderBrush", Color::transparent()),
            ("ButtonBorderBrushPointerOver", Color::transparent()),
            ("ButtonBorderBrushPressed", Color::transparent()),
            ("ButtonBorderBrushDisabled", Color::transparent()),
        ],
    )
}

fn secondary_resources(palette: &Palette) -> ResourceOverrides {
    let border = if palette.theme == ThemePreference::Dark {
        palette.input_border
    } else {
        palette.border
    };
    color_resources(
        shaped_resources(
            palette,
            tokens::RADIUS_BUTTON,
            Thickness::new(tokens::SPACE_4, 0.0, tokens::SPACE_4, 0.0),
        ),
        [
            ("ButtonBackground", palette.porcelain),
            ("ButtonBackgroundPointerOver", palette.hover),
            ("ButtonBackgroundPressed", palette.pressed),
            ("ButtonBackgroundDisabled", palette.disabled_fill),
            ("ButtonForeground", palette.primary_text),
            ("ButtonForegroundPointerOver", palette.primary_text),
            ("ButtonForegroundPressed", palette.primary_text),
            ("ButtonForegroundDisabled", palette.disabled_text),
            ("ButtonBorderBrush", border),
            ("ButtonBorderBrushPointerOver", border),
            ("ButtonBorderBrushPressed", border),
            ("ButtonBorderBrushDisabled", border),
        ],
    )
}

fn navigation_resources(palette: &Palette, selected: bool, radius: f64) -> ResourceOverrides {
    let rest = if selected {
        palette.selected
    } else {
        Color::transparent()
    };
    let hover = if selected {
        palette.selected_hover
    } else {
        palette.hover
    };
    let pressed = if selected {
        palette.selected_pressed
    } else {
        palette.pressed
    };
    let border = if selected {
        palette.accent
    } else {
        Color::transparent()
    };
    color_resources(
        shaped_resources(
            palette,
            radius,
            Thickness::new(tokens::SPACE_3, 0.0, tokens::SPACE_3, 0.0),
        ),
        [
            ("ButtonBackground", rest),
            ("ButtonBackgroundPointerOver", hover),
            ("ButtonBackgroundPressed", pressed),
            ("ButtonBackgroundDisabled", palette.disabled_fill),
            ("ButtonForeground", palette.primary_text),
            ("ButtonForegroundPointerOver", palette.primary_text),
            ("ButtonForegroundPressed", palette.primary_text),
            ("ButtonForegroundDisabled", palette.disabled_text),
            ("ButtonBorderBrush", border),
            ("ButtonBorderBrushPointerOver", border),
            ("ButtonBorderBrushPressed", border),
            ("ButtonBorderBrushDisabled", border),
        ],
    )
}

/// Full-bleed navigation surface. Normal Dark gets a smoky translucent tint
/// over the native Mica backdrop; all other modes use the opaque semantic tint.
/// Only the background is translucent—text and interactive content stay opaque.
pub fn navigation_surface(palette: &Palette, content: impl Into<View>) -> View {
    Border::new()
        .background(palette.navigation_fill())
        .content(content)
}

/// Title-bar counterpart to [`navigation_surface`], sharing the same chrome tint.
pub fn title_bar_surface(palette: &Palette, content: impl Into<View>) -> View {
    navigation_surface(palette, content)
}

/// Full-bleed opaque list/general content surface. It does not add padding or a
/// backdrop; use the pane's own 4-based layout padding.
pub fn content_surface(palette: &Palette, content: impl Into<View>) -> View {
    Border::new().background(palette.list).content(content)
}

/// Opaque detail-pane surface with the required 32 DIP outer padding.
pub fn detail_surface(palette: &Palette, content: impl Into<View>) -> View {
    Border::new()
        .background(palette.detail)
        .padding(Thickness::uniform(tokens::DETAIL_OUTER_PADDING))
        .content(content)
}

/// Opaque porcelain card/panel: 16 DIP radius, 24 DIP padding and a 1 DIP
/// hairline. This is the supported shallow-elevation fallback; no per-element
/// blur or shadow is assumed.
pub fn porcelain_panel(palette: &Palette, content: impl Into<View>) -> View {
    Border::new()
        .background(palette.porcelain)
        .border_brush(palette.border)
        .border_thickness(Thickness::uniform(tokens::BORDER_WIDTH))
        .corner_radius(CornerRadius::uniform(tokens::RADIUS_CARD))
        .padding(Thickness::uniform(tokens::CARD_PADDING))
        .content(content)
}

/// Noninteractive status/collection badge: 24 DIP high, r10, 8 DIP horizontal
/// padding and 12 DIP semibold text.
pub fn badge(palette: &Palette, label: &str) -> View {
    Border::new()
        .height(tokens::BADGE_HEIGHT)
        .background(palette.hover)
        .border_brush(palette.border)
        .border_thickness(Thickness::uniform(tokens::BORDER_WIDTH))
        .corner_radius(CornerRadius::uniform(tokens::RADIUS_BUTTON))
        .padding(Thickness::new(tokens::SPACE_2, 0.0, tokens::SPACE_2, 0.0))
        .content(typography::badge(palette, label).vertical_alignment(VerticalAlignment::Center))
}

/// Icon-tile dimensions required by the prototype.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum IconTileSize {
    /// 40×40 DIP container-detail tile with a 24 DIP glyph layout box.
    Compact,
    /// 56×56 DIP list tile with a 24 DIP glyph layout box.
    List,
    /// 88×88 DIP detail hero tile with a 32 DIP glyph layout box.
    Hero,
}

impl IconTileSize {
    pub const fn dip(self) -> f64 {
        match self {
            Self::Compact => tokens::COMPACT_TILE_SIZE,
            Self::List => tokens::LIST_TILE_SIZE,
            Self::Hero => tokens::HERO_TILE_SIZE,
        }
    }

    const fn glyph_size(self) -> GlyphSize {
        match self {
            Self::Compact | Self::List => GlyphSize::Tile,
            Self::Hero => GlyphSize::Hero,
        }
    }
}

/// Opaque raised r14 icon tile with a shallow semantic highlight.
/// `accessible_name` describes the represented item/type; use an item-specific
/// name rather than naming the glyph shape.
pub fn icon_tile(
    palette: &Palette,
    size: IconTileSize,
    glyph: &str,
    accessible_name: &str,
) -> View {
    Border::new()
        .width(size.dip())
        .height(size.dip())
        .background(palette.icon_tile)
        .border_brush(palette.border)
        .border_thickness(Thickness::uniform(tokens::BORDER_WIDTH))
        .corner_radius(CornerRadius::uniform(tokens::RADIUS_TILE))
        .automation_name(accessible_name)
        .content(glyphs::icon(glyph, size.glyph_size()))
}

fn labeled_action(
    palette: &Palette,
    label: &str,
    enabled: bool,
    primary: bool,
    reference: Option<&ElementRef<Button>>,
    on_click: impl IntoUnitCallback,
) -> View {
    let foreground = if !enabled {
        palette.disabled_text
    } else if primary {
        palette.on_primary_action
    } else {
        palette.primary_text
    };
    let resources = if primary {
        primary_resources(palette)
    } else {
        secondary_resources(palette)
    };
    let button = Button::new()
        .resource_overrides(resources)
        .height(tokens::CONTROL_HEIGHT)
        .is_enabled(enabled)
        .horizontal_content_alignment(HorizontalAlignment::Center)
        .vertical_content_alignment(VerticalAlignment::Center)
        .on_click(on_click)
        .automation_id(label)
        .automation_name(label);
    let button = match reference {
        Some(reference) => button.element_ref(reference),
        None => button,
    };
    button.content(
        typography::action(palette, label)
            .foreground(foreground)
            .vertical_alignment(VerticalAlignment::Center),
    )
}

/// Windows-blue primary action, 44 DIP high. Native disabled and
/// keyboard-focus visuals remain active; `enabled=false` also disables clicks.
pub fn primary_action(
    palette: &Palette,
    label: &str,
    enabled: bool,
    on_click: impl IntoUnitCallback,
) -> View {
    labeled_action(palette, label, enabled, true, None, on_click)
}

pub fn primary_action_with_ref(
    palette: &Palette,
    label: &str,
    enabled: bool,
    reference: &ElementRef<Button>,
    on_click: impl IntoUnitCallback,
) -> View {
    labeled_action(palette, label, enabled, true, Some(reference), on_click)
}

/// Porcelain secondary action with a hairline, 44 DIP high.
pub fn secondary_action(
    palette: &Palette,
    label: &str,
    enabled: bool,
    on_click: impl IntoUnitCallback,
) -> View {
    labeled_action(palette, label, enabled, false, None, on_click)
}

/// Referenced secondary action with a hairline, 44 DIP high.
pub fn secondary_action_with_ref(
    palette: &Palette,
    label: &str,
    enabled: bool,
    reference: &ElementRef<Button>,
    on_click: impl IntoUnitCallback,
) -> View {
    labeled_action(palette, label, enabled, false, Some(reference), on_click)
}

/// 44×44 DIP icon-only action. Both the Automation name and tooltip are
/// mandatory so compact/rail actions cannot become anonymous icon buttons.
pub fn icon_action(
    palette: &Palette,
    glyph: &str,
    accessible_name: &str,
    tooltip: &str,
    enabled: bool,
    on_click: impl IntoUnitCallback,
) -> View {
    icon_action_impl(
        palette,
        glyph,
        accessible_name,
        tooltip,
        enabled,
        None,
        on_click,
    )
}

pub fn icon_action_with_ref(
    palette: &Palette,
    glyph: &str,
    accessible_name: &str,
    tooltip: &str,
    enabled: bool,
    reference: &ElementRef<Button>,
    on_click: impl IntoUnitCallback,
) -> View {
    icon_action_impl(
        palette,
        glyph,
        accessible_name,
        tooltip,
        enabled,
        Some(reference),
        on_click,
    )
}

fn icon_action_impl(
    palette: &Palette,
    glyph: &str,
    accessible_name: &str,
    tooltip: &str,
    enabled: bool,
    reference: Option<&ElementRef<Button>>,
    on_click: impl IntoUnitCallback,
) -> View {
    let button = Button::new()
        .resource_overrides(navigation_resources(palette, false, tokens::RADIUS_BUTTON))
        .width(tokens::ICON_ACTION_SIZE)
        .height(tokens::ICON_ACTION_SIZE)
        .is_enabled(enabled)
        .horizontal_content_alignment(HorizontalAlignment::Center)
        .vertical_content_alignment(VerticalAlignment::Center)
        .on_click(on_click)
        .automation_id(accessible_name)
        .automation_name(accessible_name);
    let button = match reference {
        Some(reference) => button.element_ref(reference),
        None => button,
    };
    button
        .content(glyphs::icon(glyph, GlyphSize::Action))
        .tooltip(tooltip)
}

/// Quiet 44 DIP breadcrumb action. The caller supplies separators and places
/// these in a horizontally scrollable strip so long paths never widen the pane.
pub fn breadcrumb_action(palette: &Palette, label: &str, on_click: impl IntoUnitCallback) -> View {
    Button::new()
        .resource_overrides(navigation_resources(palette, false, tokens::RADIUS_BUTTON))
        .height(tokens::CONTROL_HEIGHT)
        .max_width(240.0)
        .horizontal_content_alignment(HorizontalAlignment::Center)
        .vertical_content_alignment(VerticalAlignment::Center)
        .on_click(on_click)
        .automation_id(format!("breadcrumb-{label}"))
        .automation_name(label)
        .content(
            typography::action(palette, label)
                .text_trimming(TextTrimming::CharacterEllipsis)
                .vertical_alignment(VerticalAlignment::Center),
        )
        .tooltip(label)
}

/// Compact two-line row whose decorative trailing content remains inside the
/// full-row selection target.
#[allow(clippy::too_many_arguments)]
pub fn compact_row(
    palette: &Palette,
    leading: View,
    content: View,
    trailing: Option<View>,
    selected: bool,
    enabled: bool,
    accessible_name: &str,
    on_click: impl IntoUnitCallback,
) -> View {
    compact_row_impl(
        palette,
        leading,
        content,
        trailing,
        selected,
        enabled,
        accessible_name,
        false,
        on_click,
    )
}

/// Compact row with independent trailing actions outside the selection `Button`.
/// This avoids nested native buttons while retaining full 44 DIP action targets.
#[allow(clippy::too_many_arguments)]
pub fn compact_action_row(
    palette: &Palette,
    leading: View,
    content: View,
    trailing: Option<View>,
    selected: bool,
    enabled: bool,
    accessible_name: &str,
    on_click: impl IntoUnitCallback,
) -> View {
    compact_row_impl(
        palette,
        leading,
        content,
        trailing,
        selected,
        enabled,
        accessible_name,
        true,
        on_click,
    )
}

#[allow(clippy::too_many_arguments)]
fn compact_row_impl(
    palette: &Palette,
    leading: View,
    content: View,
    trailing: Option<View>,
    selected: bool,
    enabled: bool,
    accessible_name: &str,
    independent_trailing: bool,
    on_click: impl IntoUnitCallback,
) -> View {
    let (main_trailing, independent_trailing_view) = if independent_trailing {
        (None, trailing)
    } else {
        (trailing, None)
    };
    let main = Button::new()
        .resource_overrides(navigation_resources(palette, false, tokens::RADIUS_ROW))
        .height(tokens::COMPACT_ROW_HEIGHT)
        .horizontal_alignment(HorizontalAlignment::Stretch)
        .horizontal_content_alignment(HorizontalAlignment::Stretch)
        .vertical_content_alignment(VerticalAlignment::Center)
        .is_enabled(enabled)
        .on_click(on_click)
        .automation_id(accessible_name)
        .automation_name(if selected {
            format!("{accessible_name}, selected")
        } else {
            accessible_name.to_owned()
        })
        .content(
            Grid::new()
                .columns([GridLength::Auto, GridLength::STAR, GridLength::Auto])
                .column_spacing(tokens::SPACE_3)
                .children((
                    Border::new()
                        .grid_column(0)
                        .vertical_alignment(VerticalAlignment::Center)
                        .content(leading),
                    Border::new()
                        .grid_column(1)
                        .vertical_alignment(VerticalAlignment::Center)
                        .content(content),
                    Border::new()
                        .grid_column(2)
                        .vertical_alignment(VerticalAlignment::Center)
                        .content(main_trailing.unwrap_or_else(View::empty)),
                )),
        );
    let surface = Border::new()
        .min_height(tokens::COMPACT_ROW_HEIGHT)
        .background(if selected {
            palette.selected
        } else {
            Color::transparent()
        })
        .corner_radius(CornerRadius::uniform(tokens::RADIUS_ROW));
    if independent_trailing {
        surface.content(
            Grid::new()
                .columns([GridLength::STAR, GridLength::Auto])
                .column_spacing(tokens::SPACE_2)
                .children((
                    Border::new().grid_column(0).content(main),
                    Border::new()
                        .grid_column(1)
                        .vertical_alignment(VerticalAlignment::Center)
                        .padding(Thickness::new(0.0, 0.0, tokens::SPACE_2, 0.0))
                        .content(independent_trailing_view.unwrap_or_else(View::empty)),
                )),
        )
    } else {
        surface.content(main)
    }
}

/// 48 DIP navigation row with explicit selected, enabled and compact states.
/// Compact mode renders only the glyph, preserves the Automation name/tooltip,
/// centers the 48 DIP hit target and ignores `trailing`. Full mode composes the
/// optional prebuilt trailing view (for example [`badge`]). Selection is a
/// themed fill + accent border + semibold label; keyboard focus remains the native
/// two-color focus ring and is never inferred from `selected`.
#[allow(clippy::too_many_arguments)]
pub fn navigation_row(
    palette: &Palette,
    glyph: &str,
    label: &str,
    selected: bool,
    enabled: bool,
    compact: bool,
    trailing: Option<View>,
    on_click: impl IntoUnitCallback,
) -> View {
    let icon = glyphs::icon(glyph, GlyphSize::Action);
    let content = if compact {
        icon
    } else {
        let label_block = if selected {
            typography::navigation_selected(palette, label)
        } else {
            typography::navigation(palette, label)
        };
        let label_block = if enabled {
            label_block
        } else {
            label_block.foreground(palette.disabled_text)
        };
        StackPanel::new()
            .orientation(Orientation::Horizontal)
            .spacing(tokens::SPACE_3)
            .children([
                icon,
                label_block
                    .vertical_alignment(VerticalAlignment::Center)
                    .into(),
                trailing.unwrap_or_else(View::empty),
            ])
    };
    Button::new()
        .resource_overrides(navigation_resources(palette, false, tokens::RADIUS_ROW))
        .height(tokens::NAVIGATION_ROW_HEIGHT)
        .horizontal_alignment(if compact {
            HorizontalAlignment::Center
        } else {
            HorizontalAlignment::Stretch
        })
        .horizontal_content_alignment(if compact {
            HorizontalAlignment::Center
        } else {
            HorizontalAlignment::Left
        })
        .vertical_content_alignment(VerticalAlignment::Center)
        .is_enabled(enabled)
        .on_click(on_click)
        .automation_id(label)
        .automation_name(if selected {
            format!("{label}, selected")
        } else {
            label.to_owned()
        })
        .content(content)
        .tooltip(label)
}

/// 84 DIP vault row composed entirely from caller-owned views. Pass the 56 DIP
/// [`icon_tile`] as `leading`; `content` normally stacks item title + secondary
/// Selection/focus follow the same distinction as [`navigation_row`].
/// Disabled rows use an explicit state fill and cannot be invoked; caller-owned
/// text remains opaque instead of being dimmed with the whole container.
#[allow(clippy::too_many_arguments)]
pub fn vault_row(
    palette: &Palette,
    leading: View,
    content: View,
    trailing: Option<View>,
    selected: bool,
    enabled: bool,
    accessible_name: &str,
    on_click: impl IntoUnitCallback,
) -> View {
    vault_row_impl(
        palette,
        leading,
        content,
        trailing,
        selected,
        enabled,
        accessible_name,
        None,
        on_click,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn vault_row_with_ref(
    palette: &Palette,
    leading: View,
    content: View,
    trailing: Option<View>,
    selected: bool,
    enabled: bool,
    accessible_name: &str,
    reference: &ElementRef<Button>,
    on_click: impl IntoUnitCallback,
) -> View {
    vault_row_impl(
        palette,
        leading,
        content,
        trailing,
        selected,
        enabled,
        accessible_name,
        Some(reference),
        on_click,
    )
}

#[allow(clippy::too_many_arguments)]
fn vault_row_impl(
    palette: &Palette,
    leading: View,
    content: View,
    trailing: Option<View>,
    selected: bool,
    enabled: bool,
    accessible_name: &str,
    reference: Option<&ElementRef<Button>>,
    on_click: impl IntoUnitCallback,
) -> View {
    let row = Grid::new()
        .columns([GridLength::Auto, GridLength::STAR, GridLength::Auto])
        .column_spacing(tokens::SPACE_3)
        .children((
            Border::new()
                .grid_column(0)
                .vertical_alignment(VerticalAlignment::Center)
                .content(leading),
            Border::new()
                .grid_column(1)
                .vertical_alignment(VerticalAlignment::Center)
                .content(content),
            Border::new()
                .grid_column(2)
                .vertical_alignment(VerticalAlignment::Center)
                .content(trailing.unwrap_or_else(View::empty)),
        ));
    let button = Button::new()
        .resource_overrides(navigation_resources(palette, false, tokens::RADIUS_ROW))
        .height(tokens::VAULT_ROW_HEIGHT)
        .horizontal_alignment(HorizontalAlignment::Stretch)
        .horizontal_content_alignment(HorizontalAlignment::Stretch)
        .vertical_content_alignment(VerticalAlignment::Center)
        .is_enabled(enabled)
        .on_click(on_click)
        .automation_id(accessible_name)
        .automation_name(if selected {
            format!("{accessible_name}, selected")
        } else {
            accessible_name.to_owned()
        });
    let button = match reference {
        Some(reference) => button.element_ref(reference),
        None => button,
    };
    Border::new()
        .background(if selected {
            palette.selected
        } else {
            Color::transparent()
        })
        .corner_radius(tokens::RADIUS_ROW)
        .content(button.content(row))
}

/// Read-only credential display with an external label and optional prebuilt
/// trailing actions. When `revealed=false`, `value` is not rendered or exposed
/// to Automation and the fixed length-independent mask is shown instead.
pub fn credential_field(
    palette: &Palette,
    label: &str,
    value: &str,
    revealed: bool,
    trailing: Option<View>,
) -> View {
    let shown = if revealed {
        value
    } else {
        tokens::MASKED_VALUE
    };
    let accessible_value = if revealed {
        format!("{label}: {value}")
    } else {
        format!("{label}: value hidden")
    };
    let value_view = typography::value(palette, shown)
        .automation_name(accessible_value)
        .is_text_selection_enabled(revealed)
        .vertical_alignment(VerticalAlignment::Center)
        .grid_column(0);
    let field = Border::new()
        .min_height(tokens::CONTROL_HEIGHT)
        .background(palette.porcelain)
        .border_brush(palette.input_border)
        .border_thickness(Thickness::uniform(tokens::BORDER_WIDTH))
        .corner_radius(CornerRadius::uniform(tokens::RADIUS_INPUT))
        .padding(Thickness::new(
            tokens::SPACE_3,
            tokens::SPACE_2,
            tokens::SPACE_3,
            tokens::SPACE_2,
        ))
        .content(
            Grid::new()
                .columns([GridLength::STAR, GridLength::Auto])
                .column_spacing(tokens::SPACE_2)
                .children((
                    value_view,
                    Border::new()
                        .grid_column(1)
                        .vertical_alignment(VerticalAlignment::Center)
                        .content(trailing.unwrap_or_else(View::empty)),
                )),
        );
    StackPanel::new()
        .spacing(tokens::SPACE_2)
        .children([typography::field_label(palette, label).into(), field])
}

fn input_accessible_name(label: &str, error: Option<&str>) -> String {
    match error {
        Some(message) => format!("{label}. Error: {message}"),
        None => label.to_owned(),
    }
}

fn input_host(palette: &Palette, enabled: bool, content: impl Into<View>) -> View {
    // A noninteractive host keeps one native edit-focus stop. Native Fluent
    // visual states still own hover/focus; this host supplies only the stable
    // opaque fallback and shared radius, never a translucent text container.
    Border::new()
        .background(if enabled {
            palette.porcelain
        } else {
            palette.disabled_fill
        })
        .corner_radius(CornerRadius::uniform(tokens::RADIUS_INPUT))
        .content(content)
}

fn field_scaffold(palette: &Palette, label: &str, error: Option<&str>, input: View) -> View {
    let error_view = error.map_or_else(View::empty, |message| {
        typography::error(palette, message)
            .text_wrapping(TextWrapping::Wrap)
            .automation_id(format!("{label} error"))
            .automation_name(format!("{label} error: {message}"))
            .into()
    });
    StackPanel::new().spacing(tokens::SPACE_2).children([
        typography::field_label(palette, label).into(),
        input,
        error_view,
    ])
}

/// Labelled single-line text input with an optional visible/Automation error.
/// The native input is 44 DIP high. Keep `value` synchronized in the callback;
/// this preserves Reactor's controlled-text caret behavior.
pub fn text_field(
    palette: &Palette,
    label: &str,
    value: &str,
    placeholder: &str,
    error: Option<&str>,
    enabled: bool,
    on_text_changed: impl IntoPayloadCallback<String>,
) -> View {
    text_field_impl(
        palette,
        label,
        value,
        placeholder,
        error,
        enabled,
        None,
        on_text_changed,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn text_field_with_ref(
    palette: &Palette,
    label: &str,
    value: &str,
    placeholder: &str,
    error: Option<&str>,
    enabled: bool,
    reference: &ElementRef<TextBox>,
    on_text_changed: impl IntoPayloadCallback<String>,
) -> View {
    text_field_impl(
        palette,
        label,
        value,
        placeholder,
        error,
        enabled,
        Some(reference),
        on_text_changed,
    )
}

#[allow(clippy::too_many_arguments)]
fn text_field_impl(
    palette: &Palette,
    label: &str,
    value: &str,
    placeholder: &str,
    error: Option<&str>,
    enabled: bool,
    reference: Option<&ElementRef<TextBox>>,
    on_text_changed: impl IntoPayloadCallback<String>,
) -> View {
    let input = TextBox::new()
        .margin(Thickness::uniform(0.0))
        .height(tokens::CONTROL_HEIGHT)
        .horizontal_alignment(HorizontalAlignment::Stretch)
        .background(if enabled {
            palette.porcelain
        } else {
            palette.disabled_fill
        })
        .border_brush(if enabled {
            palette.input_border
        } else {
            palette.border
        })
        .border_thickness(Thickness::uniform(tokens::BORDER_WIDTH))
        .text(value)
        .placeholder_text(placeholder)
        .is_enabled(enabled)
        .automation_id(label)
        .automation_name(input_accessible_name(label, error))
        .on_text_changed(on_text_changed);
    let input = match reference {
        Some(reference) => input.element_ref(reference),
        None => input,
    };
    field_scaffold(palette, label, error, input_host(palette, enabled, input))
}

/// Labelled password input with caller-selected native reveal behavior. Keep
/// `value` synchronized in the draft callback, and reset the value/reveal state
/// on lock or selection changes in the owning module.
#[allow(clippy::too_many_arguments)]
pub fn password_field(
    palette: &Palette,
    label: &str,
    value: &str,
    placeholder: &str,
    reveal_mode: PasswordRevealMode,
    error: Option<&str>,
    enabled: bool,
    on_password_changed: impl IntoPayloadCallback<String>,
) -> View {
    password_field_impl(
        palette,
        label,
        value,
        placeholder,
        reveal_mode,
        error,
        enabled,
        None,
        None,
        None,
        on_password_changed,
    )
}

/// Password field with focus, Enter-accelerator, and trailing-action support.
#[allow(clippy::too_many_arguments)]
pub fn password_field_with_options(
    palette: &Palette,
    label: &str,
    value: &str,
    placeholder: &str,
    reveal_mode: PasswordRevealMode,
    error: Option<&str>,
    enabled: bool,
    reference: &ElementRef<PasswordBox>,
    accelerators: KeyAccelerators,
    trailing: Option<View>,
    on_password_changed: impl IntoPayloadCallback<String>,
) -> View {
    password_field_impl(
        palette,
        label,
        value,
        placeholder,
        reveal_mode,
        error,
        enabled,
        Some(reference),
        Some(accelerators),
        trailing,
        on_password_changed,
    )
}

#[allow(clippy::too_many_arguments)]
fn password_field_impl(
    palette: &Palette,
    label: &str,
    value: &str,
    placeholder: &str,
    reveal_mode: PasswordRevealMode,
    error: Option<&str>,
    enabled: bool,
    reference: Option<&ElementRef<PasswordBox>>,
    accelerators: Option<KeyAccelerators>,
    trailing: Option<View>,
    on_password_changed: impl IntoPayloadCallback<String>,
) -> View {
    // The unlock form has its own Enter accelerator and a roomier input well.
    let is_unlock = accelerators.is_some();
    let input = PasswordBox::new()
        .margin(Thickness::uniform(0.0))
        .height(if is_unlock {
            56.0
        } else {
            tokens::CONTROL_HEIGHT
        })
        .horizontal_alignment(HorizontalAlignment::Stretch)
        .password(value)
        .placeholder_text(placeholder)
        .password_reveal_mode(reveal_mode)
        .is_enabled(enabled)
        .automation_id(label)
        .automation_name(input_accessible_name(label, error))
        .on_password_changed(on_password_changed);
    let input = match reference {
        Some(reference) => input.element_ref(reference),
        None => input,
    };
    let hosted = input_host(palette, enabled, input);
    let input = if accelerators.is_some() || trailing.is_some() {
        // Only the password cell owns Enter. A trailing Hello button therefore
        // keeps its normal keyboard activation without also attempting a
        // passphrase unlock.
        let password_cell = Grid::new()
            .grid_column(0)
            .key_accelerators(accelerators)
            .children([hosted]);
        let row = Grid::new()
            .columns([GridLength::STAR, GridLength::Auto])
            .column_spacing(tokens::SPACE_2);
        match trailing {
            Some(action) => {
                row.children((password_cell, Border::new().grid_column(1).content(action)))
            }
            None => row.children([password_cell]),
        }
    } else {
        hosted
    };
    field_scaffold(palette, label, error, input)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_tiles_keep_the_standard_glyph_and_action_metrics() {
        assert_eq!(IconTileSize::Compact.dip(), 40.0);
        assert!(matches!(
            IconTileSize::Compact.glyph_size(),
            GlyphSize::Tile
        ));
        assert_eq!(tokens::COMPACT_ROW_HEIGHT, 64.0);
        assert_eq!(tokens::ICON_ACTION_SIZE, tokens::CONTROL_HEIGHT);
    }
}
