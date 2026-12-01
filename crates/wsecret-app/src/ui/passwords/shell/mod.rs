#![allow(dead_code)]
// Reducer entry points are shared with pure tests and root integration.

//! Native Passwords window, navigation, and responsive shell.
//!
//! Integration:
//! 1. Construct [`ShellState::new`] from `PrototypeOptions::{width, height}`.
//! 2. Pass every [`Msg`] through [`reduce`] with the root-owned `SharedState`.
//! 3. After vault selection, also dispatch [`Msg::OpenSelectedDetail`].
//! 4. Handle [`state::Effect::Lock`] by closing dialogs/resetting sensitive supporting
//!    state, and [`state::Effect::OpenDialog`] through the root dialog service.
//! 5. Call [`view`] with freshly derived [`NavigationCounts`] and injected
//!    [`ShellContent`]. This function owns the only window title/visuals/size
//!    declarations and the only window-size observation for the component.
//!
//! No vault or supporting model is imported here; their views cross the shell
//! boundary only as declarative [`View`] values.

mod navigation;
mod state;
mod title_bar;

pub use navigation::NavigationCounts;
pub use state::{CompactPane, LayoutMode, Msg, ShellState, VisualPreferences, WINDOW_TITLE};

use windows_reactor::{
    Border, Button, ChildrenControl, Color, ContentControl, ElementRef, Grid, GridChildExt,
    GridLength, HorizontalAlignment, KeyedView, LayoutControl, ListBox, ListBoxSlot,
    ScrollBarVisibility, ScrollViewer, SlotsControl, Thickness, VerticalAlignment, View,
    ViewContext, WindowConstraints, WindowTheme, WindowVisuals,
};

use crate::ui::passwords::{
    app::{Msg as RootMsg, PasswordsApp},
    contracts::{AppPage, SharedState},
    design::{controls, tokens, MaterialPreference, Motion, Palette, ThemePreference},
    hierarchy::VaultChoice,
};

/// Root-supplied screen content. The shell never constructs or interprets the
/// vault, settings, lock, editor, or dialog models behind these views.
#[derive(Clone, Debug, PartialEq)]
pub struct ShellContent {
    pub vault_list: View,
    pub vault_detail: View,
    pub settings: View,
    pub locked: View,
    /// Usually a `ContentDialog`. It is omitted entirely while locked,
    /// regardless of its `is_open` state.
    pub flyout: Option<View>,
}

impl Default for ShellContent {
    fn default() -> Self {
        Self {
            vault_list: View::empty(),
            vault_detail: View::empty(),
            settings: View::empty(),
            locked: View::empty(),
            flyout: None,
        }
    }
}

impl ShellContent {
    pub fn new(
        vault_list: impl Into<View>,
        vault_detail: impl Into<View>,
        settings: impl Into<View>,
        locked: impl Into<View>,
    ) -> Self {
        Self {
            vault_list: vault_list.into(),
            vault_detail: vault_detail.into(),
            settings: settings.into(),
            locked: locked.into(),
            flyout: None,
        }
    }

    pub fn with_flyout(mut self, flyout: impl Into<View>) -> Self {
        self.flyout = Some(flyout.into());
        self
    }
}

fn wide_vault_columns() -> [GridLength; 3] {
    [
        GridLength::Star(tokens::NAVIGATION_PANE_WEIGHT),
        GridLength::Star(tokens::LIST_PANE_WEIGHT),
        GridLength::Star(tokens::DETAIL_PANE_WEIGHT),
    ]
}

fn medium_vault_columns() -> [GridLength; 3] {
    [
        GridLength::Pixel(tokens::COMPACT_RAIL_WIDTH),
        GridLength::Pixel(tokens::COMPACT_LIST_WIDTH),
        GridLength::STAR,
    ]
}

fn placed(column: i32, content: impl Into<View>) -> View {
    Border::new().grid_column(column).content(content)
}

/// Each injected pane receives its own native viewport. No combined vertical
/// ScrollViewer can couple list and detail scroll positions.
fn scroll_pane(fill: Color, motion: Motion, content: impl Into<View>) -> View {
    let viewer = ScrollViewer::new()
        .horizontal_scroll_bar_visibility(ScrollBarVisibility::Disabled)
        .vertical_scroll_bar_visibility(ScrollBarVisibility::Auto)
        .content(content);
    let mut surface = Border::new().background(fill);
    if let Some(duration) = motion.state {
        surface = surface.opacity_transition(duration);
    }
    surface.content(viewer)
}

fn compact_detail(
    palette: &Palette,
    motion: Motion,
    detail: View,
    context: &mut ViewContext<PasswordsApp>,
) -> View {
    let back_reference = ElementRef::<Button>::new();
    let back = controls::secondary_action_with_ref(
        palette,
        "Back",
        true,
        &back_reference,
        context.callback(|()| RootMsg::Shell(Msg::Back)),
    );
    context.use_effect("compact-detail-back", (), move || {
        let _ = back_reference.request_focus();
        None
    });
    Grid::new()
        .rows([GridLength::Auto, GridLength::STAR])
        .children((
            Border::new()
                .grid_row(0)
                .background(palette.detail)
                .border_brush(palette.divider)
                .border_thickness(Thickness::new(0.0, 0.0, 0.0, tokens::BORDER_WIDTH))
                .padding(Thickness::uniform(tokens::SPACE_2))
                .content(back),
            Border::new()
                .grid_row(1)
                .content(scroll_pane(palette.detail, motion, detail)),
        ))
}

#[allow(clippy::too_many_arguments)]
fn unlocked_workspace(
    state: &ShellState,
    shared: &SharedState,
    vault_choices: &[VaultChoice],
    counts: NavigationCounts,
    vault_list: View,
    vault_detail: View,
    settings: View,
    context: &mut ViewContext<PasswordsApp>,
) -> View {
    let palette = state.palette();
    let motion = state.motion();
    let navigation = navigation::navigation(
        &palette,
        shared,
        vault_choices,
        state.layout(),
        counts,
        context,
    );

    if shared.page == AppPage::Settings {
        let navigation_width = match state.layout() {
            LayoutMode::Wide => GridLength::Star(tokens::NAVIGATION_PANE_WEIGHT),
            LayoutMode::Medium | LayoutMode::Compact => {
                GridLength::Pixel(tokens::COMPACT_RAIL_WIDTH)
            }
        };
        let remaining = match state.layout() {
            LayoutMode::Wide => {
                GridLength::Star(tokens::LIST_PANE_WEIGHT + tokens::DETAIL_PANE_WEIGHT)
            }
            LayoutMode::Medium | LayoutMode::Compact => GridLength::STAR,
        };
        return Grid::new()
            .columns([navigation_width, remaining])
            .children((
                placed(0, navigation),
                placed(1, scroll_pane(palette.list, motion, settings)),
            ));
    }

    if shared.filter == crate::ui::passwords::contracts::VaultFilter::Codes {
        return Grid::new()
            .columns([GridLength::Star(20.0), GridLength::Star(80.0)])
            .children((placed(0, navigation), placed(1, vault_list)));
    }
    match state.layout() {
        LayoutMode::Wide => Grid::new().columns(wide_vault_columns()).children((
            placed(0, navigation),
            placed(1, vault_list),
            placed(2, vault_detail),
        )),
        LayoutMode::Medium => Grid::new().columns(medium_vault_columns()).children((
            placed(0, navigation),
            placed(1, vault_list),
            placed(2, vault_detail),
        )),
        LayoutMode::Compact => {
            let content = match state.compact_pane() {
                CompactPane::List => vault_list,
                CompactPane::Detail => compact_detail(&palette, motion, vault_detail, context),
            };
            Grid::new()
                .columns([
                    GridLength::Pixel(tokens::COMPACT_RAIL_WIDTH),
                    GridLength::STAR,
                ])
                .children((placed(0, navigation), placed(1, content)))
        }
    }
}

/// A visible but noninteractive workspace while a modal owns input. Disabling
/// the native host removes descendant controls from pointer and Tab navigation;
/// the modal is a sibling and remains enabled.
fn disabled_workspace(content: View) -> View {
    ListBox::new()
        .is_enabled(false)
        .horizontal_alignment(HorizontalAlignment::Stretch)
        .vertical_alignment(VerticalAlignment::Stretch)
        .collection_slot(ListBoxSlot::Items, [("workspace", content)])
}

/// Publishes native window declarations and returns the complete shell view.
/// `Palette::window_backdrop` is requested once here, at the window boundary.
pub fn view(
    state: &ShellState,
    shared: &SharedState,
    vault_choices: &[VaultChoice],
    counts: NavigationCounts,
    content: ShellContent,
    context: &mut ViewContext<PasswordsApp>,
) -> View {
    context.window_title(WINDOW_TITLE);
    context.window_visuals(state.window_visuals());
    context.on_window_size(context.callback(|size| RootMsg::Shell(Msg::WindowSizeChanged(size))));

    let palette = state.palette();
    let title = title_bar::title_bar(&palette, state.window_size().width);
    let modal_open = !shared.locked && content.flyout.is_some();
    let ShellContent {
        vault_list,
        vault_detail,
        settings,
        locked,
        flyout,
    } = content;
    let body = if shared.locked {
        scroll_pane(palette.content, state.motion(), locked)
    } else {
        let workspace = unlocked_workspace(
            state,
            shared,
            vault_choices,
            counts,
            vault_list,
            vault_detail,
            settings,
            context,
        );
        if modal_open {
            disabled_workspace(workspace)
        } else {
            workspace
        }
    };

    // Enter remains scoped to the passphrase field and explicit Hello action;
    // the shell never installs a global unlock accelerator.
    let mut children = vec![
        KeyedView::new("title-bar", Border::new().grid_row(0).content(title)),
        KeyedView::new("body", Border::new().grid_row(1).content(body)),
    ];
    if !shared.locked {
        if let Some(flyout) = flyout {
            children.push(KeyedView::new(
                "flyout",
                Border::new().grid_row(1).content(flyout),
            ));
        }
    }
    Border::new().content(
        Grid::new()
            .rows([GridLength::Auto, GridLength::STAR])
            .keyed_children(children),
    )
}

/// Compact quick-search host. It owns the shared foundation across the
/// native caption, locked prompt, and result palette.
pub fn quick_view(
    state: &ShellState,
    locked: bool,
    content: View,
    context: &mut ViewContext<PasswordsApp>,
) -> View {
    let material = state.preferences().material;
    let theme = if material == MaterialPreference::ContrastSafe {
        ThemePreference::Light
    } else {
        ThemePreference::Dark
    };
    let palette = Palette::for_theme(material, theme);
    context.window_title(WINDOW_TITLE);
    let (min_width, min_height) = if locked {
        (360.0, 340.0)
    } else {
        (460.0, 330.0)
    };
    context.window_visuals(
        WindowVisuals::new()
            .backdrop(palette.window_backdrop())
            .constraints(WindowConstraints {
                min_width: Some(min_width),
                min_height: Some(min_height),
                max_width: None,
                max_height: None,
            })
            .theme(if palette.is_contrast_safe() {
                WindowTheme::System
            } else {
                WindowTheme::Dark
            }),
    );
    let title = title_bar::quick_title_bar(&palette, !locked);
    let fill = if material == MaterialPreference::Normal {
        tokens::QUICK_COLOR_GLASS
    } else {
        palette.content
    };
    Border::new().background(fill).content(
        Grid::new()
            .rows([GridLength::Auto, GridLength::STAR])
            .keyed_children([
                KeyedView::new("title-bar", Border::new().grid_row(0).content(title)),
                KeyedView::new("body", Border::new().grid_row(1).content(content)),
            ]),
    )
}

#[cfg(test)]
mod layout_tests {
    use windows_reactor::GridLength;

    use super::{medium_vault_columns, wide_vault_columns};

    #[test]
    fn wide_and_medium_grid_lengths_match_the_visual_contract() {
        assert_eq!(
            wide_vault_columns(),
            [
                GridLength::Star(20.0),
                GridLength::Star(29.0),
                GridLength::Star(49.0)
            ]
        );
        assert_eq!(
            medium_vault_columns(),
            [
                GridLength::Pixel(72.0),
                GridLength::Pixel(320.0),
                GridLength::STAR
            ]
        );
    }
}
