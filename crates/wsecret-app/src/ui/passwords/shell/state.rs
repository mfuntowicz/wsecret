//! Toolkit-independent shell state and transitions.
//!
//! [`SharedState`] remains owned by the root. The reducer receives it explicitly
//! so resizing cannot replace or duplicate selection, filter, page, or lock state.

use windows_reactor::{ColorScheme, WindowConstraints, WindowSize, WindowTheme, WindowVisuals};

use crate::ui::passwords::{
    contracts::{AppPage, DialogRequest, SharedState, VaultFilter},
    design::{tokens, MaterialPreference, Motion, Palette, ThemePreference},
    hierarchy::VaultKey,
};

pub const WINDOW_TITLE: &str = "Passwords";
pub const DEFAULT_WINDOW_WIDTH: f64 = 1440.0;
pub const DEFAULT_WINDOW_HEIGHT: f64 = 900.0;

/// Platform preferences supplied by the coordinator and updated by Settings.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VisualPreferences {
    pub material: MaterialPreference,
    pub reduced_motion: bool,
    pub theme: ThemePreference,
    pub system_theme: ColorScheme,
}

impl VisualPreferences {
    pub const fn palette(self) -> Palette {
        Palette::for_theme(self.material, self.theme.resolve(self.system_theme))
    }

    pub const fn motion(self) -> Motion {
        Motion::select(self.reduced_motion)
    }
}

/// The three window-width layouts. Widths are client DIPs, never pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayoutMode {
    /// 22/29/49 navigation/list/detail proportions.
    Wide,
    /// 72 DIP rail, 320 DIP list, and the remaining detail width.
    Medium,
    /// 72 DIP rail and one list/detail content pane.
    Compact,
}

impl LayoutMode {
    pub const fn from_width(width: f64) -> Self {
        if width >= tokens::WIDE_LAYOUT_MIN_WIDTH {
            Self::Wide
        } else if width >= tokens::MEDIUM_LAYOUT_MIN_WIDTH {
            Self::Medium
        } else {
            Self::Compact
        }
    }

    pub const fn navigation_is_compact(self) -> bool {
        !matches!(self, Self::Wide)
    }

    pub const fn shows_list_and_detail(self) -> bool {
        !matches!(self, Self::Compact)
    }
}

/// Which vault pane is visible beside the compact navigation rail.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CompactPane {
    #[default]
    List,
    Detail,
}

/// Window and responsive state. `initial_size` is published only until native
/// startup placement finishes; later resizes must not resize the window again.
/// `window_size` is the latest observed client size in DIPs.
#[derive(Clone, Debug)]
pub struct ShellState {
    initial_size: WindowSize,
    native_placed: bool,
    window_size: WindowSize,
    layout: LayoutMode,
    compact_pane: CompactPane,
    preferences: VisualPreferences,
}

impl Default for ShellState {
    fn default() -> Self {
        Self::new(DEFAULT_WINDOW_WIDTH, DEFAULT_WINDOW_HEIGHT)
    }
}

impl ShellState {
    /// Creates the shell with the root-supplied initial client size in DIPs.
    /// Root argument validation is responsible for enforcing the same minimum
    /// constraints exposed by [`window_visuals`](Self::window_visuals).
    pub fn new(width: f64, height: f64) -> Self {
        let size = WindowSize { width, height };
        Self {
            initial_size: size,
            native_placed: false,
            window_size: size,
            layout: LayoutMode::from_width(width),
            compact_pane: CompactPane::default(),
            preferences: VisualPreferences::default(),
        }
    }

    pub const fn initial_size(&self) -> WindowSize {
        self.initial_size
    }

    /// Stop initial-client publications after Win32 sets the final outer bounds.
    pub fn mark_native_placed(&mut self) {
        self.native_placed = true;
    }

    pub const fn window_size(&self) -> WindowSize {
        self.window_size
    }

    pub const fn layout(&self) -> LayoutMode {
        self.layout
    }

    pub const fn compact_pane(&self) -> CompactPane {
        self.compact_pane
    }

    pub const fn preferences(&self) -> VisualPreferences {
        self.preferences
    }

    pub const fn palette(&self) -> Palette {
        self.preferences.palette()
    }

    pub const fn motion(&self) -> Motion {
        self.preferences.motion()
    }

    /// Opens the selected item in the one-pane layout. Wide and medium layouts
    /// already show detail, so this is intentionally a no-op there.
    pub fn open_selected_detail(&mut self) {
        if self.layout == LayoutMode::Compact {
            self.compact_pane = CompactPane::Detail;
        }
    }

    /// Returns to the list only in the one-pane layout. Selection and every
    /// field in root-owned `SharedState` are preserved.
    pub fn back(&mut self) {
        if self.layout == LayoutMode::Compact {
            self.compact_pane = CompactPane::List;
        }
    }

    /// The single native window declaration used by [`super::view`].
    pub fn window_visuals(&self) -> WindowVisuals {
        let palette = self.palette();
        let visuals = WindowVisuals::new()
            .backdrop(palette.window_backdrop())
            .constraints(if self.native_placed {
                // The outer 80%/80% bounds include the native frame. Keeping the
                // pre-placement client minimum here would clamp them by the frame.
                WindowConstraints {
                    min_width: None,
                    min_height: None,
                    max_width: None,
                    max_height: None,
                }
            } else {
                WindowConstraints {
                    min_width: Some(tokens::MIN_WINDOW_WIDTH.min(self.initial_size.width)),
                    min_height: Some(tokens::MIN_WINDOW_HEIGHT.min(self.initial_size.height)),
                    max_width: None,
                    max_height: None,
                }
            })
            .theme(match self.preferences().theme {
                ThemePreference::System => WindowTheme::System,
                ThemePreference::Dark => WindowTheme::Dark,
                ThemePreference::Light => WindowTheme::Light,
            });
        if self.native_placed {
            visuals
        } else {
            visuals.client_size(self.initial_size.width, self.initial_size.height)
        }
    }

    /// Convenience method equivalent to [`reduce`].
    pub fn reduce(&mut self, shared: &mut SharedState, message: Msg) -> Vec<Effect> {
        reduce(self, shared, message)
    }
}

/// Shell input wrapped by the root as `app::Msg::Shell`.
#[derive(Clone, Debug, PartialEq)]
pub enum Msg {
    /// Latest native client size in DIPs.
    WindowSizeChanged(WindowSize),
    /// Select All vaults, the virtual Default vault, or a named vault. The
    /// coordinator restores that scope's saved container path and RecordId.
    VaultSelected(Option<VaultKey>),
    /// Select a vault filter and return to the vault page.
    FilterSelected(VaultFilter),
    /// Show Settings in place of vault list/detail content.
    SettingsSelected,
    /// Vault selected an item; opens detail only in compact mode.
    OpenSelectedDetail,
    /// Explicit compact-detail Back action.
    Back,
    /// Immediately lock and request root dialog/reveal cleanup.
    Lock,
    /// Request the legacy profile dialog.
    ProfileRequested,
    /// Request the legacy vault switcher.
    VaultSwitcherRequested,
    /// Apply Settings-controlled visual preferences.
    SetVisualPreferences(VisualPreferences),
    /// Apply only the window material preference.
    SetMaterialPreference(MaterialPreference),
    /// Apply only the reduced-motion preference.
    SetReducedMotion(bool),
}

/// Operations the root performs after a reducer transition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect {
    /// Close dialogs and reset supporting sensitive UI. `SharedState` is
    /// already locked when this effect is returned.
    Lock,
    /// Forward the request to the root dialog service.
    OpenDialog(DialogRequest),
}

/// Applies one shell message. Size and preference messages remain available on
/// the lock screen; navigation and dialogs cannot change locked vault state.
pub fn reduce(state: &mut ShellState, shared: &mut SharedState, message: Msg) -> Vec<Effect> {
    match message {
        Msg::WindowSizeChanged(size) => {
            state.window_size = size;
            state.layout = LayoutMode::from_width(size.width);
            Vec::new()
        }
        Msg::SetVisualPreferences(preferences) => {
            state.preferences = preferences;
            Vec::new()
        }
        Msg::SetMaterialPreference(material) => {
            state.preferences.material = material;
            Vec::new()
        }
        Msg::SetReducedMotion(reduced_motion) => {
            state.preferences.reduced_motion = reduced_motion;
            Vec::new()
        }
        _ if shared.locked => Vec::new(),
        Msg::VaultSelected(vault) => {
            shared.active_vault = vault;
            // Keep the previous slots intact until the coordinator installs the
            // newly selected vault's persisted container path and selected ID.
            shared.page = AppPage::Vault;
            state.compact_pane = CompactPane::List;
            Vec::new()
        }
        Msg::FilterSelected(filter) => {
            shared.filter = filter;
            shared.container_path.clear();
            shared.page = AppPage::Vault;
            state.compact_pane = CompactPane::List;
            Vec::new()
        }
        Msg::SettingsSelected => {
            shared.page = AppPage::Settings;
            state.compact_pane = CompactPane::List;
            Vec::new()
        }
        Msg::OpenSelectedDetail => {
            state.open_selected_detail();
            Vec::new()
        }
        Msg::Back => {
            state.back();
            Vec::new()
        }
        Msg::Lock => {
            shared.lock();
            state.compact_pane = CompactPane::List;
            vec![Effect::Lock]
        }
        Msg::ProfileRequested => vec![Effect::OpenDialog(DialogRequest::Profile)],
        Msg::VaultSwitcherRequested => vec![Effect::OpenDialog(DialogRequest::VaultSwitcher)],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::passwords::contracts::{Collection, VaultSort};
    use crate::ui::passwords::hierarchy::NodeId;

    fn size(width: f64, height: f64) -> Msg {
        Msg::WindowSizeChanged(WindowSize { width, height })
    }

    #[test]
    fn exact_breakpoints_select_the_requested_layouts() {
        let mut state = ShellState::default();
        let mut shared = SharedState::default();
        for (width, expected) in [
            (1440.0, LayoutMode::Wide),
            (1280.0, LayoutMode::Wide),
            (1279.0, LayoutMode::Medium),
            (1040.0, LayoutMode::Medium),
            (1039.0, LayoutMode::Compact),
            (720.0, LayoutMode::Compact),
        ] {
            assert!(state.reduce(&mut shared, size(width, 900.0)).is_empty());
            assert_eq!(state.layout(), expected, "width: {width}");
            assert_eq!(state.window_size().width, width);
        }
    }

    #[test]
    fn initial_window_declaration_follows_system_and_stays_stable_across_resize() {
        fn assert_root_message_contract<T: std::fmt::Debug + Send + 'static>() {}
        assert_root_message_contract::<Msg>();

        let mut state = ShellState::default();
        let mut shared = SharedState::default();
        assert_eq!(
            state.initial_size(),
            WindowSize {
                width: 1440.0,
                height: 900.0,
            }
        );
        assert_eq!(state.preferences().theme, ThemePreference::System);
        assert_eq!(
            state.palette(),
            Palette::for_theme(MaterialPreference::Normal, ThemePreference::Light)
        );
        let initial = state.window_visuals();
        assert_eq!(
            initial,
            WindowVisuals::new()
                .backdrop(windows_reactor::WindowBackdrop::Mica)
                .client_size(1440.0, 900.0)
                .constraints(WindowConstraints {
                    min_width: Some(720.0),
                    min_height: Some(640.0),
                    max_width: None,
                    max_height: None,
                })
                .theme(WindowTheme::System)
        );
        assert_eq!(WINDOW_TITLE, "Passwords");

        let _ = state.reduce(&mut shared, size(900.0, 640.0));
        assert_eq!(state.window_visuals(), initial);
    }

    #[test]
    fn system_preference_tracks_native_scheme_and_explicit_choice_wins() {
        let mut state = ShellState::default();
        let mut shared = SharedState::default();
        for (system_theme, effective) in [
            (ColorScheme::Dark, ThemePreference::Dark),
            (ColorScheme::Light, ThemePreference::Light),
        ] {
            let _ = state.reduce(
                &mut shared,
                Msg::SetVisualPreferences(VisualPreferences {
                    theme: ThemePreference::System,
                    system_theme,
                    ..VisualPreferences::default()
                }),
            );
            assert_eq!(state.preferences().theme, ThemePreference::System);
            assert_eq!(state.palette().theme, effective);
        }
        let _ = state.reduce(
            &mut shared,
            Msg::SetVisualPreferences(VisualPreferences {
                theme: ThemePreference::Dark,
                system_theme: ColorScheme::Light,
                ..VisualPreferences::default()
            }),
        );
        assert_eq!(state.palette().theme, ThemePreference::Dark);
    }

    #[test]
    fn light_selection_preserves_the_original_palette_and_window_theme() {
        let mut state = ShellState::default();
        let mut shared = SharedState::default();
        let _ = state.reduce(
            &mut shared,
            Msg::SetVisualPreferences(VisualPreferences {
                material: MaterialPreference::Normal,
                reduced_motion: false,
                theme: ThemePreference::Light,
                system_theme: ColorScheme::Light,
            }),
        );

        assert_eq!(state.palette(), Palette::select(MaterialPreference::Normal));
        assert_eq!(
            state.window_visuals(),
            WindowVisuals::new()
                .backdrop(windows_reactor::WindowBackdrop::Mica)
                .client_size(1440.0, 900.0)
                .constraints(WindowConstraints {
                    min_width: Some(720.0),
                    min_height: Some(640.0),
                    max_width: None,
                    max_height: None,
                })
                .theme(WindowTheme::Light)
        );
    }

    #[test]
    fn compact_selection_opens_detail_and_back_preserves_selection() {
        let mut state = ShellState::new(900.0, 640.0);
        let mut shared = SharedState {
            selected_id: Some(42),
            active_vault: Some(VaultKey::Named("Private".to_string())),
            container_path: vec![NodeId("private:github".to_string())],
            ..SharedState::default()
        };
        let expected_path = shared.container_path.clone();

        let _ = state.reduce(&mut shared, Msg::OpenSelectedDetail);
        assert_eq!(state.compact_pane(), CompactPane::Detail);

        let _ = state.reduce(&mut shared, Msg::Back);
        assert_eq!(state.compact_pane(), CompactPane::List);
        assert_eq!(shared.selected_id, Some(42));
        assert_eq!(
            shared.active_vault,
            Some(VaultKey::Named("Private".to_string()))
        );
        assert_eq!(shared.container_path, expected_path);
    }

    #[test]
    fn open_detail_and_back_are_noops_when_both_panes_are_visible() {
        for width in [1040.0, 1280.0] {
            let mut state = ShellState::new(width, 900.0);
            let mut shared = SharedState::default();
            let _ = state.reduce(&mut shared, Msg::OpenSelectedDetail);
            assert_eq!(state.compact_pane(), CompactPane::List);
            let _ = state.reduce(&mut shared, Msg::Back);
            assert_eq!(state.compact_pane(), CompactPane::List);
        }
    }

    #[test]
    fn resizing_preserves_root_shared_state_and_compact_navigation() {
        let mut state = ShellState::new(900.0, 640.0);
        let mut shared = SharedState {
            selected_id: Some(7),
            search_query: "cloud".to_string(),
            filter: VaultFilter::Collection(Collection::Work),
            sort: VaultSort::RecentlyUsed,
            active_vault: Some(VaultKey::Default),
            container_path: vec![NodeId("default:ungrouped".to_string())],
            ..SharedState::default()
        };
        let expected_path = shared.container_path.clone();
        let _ = state.reduce(&mut shared, Msg::OpenSelectedDetail);

        for width in [1440.0, 1100.0, 720.0] {
            let _ = state.reduce(&mut shared, size(width, 800.0));
            assert_eq!(shared.selected_id, Some(7));
            assert_eq!(shared.search_query, "cloud");
            assert_eq!(shared.filter, VaultFilter::Collection(Collection::Work));
            assert_eq!(shared.sort, VaultSort::RecentlyUsed);
            assert_eq!(shared.active_vault, Some(VaultKey::Default));
            assert_eq!(shared.container_path, expected_path);
            assert_eq!(shared.page, AppPage::Vault);
            assert!(!shared.locked);
            assert_eq!(state.compact_pane(), CompactPane::Detail);
        }
    }

    #[test]
    fn filters_and_settings_update_scoped_navigation() {
        let mut state = ShellState::new(900.0, 640.0);
        let mut shared = SharedState {
            active_vault: Some(VaultKey::Named("Private".to_string())),
            container_path: vec![NodeId("private:github".to_string())],
            ..SharedState::default()
        };
        let _ = state.reduce(&mut shared, Msg::OpenSelectedDetail);
        let _ = state.reduce(
            &mut shared,
            Msg::FilterSelected(VaultFilter::Collection(Collection::Personal)),
        );
        assert_eq!(shared.filter, VaultFilter::Collection(Collection::Personal));
        assert_eq!(
            shared.active_vault,
            Some(VaultKey::Named("Private".to_string()))
        );
        assert!(shared.container_path.is_empty());
        assert_eq!(shared.page, AppPage::Vault);
        assert_eq!(state.compact_pane(), CompactPane::List);

        let _ = state.reduce(&mut shared, Msg::SettingsSelected);
        assert_eq!(shared.page, AppPage::Settings);
        let _ = state.reduce(&mut shared, Msg::FilterSelected(VaultFilter::Favorites));
        assert_eq!(shared.filter, VaultFilter::Favorites);
        assert_eq!(shared.page, AppPage::Vault);
    }

    #[test]
    fn vault_selection_leaves_restore_slots_for_the_coordinator() {
        let mut state = ShellState::new(900.0, 640.0);
        let previous_path = vec![NodeId("private:github".to_string())];
        let mut shared = SharedState {
            selected_id: Some(42),
            active_vault: Some(VaultKey::Named("Private".to_string())),
            container_path: previous_path.clone(),
            search_query: "git".to_string(),
            filter: VaultFilter::Codes,
            page: AppPage::Settings,
            ..SharedState::default()
        };
        let _ = state.reduce(&mut shared, Msg::OpenSelectedDetail);

        let _ = state.reduce(&mut shared, Msg::VaultSelected(None));

        assert_eq!(shared.active_vault, None);
        assert_eq!(shared.selected_id, Some(42));
        assert_eq!(shared.container_path, previous_path);
        assert_eq!(shared.search_query, "git");
        assert_eq!(shared.filter, VaultFilter::Codes);
        assert_eq!(shared.page, AppPage::Vault);
        assert_eq!(state.compact_pane(), CompactPane::List);
    }

    #[test]
    fn lock_is_immediate_and_blocks_navigation_and_dialogs() {
        let mut state = ShellState::new(900.0, 640.0);
        let mut shared = SharedState::default();
        let _ = state.reduce(&mut shared, Msg::OpenSelectedDetail);
        assert_eq!(state.reduce(&mut shared, Msg::Lock), vec![Effect::Lock]);
        assert!(shared.locked);
        assert_eq!(state.compact_pane(), CompactPane::List);

        assert!(state.reduce(&mut shared, Msg::Lock).is_empty());
        assert!(state.reduce(&mut shared, Msg::ProfileRequested).is_empty());
        assert!(state
            .reduce(&mut shared, Msg::FilterSelected(VaultFilter::Passkeys))
            .is_empty());
        assert_eq!(shared.filter, VaultFilter::AllItems);

        // Platform observations and preference updates still apply while locked.
        let _ = state.reduce(&mut shared, size(1440.0, 900.0));
        let _ = state.reduce(&mut shared, Msg::SetReducedMotion(true));
        assert_eq!(state.layout(), LayoutMode::Wide);
        assert!(state.preferences().reduced_motion);
    }

    #[test]
    fn settings_can_update_material_and_motion_through_root_messages() {
        let mut state = ShellState::default();
        let mut shared = SharedState::default();
        let _ = state.reduce(
            &mut shared,
            Msg::SetVisualPreferences(VisualPreferences {
                material: MaterialPreference::Opaque,
                reduced_motion: true,
                theme: ThemePreference::Dark,
                system_theme: ColorScheme::Dark,
            }),
        );
        assert_eq!(state.preferences().material, MaterialPreference::Opaque);
        assert_eq!(state.motion(), Motion::select(true));

        let _ = state.reduce(
            &mut shared,
            Msg::SetMaterialPreference(MaterialPreference::ContrastSafe),
        );
        let _ = state.reduce(&mut shared, Msg::SetReducedMotion(false));
        assert_eq!(
            state.preferences().material,
            MaterialPreference::ContrastSafe
        );
        assert_eq!(state.preferences().theme, ThemePreference::Dark);
        assert_eq!(
            state.palette(),
            Palette::select(MaterialPreference::ContrastSafe)
        );
        assert_eq!(state.motion(), Motion::select(false));
    }
}
