//! Root component, dependency wiring and atomic application-wide transitions.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;
use windows_reactor::*;
use wsecret_core::Zeroizing;

use super::codes::CodeIndex;
use super::hierarchy::RecordId;

use crate::ui::passwords::contracts::{
    DialogRequest, InactivityClock, InactivityService, SharedState, VaultItem, VaultItemId,
    WebsiteService,
};
use crate::ui::passwords::design::{MaterialPreference, ThemePreference};
use crate::ui::passwords::services::{RealVaultStore, SystemWebsite};
use crate::ui::passwords::shell::{
    self, NavigationCounts, ShellContent, ShellState, VisualPreferences,
};
use crate::ui::passwords::supporting::{self, SupportingModel};
use crate::ui::passwords::vault::{self, VaultModel};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DemoState {
    Initial,
    Detail,
    Editor,
    Locked,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PrototypeOptions {
    pub width: f64,
    pub height: f64,
    pub demo_state: DemoState,
    pub hold_ms: u64,
    /// Fictional fixtures are opt-in; the normal app uses the real store.
    pub demo: bool,
    pub store_path: Option<PathBuf>,
    /// Normal launches use 80%/80% of the work area; --size overrides this.
    pub screen_relative: bool,
}

impl Default for PrototypeOptions {
    fn default() -> Self {
        Self {
            width: 1440.0,
            height: 900.0,
            demo_state: DemoState::Initial,
            hold_ms: 0,
            demo: true,
            store_path: None,
            screen_relative: true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ClipboardCopy {
    serial: u64,
    stamp: [u8; 20],
}

#[derive(Debug, Default)]
struct ClipboardState {
    latest_serial: u64,
    current: Option<ClipboardCopy>,
}

impl ClipboardState {
    fn begin_copy(&mut self) -> u64 {
        self.latest_serial = self.latest_serial.wrapping_add(1);
        self.latest_serial
    }

    fn finish_copy(&mut self, copy: ClipboardCopy) -> bool {
        if copy.serial != self.latest_serial {
            return false;
        }
        self.current = Some(copy);
        true
    }

    fn is_latest(&self, serial: u64) -> bool {
        serial == self.latest_serial
    }

    fn should_clear(&self, copy: ClipboardCopy) -> bool {
        copy.serial == self.latest_serial && self.current == Some(copy)
    }

    fn fail_copy(&mut self, serial: u64) -> Option<ClipboardCopy> {
        if self.is_latest(serial) {
            self.current.take()
        } else {
            None
        }
    }

    fn finish_clear(&mut self, copy: ClipboardCopy) -> bool {
        if !self.should_clear(copy) {
            return false;
        }
        self.current = None;
        true
    }

    fn take_for_lock(&mut self) -> Option<ClipboardCopy> {
        // Also invalidate a copy operation which has not reported its stamp yet.
        self.latest_serial = self.latest_serial.wrapping_add(1);
        self.current.take()
    }
}

fn confirm_capture_exclusion(
    demo_mode: bool,
    probe: impl FnOnce() -> Result<u32, String>,
) -> Result<(), String> {
    if demo_mode {
        return Ok(());
    }
    probe().map(|_| ()).map_err(|reason| {
        format!(
            "Screenshot protection (WDA_EXCLUDEFROMCAPTURE) could not be confirmed ({reason}), \
             so Passwords will not show secrets. Retry after the window finishes opening; if \
             this keeps failing, update Windows (the API needs Windows 10 2004 or later), or \
             use `wsecret show`/`wsecret dump` from a terminal."
        )
    })
}

fn protect_passwords_window() -> Result<u32, String> {
    crate::sys::exclude_from_capture(crate::sys::find_own_window(Some(shell::WINDOW_TITLE)))
}

#[derive(Debug)]
pub enum Msg {
    QuickToggle,
    QuickFocus,
    QuickSearch(String),
    QuickChoose(super::hierarchy::NodeId),
    HotkeyPoll,
    Shell(shell::Msg),
    Vault(vault::Msg),
    Supporting(supporting::Msg),
    RestoreDialogFocus(DialogRequest),
    ApplyDialogFocus(DialogRequest),
    ApplyListFocus,
    RestoreOverflowFocus,
    ApplyOverflowFocus,
    FocusActiveDialog,
    FocusPassphrase(u8),
    RestoreNativeSelection,
    PositionWindow(u8),
    ColorSchemeChanged(ColorScheme),
    InactivityTick,
    HelloProbeFinished {
        generation: u64,
        result: Result<wsecret_ops::hello::Status, String>,
    },
    HelloEnrolFinished {
        generation: u64,
        result: Result<wsecret_ops::hello::Enrolment, String>,
    },
    HelloDisableFinished {
        generation: u64,
        result: Result<wsecret_ops::hello::Removed, String>,
    },
    UnlockFinished {
        generation: u64,
        result: Result<RealVaultStore, String>,
    },
    ClipboardCopyFinished {
        serial: u64,
        result: Result<[u8; 20], String>,
    },
    ClipboardClearDue {
        serial: u64,
        stamp: [u8; 20],
    },
    ClipboardClearFinished {
        serial: u64,
        stamp: [u8; 20],
    },
    CodeMaterialFinished {
        generation: u64,
        result: BTreeMap<RecordId, Result<Zeroizing<Vec<u8>>, String>>,
    },
    SaveFinished {
        generation: u64,
        previous_id: VaultItemId,
        result: Result<VaultItem, String>,
    },
    CloseRequested,
}

#[derive(Debug)]
pub struct PasswordsApp {
    pub shared: SharedState,
    quick_saved: Option<SharedState>,
    quick_query: String,
    quick_input: ElementRef<TextBox>,
    hotkey_failed: bool,
    hotkey_event: std::sync::Arc<std::sync::atomic::AtomicU8>,
    demo_mode: bool,
    store_generation: u64,
    shell: ShellState,
    vault: VaultModel,
    supporting: SupportingModel,
    passphrase_input: ElementRef<PasswordBox>,
    clipboard: ClipboardState,
    website: SystemWebsite,
    inactivity: InactivityClock,
    platform_preferences: crate::ui::passwords::sys::PlatformPreferences,
    native_rows: Vec<VaultItemId>,
    native_selected_id: Option<VaultItemId>,
    native_selection_ready: bool,
    focus_passphrase_on_next_update: bool,
    dialog_focus_request: Option<DialogRequest>,
    dialog_focus_nonce: u64,
    focus_on_open_pending: bool,
}

impl PasswordsApp {
    fn schedule_hello_probe(context: &ComponentContext<Self>, generation: u64, path: PathBuf) {
        context.spawn_background(move |_| Msg::HelloProbeFinished {
            generation,
            result: crate::vault::hello_probe(&path),
        });
    }

    fn schedule_code_material(
        context: &ComponentContext<Self>,
        generation: u64,
        session: std::sync::Arc<crate::vault::Session>,
        index: CodeIndex,
    ) {
        context.spawn_background(move |_| Msg::CodeMaterialFinished {
            generation,
            result: super::services::load_code_material(&session, &index),
        });
    }

    fn schedule_passphrase_focus(context: &ComponentContext<Self>, attempt: u8) {
        context.spawn_background(move |_| {
            std::thread::sleep(Duration::from_millis(100));
            Msg::FocusPassphrase(attempt)
        });
    }

    fn schedule_hotkey_poll(context: &ComponentContext<Self>) {
        context.spawn_background(|_| {
            std::thread::sleep(Duration::from_millis(100));
            Msg::HotkeyPoll
        });
    }
    fn schedule_inactivity_tick(context: &ComponentContext<Self>) {
        context.spawn_background(|_| {
            std::thread::sleep(Duration::from_secs(1));
            Msg::InactivityTick
        });
    }

    fn schedule_clipboard_clear(context: &ComponentContext<Self>, copy: ClipboardCopy) {
        context.spawn_background(move |_| {
            std::thread::sleep(Duration::from_millis(u64::from(
                wsecret_ops::clipboard::CLEAR_AFTER_MS,
            )));
            Msg::ClipboardClearDue {
                serial: copy.serial,
                stamp: copy.stamp,
            }
        });
    }

    fn clear_clipboard(context: &ComponentContext<Self>, copy: ClipboardCopy) {
        context.spawn_background(move |_| {
            let _ = wsecret_ops::clipboard::clear_if_unchanged(&copy.stamp);
            Msg::ClipboardClearFinished {
                serial: copy.serial,
                stamp: copy.stamp,
            }
        });
    }

    fn schedule_capture_close(input: &PrototypeOptions, context: &ComponentContext<Self>) {
        if input.hold_ms > 0 {
            let delay = Duration::from_millis(input.hold_ms);
            context.spawn_background(move |_| {
                std::thread::sleep(delay);
                Msg::CloseRequested
            });
        }
    }

    fn apply_visual_preferences(&mut self, material: MaterialPreference, reduced_motion: bool) {
        let _ = self.shell.reduce(
            &mut self.shared,
            shell::Msg::SetVisualPreferences(VisualPreferences {
                material,
                reduced_motion,
                theme: self.shell.preferences().theme,
                system_theme: self.shell.preferences().system_theme,
            }),
        );
        let _ = self
            .supporting
            .update(supporting::Msg::MaterialChanged(Some(
                supporting::material_index(material),
            )));
        let _ = self
            .supporting
            .update(supporting::Msg::ReducedMotionChanged(reduced_motion));
    }

    fn apply_theme_preference(&mut self, theme: ThemePreference) {
        let preferences = self.shell.preferences();
        let _ = self.shell.reduce(
            &mut self.shared,
            shell::Msg::SetVisualPreferences(VisualPreferences {
                theme,
                ..preferences
            }),
        );
    }

    fn finish_hello_operation_error(&mut self, error: String, context: &ComponentContext<Self>) {
        self.supporting.set_hello_busy(false);
        self.supporting.set_hello_status(Some(error));
        if let Some(path) = self.vault.store().real_path() {
            Self::schedule_hello_probe(context, self.store_generation, path);
        }
    }

    fn synchronize_platform_preferences(&mut self) {
        let current = crate::ui::passwords::sys::current();
        if current == self.platform_preferences {
            return;
        }
        self.platform_preferences = current;
        let material = if current.high_contrast {
            MaterialPreference::ContrastSafe
        } else {
            MaterialPreference::Normal
        };
        self.apply_visual_preferences(material, current.reduced_motion);
    }

    fn lock_now(&mut self, context: Option<&ComponentContext<Self>>) {
        if let Some(copy) = self.clipboard.take_for_lock() {
            // No newer copy can belong to this generation yet. The clear itself
            // runs in the background and still verifies the clipboard contents.
            wsecret_ops::clipboard::forget_pending();
            if let Some(context) = context {
                Self::clear_clipboard(context, copy);
            }
        }
        self.quick_saved = None;
        self.quick_query.clear();
        self.store_generation = self.store_generation.wrapping_add(1);
        if !self.demo_mode {
            self.focus_passphrase_on_next_update = true;
            let path = self
                .vault
                .store()
                .real_path()
                .unwrap_or_else(|| wsecret_core::store::default_path().unwrap_or_default());
            // Dropping the real store releases its wiped session key and values.
            self.vault = VaultModel::with_store(RealVaultStore::locked(path));
        }
        self.vault.lock(&mut self.shared);
        self.supporting.on_lock();
        self.shell.back();
        self.inactivity.record_activity();
    }

    fn guard_secret_transition(&mut self, context: &ComponentContext<Self>) {
        if self.demo_mode || self.shared.locked {
            return;
        }
        if let Err(error) = confirm_capture_exclusion(false, protect_passwords_window) {
            // A WinUI HWND can be recreated without its old display affinity.
            // Evict the open store rather than letting the next transition paint it.
            self.lock_now(Some(context));
            self.supporting.report_unlock_error(error);
        }
    }

    fn unlock_demo(&mut self) {
        self.vault.unlock(&mut self.shared);
        self.supporting.on_unlock();
        self.inactivity.record_activity();
    }

    fn open_dialog(&mut self, request: DialogRequest, context: Option<&ComponentContext<Self>>) {
        self.dialog_focus_request = None;
        self.focus_on_open_pending = true;
        let prefix = matches!(&request, DialogRequest::NewItem)
            .then(|| self.vault.creation_prefix(&self.shared));
        let effects = self.supporting.open_with_prefix(
            request,
            self.vault.store().items(),
            prefix.as_deref(),
        );
        self.handle_supporting_effects(effects, context);
    }

    fn open_dialog_with_context(
        &mut self,
        request: DialogRequest,
        context: &ComponentContext<Self>,
    ) {
        self.open_dialog(request, Some(context));
        context.spawn_background(|_| {
            std::thread::sleep(Duration::from_millis(500));
            Msg::FocusActiveDialog
        });
    }

    fn handle_vault_effects(
        &mut self,
        effects: Vec<vault::Effect>,
        context: &ComponentContext<Self>,
    ) {
        for effect in effects {
            match effect {
                vault::Effect::OpenDialog(request) => {
                    self.open_dialog_with_context(request, context)
                }
                vault::Effect::CopyText { text, .. } => {
                    let text = wsecret_core::Zeroizing::new(text);
                    let serial = self.clipboard.begin_copy();
                    context.spawn_background(move |_| Msg::ClipboardCopyFinished {
                        serial,
                        result: wsecret_ops::clipboard::copy(&text),
                    });
                    context.spawn_background(|_| {
                        std::thread::sleep(Duration::from_millis(100));
                        Msg::RestoreOverflowFocus
                    });
                }
                vault::Effect::OpenWebsite { website, .. } => {
                    match self.website.open_website(&website) {
                        Ok(()) => self.vault.clear_action_error(),
                        Err(error) => self
                            .vault
                            .report_action_error(format!("Website could not be opened: {error}")),
                    }
                    context.spawn_background(|_| {
                        std::thread::sleep(Duration::from_millis(100));
                        Msg::RestoreOverflowFocus
                    });
                }
                vault::Effect::CompleteNoticeAfter { notice_id, delay } => {
                    context.spawn_background(move |_| {
                        std::thread::sleep(delay);
                        Msg::Vault(vault::Msg::CompleteNotice(notice_id))
                    });
                }
            }
        }
    }

    fn handle_supporting_effects(
        &mut self,
        effects: Vec<supporting::Effect>,
        context: Option<&ComponentContext<Self>>,
    ) {
        for effect in effects {
            if matches!(
                &effect,
                supporting::Effect::UnlockWithPassphrase(_) | supporting::Effect::UnlockWithHello
            ) {
                if let Err(error) =
                    confirm_capture_exclusion(self.demo_mode, protect_passwords_window)
                {
                    self.supporting.report_unlock_error(error);
                    continue;
                }
            }
            match effect {
                supporting::Effect::SaveItem(item) => {
                    if let Some(session) = self.vault.store().real_connection() {
                        let Some(context) = context else {
                            self.vault.report_action_error(
                                "Background save is unavailable in this state.".to_string(),
                            );
                            continue;
                        };
                        let generation = self.store_generation;
                        let previous_id = item.id;
                        context.spawn_background(move |_| Msg::SaveFinished {
                            generation,
                            previous_id,
                            result: RealVaultStore::commit(session, item),
                        });
                    } else {
                        let is_new = item.id == 0;
                        match self.vault.save_draft(&mut self.shared, item) {
                            Ok(_) if is_new => self.shell.open_selected_detail(),
                            Ok(_) => {}
                            Err(error) => self
                                .vault
                                .report_action_error(format!("Could not save the item: {error:?}")),
                        }
                    }
                }
                supporting::Effect::UnlockWithPassphrase(passphrase) => {
                    if let (Some(path), Some(context)) = (self.vault.store().real_path(), context) {
                        let generation = self.store_generation;
                        context.spawn_background(move |_| Msg::UnlockFinished {
                            generation,
                            result: RealVaultStore::open(path, passphrase.into_bytes()),
                        });
                    }
                }
                supporting::Effect::UnlockWithHello => {
                    if let (Some(path), Some(context)) = (self.vault.store().real_path(), context) {
                        let generation = self.store_generation;
                        let hwnd = crate::sys::find_own_window(Some("Passwords"));
                        let hwnd = (hwnd != crate::sys::NO_HWND).then_some(hwnd);
                        context.spawn_background(move |_| Msg::UnlockFinished {
                            generation,
                            result: crate::vault::hello_unlock(&path, hwnd)
                                .and_then(RealVaultStore::from_session),
                        });
                    }
                }
                supporting::Effect::SetAutoLockTimeout(timeout) => {
                    self.shared.auto_lock_timeout = timeout;
                    self.inactivity.set_timeout(timeout);
                    self.inactivity.record_activity();
                }
                supporting::Effect::SetMaterialPreference(material) => {
                    let reduced = self.shell.preferences().reduced_motion;
                    self.apply_visual_preferences(material, reduced);
                }
                supporting::Effect::SetReducedMotion(reduced) => {
                    let material = self.shell.preferences().material;
                    self.apply_visual_preferences(material, reduced);
                }
                supporting::Effect::SetThemePreference(theme) => {
                    self.apply_theme_preference(theme);
                }
                supporting::Effect::ApplyRootMapping { root, vault } => {
                    let _ = self.vault.apply_mapping(root, vault);
                    if let (Some(context), Some((session, index))) =
                        (context, self.vault.code_material_request())
                    {
                        Self::schedule_code_material(
                            context,
                            self.store_generation,
                            session,
                            index,
                        );
                    }
                }
                supporting::Effect::UseAutomaticMappings => {
                    let _ = self.vault.use_automatic_mappings();
                    if let (Some(context), Some((session, index))) =
                        (context, self.vault.code_material_request())
                    {
                        Self::schedule_code_material(
                            context,
                            self.store_generation,
                            session,
                            index,
                        );
                    }
                }
                supporting::Effect::EnrolHello => {
                    if let (Some(session), Some(context)) =
                        (self.vault.store().real_connection(), context)
                    {
                        let generation = self.store_generation;
                        let hwnd = crate::sys::find_own_window(Some("Passwords"));
                        let hwnd = (hwnd != crate::sys::NO_HWND).then_some(hwnd);
                        context.spawn_background(move |_| Msg::HelloEnrolFinished {
                            generation,
                            result: crate::vault::enrol_hello(&session, hwnd),
                        });
                    } else {
                        self.supporting.set_hello_busy(false);
                        self.supporting.set_hello_status(Some(
                            "Unlock with your passphrase before enabling Windows Hello."
                                .to_string(),
                        ));
                    }
                }
                supporting::Effect::DisableHello => {
                    if let (Some(session), Some(context)) =
                        (self.vault.store().real_connection(), context)
                    {
                        let generation = self.store_generation;
                        context.spawn_background(move |_| Msg::HelloDisableFinished {
                            generation,
                            result: crate::vault::remove_hello(&session),
                        });
                    } else {
                        self.supporting.set_hello_busy(false);
                        self.supporting.set_hello_status(Some(
                            "Unlock with your passphrase before changing Windows Hello."
                                .to_string(),
                        ));
                    }
                }
                supporting::Effect::LockNow => self.lock_now(context),
                supporting::Effect::UnlockDemo => self.unlock_demo(),
                // Native invoking buttons own and open these attached flyouts.
                supporting::Effect::ShowProfileFlyout
                | supporting::Effect::ShowVaultSwitcherFlyout => {}
            }
        }
    }

    fn navigation_counts(&self) -> NavigationCounts {
        let counts = self.vault.scoped_counts(&self.shared);
        NavigationCounts {
            all_items: counts.all_items,
            favorites: counts.favorites,
            passkeys: counts.passkeys,
            passwords: counts.passwords,
            codes: counts.codes,
            secure_notes: counts.secure_notes,
            personal: counts.personal,
            work: counts.work,
        }
    }
}

impl Component for PasswordsApp {
    type Input = PrototypeOptions;
    type Message = Msg;

    fn create(input: &Self::Input, context: &ComponentContext<Self>) -> Self {
        Self::schedule_capture_close(input, context);
        Self::schedule_hotkey_poll(context);
        Self::schedule_inactivity_tick(context);

        let platform_preferences = crate::ui::passwords::sys::current();
        let (width, height) = if input.screen_relative {
            crate::ui::passwords::sys::default_client_size().unwrap_or((input.width, input.height))
        } else {
            (input.width, input.height)
        };
        if input.screen_relative {
            context.spawn_background(|_| {
                std::thread::sleep(Duration::from_millis(100));
                Msg::PositionWindow(0)
            });
        }
        let store_path = input
            .store_path
            .clone()
            .unwrap_or_else(|| wsecret_core::store::default_path().unwrap_or_default());
        let vault = if input.demo {
            VaultModel::new()
        } else {
            Self::schedule_hello_probe(context, 0, store_path.clone());
            VaultModel::with_store(RealVaultStore::locked(store_path))
        };
        if !input.demo {
            Self::schedule_passphrase_focus(context, 0);
        }
        let mut supporting = SupportingModel::default();
        supporting.set_real_mode(!input.demo);
        let mut app = Self {
            shared: SharedState::default(),
            demo_mode: input.demo,
            store_generation: 0,
            shell: ShellState::new(width, height),
            vault,
            supporting,
            quick_saved: None,
            quick_query: String::new(),
            quick_input: ElementRef::new(),
            hotkey_failed: false,
            hotkey_event: Default::default(),
            passphrase_input: ElementRef::new(),
            clipboard: ClipboardState::default(),
            website: SystemWebsite,
            inactivity: InactivityClock::new(Duration::from_secs(5 * 60)),
            platform_preferences,
            native_rows: Vec::new(),
            native_selected_id: None,
            native_selection_ready: false,
            focus_passphrase_on_next_update: false,
            dialog_focus_request: None,
            dialog_focus_nonce: 0,
            focus_on_open_pending: false,
        };
        app.apply_visual_preferences(
            if platform_preferences.high_contrast {
                MaterialPreference::ContrastSafe
            } else {
                MaterialPreference::Normal
            },
            platform_preferences.reduced_motion,
        );
        app.vault.reconcile_selection(&mut app.shared);
        if input.demo {
            match input.demo_state {
                DemoState::Initial | DemoState::Detail => {}
                DemoState::Editor => {
                    app.open_dialog_with_context(DialogRequest::EditItem(1), context)
                }
                DemoState::Locked => app.lock_now(None),
            }
            if input.demo_state == DemoState::Detail {
                app.shell.open_selected_detail();
            }
        } else {
            app.shared.locked = true;
            app.supporting.on_lock();
        }
        app
    }

    fn update(&mut self, message: Self::Message, context: &ComponentContext<Self>) {
        let secret_transition = matches!(
            &message,
            Msg::QuickToggle
                | Msg::QuickFocus
                | Msg::QuickSearch(_)
                | Msg::QuickChoose(_)
                | Msg::Shell(_)
                | Msg::Vault(_)
                | Msg::Supporting(_)
                | Msg::CodeMaterialFinished { .. }
                | Msg::SaveFinished { .. }
                | Msg::PositionWindow(_)
                | Msg::ColorSchemeChanged(_)
        );
        if secret_transition {
            self.guard_secret_transition(context);
        }
        if !matches!(message, Msg::InactivityTick | Msg::HotkeyPoll | Msg::QuickFocus | Msg::CloseRequested) {
            self.inactivity.record_activity();
        }
        let opens_detail = matches!(
            &message,
            Msg::Vault(
                vault::Msg::SelectItem(_)
                    | vault::Msg::SelectVisible(_)
                    | vault::Msg::OpenContainer(_),
            )
        );
        let list_transition = matches!(
            &message,
            Msg::Shell(
                shell::Msg::Back | shell::Msg::FilterSelected(_) | shell::Msg::WindowSizeChanged(_)
            )
        );
        if matches!(&message, Msg::Vault(vault::Msg::NewItem | vault::Msg::EditItem(_))) {
            self.quick_saved = None;
            self.quick_query.clear();
        }
        match message {
            Msg::QuickFocus => {
                if self.quick_saved.is_some() { let _ = self.quick_input.request_focus(); }
            }
            Msg::HotkeyPoll => {
                match self.hotkey_event.swap(0, std::sync::atomic::Ordering::Relaxed) {
                    1 => self.update(Msg::QuickToggle, context),
                    2 => self.hotkey_failed = true,
                    _ => {},
                }
                Self::schedule_hotkey_poll(context);
            }

            Msg::QuickToggle => {
                if let Some(saved) = self.quick_saved.take() {
                    self.shared = saved;
                    let _ = self.vault.update(&mut self.shared, vault::Msg::HidePassword);
                    self.quick_query.clear();
                } else if !self.shared.locked && self.supporting.active_dialog().is_none() {
                    self.quick_saved = Some(self.shared.clone());
                    context.spawn_background(|_| { std::thread::sleep(Duration::from_millis(100)); Msg::QuickFocus });
                    self.quick_query.clear();
                    self.shared.active_vault = None;
                    self.shared.filter = super::contracts::VaultFilter::AllItems;
                    self.shared.page = super::contracts::AppPage::Vault;
                    let _ = self.vault.update(&mut self.shared, vault::Msg::Search(String::new()));
                }
            }
            Msg::QuickSearch(query) => {
                if self.quick_saved.is_some() && !self.shared.locked {
                    self.quick_query = query.clone();
                    let _ = self.vault.update(&mut self.shared, vault::Msg::Search(query));
                    let candidates = self.vault.search_candidates(&self.shared);
                    if let [candidate] = candidates.as_slice() {
                        let _ = self.vault.update(&mut self.shared, vault::Msg::OpenContainer(candidate.id.clone()));
                    }
                }
            }
            Msg::QuickChoose(id) => {
                if self.quick_saved.is_some() && !self.shared.locked {
                    let _ = self.vault.update(&mut self.shared, vault::Msg::OpenContainer(id));
                }
            }
            Msg::Shell(message) => {
                let vault_selection = match &message {
                    shell::Msg::VaultSelected(vault) => Some(vault.clone()),
                    _ => None,
                };
                let effects = self.shell.reduce(&mut self.shared, message);
                if let Some(vault) = vault_selection {
                    self.vault.select_vault(&mut self.shared, vault);
                }
                self.vault.reconcile_selection(&mut self.shared);
                for effect in effects {
                    match effect {
                        shell::Effect::Lock => self.lock_now(Some(context)),
                        shell::Effect::OpenDialog(request) => {
                            self.open_dialog_with_context(request, context)
                        }
                    }
                }
                if list_transition
                    && self.shell.layout() == shell::LayoutMode::Compact
                    && self.shell.compact_pane() == shell::CompactPane::List
                {
                    context.spawn_background(|_| {
                        std::thread::sleep(Duration::from_millis(100));
                        Msg::ApplyListFocus
                    });
                }
            }
            Msg::Vault(vault::Msg::SelectVisible(index)) if !self.shared.locked => {
                // Resolve against the rows published to native ListView, not a
                // newer search/filter/sort result that may reuse the same index.
                if let Some(id) = index.and_then(|index| self.native_rows.get(index).copied()) {
                    let effects = self
                        .vault
                        .update(&mut self.shared, vault::Msg::SelectItem(id));
                    self.handle_vault_effects(effects, context);
                    if opens_detail {
                        self.shell.open_selected_detail();
                    }
                }
            }
            Msg::Vault(message) if !self.shared.locked => {
                let effects = self.vault.update(&mut self.shared, message);
                self.handle_vault_effects(effects, context);
                if opens_detail {
                    self.shell.open_selected_detail();
                }
            }
            Msg::Vault(_) => {}
            Msg::Supporting(message) => {
                let effects = self.supporting.update(message);
                self.handle_supporting_effects(effects, Some(context));
            }
            Msg::HelloProbeFinished { generation, result }
                if generation == self.store_generation =>
            {
                let usable = result.is_ok_and(|status| status.usable());
                self.supporting.set_hello_available(usable);
                self.supporting.set_hello_enrolled(usable);
            }
            Msg::HelloProbeFinished { .. } => {}
            Msg::HelloEnrolFinished { generation, result }
                if generation == self.store_generation =>
            {
                match result {
                    Ok(_) => {
                        self.supporting.set_hello_busy(false);
                        self.supporting.set_hello_enrolled(true);
                        self.supporting.set_hello_available(true);
                        self.supporting.set_hello_status(Some(
                            "Windows Hello is enabled for this vault.".to_string(),
                        ));
                    }
                    Err(error) => self.finish_hello_operation_error(error, context),
                }
            }
            Msg::HelloEnrolFinished { .. } => {}
            Msg::HelloDisableFinished { generation, result }
                if generation == self.store_generation =>
            {
                match result {
                    Ok(_) => {
                        self.supporting.set_hello_busy(false);
                        self.supporting.set_hello_enrolled(false);
                        self.supporting.set_hello_available(false);
                        self.supporting.set_hello_status(Some(
                            "Windows Hello is disabled for this vault. Use your passphrase next time."
                                .to_string(),
                        ));
                    }
                    Err(error) => self.finish_hello_operation_error(error, context),
                }
            }
            Msg::HelloDisableFinished { .. } => {}
            Msg::UnlockFinished { generation, result } if generation == self.store_generation => {
                // The HWND may have been recreated while the KDF or Hello gesture
                // was in flight. Do not install the opened store without a fresh
                // apply/read-back; dropping `store` wipes the uninstalled session.
                let result = result.and_then(|store| {
                    confirm_capture_exclusion(self.demo_mode, protect_passwords_window)
                        .map(|()| store)
                });
                match result {
                    Ok(store) => {
                        self.store_generation = self.store_generation.wrapping_add(1);
                        self.vault = VaultModel::with_store(store);
                        self.shared.page = crate::ui::passwords::contracts::AppPage::Vault;
                        self.vault.unlock(&mut self.shared);
                        self.supporting.on_unlock();
                        if let Some((session, index)) = self.vault.code_material_request() {
                            Self::schedule_code_material(
                                context,
                                self.store_generation,
                                session,
                                index,
                            );
                        }
                        if let Some(path) = self.vault.store().real_path() {
                            Self::schedule_hello_probe(context, self.store_generation, path);
                        }
                        self.inactivity.record_activity();
                    }
                    Err(error) => {
                        self.shared.locked = true;
                        self.focus_passphrase_on_next_update = !self.demo_mode;
                        self.supporting.report_unlock_error(error);
                    }
                }
            }
            Msg::UnlockFinished { .. } => {}
            Msg::ClipboardCopyFinished { serial, result } => match result {
                Ok(stamp) => {
                    let copy = ClipboardCopy { serial, stamp };
                    let current = self.clipboard.finish_copy(copy);
                    Self::schedule_clipboard_clear(context, copy);
                    if current {
                        wsecret_ops::clipboard::remember_pending(stamp);
                        self.vault.clear_action_error();
                    } else if self.shared.locked {
                        // Lock invalidated an in-flight copy before its stamp was
                        // known. Remove that late copy now, without waiting 30 s.
                        Self::clear_clipboard(context, copy);
                    }
                }
                Err(error) => {
                    if self.clipboard.is_latest(serial) && !self.shared.locked {
                        self.vault
                            .report_action_error(format!("Copy failed: {error}"));
                        if let Some(previous) = self.clipboard.fail_copy(serial) {
                            // Starting this copy retired the previous timer. If the
                            // replacement failed, do not leave the old secret behind.
                            wsecret_ops::clipboard::forget_pending();
                            Self::clear_clipboard(context, previous);
                        }
                    }
                }
            },
            Msg::ClipboardClearDue { serial, stamp } => {
                let copy = ClipboardCopy { serial, stamp };
                if self.clipboard.should_clear(copy) {
                    Self::clear_clipboard(context, copy);
                }
            }
            Msg::ClipboardClearFinished { serial, stamp } => {
                if self.clipboard.finish_clear(ClipboardCopy { serial, stamp }) {
                    // A stale completion must not forget a newer pending stamp.
                    wsecret_ops::clipboard::forget_pending();
                }
            }
            Msg::CodeMaterialFinished { generation, result }
                if generation == self.store_generation && !self.shared.locked =>
            {
                self.vault
                    .rebuild_code_runtime(result, wsecret_core::totp::unix_now());
            }
            Msg::CodeMaterialFinished { .. } => {}
            Msg::SaveFinished {
                generation,
                previous_id,
                result,
            } if generation == self.store_generation && !self.shared.locked => match result {
                Ok(item) => {
                    self.vault.merge_item(&mut self.shared, previous_id, item);
                    if let Some((session, index)) = self.vault.code_material_request() {
                        Self::schedule_code_material(
                            context,
                            self.store_generation,
                            session,
                            index,
                        );
                    }
                    self.shell.open_selected_detail();
                }
                Err(error) => {
                    self.vault
                        .report_action_error(format!("Could not save the item: {error}"));
                }
            },
            Msg::SaveFinished { result, .. } => {
                if let Ok(mut item) = result {
                    wsecret_core::Zeroize::zeroize(&mut item.dummy_password);
                    wsecret_core::Zeroize::zeroize(&mut item.notes);
                }
            }
            Msg::FocusActiveDialog => {
                if self.focus_on_open_pending && self.supporting.active_dialog().is_some() {
                    self.dialog_focus_nonce = self.dialog_focus_nonce.wrapping_add(1);
                }
                self.focus_on_open_pending = false;
            }
            Msg::RestoreDialogFocus(request) => {
                self.dialog_focus_request = Some(request);
                context.spawn_background(move |_| {
                    std::thread::sleep(Duration::from_millis(100));
                    Msg::ApplyDialogFocus(request)
                });
            }
            Msg::ApplyDialogFocus(request) => {
                if self.dialog_focus_request == Some(request) {
                    vault::restore_dialog_focus(request);
                    self.dialog_focus_request = None;
                }
            }
            Msg::ApplyListFocus => {
                if self.shell.layout() == shell::LayoutMode::Compact
                    && self.shell.compact_pane() == shell::CompactPane::List
                {
                    vault::restore_list_focus();
                }
            }
            Msg::RestoreOverflowFocus => {
                context.spawn_background(|_| {
                    std::thread::sleep(Duration::from_millis(100));
                    Msg::ApplyOverflowFocus
                });
            }
            Msg::ApplyOverflowFocus => {
                if !self.shared.locked && self.supporting.active_dialog().is_none() {
                    vault::restore_overflow_focus();
                }
            }
            Msg::FocusPassphrase(attempt) => {
                if self.shared.locked && !self.supporting.is_unlocking() {
                    let _ = self.passphrase_input.request_focus();
                }
                if self.shared.locked && attempt < 4 {
                    context.spawn_background(move |_| {
                        std::thread::sleep(Duration::from_millis(100));
                        Msg::FocusPassphrase(attempt + 1)
                    });
                }
            }
            Msg::RestoreNativeSelection => {
                self.native_selection_ready = true;
            }
            Msg::PositionWindow(attempt) => {
                let placed = crate::ui::passwords::sys::center_window();
                if placed {
                    self.shell.mark_native_placed();
                }
                // Reactor publishes its initial client size asynchronously. Repeat
                // successful placements briefly so the final outer bounds, not an
                // earlier ResizeClient result, remain 80% by 80% of the work area.
                if (placed && attempt < 4) || (!placed && attempt < 20) {
                    context.spawn_background(move |_| {
                        std::thread::sleep(Duration::from_millis(100));
                        Msg::PositionWindow(attempt + 1)
                    });
                }
            }
            Msg::ColorSchemeChanged(system_theme) => {
                let preferences = self.shell.preferences();
                let _ = self.shell.reduce(
                    &mut self.shared,
                    shell::Msg::SetVisualPreferences(VisualPreferences {
                        system_theme,
                        ..preferences
                    }),
                );
            }
            Msg::InactivityTick => {
                self.synchronize_platform_preferences();
                if !self.shared.locked {
                    self.vault
                        .tick_codes(&self.shared, wsecret_core::totp::unix_now());
                }
                if !self.shared.locked && self.inactivity.is_expired() {
                    self.lock_now(Some(context));
                }
                Self::schedule_inactivity_tick(context);
            }
            Msg::CloseRequested => {
                let _ = context.window().request_close();
            }
        }
        let visible_rows: Vec<VaultItemId> = if !self.shared.container_path.is_empty() {
            self.vault
                .visible_items(&self.shared)
                .into_iter()
                .map(|item| item.id)
                .collect()
        } else {
            Vec::new()
        };
        if visible_rows != self.native_rows || self.shared.selected_id != self.native_selected_id {
            self.native_rows = visible_rows;
            self.native_selected_id = self.shared.selected_id;
            self.native_selection_ready = false;
        }
        let _ = self.vault.drain_store_events();
        if self.focus_passphrase_on_next_update && self.shared.locked {
            self.focus_passphrase_on_next_update = false;
            Self::schedule_passphrase_focus(context, 0);
        }
    }

    fn view(&self, _input: &Self::Input, context: &mut ViewContext<Self>) -> View {
        let palette = self.shell.palette();
        let motion = self.shell.motion();
        let vault_choices = self.vault.vault_choices();
        let locked = supporting::lock_view(
            &self.supporting,
            &palette,
            motion,
            context,
            &self.passphrase_input,
        );
        let content = if self.shared.locked {
            ShellContent::new(View::empty(), View::empty(), View::empty(), locked)
        } else {
            let list = if self.shared.filter == super::contracts::VaultFilter::Codes { vault::codes_grid(&self.vault, &self.shared, &palette, self.shell.window_size().width * 0.8, context) } else { vault::list_view(
                &self.vault,
                &self.shared,
                &palette,
                self.native_selection_ready,
                context,
            ) };
            let detail = vault::detail_view(&self.vault, &self.shared, &palette, motion, context);
            let mapping_reviews = self.vault.mapping_reviews();
            let settings = supporting::settings_view(
                &self.supporting,
                &palette,
                motion,
                context,
                &self.passphrase_input,
                &mapping_reviews,
                &vault_choices,
                self.vault.mapping_error(),
            );
            let content = ShellContent::new(list, detail, settings, locked);
            if let Some(dialog) = supporting::dialog_view(
                &self.supporting,
                &palette,
                motion,
                self.dialog_focus_nonce,
                context,
            ) {
                content.with_flyout(dialog)
            } else {
                content
            }
        };
        let counts = if self.shared.locked {
            NavigationCounts::default()
        } else {
            self.navigation_counts()
        };
        let layout = self.shell.layout();
        let compact_pane = self.shell.compact_pane();
        let compact_detail_visible =
            layout == shell::LayoutMode::Compact && compact_pane == shell::CompactPane::Detail;
        if !self.shared.locked
            && !self.native_selection_ready
            && self.supporting.active_dialog().is_none()
            && !compact_detail_visible
        {
            let sender = context.sender();
            let dependency = (self.native_rows.clone(), self.shared.selected_id);
            context.use_effect("native-selection-restore", dependency, move || {
                let _ = sender.send(Msg::RestoreNativeSelection);
                None
            });
        }
        let material = self.shell.preferences().material;
        let theme = self.shell.palette().theme;
        context.use_effect(
            format!("title-colors-{material:?}-{theme:?}"),
            (material, theme),
            move || {
                let _ = crate::ui::passwords::sys::apply_title_colors(
                    material == MaterialPreference::ContrastSafe,
                    theme,
                );
                None
            },
        );
        let event = self.hotkey_event.clone();
        context.use_effect("search-hotkey", (), move || {
            let stop = super::sys::search_hotkey(move |ok| { event.store(if ok { 1 } else { 2 }, std::sync::atomic::Ordering::Relaxed); });
            Some(Box::new(move || stop.store(true, std::sync::atomic::Ordering::Relaxed)))
        });
        let content = if self.quick_saved.is_some() && !self.shared.locked {
            let focus = self.quick_input.clone();
            context.use_effect("quick-search-focus", (), move || { let _ = focus.request_focus(); None });
            let input = TextBox::new().element_ref(&self.quick_input).height(48.0)
                .text(&self.quick_query).placeholder_text("Search all vaults")
                .automation_name("Quick search all vaults")
                .on_text_changed(context.callback(Msg::QuickSearch));
            let results = if !self.shared.container_path.is_empty() {
                vault::detail_view(&self.vault, &self.shared, &palette, motion, context)
            } else {
                let candidates = self.vault.search_candidates(&self.shared);
                let mut rows = candidates.into_iter().map(|node| {
                    let id = node.id.clone();
                    let label = node.source_path.as_deref().unwrap_or(&node.label).replace('_', " ");
                    super::design::controls::secondary_action(&palette, &label, true,
                        context.callback(move |()| Msg::QuickChoose(id.clone())))
                }).collect::<Vec<_>>();
                if rows.is_empty() { rows.push(super::design::typography::secondary(&palette, "No matching entries").into()); }
                ScrollViewer::new().content(StackPanel::new().spacing(8.0).keyed_children(rows.into_iter().enumerate()))
            };
            let close = super::design::controls::secondary_action(&palette, "Close search", true, context.callback(|()| Msg::QuickToggle));
            let overlay = Border::new().background(palette.scrim).padding(32.0).content(
                Border::new().max_width(900.0).horizontal_alignment(HorizontalAlignment::Center)
                    .background(palette.detail).corner_radius(20.0).padding(24.0)
                    .content(Grid::new().rows([GridLength::Auto, GridLength::STAR]).row_spacing(16.0).children((
                        StackPanel::new().grid_row(0).spacing(12.0).children([
                            input.into(), close,
                            super::design::typography::secondary(&palette, if self.hotkey_failed { "Alt+Shift+P is in use by another app. Use the Search button." } else { "Alt+Shift+P · Search all vaults" }).into(),
                        ]),
                        Border::new().grid_row(1).content(results),
                    ))));
            content.with_flyout(overlay)
        } else { content };        context.on_color_scheme(context.callback(Msg::ColorSchemeChanged));
        shell::view(
            &self.shell,
            &self.shared,
            &vault_choices,
            counts,
            content,
            context,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::passwords::contracts::DialogRequest;

    fn app() -> PasswordsApp {
        PasswordsApp {
            shared: SharedState::default(),
            demo_mode: true,
            store_generation: 0,
            shell: ShellState::default(),
            vault: VaultModel::new(),
            supporting: SupportingModel::default(),
            quick_saved: None,
            quick_query: String::new(),
            quick_input: ElementRef::new(),
            hotkey_failed: false,
            hotkey_event: Default::default(),
            passphrase_input: ElementRef::new(),
            clipboard: ClipboardState::default(),
            website: SystemWebsite,
            inactivity: InactivityClock::new(Duration::from_secs(300)),
            platform_preferences: crate::ui::passwords::sys::PlatformPreferences::default(),
            native_rows: Vec::new(),
            native_selected_id: None,
            native_selection_ready: false,
            focus_passphrase_on_next_update: false,
            dialog_focus_request: None,
            dialog_focus_nonce: 0,
            focus_on_open_pending: false,
        }
    }

    #[test]
    fn timeout_effect_updates_shared_clock_and_resets_activity() {
        let mut app = app();
        let effects = app
            .supporting
            .update(supporting::Msg::AutoLockChanged(Some(0)));
        app.handle_supporting_effects(effects, None);
        assert_eq!(app.shared.auto_lock_timeout, Duration::from_secs(60));
        assert_eq!(
            vault::auto_lock_footer(app.shared.auto_lock_timeout),
            "Auto-lock: 1 minute."
        );
        assert!(!app.inactivity.is_expired());
    }

    #[test]
    fn lock_closes_dialogs_and_masks_before_unlock_restores() {
        let mut app = app();
        let _ = app
            .vault
            .update(&mut app.shared, vault::Msg::RevealPassword(1));
        app.open_dialog(DialogRequest::EditItem(1), None);
        assert!(app.supporting.active_dialog().is_some());
        assert!(app.vault.is_password_revealed(1));

        app.lock_now(None);
        assert!(app.shared.locked);
        assert!(app.supporting.active_dialog().is_none());
        assert!(app.vault.revealed_password_id().is_none());

        app.unlock_demo();
        assert!(!app.shared.locked);
        assert_eq!(app.shared.selected_id, None);
        assert!(app.shared.container_path.is_empty());
        assert!(app.vault.revealed_password_id().is_none());
    }

    #[test]
    fn real_unlock_requires_a_fresh_actionable_capture_confirmation() {
        assert!(confirm_capture_exclusion(false, || Ok(0x11)).is_ok());

        // A later refusal is not hidden by an earlier successful probe.
        let error = confirm_capture_exclusion(false, || {
            Err("GetWindowDisplayAffinity was refused".to_string())
        })
        .unwrap_err();
        assert!(error.contains("WDA_EXCLUDEFROMCAPTURE"), "{error}");
        assert!(error.contains("will not show secrets"), "{error}");
        assert!(error.contains("update Windows"), "{error}");
        assert!(error.contains("wsecret show"), "{error}");
    }

    #[test]
    fn fictional_demo_unlock_does_not_probe_capture_exclusion() {
        confirm_capture_exclusion(true, || {
            panic!("fictional demo evidence must remain capturable")
        })
        .unwrap();
    }

    #[test]
    fn clipboard_serial_ignores_stale_timers_and_clear_results() {
        let mut state = ClipboardState::default();
        let first = ClipboardCopy {
            serial: state.begin_copy(),
            stamp: [1; 20],
        };
        assert!(state.finish_copy(first));
        assert!(state.should_clear(first));

        let second = ClipboardCopy {
            serial: state.begin_copy(),
            stamp: [2; 20],
        };
        assert!(!state.should_clear(first));
        assert!(!state.finish_copy(first));
        assert!(state.finish_copy(second));
        assert!(!state.should_clear(first));
        assert!(state.should_clear(second));

        // A late clear for the first copy cannot retire the second copy's stamp.
        assert!(!state.finish_clear(first));
        assert!(state.should_clear(second));
        assert!(state.finish_clear(second));
        assert!(!state.should_clear(second));
    }

    #[test]
    fn lock_takes_the_pending_stamp_and_invalidates_in_flight_copies() {
        let mut state = ClipboardState::default();
        let copied = ClipboardCopy {
            serial: state.begin_copy(),
            stamp: [3; 20],
        };
        assert!(state.finish_copy(copied));
        let in_flight = ClipboardCopy {
            serial: state.begin_copy(),
            stamp: [4; 20],
        };

        assert_eq!(state.take_for_lock(), Some(copied));
        assert!(!state.finish_copy(in_flight));
        assert!(!state.should_clear(copied));
        assert!(!state.should_clear(in_flight));
        assert!(!state.finish_clear(copied));
    }
}
