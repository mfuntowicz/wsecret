//! Read-only Passwords palette, passphrase gate, and native window lifecycle.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicU64, AtomicU8, Ordering},
    Arc, Mutex, PoisonError,
};
use std::time::Duration;
use windows_reactor::*;
use wsecret_core::{Zeroize, Zeroizing};

use super::codes::{CodeDisplay, CodeIndex};
use super::contracts::{
    DialogRequest, InactivityClock, InactivityService, SharedState, VaultItemType, WebsiteService,
};
use super::design::{tokens, typography, MaterialPreference, Palette, ThemePreference};
use super::hierarchy::{NodeId, RecordId};
use super::quick_search::{
    self, QuickAction, QuickCommand, QuickKey, QuickResult, QuickSearchState, ResultIcon,
    QUICK_WINDOW_HEIGHT, QUICK_WINDOW_WIDTH,
};
use super::services::{RealVaultStore, SystemWebsite};
use super::shell::{self, ShellState, VisualPreferences};
use super::supporting::{self, SupportingModel};
use super::sys;
use super::vault::{self, VaultModel};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DemoState {
    Palette,
    Passphrase,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PrototypeOptions {
    pub hold_ms: u64,
    /// Fictional fixtures are opt-in; the normal app uses the real store.
    pub demo: bool,
    pub store_path: Option<PathBuf>,
}

impl PrototypeOptions {
    pub fn new(state: DemoState, store_path: Option<PathBuf>, hold_ms: u64) -> Self {
        Self {
            hold_ms,
            demo: state == DemoState::Palette,
            store_path,
        }
    }
}

#[derive(Debug, Default)]
struct ClipboardState {
    latest_serial: AtomicU64,
    access: Mutex<()>,
}

impl ClipboardState {
    fn next_serial(&self) -> u64 {
        self.latest_serial
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1)
    }

    fn is_latest(&self, serial: u64) -> bool {
        serial == self.latest_serial.load(Ordering::Relaxed)
    }

    fn with_latest<T>(&self, serial: u64, operation: impl FnOnce() -> T) -> Option<T> {
        // Serialize the OS write, recording the fingerprint, and verified clear.
        // A superseded worker must not overwrite a newer copy or clear its text.
        let _access = self.access.lock().unwrap_or_else(PoisonError::into_inner);
        self.is_latest(serial).then(operation)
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
    QuickSearch(String),
    QuickChoose(NodeId),
    QuickHover(NodeId, bool),
    QuickNavigate(quick_search::Navigation),
    QuickAction(QuickAction),
    PositionWindow(u8),
    FocusInput,
    HotkeyPoll,
    // The unmounted workspace views still construct these message types.
    Shell(shell::Msg),
    #[allow(dead_code)]
    Vault(vault::Msg),
    Supporting(supporting::Msg),
    #[allow(dead_code)]
    RestoreDialogFocus(DialogRequest),
    #[allow(dead_code)]
    RestoreOverflowFocus,
    InactivityTick,
    UnlockFinished {
        generation: u64,
        result: Result<RealVaultStore, String>,
    },
    ClipboardCopyFinished {
        serial: u64,
        confirmation: &'static str,
        result: Option<Result<(), String>>,
    },
    ClipboardNoticeDue(u64),
    ClipboardClearFinished,
    CodeMaterialFinished {
        generation: u64,
        result: BTreeMap<RecordId, Result<Zeroizing<Vec<u8>>, String>>,
    },
}

#[derive(Debug)]
pub struct PasswordsApp {
    shared: SharedState,
    quick: QuickSearchState,
    quick_input: ElementRef<TextBox>,
    quick_key_failed: bool,
    hotkey_failed: bool,
    hotkey_event: Arc<AtomicU8>,
    demo_mode: bool,
    store_generation: u64,
    shell: ShellState,
    vault: VaultModel,
    supporting: SupportingModel,
    passphrase_input: ElementRef<PasswordBox>,
    clipboard: Arc<ClipboardState>,
    copy_feedback: Option<Result<&'static str, String>>,
    inactivity: InactivityClock,
    platform_preferences: sys::PlatformPreferences,
}

impl PasswordsApp {
    fn rebuild_quick_results(&mut self) {
        let candidates = self.vault.search_candidates(&self.shared);
        let mut results = Vec::with_capacity(candidates.len());
        for node in candidates {
            let password_item = self.vault.quick_password_item(node);
            let password_record = password_item.map(|item| item.id);
            let code = self
                .vault
                .quick_code_record(node)
                .and_then(|record| self.vault.code_view(record));
            let has_code = code.is_some();
            let code_record = code.and_then(|view| {
                let CodeDisplay::Ready(mut snapshot) = view.display else {
                    return None;
                };
                snapshot.code.zeroize();
                Some(view.record)
            });
            let context =
                quick_search::result_context(&node.vault, &self.vault.quick_breadcrumbs(&node.id));
            let item =
                password_item.or_else(|| node.record.and_then(|id| self.vault.store().item(id)));
            let (favicon, can_open_website) = self.vault.quick_site(&node.id);
            let icon = if !node.children.is_empty() {
                ResultIcon::Folder
            } else if password_record.is_none() && has_code {
                ResultIcon::Code
            } else {
                match item.map(|item| item.item_type) {
                    Some(VaultItemType::Passkey) => ResultIcon::Passkey,
                    Some(VaultItemType::SecureNote) => ResultIcon::SecureNote,
                    Some(VaultItemType::Password | VaultItemType::Secret) | None => {
                        ResultIcon::Password
                    }
                }
            };
            results.push(QuickResult {
                id: node.id.clone(),
                title: node.label.replace('_', " "),
                context,
                password_record,
                code_record,
                favicon,
                can_open_website,
                icon,
            });
        }
        self.quick.replace_results(results);
    }

    fn read_code(&mut self, id: RecordId) -> Option<(Zeroizing<String>, &'static str)> {
        // Refresh at the moment of copy, not when the row was built.
        // The general vault copy reducer also updates usage history.
        let scope = SharedState {
            selected_id: Some(id),
            ..SharedState::default()
        };
        self.vault
            .tick_codes(&scope, wsecret_core::totp::unix_now());
        match self.vault.code_view(id)?.display {
            CodeDisplay::Ready(snapshot) => Some((Zeroizing::new(snapshot.code), "Code copied.")),
            CodeDisplay::Invalid(_) => None,
        }
    }

    fn perform_quick_action(&mut self, action: QuickAction, context: &ComponentContext<Self>) {
        let Some(command) = self.quick.command(action) else {
            return;
        };
        let copy = match command {
            QuickCommand::CopyPassword(id) => self.vault.store().item(id).map(|item| {
                let confirmation = if item.item_type == VaultItemType::Secret {
                    "Secret copied."
                } else {
                    "Password copied."
                };
                (Zeroizing::new(item.dummy_password.clone()), confirmation)
            }),
            QuickCommand::CopyCode(id) => self.read_code(id),
            QuickCommand::OpenWebsite(id) => {
                let result = self.vault.group_website(&id).map_or_else(
                    || Err("The selected website is unavailable.".to_string()),
                    |website| SystemWebsite.open_website(website),
                );
                self.copy_feedback = result.err().map(Err);
                return;
            }
        };
        let Some((text, confirmation)) = copy else {
            self.copy_feedback = Some(Err("The selected value is unavailable.".to_string()));
            return;
        };
        self.copy_feedback = None;
        let serial = self.clipboard.next_serial();
        let clipboard = Arc::clone(&self.clipboard);
        context.spawn_background(move |_| Msg::ClipboardCopyFinished {
            serial,
            confirmation,
            result: clipboard.with_latest(serial, || {
                wsecret_ops::clipboard::copy(&text).map(wsecret_ops::clipboard::remember_pending)
            }),
        });
        let _ = self.quick_input.request_focus();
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

    fn schedule_input_focus(context: &ComponentContext<Self>) {
        context.spawn_background(move |_| {
            std::thread::sleep(Duration::from_millis(100));
            Msg::FocusInput
        });
    }

    fn schedule_hotkey_poll(context: &ComponentContext<Self>) {
        context.spawn_background(|_| {
            // The same single poll drains the registered global hotkey and the
            // thread-local palette keyboard hook without a second timer chain.
            std::thread::sleep(Duration::from_millis(20));
            Msg::HotkeyPoll
        });
    }
    fn schedule_inactivity_tick(context: &ComponentContext<Self>) {
        context.spawn_background(|_| {
            std::thread::sleep(Duration::from_secs(1));
            Msg::InactivityTick
        });
    }

    fn schedule_position(context: &ComponentContext<Self>, attempt: u8) {
        context.spawn_background(move |_| {
            std::thread::sleep(Duration::from_millis(100));
            Msg::PositionWindow(attempt)
        });
    }

    fn schedule_clipboard_clear(
        &self,
        context: &ComponentContext<Self>,
        serial: u64,
        delay: Duration,
    ) {
        let clipboard = Arc::clone(&self.clipboard);
        context.spawn_background(move |_| {
            std::thread::sleep(delay);
            let _ = clipboard.with_latest(serial, wsecret_ops::clipboard::clear_pending);
            Msg::ClipboardClearFinished
        });
    }

    fn apply_platform_preferences(&mut self, preferences: sys::PlatformPreferences) {
        self.platform_preferences = preferences;
        let visual = VisualPreferences {
            material: if preferences.high_contrast {
                MaterialPreference::ContrastSafe
            } else {
                MaterialPreference::Normal
            },
            reduced_motion: preferences.reduced_motion,
            theme: ThemePreference::Dark,
            ..self.shell.preferences()
        };
        let _ = self
            .shell
            .reduce(&mut self.shared, shell::Msg::SetVisualPreferences(visual));
    }

    fn activate_palette(&mut self, context: &ComponentContext<Self>) {
        self.rebuild_quick_results();
        self.quick_key_failed = !sys::set_quick_search_active(true);
        Self::schedule_input_focus(context);
    }

    fn lock_now(&mut self, context: &ComponentContext<Self>) {
        let serial = self.clipboard.next_serial();
        self.schedule_clipboard_clear(context, serial, Duration::ZERO);
        let _ = sys::set_quick_search_active(false);
        self.quick.clear();
        self.copy_feedback = None;
        self.store_generation = self.store_generation.wrapping_add(1);
        if let Some(path) = self.vault.store().real_path() {
            self.vault = VaultModel::with_store(RealVaultStore::locked(path));
        }
        self.shared.search_query.clear();
        self.vault.lock(&mut self.shared);
        self.supporting.on_lock();
        Self::schedule_input_focus(context);
        Self::schedule_position(context, 0);
    }

    fn guard_secret_transition(&mut self, context: &ComponentContext<Self>) {
        if self.demo_mode || self.shared.locked {
            return;
        }
        if let Err(error) = confirm_capture_exclusion(false, protect_passwords_window) {
            // A recreated HWND may not have inherited its previous affinity.
            self.lock_now(context);
            self.supporting.report_unlock_error(error);
        }
    }

    fn handle_passphrase(&mut self, message: supporting::Msg, context: &ComponentContext<Self>) {
        let effects = self.supporting.update(message);
        if let Some(supporting::Effect::UnlockWithPassphrase(passphrase)) =
            effects.into_iter().next()
        {
            let mut passphrase = Zeroizing::new(passphrase.into_bytes());
            if let Err(error) = confirm_capture_exclusion(false, protect_passwords_window) {
                self.supporting.report_unlock_error(error);
                Self::schedule_input_focus(context);
                return;
            }
            if let Some(path) = self.vault.store().real_path() {
                let generation = self.store_generation;
                context.spawn_background(move |_| Msg::UnlockFinished {
                    generation,
                    result: RealVaultStore::open(path, std::mem::take(&mut *passphrase)),
                });
            }
        }
    }

    fn passphrase_gate(&self, palette: &Palette, context: &ViewContext<Self>) -> View {
        let enter = (!self.supporting.is_unlocking()).then(|| {
            KeyAccelerators::new([KeyAccelerator::new(
                AcceleratorKey::Enter,
                AcceleratorModifiers::None,
                context.callback(|()| Msg::Supporting(supporting::Msg::UnlockRequested)),
            )])
        });
        let error = self.supporting.unlock_error();
        let password =
            PasswordBox::new()
                .min_height(tokens::CONTROL_HEIGHT)
                .horizontal_alignment(HorizontalAlignment::Stretch)
                .password(self.supporting.unlock_passphrase())
                .placeholder_text("Enter passphrase…")
                .password_reveal_mode(PasswordRevealMode::Hidden)
                .is_enabled(enter.is_some())
                .automation_id("Passphrase")
                .automation_name(error.map_or_else(
                    || "Passphrase".to_string(),
                    |message| format!("Passphrase: {message}"),
                ))
                .element_ref(&self.passphrase_input)
                .on_password_changed(context.callback(|value| {
                    Msg::Supporting(supporting::Msg::UnlockPasswordChanged(value))
                }));
        let feedback = if enter.is_none() {
            ProgressRing::new()
                .width(tokens::SPACE_5)
                .height(tokens::SPACE_5)
                .horizontal_alignment(HorizontalAlignment::Center)
                .is_indeterminate(true)
                .is_active(true)
                .automation_name("Unlocking")
                .into()
        } else {
            error.map_or_else(View::empty, |message| {
                typography::error(palette, message)
                    .text_wrapping(TextWrapping::Wrap)
                    .automation_id("Passphrase error")
                    .into()
            })
        };
        let logo = Border::new()
            .horizontal_alignment(HorizontalAlignment::Center)
            .automation_id("app-logo")
            .automation_name("wsecret")
            .content(crate::ui::widgets::header(
                if palette.theme == ThemePreference::Light {
                    ColorScheme::Light
                } else {
                    ColorScheme::Dark
                },
            ));
        Border::new()
            .padding(Thickness::uniform(tokens::SPACE_6))
            .content(
                ScrollViewer::new()
                    .max_width(368.0)
                    .vertical_alignment(VerticalAlignment::Center)
                    .horizontal_scroll_bar_visibility(ScrollBarVisibility::Disabled)
                    .vertical_scroll_bar_visibility(ScrollBarVisibility::Auto)
                    .content(StackPanel::new().spacing(tokens::SPACE_5).children((
                        logo,
                        Grid::new().key_accelerators(enter).children([password]),
                        feedback,
                    ))),
            )
    }
}

impl Drop for PasswordsApp {
    fn drop(&mut self) {
        let _ = sys::set_quick_search_active(false);
        if self.clipboard.latest_serial.load(Ordering::Relaxed) != 0 {
            // Wait for a write already in progress, then clear its verified
            // fingerprint. No superseded worker can publish afterward.
            let serial = self.clipboard.next_serial();
            let _ = self
                .clipboard
                .with_latest(serial, wsecret_ops::clipboard::clear_pending);
        }
    }
}

#[cfg(debug_assertions)]
fn add_reference_demo_accounts(mut vault: VaultModel) -> VaultModel {
    use super::contracts::VaultItem;

    const CODE: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    let mut material = BTreeMap::new();
    for (title, value) in [
        ("Work/Engineering/GitHub/username", "demo-octocat"),
        (
            "Work/Engineering/GitHub/password",
            "fictional-github-password",
        ),
        ("Work/Engineering/GitHub/url", "https://github.com"),
        ("Work/Engineering/GitHub/totp32", CODE),
        ("Default/Development/GitLab/username", "demo-contributor"),
        (
            "Default/Development/GitLab/password",
            "fictional-gitlab-password",
        ),
        ("Default/Development/GitLab/url", "https://gitlab.com"),
        ("Personal/Developer tools/GitHub CLI", "fictional-cli-token"),
    ] {
        let mut item = VaultItem::draft(VaultItemType::Secret, title);
        item.dummy_password = value.to_string();
        if let Ok(item) = vault.store_mut().add(item) {
            if title.ends_with("/totp32") {
                material.insert(item.id, Ok(Zeroizing::new(CODE.as_bytes().to_vec())));
            }
        }
    }
    vault.store_mut().drain_events();
    vault.refresh_projection();
    vault.rebuild_code_runtime(material, wsecret_core::totp::unix_now());
    vault
}

impl Component for PasswordsApp {
    type Input = PrototypeOptions;
    type Message = Msg;

    fn create(input: &Self::Input, context: &ComponentContext<Self>) -> Self {
        if input.hold_ms > 0 {
            let delay = Duration::from_millis(input.hold_ms);
            context.spawn_background(move |_| {
                std::thread::sleep(delay);
                Msg::QuickToggle
            });
        }
        Self::schedule_position(context, 0);
        Self::schedule_hotkey_poll(context);
        Self::schedule_inactivity_tick(context);

        let mut supporting = SupportingModel::default();
        let vault = if input.demo {
            let vault = VaultModel::new();
            #[cfg(debug_assertions)]
            let vault = add_reference_demo_accounts(vault);
            vault
        } else {
            supporting.set_real_mode(true);
            supporting.on_lock();
            let path = input
                .store_path
                .clone()
                .unwrap_or_else(|| wsecret_core::store::default_path().unwrap_or_default());
            VaultModel::with_store(RealVaultStore::locked(path))
        };
        let shared = SharedState {
            locked: !input.demo,
            ..SharedState::default()
        };
        let inactivity = InactivityClock::new(shared.auto_lock_timeout);
        let mut app = Self {
            shared,
            demo_mode: input.demo,
            store_generation: 0,
            shell: ShellState::new(QUICK_WINDOW_WIDTH, QUICK_WINDOW_HEIGHT),
            vault,
            supporting,
            quick: QuickSearchState::default(),
            quick_input: ElementRef::new(),
            quick_key_failed: false,
            hotkey_failed: false,
            hotkey_event: Arc::default(),
            passphrase_input: ElementRef::new(),
            clipboard: Arc::default(),
            copy_feedback: None,
            inactivity,
            platform_preferences: sys::PlatformPreferences::default(),
        };
        app.apply_platform_preferences(sys::current());
        if input.demo {
            app.activate_palette(context);
        } else {
            Self::schedule_input_focus(context);
        }
        app
    }

    fn update(&mut self, message: Self::Message, context: &ComponentContext<Self>) {
        if matches!(
            &message,
            Msg::QuickSearch(_) | Msg::QuickChoose(_) | Msg::QuickNavigate(_) | Msg::QuickAction(_)
        ) {
            self.guard_secret_transition(context);
            self.inactivity.record_activity();
        }
        match message {
            Msg::QuickToggle => {
                let _ = context.window().request_close();
            }
            Msg::FocusInput => {
                if !self.shared.locked {
                    let _ = self.quick_input.request_focus();
                } else if !self.supporting.is_unlocking() {
                    let _ = self.passphrase_input.request_focus();
                }
            }
            Msg::HotkeyPoll => {
                match self.hotkey_event.swap(0, Ordering::Relaxed) {
                    1 => {
                        self.update(Msg::QuickToggle, context);
                        return;
                    }
                    2 => self.hotkey_failed = true,
                    _ => {}
                }
                while !self.shared.locked {
                    match sys::take_quick_key() {
                        Some(QuickKey::Close) => {
                            self.update(Msg::QuickToggle, context);
                            return;
                        }
                        Some(QuickKey::Navigate(navigation)) => {
                            self.update(Msg::QuickNavigate(navigation), context);
                        }
                        Some(QuickKey::Action(action)) => {
                            self.update(Msg::QuickAction(action), context);
                        }
                        None => break,
                    }
                }
                Self::schedule_hotkey_poll(context);
            }
            Msg::QuickSearch(query) if !self.shared.locked && self.shared.search_query != query => {
                self.shared.search_query = query;
                self.copy_feedback = None;
                self.rebuild_quick_results();
            }
            Msg::QuickChoose(id) if !self.shared.locked => {
                self.quick.select_node(&id);
            }
            Msg::QuickHover(id, hovered) if !self.shared.locked => {
                self.quick.set_hovered(&id, hovered);
            }
            Msg::QuickNavigate(navigation) if !self.shared.locked => {
                self.quick.navigate(navigation);
            }
            Msg::QuickAction(action) if !self.shared.locked => {
                self.perform_quick_action(action, context);
            }
            Msg::PositionWindow(attempt) => {
                if !sys::position_palette(self.shared.locked) && attempt < 20 {
                    Self::schedule_position(context, attempt + 1);
                }
            }
            Msg::Shell(message @ shell::Msg::WindowSizeChanged(_)) => {
                let _ = self.shell.reduce(&mut self.shared, message);
            }
            Msg::Supporting(
                message @ (supporting::Msg::UnlockPasswordChanged(_)
                | supporting::Msg::UnlockRequested),
            ) if self.shared.locked => {
                self.handle_passphrase(message, context);
            }
            Msg::UnlockFinished { generation, result }
                if generation == self.store_generation && self.shared.locked =>
            {
                // Never install the opened store without fresh capture protection.
                let result = result.and_then(|store| {
                    confirm_capture_exclusion(false, protect_passwords_window).map(|()| store)
                });
                match result {
                    Ok(store) => {
                        self.store_generation = self.store_generation.wrapping_add(1);
                        self.vault = VaultModel::with_store(store);
                        self.vault.unlock(&mut self.shared);
                        self.supporting.on_unlock();
                        self.inactivity.record_activity();
                        Self::schedule_position(context, 0);
                        self.activate_palette(context);
                        if let Some((session, index)) = self.vault.code_material_request() {
                            Self::schedule_code_material(
                                context,
                                self.store_generation,
                                session,
                                index,
                            );
                        }
                    }
                    Err(error) => {
                        self.supporting.report_unlock_error(error);
                        Self::schedule_input_focus(context);
                    }
                }
            }
            Msg::ClipboardCopyFinished {
                serial,
                confirmation,
                result: Some(result),
            } if self.clipboard.is_latest(serial) && !self.shared.locked => {
                match result {
                    Ok(()) => {
                        self.copy_feedback = Some(Ok(confirmation));
                        self.schedule_clipboard_clear(
                            context,
                            serial,
                            Duration::from_millis(u64::from(
                                wsecret_ops::clipboard::CLEAR_AFTER_MS,
                            )),
                        );
                        context.spawn_background(move |_| {
                            std::thread::sleep(Duration::from_millis(2400));
                            Msg::ClipboardNoticeDue(serial)
                        });
                    }
                    Err(error) => {
                        self.copy_feedback = Some(Err(format!("Copy failed: {error}")));
                        // The failed request retired the previous timer.
                        self.schedule_clipboard_clear(context, serial, Duration::ZERO);
                    }
                }
            }
            Msg::ClipboardNoticeDue(serial)
                if self.clipboard.is_latest(serial)
                    && matches!(self.copy_feedback, Some(Ok(_))) =>
            {
                self.copy_feedback = None;
            }
            Msg::CodeMaterialFinished { generation, result }
                if generation == self.store_generation && !self.shared.locked =>
            {
                self.vault
                    .rebuild_code_runtime(result, wsecret_core::totp::unix_now());
                self.rebuild_quick_results();
            }
            Msg::InactivityTick => {
                let preferences = sys::current();
                if preferences != self.platform_preferences {
                    self.apply_platform_preferences(preferences);
                }
                if !self.demo_mode && !self.shared.locked && self.inactivity.is_expired() {
                    self.lock_now(context);
                }
                Self::schedule_inactivity_tick(context);
            }
            // Workspace navigation, settings, and mutations are never routed.
            Msg::Shell(_)
            | Msg::Vault(_)
            | Msg::Supporting(_)
            | Msg::RestoreDialogFocus(_)
            | Msg::RestoreOverflowFocus
            | Msg::QuickSearch(_)
            | Msg::QuickChoose(_)
            | Msg::QuickHover(_, _)
            | Msg::QuickNavigate(_)
            | Msg::QuickAction(_)
            | Msg::UnlockFinished { .. }
            | Msg::CodeMaterialFinished { .. }
            | Msg::ClipboardCopyFinished { .. }
            | Msg::ClipboardNoticeDue(_)
            | Msg::ClipboardClearFinished => {}
        }
    }

    fn view(&self, _input: &Self::Input, context: &mut ViewContext<Self>) -> View {
        let event = Arc::clone(&self.hotkey_event);
        context.use_effect("search-hotkey", (), move || {
            let stop = sys::search_hotkey(move |ok| {
                event.store(if ok { 1 } else { 2 }, Ordering::Relaxed);
            });
            Some(Box::new(move || stop.store(true, Ordering::Relaxed)))
        });
        let locked = self.shared.locked;
        let unlocking = self.supporting.is_unlocking();
        let passphrase = self.passphrase_input.clone();
        let search = self.quick_input.clone();
        context.use_effect("passwords-input-focus", (locked, unlocking), move || {
            if !locked {
                let _ = search.request_focus();
            } else if !unlocking {
                let _ = passphrase.request_focus();
            }
            None
        });

        let content = if locked {
            self.passphrase_gate(&self.shell.palette(), context)
        } else {
            let (notice, error) = match &self.copy_feedback {
                Some(Ok(notice)) => (Some(*notice), None),
                Some(Err(error)) => (None, Some(error.as_str())),
                None => (None, None),
            };
            quick_search::view(
                &self.quick,
                &self.quick_input,
                &self.shared.search_query,
                self.shell.preferences().material,
                self.hotkey_failed,
                self.quick_key_failed,
                notice,
                error,
                context,
            )
        };
        shell::quick_view(&self.shell, locked, content, context)
    }
}

#[cfg(test)]
mod tests {
    use super::super::contracts::VaultItem;
    use super::*;

    fn app() -> PasswordsApp {
        PasswordsApp {
            shared: SharedState::default(),
            demo_mode: true,
            store_generation: 0,
            shell: ShellState::new(QUICK_WINDOW_WIDTH, QUICK_WINDOW_HEIGHT),
            vault: VaultModel::new(),
            supporting: SupportingModel::default(),
            quick: QuickSearchState::default(),
            quick_input: ElementRef::new(),
            quick_key_failed: false,
            hotkey_failed: false,
            hotkey_event: Arc::default(),
            passphrase_input: ElementRef::new(),
            clipboard: Arc::default(),
            copy_feedback: None,
            inactivity: InactivityClock::new(Duration::from_secs(300)),
            platform_preferences: sys::PlatformPreferences::default(),
        }
    }

    #[test]
    fn quick_results_resolve_demo_records_and_capabilities_without_values() {
        let mut app = app();
        app.shared.search_query = "a".to_string();
        app.rebuild_quick_results();
        let titles = app
            .quick
            .results()
            .iter()
            .map(|result| result.title.as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            titles,
            [
                "Cloud storage",
                "Design workspace",
                "Developer account",
                "Travel account",
                "Work email",
            ]
        );
        let developer = app
            .quick
            .results()
            .iter()
            .find(|result| result.title == "Developer account")
            .unwrap();
        assert_eq!(developer.password_record, Some(3));
        assert_eq!(
            developer.favicon.as_deref(),
            Some("https://dev.example.com/favicon.ico")
        );
        assert!(developer.can_open_website);
        assert_eq!(developer.code_record, None);
        assert_eq!(developer.context, "Default");
        assert!(!developer.context.contains("cobalt-ember"));
    }

    #[test]
    fn quick_results_associate_a_containers_password_and_live_code() {
        let mut app = app();
        let mut password = VaultItem::draft(VaultItemType::Secret, "Github/password");
        password.dummy_password = "fictional-password".to_string();
        let password_id = app.vault.store_mut().add(password).unwrap().id;
        let mut code = VaultItem::draft(VaultItemType::Secret, "Github/totp32");
        code.dummy_password = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".to_string();
        let code_id = app.vault.store_mut().add(code).unwrap().id;
        app.vault.refresh_projection();
        app.vault.rebuild_code_runtime(
            BTreeMap::from([(
                code_id,
                Ok(Zeroizing::new(b"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".to_vec())),
            )]),
            59,
        );
        app.shared.search_query = "Github".to_string();
        app.rebuild_quick_results();
        let selected = app.quick.selected().unwrap();
        assert_eq!(selected.title, "Github");
        assert_eq!(selected.password_record, Some(password_id));
        assert_eq!(selected.code_record, Some(code_id));
        assert_eq!(
            app.quick.command(QuickAction::CopyCode),
            Some(QuickCommand::CopyCode(code_id))
        );
        assert_eq!(
            app.quick.command(QuickAction::CopyPassword),
            Some(QuickCommand::CopyPassword(password_id))
        );
    }

    #[test]
    fn quick_credentials_keep_nested_and_same_named_vaults_separate() {
        let mut app = app();
        for (title, value) in [
            ("what/ever", "imported-password"),
            ("what/ever/username", "outer-user"),
            (
                "what/ever/url",
                "https://example.com:8443/private?token=hidden#account",
            ),
            ("what/ever/password", "outer-password"),
            ("what/ever/deep/ever/username", "nested-user"),
            ("what/ever/deep/ever/url", "http://127.0.0.1:8090/private"),
            ("other/ever/url", "javascript:alert('hidden')"),
            ("other/ever/username", "other-user"),
            ("OnlyUrl/url", "https://url-only.example.com/"),
            ("what/NoWebsite/password", "no-site-password"),
            (
                "what/NoWebsite/nested/url",
                "https://unrelated.example.com/private",
            ),
        ] {
            let mut item = VaultItem::draft(VaultItemType::Secret, title);
            item.dummy_password = value.to_string();
            app.vault.store_mut().add(item).unwrap();
        }
        app.vault.refresh_projection();
        app.shared.search_query = "ever".to_string();
        app.rebuild_quick_results();

        assert_eq!(app.quick.results().len(), 3);
        let result = |context| {
            app.quick
                .results()
                .iter()
                .find(|row| row.context == context)
                .unwrap()
        };
        let outer = result("what");
        let copied = app
            .vault
            .store()
            .item(outer.password_record.unwrap())
            .unwrap();
        assert_eq!(copied.dummy_password, "outer-password");
        assert_eq!(
            outer.favicon.as_deref(),
            Some("https://example.com/favicon.ico")
        );
        assert!(outer.can_open_website);
        let nested = result("what › ever › deep");
        assert_eq!(nested.password_record, None);
        assert_eq!(nested.favicon, None);
        assert!(nested.can_open_website);
        let other = result("other");
        assert_eq!(other.password_record, None);
        assert_eq!(other.favicon, None);
        assert!(!other.can_open_website);

        let id = outer.id.clone();
        let rendered = format!("{:?}", app.quick.results());
        for private in [
            "outer-user",
            "outer-password",
            "hidden",
            "/private",
            "127.0.0.1",
        ] {
            assert!(!rendered.contains(private), "{rendered}");
        }
        app.quick.select_node(&id);
        assert_eq!(
            app.quick.command(QuickAction::OpenWebsite),
            Some(QuickCommand::OpenWebsite(id))
        );

        app.shared.search_query = "OnlyUrl".to_string();
        app.rebuild_quick_results();
        let url_only = app.quick.selected().unwrap();
        assert_eq!(url_only.title, "OnlyUrl");
        assert_eq!(url_only.password_record, None);
        assert!(url_only.can_open_website);

        app.shared.search_query = "NoWebsite".to_string();
        app.rebuild_quick_results();
        let no_site = app
            .quick
            .results()
            .iter()
            .find(|row| row.title == "NoWebsite")
            .unwrap();
        assert!(!no_site.can_open_website);
        assert_eq!(no_site.favicon, None);
    }

    #[test]
    fn credential_resolution_is_order_independent_and_refuses_ambiguous_fields() {
        let entries = [
            ("what/ever", "imported-password"),
            ("what/ever/username", "listed-first"),
            ("what/ever/password", ""),
            ("what/ever/url", "https://canonical.example.com/path"),
            ("what/ever/url", "https://ambiguous.example.com/path"),
            ("what/ever/website", "https://legacy.example.com/path"),
            ("what/ambiguous/password", "one-secret"),
            ("what/ambiguous/Password", "another-secret"),
        ];
        for reverse in [false, true] {
            let mut app = app();
            for index in 0..entries.len() {
                let (title, value) = entries[if reverse {
                    entries.len() - index - 1
                } else {
                    index
                }];
                let mut item = VaultItem::draft(VaultItemType::Secret, title);
                item.dummy_password = value.to_string();
                app.vault.store_mut().add(item).unwrap();
            }
            app.vault.refresh_projection();
            app.shared.search_query = "username".to_string();
            app.rebuild_quick_results();

            let selected = app.quick.selected().unwrap();
            assert_eq!(selected.title, "ever");
            assert_eq!(app.quick.command(QuickAction::CopyPassword), None);
            assert_eq!(app.quick.command(QuickAction::OpenWebsite), None);
            assert_eq!(selected.favicon, None);

            app.shared.search_query = "ambiguous".to_string();
            app.rebuild_quick_results();
            assert_eq!(app.quick.selected().unwrap().title, "ambiguous");
            assert_eq!(app.quick.command(QuickAction::CopyPassword), None);
        }
    }

    #[test]
    fn legacy_accounts_keep_their_own_secret_and_unambiguous_site() {
        let mut app = app();
        for (title, value) in [
            ("what/ever", "imported-password"),
            ("what/ever/username", "other-user"),
            ("what/ever/website", "legacy.example.com/path"),
            ("what/ever/url", "canonical.example.com/path"),
        ] {
            let mut item = VaultItem::draft(VaultItemType::Secret, title);
            item.dummy_password = value.to_string();
            app.vault.store_mut().add(item).unwrap();
        }
        app.vault.refresh_projection();
        app.shared.search_query = "what/ever".to_string();
        app.rebuild_quick_results();

        let selected = app.quick.selected().unwrap();
        let copied = app
            .vault
            .store()
            .item(selected.password_record.unwrap())
            .unwrap();
        assert_eq!(copied.dummy_password, "imported-password");
        assert_eq!(
            selected.favicon.as_deref(),
            Some("https://canonical.example.com/favicon.ico")
        );
        assert!(selected.can_open_website);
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
    fn superseded_clipboard_jobs_cannot_write_or_clear_a_newer_copy() {
        let clipboard = ClipboardState::default();
        let first = clipboard.next_serial();
        let second = clipboard.next_serial();
        assert_eq!(
            clipboard.with_latest(first, || panic!("stale clipboard job ran")),
            None::<()>,
        );
        assert_eq!(clipboard.with_latest(second, || 42), Some(42));
        let locked = clipboard.next_serial();
        assert_eq!(
            clipboard.with_latest(second, || panic!("copy job ran after lock")),
            None::<()>,
        );
        assert_eq!(clipboard.with_latest(locked, || 0), Some(0));
    }
}
