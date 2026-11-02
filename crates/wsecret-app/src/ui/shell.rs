//! The `Shell` component: one window, four screens, and every background task.
//!
//! # Threading
//!
//! The UI thread does no cryptography, no file I/O and no agent I/O. `update`
//! reacts to a message by spawning a `spawn_background` task that does the work and
//! returns exactly one message; repeating work (the one-second TOTP countdown, the
//! 250 ms reveal focus watch) is a chain of such tasks, because `windows-reactor`
//! 0.100 has no timer and its `LocalSender` is not `Send` (`docs/APP-UX.md` §6).
//!
//! # Secret lifetime
//!
//! The component holds the store key (`Arc<vault::Session>`) while unlocked and the
//! names of the entries. It never holds a secret: copy puts the secret on the
//! clipboard inside its task, and reveal hands it straight to the reveal window's
//! component. The TOTP seed is decrypted, used and wiped inside each tick.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use windows_reactor::*;

use crate::cli::Options;
use crate::clipboard::ClearOutcome;
use crate::secret::SecretText;
use crate::sshkeys::PublicKeyRow;
use crate::sys;
use crate::vault::{self, ListResult, SharedSession, TotpSnapshot};

use super::reveal::{RevealInput, RevealView};

/// Set when the smoke path saw something it must not call success.
static SMOKE_FAILED: AtomicU8 = AtomicU8::new(0);

/// The window title of the main window (also how `sys` finds its handle).
pub const MAIN_TITLE: &str = "wsecret";

/// How long the smoke path keeps the window up before closing it.
///
/// `WSECRET_SMOKE_HOLD_MS` overrides it so a person (or a screenshot script) can
/// look at the window; it is read only in smoke mode.
const SMOKE_HOLD: Duration = Duration::from_millis(2000);

/// What the smoke path does after unlocking: `none`, `ssh` or `reveal`.
///
/// The WinUI window cannot be driven by a script, so this is how the reveal window
/// and the SSH page are exercised without input injection (`docs/APP-UX.md` §5).
const SMOKE_ACTION_ENV: &str = "WSECRET_SMOKE_ACTION";

fn smoke_hold() -> Duration {
    std::env::var("WSECRET_SMOKE_HOLD_MS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .map(Duration::from_millis)
        .unwrap_or(SMOKE_HOLD)
}

fn smoke_action() -> String {
    std::env::var(SMOKE_ACTION_ENV).unwrap_or_default()
}

/// How long a copied secret stays on the clipboard before the verified clear.
const CLIPBOARD_LIFETIME: Duration = Duration::from_secs(30);

/// Which page the main screen shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Page {
    /// The vault: names, search, entry detail, copy, reveal.
    Vault,
    /// The SSH page: stored keys, their agent state, load/unload/generate/import.
    Ssh,
}

/// The five SSH buttons, as a value the background task can act on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SshAction {
    /// `Load`: push the selected key into the agent.
    Load,
    /// `Unload`: evict the selected key from the agent.
    Unload,
    /// `Generate`: create an ed25519 key and store it under the typed name.
    Generate,
    /// `Import`: store the key at the typed path under the typed name.
    Import,
    /// `Export public`: show the `authorized_keys` line of the selected key.
    Export,
}

/// Immutable input the component is created with.
#[derive(Clone, Debug, PartialEq)]
pub struct ShellInput {
    /// The store to open.
    pub store_path: PathBuf,
    /// Run the headless smoke path.
    pub smoke: bool,
    /// The throwaway passphrase, in smoke mode only.
    pub smoke_passphrase: Option<SecretText>,
}

/// The SSH page's state.
#[derive(Debug)]
pub(super) struct SshState {
    pub(super) agent_path: String,
    pub(super) agent_ok: bool,
    pub(super) agent_error: Option<String>,
    pub(super) identities: usize,
    pub(super) others: usize,
    pub(super) keys: Vec<PublicKeyRow>,
    pub(super) selected: Option<usize>,
    pub(super) name_input: String,
    pub(super) path_input: String,
    pub(super) busy: bool,
    pub(super) last: Option<String>,
}

impl Default for SshState {
    fn default() -> Self {
        Self {
            agent_path: wsecret_ssh::agent_path(),
            agent_ok: false,
            agent_error: None,
            identities: 0,
            others: 0,
            keys: Vec::new(),
            selected: None,
            name_input: String::new(),
            path_input: String::new(),
            busy: false,
            last: None,
        }
    }
}

impl SshState {
    pub(super) fn selected_name(&self) -> Option<String> {
        let index = self.selected?;
        self.keys.get(index).map(|row| row.name.clone())
    }

    pub(super) fn loaded_count(&self) -> usize {
        self.keys.iter().filter(|row| row.loaded).count()
    }
}

/// One thing the UI can ask for, or be told.
#[derive(Debug)]
pub enum Msg {
    // ---- lock screen -------------------------------------------------------
    PassphraseChanged(String),
    Unlock,
    Unlocked(Box<Result<(SharedSession, ListResult), String>>),
    SilentProbed(String),
    Lock,
    Locked(Box<vault::Evicted>),

    // ---- vault -------------------------------------------------------------
    SearchChanged(String),
    Select(Option<usize>),
    Refresh,
    Refreshed(Box<Result<ListResult, String>>),
    Ticked(Box<TickReport>),
    Copy,
    Copied(Box<Result<vault::Copied, String>>),
    ClipboardDue([u8; 20]),
    ClipboardChecked(Box<ClearOutcome>),
    Reveal,
    Revealed(Box<Result<RevealInput, String>>),
    Page(Page),

    // ---- ssh ---------------------------------------------------------------
    SshRefreshed(Box<vault::SshInventory>),
    SshSelect(Option<usize>),
    SshNameChanged(String),
    SshPathChanged(String),
    SshAct(SshAction),
    SshAction(Box<SshActionResult>),

    // ---- lifecycle ---------------------------------------------------------
    WindowReady(Box<Result<WindowReady, String>>),
    SmokeClose,
}

/// One TOTP reading, tied to the entry it was computed for.
#[derive(Debug)]
pub struct TickReport {
    name: String,
    result: Result<Option<TotpSnapshot>, String>,
}

/// What an SSH button did.
#[derive(Debug)]
pub struct SshActionResult {
    /// A status line for the user (never a private key).
    pub message: String,
    /// Whether it succeeded.
    pub ok: bool,
}

/// The outcome of the start-up window probe.
#[derive(Debug)]
pub struct WindowReady {
    /// Process start → the window existed and was visible.
    pub paint: Duration,
    /// Whether capture exclusion was applied to the main window.
    pub capture_excluded: bool,
}

/// The whole application state.
pub(super) struct Shell {
    input: ShellInput,
    pub(super) store_path: PathBuf,

    /// The lock screen's note about the silent-unlock tier.
    pub(super) silent: String,

    started: Instant,
    window_ready: Option<WindowReady>,

    // lock screen
    pub(super) passphrase: wsecret_core::Zeroizing<String>,
    pub(super) unlock_error: Option<String>,
    pub(super) unlocking: bool,

    // session
    pub(super) session: Option<SharedSession>,
    pub(super) locking: bool,

    // vault page
    pub(super) names: Vec<String>,
    pub(super) corrupt: usize,
    pub(super) search: String,
    pub(super) selected: Option<usize>,
    pub(super) totp: Option<TotpSnapshot>,
    pub(super) totp_name: Option<String>,

    // ssh page
    pub(super) page: Page,
    pub(super) ssh: SshState,

    // clipboard / status
    clipboard_stamp: Option<[u8; 20]>,
    pub(super) clipboard_note: Option<String>,
    pub(super) status: String,
    smoke_reported: bool,
}

impl Shell {
    /// The names the list shows for the current search text (ASCII case folding,
    /// the same rule as `list NEEDLE`, deviation D5).
    pub(super) fn visible_names(&self) -> Vec<&String> {
        let needle = self.search.trim();
        if needle.is_empty() {
            return self.names.iter().collect();
        }
        let needle = needle.to_ascii_lowercase();
        self.names
            .iter()
            .filter(|name| name.to_ascii_lowercase().contains(&needle))
            .collect()
    }

    /// The entry name behind the list selection.
    pub(super) fn selected_name(&self) -> Option<String> {
        let index = self.selected?;
        self.visible_names().get(index).map(|name| (*name).clone())
    }

    pub(super) fn store_label(&self) -> String {
        self.store_path.display().to_string()
    }

    /// Spawn the one-second TOTP tick, but only while a TOTP entry is selected.
    fn schedule_tick(&self, context: &ComponentContext<Self>) {
        let Some(session) = self.session.clone() else {
            return;
        };
        let Some(name) = self.selected_name() else {
            return;
        };
        if !vault::is_totp_name(&name) {
            return;
        }
        let _ = context.spawn_background(move |token| {
            if !token.is_cancelled() {
                // Align to the next wall-clock second so the countdown changes with
                // the clock, not with our own drift.
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default();
                let wait = Duration::from_millis(u64::from(1000 - now.subsec_millis().min(999)));
                std::thread::sleep(wait);
            }
            let result = vault::totp(&session, &name);
            Msg::Ticked(Box::new(TickReport { name, result }))
        });
    }

    fn schedule_ssh_refresh(&self, context: &ComponentContext<Self>) {
        let Some(session) = self.session.clone() else {
            return;
        };
        let _ = context.spawn_background(move |_token| {
            Msg::SshRefreshed(Box::new(vault::ssh_inventory(&session)))
        });
    }

    fn start_unlock(&mut self, context: &ComponentContext<Self>) {
        if self.unlocking {
            return;
        }
        if self.passphrase.is_empty() {
            self.unlock_error = Some("enter the passphrase first".to_string());
            return;
        }
        self.unlocking = true;
        self.unlock_error = None;
        let path = self.store_path.clone();
        let passphrase = wsecret_core::Zeroizing::new(self.passphrase.as_bytes().to_vec());
        let _ = context.spawn_background(move |_token| {
            let outcome = vault::unlock(&path, &passphrase).and_then(|session| {
                let session = Arc::new(session);
                let list = vault::list(&session)?;
                Ok((session, list))
            });
            Msg::Unlocked(Box::new(outcome))
        });
    }

    fn finish_unlock(
        &mut self,
        outcome: Result<(SharedSession, ListResult), String>,
        context: &ComponentContext<Self>,
    ) {
        self.unlocking = false;
        match outcome {
            Ok((session, list)) => {
                let entries = list.names.len();
                self.status = if list.corrupt > 0 {
                    format!(
                        "{entries} entries listed, {} could not be read",
                        list.corrupt
                    )
                } else {
                    format!("unlocked: {entries} entries")
                };
                self.names = list.names;
                self.corrupt = list.corrupt;
                self.search.clear();
                self.selected = None;
                self.totp = None;
                self.totp_name = None;
                self.page = Page::Vault;
                self.passphrase = wsecret_core::Zeroizing::new(String::new());
                self.session = Some(session);
                if self.input.smoke {
                    println!(
                        "SMOKE unlock_ms={} entries={}",
                        self.started.elapsed().as_millis(),
                        entries
                    );
                }
                self.schedule_ssh_refresh(context);
                self.run_smoke_action(context);
                self.report_smoke(context);
            }
            Err(error) => {
                if self.input.smoke {
                    println!("SMOKE list_query=failed reason={error}");
                    SMOKE_FAILED.store(1, Ordering::Relaxed);
                    self.smoke_reported = true;
                    self.schedule_smoke_close(context);
                }
                self.unlock_error = Some(error);
                self.passphrase = wsecret_core::Zeroizing::new(String::new());
            }
        }
    }

    /// Print the smoke measurements once the window and the list are both known,
    /// then schedule the close.
    fn report_smoke(&mut self, context: &ComponentContext<Self>) {
        if !self.input.smoke || self.smoke_reported {
            return;
        }
        let (Some(ready), Some(_session)) = (self.window_ready.as_ref(), self.session.as_ref())
        else {
            return;
        };
        self.smoke_reported = true;
        println!(
            "SMOKE window_painted=true paint_ms={} capture_excluded={}",
            ready.paint.as_millis(),
            ready.capture_excluded
        );
        println!(
            "SMOKE store={} list_query=ok entries={} corrupt={}",
            self.store_label(),
            self.names.len(),
            self.corrupt
        );
        self.schedule_smoke_close(context);
    }

    fn schedule_smoke_close(&self, context: &ComponentContext<Self>) {
        let started = self.started;
        let hold = smoke_hold();
        let _ = context.spawn_background(move |_token| {
            let elapsed = started.elapsed();
            if elapsed < hold {
                std::thread::sleep(hold - elapsed);
            }
            Msg::SmokeClose
        });
    }

    /// The smoke path's optional extra step, so the reveal window and the SSH page
    /// are reachable without a mouse.
    fn run_smoke_action(&mut self, context: &ComponentContext<Self>) {
        if !self.input.smoke {
            return;
        }
        match smoke_action().as_str() {
            "ssh" => {
                self.page = Page::Ssh;
                self.schedule_ssh_refresh(context);
            }
            "reveal" => {
                if !self.names.is_empty() {
                    self.selected = Some(0);
                    self.schedule_tick(context);
                    self.start_reveal(context);
                } else {
                    println!("SMOKE reveal_window=skipped reason=empty-store");
                }
            }
            _ => {}
        }
    }

    fn start_copy(&mut self, context: &ComponentContext<Self>) {
        let Some(session) = self.session.clone() else {
            return;
        };
        let Some(name) = self.selected_name() else {
            self.status = "select an entry first".to_string();
            return;
        };
        let _ = context
            .spawn_background(move |_token| Msg::Copied(Box::new(vault::copy(&session, &name))));
    }

    fn finish_copy(
        &mut self,
        outcome: Result<vault::Copied, String>,
        context: &ComponentContext<Self>,
    ) {
        match outcome {
            Ok(copied) => {
                self.clipboard_stamp = Some(copied.fingerprint);
                let what = if copied.was_code { "code" } else { "secret" };
                let note = format!(
                    "{what} copied ({} chars); clears in 30 s if it is still there",
                    copied.chars
                );
                self.clipboard_note = Some(note.clone());
                self.status = note;
                let stamp = copied.fingerprint;
                let _ = context.spawn_background(move |_token| {
                    std::thread::sleep(CLIPBOARD_LIFETIME);
                    Msg::ClipboardDue(stamp)
                });
            }
            Err(error) => {
                self.clipboard_stamp = None;
                self.status = error;
            }
        }
    }

    fn start_reveal(&mut self, context: &ComponentContext<Self>) {
        if super::reveal::reveal_window_open() {
            self.status = "a reveal window is already open".to_string();
            return;
        }
        let Some(session) = self.session.clone() else {
            return;
        };
        let Some(name) = self.selected_name() else {
            self.status = "select an entry first".to_string();
            return;
        };
        let report = self.input.smoke;
        let _ = context.spawn_background(move |_token| {
            let result = vault::secret_for(&session, &name).map(|secret| RevealInput {
                name,
                secret,
                report,
            });
            Msg::Revealed(Box::new(result))
        });
    }

    fn finish_reveal(
        &mut self,
        outcome: Result<RevealInput, String>,
        context: &ComponentContext<Self>,
    ) {
        match outcome {
            Ok(input) => {
                let root = View::component::<RevealView>(input);
                if context.open_window(root) {
                    self.status = "reveal window open — it hides when it loses focus, and capture \
                         exclusion is applied before the secret is drawn"
                        .to_string();
                } else {
                    self.status = "could not open the reveal window".to_string();
                }
            }
            Err(error) => self.status = error,
        }
    }

    fn start_lock(&mut self, context: &ComponentContext<Self>) {
        let Some(session) = self.session.clone() else {
            return;
        };
        if self.locking {
            return;
        }
        self.locking = true;
        let _ = context
            .spawn_background(move |_token| Msg::Locked(Box::new(vault::evict_all(&session))));
    }

    fn finish_lock(&mut self, evicted: vault::Evicted) {
        self.locking = false;
        // Lock locally whatever the agent said: a failed eviction must not keep the
        // vault open (fail closed).
        self.session = None;
        self.names.clear();
        self.search.clear();
        self.selected = None;
        self.totp = None;
        self.totp_name = None;
        self.ssh = SshState::default();
        self.clipboard_stamp = None;
        self.clipboard_note = None;
        self.status = match evicted.error {
            Some(error) => format!(
                "locked, but the agent kept some keys: {error} ({} evicted)",
                evicted.removed
            ),
            None => format!("locked; {} key(s) evicted from the agent", evicted.removed),
        };
    }

    fn start_ssh_action(&mut self, action: SshAction, context: &ComponentContext<Self>) {
        let Some(session) = self.session.clone() else {
            return;
        };
        if self.ssh.busy {
            return;
        }
        let selected = self.ssh.selected_name();
        if selected.is_none()
            && matches!(
                action,
                SshAction::Load | SshAction::Unload | SshAction::Export
            )
        {
            self.status = "select a stored key first".to_string();
            return;
        }
        self.ssh.busy = true;
        let new_name = self.ssh.name_input.trim().to_string();
        let path = PathBuf::from(self.ssh.path_input.trim());
        let _ = context.spawn_background(move |_token| {
            let name = selected.unwrap_or_default();
            let result = match action {
                SshAction::Load => vault::ssh_load(&session, &name),
                SshAction::Unload => vault::ssh_unload(&session, &name),
                SshAction::Export => vault::ssh_export_public(&session, &name),
                SshAction::Generate => vault::ssh_generate(&session, &new_name),
                SshAction::Import => vault::ssh_import(&session, &new_name, &path),
            };
            let action = match result {
                Ok(message) => SshActionResult { message, ok: true },
                Err(message) => SshActionResult { message, ok: false },
            };
            Msg::SshAction(Box::new(action))
        });
    }

    fn apply_tick(&mut self, report: TickReport, context: &ComponentContext<Self>) {
        if self.selected_name().as_deref() != Some(report.name.as_str()) {
            // The selection moved on while the tick was in flight.
            return;
        }
        match report.result {
            Ok(Some(snapshot)) => {
                self.totp = Some(snapshot);
                self.totp_name = Some(report.name);
                self.schedule_tick(context);
            }
            Ok(None) => {
                self.totp = None;
                self.totp_name = None;
            }
            Err(error) => {
                self.totp = None;
                self.totp_name = None;
                self.status = error;
            }
        }
    }
}

impl Component for Shell {
    type Input = ShellInput;
    type Message = Msg;

    fn create(input: &ShellInput, context: &ComponentContext<Self>) -> Self {
        let started = Instant::now();
        let _ = context.spawn_background(|_token| Msg::SilentProbed(probe_silent_unlock()));

        let smoke = input.smoke;
        let _ = context.spawn_background(move |_token| {
            Msg::WindowReady(Box::new(probe_window(started, smoke)))
        });

        Self {
            input: input.clone(),
            store_path: input.store_path.clone(),
            silent: silent_unlock_note(),
            started,
            window_ready: None,
            passphrase: wsecret_core::Zeroizing::new(
                input
                    .smoke_passphrase
                    .as_ref()
                    .map(|secret| String::from_utf8_lossy(secret.as_bytes()).into_owned())
                    .unwrap_or_default(),
            ),
            unlock_error: None,
            unlocking: false,
            session: None,
            locking: false,
            names: Vec::new(),
            corrupt: 0,
            search: String::new(),
            selected: None,
            totp: None,
            totp_name: None,
            page: Page::Vault,
            ssh: SshState::default(),
            clipboard_stamp: None,
            clipboard_note: None,
            status: String::new(),
            smoke_reported: false,
        }
    }

    fn update(&mut self, message: Msg, context: &ComponentContext<Self>) {
        match message {
            Msg::PassphraseChanged(value) => {
                self.passphrase = wsecret_core::Zeroizing::new(value);
                self.unlock_error = None;
            }
            Msg::Unlock => self.start_unlock(context),
            Msg::Unlocked(outcome) => self.finish_unlock(*outcome, context),
            Msg::SilentProbed(note) => self.silent = note,
            Msg::Lock => self.start_lock(context),
            Msg::Locked(evicted) => self.finish_lock(*evicted),

            Msg::SearchChanged(value) => {
                self.search = value;
                self.selected = None;
                self.totp = None;
                self.totp_name = None;
            }
            Msg::Select(index) => {
                self.selected = index;
                self.totp = None;
                self.totp_name = None;
                self.schedule_tick(context);
            }
            Msg::Refresh => {
                let Some(session) = self.session.clone() else {
                    return;
                };
                let _ = context.spawn_background(move |_token| {
                    Msg::Refreshed(Box::new(vault::list(&session)))
                });
            }
            Msg::Refreshed(outcome) => match *outcome {
                Ok(list) => {
                    self.status = format!("{} entries", list.names.len());
                    self.names = list.names;
                    self.corrupt = list.corrupt;
                    if self
                        .selected
                        .is_some_and(|index| index >= self.visible_names().len())
                    {
                        self.selected = None;
                        self.totp = None;
                        self.totp_name = None;
                    }
                    self.schedule_tick(context);
                    self.schedule_ssh_refresh(context);
                }
                Err(error) => self.status = error,
            },
            Msg::Ticked(report) => self.apply_tick(*report, context),

            Msg::Copy => self.start_copy(context),
            Msg::Copied(outcome) => self.finish_copy(*outcome, context),
            Msg::ClipboardDue(stamp) => {
                let _ = context.spawn_background(move |_token| {
                    Msg::ClipboardChecked(Box::new(vault::clear_clipboard(&stamp)))
                });
            }
            Msg::ClipboardChecked(outcome) => {
                self.clipboard_stamp = None;
                let message = outcome.message();
                self.clipboard_note = Some(message.clone());
                self.status = message;
            }

            Msg::Reveal => self.start_reveal(context),
            Msg::Revealed(outcome) => self.finish_reveal(*outcome, context),

            Msg::Page(page) => {
                self.page = page;
                if page == Page::Ssh {
                    self.schedule_ssh_refresh(context);
                }
            }
            Msg::SshRefreshed(inventory) => {
                self.ssh.busy = false;
                self.ssh.agent_path = inventory.agent_path;
                self.ssh.agent_ok = inventory.agent_ok;
                self.ssh.agent_error = inventory.agent_error;
                self.ssh.identities = inventory.identities;
                self.ssh.others = inventory.others;
                self.ssh.keys = inventory.keys;
                if self
                    .ssh
                    .selected
                    .is_some_and(|index| index >= self.ssh.keys.len())
                {
                    self.ssh.selected = None;
                }
            }
            Msg::SshSelect(index) => self.ssh.selected = index,
            Msg::SshNameChanged(value) => self.ssh.name_input = value,
            Msg::SshPathChanged(value) => self.ssh.path_input = value,
            Msg::SshAct(action) => self.start_ssh_action(action, context),
            Msg::SshAction(action) => {
                self.ssh.busy = false;
                self.ssh.last = Some(action.message.clone());
                self.status = action.message;
                if action.ok {
                    self.ssh.name_input.clear();
                    self.schedule_ssh_refresh(context);
                }
            }

            Msg::WindowReady(outcome) => match *outcome {
                Ok(ready) => {
                    self.window_ready = Some(ready);
                    // The smoke path never waits for a click: it unlocks with the
                    // throwaway passphrase as soon as the window exists.
                    if self.input.smoke && self.session.is_none() && !self.unlocking {
                        self.start_unlock(context);
                    }
                    self.report_smoke(context);
                }
                Err(error) => {
                    self.status = error.clone();
                    if self.input.smoke && !self.smoke_reported {
                        self.smoke_reported = true;
                        println!("SMOKE window_painted=false reason={error}");
                        SMOKE_FAILED.store(1, Ordering::Relaxed);
                        self.schedule_smoke_close(context);
                    }
                }
            },
            Msg::SmokeClose => {
                let _ = context.window().request_close();
            }
        }
    }

    fn view(&self, _input: &ShellInput, context: &mut ViewContext<Self>) -> View {
        context.window_title(MAIN_TITLE);
        context.window_visuals(
            WindowVisuals::new()
                .backdrop(WindowBackdrop::Mica)
                .client_size(1000.0, 660.0)
                .constraints(WindowConstraints {
                    min_width: Some(760.0),
                    min_height: Some(480.0),
                    max_width: None,
                    max_height: None,
                }),
        );
        self.root(context)
    }
}

/// The lock screen's standing note about the silent-unlock tier.
fn silent_unlock_note() -> String {
    "Silent unlock (DPAPI): this build has no silent tier — wsecret-core exposes none yet — so \
     the passphrase is always required."
        .to_string()
}

/// Probe DPAPI and the helper's wrapped-key path, off the UI thread.
fn probe_silent_unlock() -> String {
    let dpapi = if sys::dpapi_roundtrip_ok() {
        "DPAPI round-trip for this user: works"
    } else {
        "DPAPI round-trip for this user: unavailable"
    };
    let blob = match std::env::var_os("LOCALAPPDATA") {
        Some(root) => {
            let path = PathBuf::from(root).join("wsecret").join("store-key.dpapi");
            if path.exists() {
                format!("wrapped key present at {}", path.display())
            } else {
                format!("no wrapped key at {}", path.display())
            }
        }
        None => "no %LOCALAPPDATA% to look for a wrapped key in".to_string(),
    };
    format!(
        "Silent unlock (DPAPI): no silent tier in this build — wsecret-core exposes none yet, so \
         the passphrase is always required. {dpapi}; {blob}."
    )
}

/// Find the main window, protect it, and report how long the start took.
fn probe_window(started: Instant, smoke: bool) -> Result<WindowReady, String> {
    let deadline = started + Duration::from_secs(10);
    loop {
        let hwnd = sys::find_own_window(Some(MAIN_TITLE));
        if hwnd != sys::NO_HWND && sys::is_visible(hwnd) {
            // The smoke path leaves the window capturable so automation can see it;
            // the interactive path never does.
            let capture_excluded = if smoke {
                false
            } else {
                sys::exclude_from_capture(hwnd).is_ok()
            };
            return Ok(WindowReady {
                paint: started.elapsed(),
                capture_excluded,
            });
        }
        if Instant::now() > deadline {
            return Err(format!(
                "the window never became visible ({})",
                sys::describe_own_windows()
            ));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Start the app. Returns the process exit code.
pub fn run(options: &Options) -> Result<u8, String> {
    let store_path = match &options.store {
        Some(path) => path.clone(),
        None => wsecret_core::store::default_path()
            .map_err(|error| format!("no store path: {error}"))?,
    };
    let input = ShellInput {
        store_path,
        smoke: options.smoke,
        smoke_passphrase: if options.smoke {
            Some(SecretText::new(options.passphrase.to_vec()))
        } else {
            None
        },
    };
    match App::run_component::<Shell>(input) {
        Ok(()) => Ok(SMOKE_FAILED.load(Ordering::Relaxed)),
        Err(error) => Err(format!(
            "WinUI 3 could not start (0x{:08X}): {} — the Windows App Runtime 2.4+ package is \
             required (docs/UI-STACK.md §1.1)",
            error.code().0 as u32,
            error.message()
        )),
    }
}
