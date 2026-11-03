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
use crate::secret::{Redacted, SecretText};
use crate::sshkeys::PublicKeyRow;
use crate::sys;
use crate::vault::{self, ListResult, SharedSession, TotpSnapshot};

use super::reveal::{RevealInput, RevealView};
use super::widgets as w;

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
///
/// Deliberately carries **no** passphrase (SECURITY-R4 R4-06): the toolkit clones
/// this value and keeps it for the life of the window, so a passphrase stored here
/// would outlive the unlock by the whole run. The smoke passphrase is handed over
/// through [`park_smoke_passphrase`] instead, which the component empties as it is
/// created.
#[derive(Clone, Debug, PartialEq)]
pub struct ShellInput {
    /// The store to open.
    pub store_path: PathBuf,
    /// Run the headless smoke path.
    pub smoke: bool,
}

/// One-shot hand-off of the `--smoke --passphrase` value (SECURITY-R4 R4-06).
///
/// `ui::run` parks the bytes here and drops its own `Zeroizing` buffer; `Shell::create`
/// *takes* them, so the cell is empty for the rest of the run. Only the smoke path
/// ever fills it: the interactive passphrase is typed into the widget and reaches
/// `Shell` through `Msg::PassphraseChanged`.
static SMOKE_PASSPHRASE: std::sync::Mutex<Option<SecretText>> = std::sync::Mutex::new(None);

/// Park the smoke passphrase for the component that is about to be created.
pub(super) fn park_smoke_passphrase(bytes: Vec<u8>) {
    let mut cell = SMOKE_PASSPHRASE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    *cell = Some(SecretText::new(bytes));
}

/// Take the parked smoke passphrase, if any (the cell is empty afterwards).
fn take_smoke_passphrase() -> Option<SecretText> {
    let mut cell = SMOKE_PASSPHRASE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    cell.take()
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
pub enum Msg {
    // ---- lock screen -------------------------------------------------------
    PassphraseChanged(Redacted),
    Unlock,
    Unlocked(Box<Result<(SharedSession, ListResult), String>>),
    SilentProbed(String),
    Lock,
    Locked(Box<vault::Evicted>),

    // ---- vault -------------------------------------------------------------
    SearchChanged(String),
    SearchFocus,
    Select(Option<usize>),
    Refresh,
    Refreshed(Box<Result<ListResult, String>>),
    Ticked(u64, Box<TickReport>),
    Copy,
    Copied(u64, Box<Result<vault::Copied, String>>),
    ClipboardTick(u64),
    ClipboardDue([u8; 20]),
    ClipboardChecked(Box<ClearOutcome>),
    Reveal,
    Revealed(u64, Box<Result<RevealInput, String>>),
    Page(Page),
    ComingSoon,
    DismissUnlockError,

    // ---- ssh ---------------------------------------------------------------
    SshRefreshed(Box<vault::SshInventory>),
    SshNameChanged(String),
    SshPathChanged(String),
    SshAct(SshAction),
    SshSelectAnd(usize, SshAction),
    SshAction(Box<SshActionResult>),

    // ---- lifecycle ---------------------------------------------------------
    WindowReady(Box<Result<WindowReady, String>>),
    SmokeLock,
    SmokeClose,
}

impl std::fmt::Debug for Msg {
    /// SECURITY-R3 R3-L-02: `Msg` carries the passphrase (`PassphraseChanged`), so
    /// the derived `Debug` would print it into any diagnostic log that formatted a
    /// message. Nothing is printed but the type, which is all a log needs.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Msg(..)")
    }
}

/// One TOTP reading, tied to the entry it was computed for.
pub struct TickReport {
    name: String,
    result: Result<Option<TotpSnapshot>, String>,
}

impl std::fmt::Debug for TickReport {
    /// Post-audit fix 6 (`docs/UI-DESIGN.md` §11): the derived `Debug` printed
    /// the live TOTP code (`TotpSnapshot::code`) — one `dbg!` away from a leak.
    /// Redacted like the other secret-bearing types (`SecretText`, `Redacted`,
    /// `Msg`): nothing is printed but the entry name and the outcome shape.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let result = match &self.result {
            Ok(Some(_)) => "Ok(Some(<redacted TOTP code>))",
            Ok(None) => "Ok(None)",
            Err(error) => {
                return formatter
                    .debug_struct("TickReport")
                    .field("name", &self.name)
                    .field("result", &format_args!("Err({error})"))
                    .finish()
            }
        };
        formatter
            .debug_struct("TickReport")
            .field("name", &self.name)
            .field("result", &result)
            .finish()
    }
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

    /// Bumped by every lock. A background task that started before the bump must
    /// not deliver a secret afterwards (REVIEW-R3 R3-6).
    epoch: u64,
    /// Which TOTP tick chain is current, so `Select`/`Refresh` cannot multiply
    /// chains (REVIEW-R3 R3-10).
    tick_serial: u64,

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
    /// Seconds left of the 30-second clipboard window, for the inline countdown
    /// (`docs/UI-DESIGN.md` §4). Purely presentational: the verified clear is a
    /// separate, unconditional chain.
    pub(super) clipboard_left: Option<u32>,
    /// Which clipboard-countdown chain is current (a new copy retires the old).
    clip_serial: u64,
    pub(super) status: String,
    /// Programmatic focus target for the search box (the hand-rolled answer to
    /// `Ctrl+F`, which the pinned accelerator enum cannot bind).
    pub(super) search_focus: ElementRef<AutoSuggestBox>,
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

    /// The list header's count chip: total, or visible-of-total while filtering.
    pub(super) fn count_label(&self) -> String {
        if self.search.trim().is_empty() {
            format!("{} entries", self.names.len())
        } else {
            format!("{} of {}", self.visible_names().len(), self.names.len())
        }
    }

    /// The kind of a listed entry: the CLI's TOTP name rule first, then the SSH
    /// inventory (`super::widgets::entry_kind`).
    pub(super) fn entry_kind_of(&self, name: &str) -> w::EntryKind {
        let ssh_names: Vec<String> = self.ssh.keys.iter().map(|row| row.name.clone()).collect();
        w::entry_kind(name, &ssh_names)
    }

    /// Spawn the one-second TOTP tick, but only while a TOTP entry is selected.
    ///
    /// REVIEW-R3 R3-10: every `Select`/`Refresh` used to spawn another chain while
    /// the old one was still sleeping, so clicking the same row N times left N
    /// concurrent one-second chains (N decrypts per second). Each chain now carries
    /// the serial it was spawned with, and only the current one re-arms.
    fn schedule_tick(&mut self, context: &ComponentContext<Self>) {
        let Some(session) = self.session.clone() else {
            return;
        };
        let Some(name) = self.selected_name() else {
            return;
        };
        if !vault::is_totp_name(&name) {
            return;
        }
        self.tick_serial = self.tick_serial.wrapping_add(1);
        let serial = self.tick_serial;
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
            Msg::Ticked(serial, Box::new(TickReport { name, result }))
        });
    }

    /// Queue the next one-second clipboard-countdown tick. `serial` identifies
    /// the copy that started the chain; a later copy retires it
    /// (REVIEW-R3 R3-10, same pattern as the TOTP chain).
    fn schedule_clipboard_tick(&self, context: &ComponentContext<Self>, serial: u64) {
        let _ = context.spawn_background(move |token| {
            if !token.is_cancelled() {
                std::thread::sleep(Duration::from_secs(1));
            }
            Msg::ClipboardTick(serial)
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
        // REVIEW-R3 R3-5 / SECURITY-R3 R3-M-02: this window shows TOTP codes and
        // revealed secrets, so it may only unlock once `WDA_EXCLUDEFROMCAPTURE` is
        // confirmed by a read-back. A silent fail-open is the wrong default for the
        // one window that draws secrets.
        if let Err(reason) = capture_gate(self.input.smoke, self.window_ready.as_ref()) {
            self.unlock_error = Some(reason);
            return;
        }
        if self.passphrase.is_empty() {
            self.unlock_error = Some("enter the passphrase first".to_string());
            return;
        }
        self.begin_unlock_attempt();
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

    /// Apply one `Msg::PassphraseChanged` (post-audit fix 1,
    /// `docs/UI-DESIGN.md` §11).
    ///
    /// The `PasswordBox` echoes its own value back through `on_password_changed`
    /// on every re-render pass, so this message routinely arrives without any
    /// user edit. The echo round-trip must be a **no-op** — returning early here
    /// is what stops the error InfoBar from being wiped within one frame of a
    /// failed unlock, and it saves the R3-M-03 string copy per view pass.
    ///
    /// A real edit also must **not** clear `unlock_error`: the error is cleared
    /// only on a successful unlock, [`Msg::DismissUnlockError`], or the start of
    /// a new attempt ([`Self::begin_unlock_attempt`]) — never by a keystroke.
    /// Returns whether a real edit happened.
    fn apply_passphrase_changed(&mut self, value: String) -> bool {
        if self.passphrase.as_str() == value.as_str() {
            return false;
        }
        self.passphrase = wsecret_core::Zeroizing::new(value);
        true
    }

    /// The start of a *new* unlock attempt: the one moment typing-side state may
    /// clear the previous error (post-audit fix 1, `docs/UI-DESIGN.md` §11).
    fn begin_unlock_attempt(&mut self) {
        self.unlocking = true;
        self.unlock_error = None;
    }

    /// An explicit dismiss of the unlock error ([`Msg::DismissUnlockError`]).
    fn dismiss_unlock_error(&mut self) {
        self.unlock_error = None;
    }

    fn finish_unlock(
        &mut self,
        outcome: Result<(SharedSession, ListResult), String>,
        context: &ComponentContext<Self>,
    ) {
        self.unlocking = false;
        match outcome {
            Ok((session, list)) => {
                // Fix 1: a successful unlock clears the error; a failed one
                // keeps it up (set below) until dismiss or a new attempt.
                self.unlock_error = None;
                let entries = list.names.len();
                // SECURITY-R4 R4-05: a store whose `opslimit` is not the default can be
                // a tampered store (and then the list above is empty). The warning
                // replaces the ordinary status line and is printed in smoke mode too,
                // so the one visible signal is not lost.
                let opslimit_warning = session.opslimit_warning();
                self.status = match (&opslimit_warning, list.corrupt) {
                    (Some(warning), _) => warning.clone(),
                    (None, 0) => format!("unlocked: {entries} entries"),
                    (None, corrupt) => {
                        format!("{entries} entries listed, {corrupt} could not be read")
                    }
                };
                if self.input.smoke {
                    if let Some(warning) = &opslimit_warning {
                        println!("SMOKE opslimit_warning={warning}");
                    }
                }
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
                    self.simulate_retype(context);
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

    /// Smoke-only (`WSECRET_SMOKE_ACTION=retype`): queue keystroke-sized
    /// `PassphraseChanged` messages after a failed unlock, standing in for the
    /// user retyping — WinUI input cannot be injected from automation
    /// (`docs/APP-UX.md` §6). The screenshot of the failed-unlock state needs
    /// proof that the error survives both the `PasswordBox` echo (which
    /// `apply_passphrase_changed` ignores) and real edits (which never clear
    /// it). Prints nothing: the `--smoke` output shape is unchanged.
    fn simulate_retype(&self, context: &ComponentContext<Self>) {
        if smoke_action() != "retype" {
            return;
        }
        for (step, typed) in [(1u32, "w"), (2, "wr"), (3, "wro")] {
            let _ = context.spawn_background(move |_token| {
                std::thread::sleep(Duration::from_millis(250) * step);
                Msg::PassphraseChanged(Redacted(typed.to_string()))
            });
        }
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

    /// The smoke path's optional extra step, so every screen is reachable
    /// without a mouse (`docs/UI-DESIGN.md` §9 — screenshot evidence). Smoke
    /// actions only move view state (page, selection, search text) and print no
    /// extra `SMOKE` lines.
    fn run_smoke_action(&mut self, context: &ComponentContext<Self>) {
        if !self.input.smoke {
            return;
        }
        match smoke_action().as_str() {
            "ssh" => {
                // Fix 5: no second SSH inventory refresh here — `finish_unlock`
                // has already scheduled one, and the duplicate is a needless
                // scan while the first frame is still settling.
                self.page = Page::Ssh;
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
            // Back to the unlock screen after the measurements are printed —
            // `SmokeLock` can only be handled in a later `update`, i.e. strictly
            // after `report_smoke` has run.
            "lock" => {
                let _ = context.spawn_background(|_token| Msg::SmokeLock);
            }
            "select" => self.smoke_select(context, 0),
            "totp" => {
                let index = self
                    .names
                    .iter()
                    .position(|name| vault::is_totp_name(name))
                    .unwrap_or(0);
                self.smoke_select(context, index);
            }
            // A control byte can never occur in an entry name (the name rules
            // forbid bytes <= ' '), so this filter always yields the empty list.
            "nomatch" => {
                // A visible query that matches nothing, so the screenshot can
                // show the real filtered state.
                self.search = "zzz".to_string();
            }
            _ => {}
        }
    }

    /// Smoke-only: select one row so the detail pane can be photographed.
    fn smoke_select(&mut self, context: &ComponentContext<Self>, index: usize) {
        if index < self.names.len() {
            self.selected = Some(index);
            self.totp = None;
            self.totp_name = None;
            self.schedule_tick(context);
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
        let epoch = self.epoch;
        let _ = context.spawn_background(move |_token| {
            Msg::Copied(epoch, Box::new(vault::copy(&session, &name)))
        });
    }

    fn finish_copy(
        &mut self,
        epoch: u64,
        outcome: Result<vault::Copied, String>,
        context: &ComponentContext<Self>,
    ) {
        // REVIEW-R3 R3-6: the vault was locked while this copy was in flight, so
        // the secret must not reach the clipboard after the lock.
        if !still_current(epoch, self.epoch, self.session.is_some()) {
            self.status = "the vault was locked before the copy finished".to_string();
            return;
        }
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
                // REVIEW-R3 R3-11: remember it process-wide so the teardown can
                // still clear it if the window closes before the timer fires.
                crate::clipboard::remember_pending(stamp);
                // The inline countdown in the detail pane (`docs/UI-DESIGN.md`
                // §4): a fresh copy retires the previous countdown chain.
                self.clipboard_left = Some(CLIPBOARD_LIFETIME.as_secs() as u32);
                self.clip_serial = self.clip_serial.wrapping_add(1);
                self.schedule_clipboard_tick(context, self.clip_serial);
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
        let epoch = self.epoch;
        let _ = context.spawn_background(move |_token| {
            let result = vault::secret_for(&session, &name).map(|secret| RevealInput {
                name,
                secret,
                report,
            });
            Msg::Revealed(epoch, Box::new(result))
        });
    }

    fn finish_reveal(
        &mut self,
        epoch: u64,
        outcome: Result<RevealInput, String>,
        context: &ComponentContext<Self>,
    ) {
        // REVIEW-R3 R3-6: "Lock vault" was clicked while the decrypt was running.
        // Opening the reveal window now would show a secret from a locked vault.
        if !still_current(epoch, self.epoch, self.session.is_some()) {
            self.status = "the vault was locked before the reveal finished".to_string();
            return;
        }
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
        // REVIEW-R3 R3-6: anything already in flight belongs to the old epoch and
        // must be dropped instead of delivering a secret after the lock.
        self.epoch = self.epoch.wrapping_add(1);
        self.tick_serial = self.tick_serial.wrapping_add(1);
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

    fn apply_tick(&mut self, serial: u64, report: TickReport, context: &ComponentContext<Self>) {
        if serial != self.tick_serial {
            // REVIEW-R3 R3-10: a superseded chain (another Select/Refresh happened)
            // must not re-arm, or the chains multiply.
            return;
        }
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
            epoch: 0,
            tick_serial: 0,
            passphrase: wsecret_core::Zeroizing::new(
                take_smoke_passphrase()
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
            clipboard_left: None,
            clip_serial: 0,
            status: String::new(),
            search_focus: ElementRef::new(),
            smoke_reported: false,
        }
    }

    fn update(&mut self, message: Msg, context: &ComponentContext<Self>) {
        match message {
            Msg::PassphraseChanged(value) => {
                self.apply_passphrase_changed(value.0);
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
            Msg::SearchFocus => {
                let _ = self.search_focus.request_focus();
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
                // REVIEW-R3 R3-18: an in-flight refresh must not repopulate the
                // list after a lock (the names are not secrets, but "lock drops the
                // vault" should be true of the state too).
                _ if self.session.is_none() => {}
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
            Msg::Ticked(serial, report) => self.apply_tick(serial, *report, context),

            Msg::Copy => self.start_copy(context),
            Msg::Copied(epoch, outcome) => self.finish_copy(epoch, *outcome, context),
            Msg::ClipboardTick(serial) => {
                // The countdown is presentational; the clear itself is the
                // unconditional `ClipboardDue` chain below.
                if serial == self.clip_serial {
                    if let Some(left) = self.clipboard_left {
                        self.clipboard_left = Some(left.saturating_sub(1));
                        self.schedule_clipboard_tick(context, serial);
                    }
                }
            }
            Msg::ClipboardDue(stamp) => {
                let _ = context.spawn_background(move |_token| {
                    Msg::ClipboardChecked(Box::new(vault::clear_clipboard(&stamp)))
                });
            }
            Msg::ClipboardChecked(outcome) => {
                crate::clipboard::forget_pending();
                self.clipboard_stamp = None;
                self.clipboard_left = None;
                let message = outcome.message();
                self.clipboard_note = Some(message.clone());
                self.status = message;
            }

            Msg::Reveal => self.start_reveal(context),
            Msg::Revealed(epoch, outcome) => self.finish_reveal(epoch, *outcome, context),

            Msg::Page(page) => {
                self.page = page;
                if page == Page::Ssh {
                    self.schedule_ssh_refresh(context);
                }
            }
            Msg::ComingSoon => {
                self.status = "settings are coming soon".to_string();
            }
            Msg::DismissUnlockError => self.dismiss_unlock_error(),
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
            Msg::SshNameChanged(value) => self.ssh.name_input = value,
            Msg::SshPathChanged(value) => self.ssh.path_input = value,
            Msg::SshAct(action) => self.start_ssh_action(action, context),
            Msg::SshSelectAnd(index, action) => {
                // A card button acts on its own card — no separate selection step.
                self.ssh.selected = Some(index);
                self.start_ssh_action(action, context);
            }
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
            Msg::SmokeLock => self.start_lock(context),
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

/// Whether a background result still belongs to the current vault generation.
///
/// REVIEW-R3 R3-6: `Copy`/`Reveal` spawn a task that decrypts off the UI thread. If
/// "Lock vault" is clicked while it runs, the result arrives after `session` was
/// dropped — and it used to be delivered anyway, so a secret could reach the
/// clipboard or the reveal window while the app said "locked". `finish_lock` bumps
/// `epoch`, and every result carries the epoch it was spawned with.
fn still_current(epoch: u64, current: u64, session_open: bool) -> bool {
    epoch == current && session_open
}

/// Whether secrets may be shown in the main window (REVIEW-R3 R3-5).
///
/// The main window draws TOTP codes and the revealed secret, so it is only allowed
/// to unlock once `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` has been
/// applied **and read back**. The smoke path is the documented exception: it runs
/// against a throwaway store so automation can photograph the window
/// (`docs/APP-UX.md` §5.2).
///
/// A failure here is deliberately loud and blocking: a status-bar note would be
/// read *after* the secret was already on screen.
fn capture_gate(smoke: bool, ready: Option<&WindowReady>) -> Result<(), String> {
    if smoke {
        return Ok(());
    }
    let Some(ready) = ready else {
        return Err(
            "screenshot protection has not been confirmed for this window yet; try again in a \
             moment"
                .to_string(),
        );
    };
    if ready.capture_excluded {
        return Ok(());
    }
    Err(
        "screenshot protection (WDA_EXCLUDEFROMCAPTURE) could not be applied to this window, so \
         the vault will not show secrets. Use `wsecret show`/`wsecret dump` from a terminal, or \
         update Windows (the API needs Windows 10 2004 or later)"
            .to_string(),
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
///
/// Takes [`Options`] by value so the `--smoke --passphrase` buffer can be parked for
/// the component and wiped here instead of living in `main`'s stack for the whole
/// run (SECURITY-R4 R4-06).
pub fn run(options: Options) -> Result<u8, String> {
    let Options {
        store,
        smoke,
        passphrase,
    } = options;
    let store_path = match &store {
        Some(path) => path.clone(),
        None => wsecret_core::store::default_path()
            .map_err(|error| format!("no store path: {error}"))?,
    };
    if smoke {
        // Parked for `Shell::create`, which empties the cell; the buffer below is
        // wiped by its `Zeroizing` drop right away.
        park_smoke_passphrase(passphrase.to_vec());
    }
    drop(passphrase);
    let input = ShellInput { store_path, smoke };
    let outcome = App::run_component::<Shell>(input);
    // REVIEW-R3 R3-11: the 30-second clear is a sleeping task, so closing the
    // window first would leave the secret on the clipboard for good. Run the same
    // verified clear once, on the way out.
    if let Some(outcome) = crate::clipboard::clear_pending() {
        if smoke {
            println!("SMOKE clipboard_cleared_at_exit={}", outcome.message());
        }
    }
    match outcome {
        Ok(()) => Ok(SMOKE_FAILED.load(Ordering::Relaxed)),
        Err(error) => Err(format!(
            "WinUI 3 could not start (0x{:08X}): {} — the Windows App Runtime 2.4+ package is \
             required (docs/UI-STACK.md §1.1)",
            error.code().0 as u32,
            error.message()
        )),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    fn ready(capture_excluded: bool) -> WindowReady {
        WindowReady {
            paint: Duration::from_millis(1),
            capture_excluded,
        }
    }

    /// A `Shell` in its locked start state, for exercising the state
    /// transitions that carry no toolkit context.
    fn locked_shell() -> Shell {
        Shell {
            input: ShellInput {
                store_path: PathBuf::from("store"),
                smoke: false,
            },
            store_path: PathBuf::from("store"),
            silent: String::new(),
            started: Instant::now(),
            window_ready: None,
            epoch: 0,
            tick_serial: 0,
            passphrase: wsecret_core::Zeroizing::new(String::new()),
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
            clipboard_left: None,
            clip_serial: 0,
            status: String::new(),
            search_focus: ElementRef::new(),
            smoke_reported: false,
        }
    }

    /// Post-audit fix 1 (`docs/UI-DESIGN.md` §11): the failed-unlock error was
    /// invisible because `Msg::PassphraseChanged` cleared it — and the
    /// `PasswordBox` echoes its own value back through that message on every
    /// view pass, so the error was wiped within one frame of being set. The
    /// echo must be ignored, and neither echo nor keystroke may clear the
    /// error: only a successful unlock, a dismiss, or a new attempt may.
    #[test]
    fn fix1_an_echo_is_ignored_and_a_keystroke_never_clears_the_unlock_error() {
        let mut shell = locked_shell();
        shell.unlock_error = Some("could not unlock: wrong passphrase".to_string());

        // The user retypes a *real* keystroke: the passphrase changes, the
        // error stays up (it must persist while the user retypes).
        assert!(shell.apply_passphrase_changed("w".to_string()));
        assert_eq!(shell.passphrase.as_str(), "w");
        assert_eq!(
            shell.unlock_error.as_deref(),
            Some("could not unlock: wrong passphrase"),
            "a keystroke must never clear the unlock error"
        );

        // The field's own echo round-trip (same payload back) is a no-op: no
        // state change, no re-render churn, and again no clearing.
        assert!(!shell.apply_passphrase_changed("w".to_string()));
        assert_eq!(shell.passphrase.as_str(), "w");
        assert!(shell.unlock_error.is_some(), "the echo must be a no-op");

        // The exact failure the auditor measured: the failed unlock clears the
        // passphrase box, the widget echoes "" — which must not wipe the error.
        shell.passphrase = wsecret_core::Zeroizing::new(String::new());
        assert!(!shell.apply_passphrase_changed(String::new()));
        assert!(
            shell.unlock_error.is_some(),
            "the empty echo must be a no-op"
        );

        // The only three transitions that may clear the error.
        shell.dismiss_unlock_error();
        assert!(shell.unlock_error.is_none());
        shell.unlock_error = Some("stale".to_string());
        shell.begin_unlock_attempt();
        assert!(
            shell.unlock_error.is_none(),
            "a new attempt clears the error"
        );
        assert!(shell.unlocking);
    }

    /// Post-audit fix 6 (`docs/UI-DESIGN.md` §11): `TickReport` must not derive
    /// `Debug` over the live TOTP code — redact it like the other secret-bearing
    /// types.
    #[test]
    fn fix6_tick_report_debug_never_shows_the_live_totp_code() {
        let report = TickReport {
            name: "totp32/github".to_string(),
            result: Ok(Some(TotpSnapshot {
                code: "123456".to_string(),
                remaining: 7,
                period: 30,
            })),
        };
        let text = format!("{report:?}");
        assert!(!text.contains("123456"), "leaked the code: {text}");
        assert!(text.contains("redacted"), "{text}");
        assert!(text.contains("totp32/github"), "{text}");
        // The error arm stays useful (an error string is not secret material).
        let failed = TickReport {
            name: "totp32/github".to_string(),
            result: Err("this TOTP secret cannot be read".to_string()),
        };
        let text = format!("{failed:?}");
        assert!(text.contains("cannot be read"), "{text}");
    }

    /// REVIEW-R3 R3-5 / SECURITY-R3 R3-M-02: the main window shows TOTP codes and
    /// revealed secrets, so it must not unlock unless the capture exclusion was
    /// applied and read back. A silent fail-open is the wrong default.
    #[test]
    fn r3_5_the_vault_refuses_to_unlock_without_capture_exclusion() {
        // Interactive: protected is required.
        assert!(capture_gate(false, Some(&ready(true))).is_ok());
        let refused = capture_gate(false, Some(&ready(false))).unwrap_err();
        assert!(refused.contains("WDA_EXCLUDEFROMCAPTURE"), "{refused}");
        assert!(refused.contains("will not show secrets"), "{refused}");
        // Not probed yet: also refused (fail closed, with a retry hint).
        let pending = capture_gate(false, None).unwrap_err();
        assert!(pending.contains("has not been confirmed"), "{pending}");
        // The smoke path is the documented exception: it runs against a throwaway
        // store so automation can photograph the window.
        assert!(capture_gate(true, Some(&ready(false))).is_ok());
        assert!(capture_gate(true, None).is_ok());
    }

    /// REVIEW-R3 R3-6: a result that arrives after "Lock vault" belongs to the old
    /// generation and must be dropped, whatever it contains.
    #[test]
    fn r3_6_a_result_from_before_the_lock_is_dropped() {
        // Same generation, vault open: delivered.
        assert!(still_current(4, 4, true));
        // The lock bumped the epoch: dropped.
        assert!(!still_current(4, 5, true));
        // No session at all: dropped even if the epochs happen to match.
        assert!(!still_current(4, 4, false));
    }
}
