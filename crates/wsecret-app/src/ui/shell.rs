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

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use windows_reactor::*;

use crate::cli::Options;
use crate::secret::{Redacted, SecretText};
use crate::sshkeys::PublicKeyRow;
use crate::sys;
use crate::vault::{self, ListResult, SharedSession, TotpSnapshot};
use wsecret_ops::clipboard::ClearOutcome;

use super::grouping as g;
use super::reveal::{RevealInput, RevealView};
use super::tokens as t;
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

/// How often the click-away watch compares `GetForegroundWindow()` with ours
/// (the same cadence as the reveal window's focus watch).
const AUTO_HIDE_POLL: Duration = Duration::from_millis(250);

/// The grace period after the bar is shown, during which it is never auto-hidden:
/// activation races at start-up must not hide the window before the user sees it.
const AUTO_HIDE_GRACE: Duration = Duration::from_secs(2);

/// The click-away rule, as a pure function so it can be tested.
///
/// Hides only when another window owns the foreground, no reveal window is open
/// (the reveal window takes the foreground on purpose and must not dismiss the
/// bar underneath it) and the grace period is over.
fn should_auto_hide(foreground_is_ours: bool, reveal_open: bool, since_show: Duration) -> bool {
    !foreground_is_ours && !reveal_open && since_show > AUTO_HIDE_GRACE
}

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

/// Which hoverable surface a pointer event is about. Purely presentational
/// state: rows are the only surface with pointer chrome now that the icon
/// buttons and the risk chip are gone (`docs/UI-REDESIGN.md` §1 decisions 12/13).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Surface {
    /// One vault row, by its visible position.
    Row(usize),
}

/// A pointer phase change on a [`Surface`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SurfaceEvent {
    /// The pointer entered the surface.
    Over(Surface),
    /// The pointer left the surface.
    Left(Surface),
    /// The pointer went down on the surface.
    Down(Surface),
    /// The pointer went up.
    Up(Surface),
}

/// The three lock-screen faces of the Windows Hello tier (`DEVIATIONS.md` D41).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum HelloPlate {
    /// The status probe says the whole tier is usable — the "Unlock with
    /// Windows Hello" plate renders.
    Usable,
    /// Nothing Hello-shaped is usable (no enrolment, or one whose blob, gate or
    /// fingerprint fails its checks): no plate — the form stays exactly as it is.
    Hidden,
    /// The enrolment is on disk but its key is gone (TPM clear, PIN reset,
    /// `--hello-remove`): no plate, and the key-gone sentence is the inline
    /// error line (`docs/WINDOWS-HELLO-PLAN.md` §3.6's "never a dead end").
    KeyGone,
}

/// What the start-up probe knows about non-passphrase unlock (`DEVIATIONS.md`
/// D41): the plate decision and the note's long form. Carries no key material —
/// it is a fact sheet, not an unlock.
#[derive(Debug)]
pub struct SilentProbe {
    /// Which face of the Hello tier this store has.
    hello: HelloPlate,
    /// The one-line note behind the `Passphrase` label's tooltip.
    note: String,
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
    /// Optional fictional in-memory prototype configuration.
    pub prototype: Option<crate::ui::passwords::PrototypeOptions>,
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
    /// The "Unlock with Windows Hello" plate's click: the same
    /// [`Msg::Unlocked`] pipeline a passphrase unlock answers on.
    HelloUnlock,
    Unlocked(Box<Result<(SharedSession, ListResult), String>>),
    SilentProbed(Box<SilentProbe>),
    Lock,
    Locked(Box<vault::Evicted>),

    // ---- vault -------------------------------------------------------------
    SearchChanged(String),
    /// Show one vault (`Some`) or all of them (`None`).
    VaultFilter(Option<String>),
    Select(Option<usize>),
    /// Select one group row at the group level — highlight only: a click or
    /// `Enter` enters the group. Kept apart from [`Msg::Select`] so a selection
    /// event that was queued before a group was entered can never land on an
    /// entry row (`docs/UI-GROUPING-NOTES.md` D39).
    SelectGroup(Option<usize>),
    /// Enter the group with this [`g::Group::key`] (click or `Enter`).
    EnterGroup(String),
    /// Leave the entered group — the `← groups` affordance. `Esc` cannot be
    /// bound: `AcceleratorKey` has no Escape variant (D39).
    LeaveGroup,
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
    /// `Enter` in the search field: select the first match, never copy
    /// (`docs/UI-REDESIGN.md` §5).
    SelectFirstMatch,
    /// Smoke-only: stand in for keystrokes after a failed unlock, so the
    /// screenshot can prove the error survives a retype.
    SimulatedTyping(String),

    // ---- dismissal (click-away auto-hide) ----------------------------------
    /// One 250 ms `GetForegroundWindow` poll — the `reveal.rs` pattern.
    AutoHideTick,

    // ---- pointer chrome (surface plates) -----------------------------------
    Pointer(SurfaceEvent),
    ColorSchemeChanged(ColorScheme),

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
    pub(super) input: ShellInput,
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
    /// Whether the store file existed when the app started (one `metadata` call,
    /// refreshed while the "no vault on this PC" state is up). A missing store is
    /// a *state*, not a failure to discover after the KDF: the lock screen is
    /// replaced by `No vault on this PC` before any passphrase is asked for
    /// (`docs/UI-REDESIGN.md` §3, `docs/UI-QA-R5.md` D-3, `DEVIATIONS.md` D34).
    pub(super) store_present: bool,
    pub(super) passphrase: wsecret_core::Zeroizing<String>,
    pub(super) unlock_error: Option<String>,
    pub(super) unlocking: bool,
    /// Which face of the Windows Hello tier this store has (D41) — the plate
    /// renders only for [`HelloPlate::Usable`].
    pub(super) hello: HelloPlate,
    /// Smoke-only (`WSECRET_SMOKE_HELLO`): pin the plate state so the three
    /// lock-screen states can be photographed without Hello hardware. When set,
    /// the real probe's answer is ignored (`DEVIATIONS.md` D41).
    hello_forced: Option<HelloPlate>,

    // session
    pub(super) session: Option<SharedSession>,
    pub(super) locking: bool,

    // vault page
    pub(super) names: Vec<String>,
    /// The vault segments present in `names`, sorted (`DEVIATIONS.md` D28).
    pub(super) vaults: Vec<String>,
    /// Which vault the list shows; `None` is "all of them".
    pub(super) vault_filter: Option<String>,
    pub(super) corrupt: usize,
    pub(super) search: String,
    /// The entry selection (the entry level only — the group level highlights
    /// in [`Self::group_selected`]).
    pub(super) selected: Option<usize>,
    /// The group-level highlight. A row click enters the group; the highlight
    /// only decides which group `Enter` opens.
    pub(super) group_selected: Option<usize>,
    /// The entered group's [`g::Group::key`], `None` at the group level. Keys
    /// are collision-free across vaults (D39).
    pub(super) group: Option<String>,
    pub(super) totp: Option<TotpSnapshot>,
    pub(super) totp_name: Option<String>,
    /// Why the selected TOTP entry cannot produce a code, when it cannot: the
    /// detail card prints it **in the well** and disables `Copy code`
    /// (`docs/UI-REDESIGN.md` §3, `docs/UI-QA-R5.md` D-9). Belongs to
    /// [`Self::totp_name`], and is cleared with it.
    pub(super) totp_error: Option<String>,

    // pointer chrome over the surface plates (presentational only)
    /// Which surface the pointer is on, if any.
    pub(super) hover: Option<Surface>,
    /// Which surface the pointer is pressing, if any.
    pub(super) press: Option<Surface>,
    /// The window's light/dark scheme — the plate tones are theme-adaptive.
    /// The color-scheme observation delivers the real value at start-up.
    pub(super) scheme: ColorScheme,
    /// Smoke-only (`WSECRET_SMOKE_THEME=light|dark`): pin the window's theme, so
    /// the light token column can be photographed on a dark desktop. Never set
    /// outside `--smoke`.
    forced_theme: Option<ColorScheme>,

    // ssh page
    pub(super) page: Page,
    pub(super) ssh: SshState,

    // clipboard / status
    clipboard_stamp: Option<[u8; 20]>,
    pub(super) clipboard_note: Option<String>,
    /// Seconds left of the 30-second clipboard window, for the status-bar
    /// countdown (`docs/UI-REDESIGN.md` §1 decision 17). Purely presentational:
    /// the verified clear is a separate, unconditional chain.
    pub(super) clipboard_left: Option<u32>,
    /// Which clipboard-countdown chain is current (a new copy retires the old).
    clip_serial: u64,
    pub(super) status: String,
    /// Programmatic focus target for the search box (focus-on-open; the pinned
    /// accelerator enum cannot bind `Ctrl+F`).
    pub(super) search_focus: ElementRef<AutoSuggestBox>,
    /// Whether this show already refreshed the list (`docs/UI-REDESIGN.md` §1
    /// decision 13): refresh once per show, not once per render.
    refreshed_for_show: bool,
    /// When the window last became visible — the auto-hide grace period starts
    /// here, so the bar is never hidden before it has focus.
    shown_at: Option<Instant>,
    /// Whether the click-away watch currently believes the window is hidden.
    hidden: bool,
    smoke_reported: bool,
}

impl Shell {
    /// The two-level view of the store's flat names (`super::grouping`): groups
    /// in first-seen order, members in display order.
    pub(super) fn groups(&self) -> Vec<g::Group> {
        g::group_names(&self.names)
    }

    /// The groups the list shows for the current vault filter and search text
    /// (ASCII case folding, the same rule as `list NEEDLE`, deviation D5). The
    /// search filters the **current level**: a group answers when its name or
    /// any member's name/role answers (D39).
    pub(super) fn visible_groups(&self) -> Vec<g::Group> {
        let needle = self.search.trim().to_ascii_lowercase();
        self.groups()
            .into_iter()
            .filter(|group| match &self.vault_filter {
                Some(vault) => group.vault.as_deref().unwrap_or("") == vault.as_str(),
                None => true,
            })
            .filter(|group| {
                needle.is_empty()
                    || group.name.to_ascii_lowercase().contains(&needle)
                    || self
                        .group_entries(group)
                        .iter()
                        .any(|(name, role)| Self::entry_matches(name, role, &needle))
            })
            .collect()
    }

    /// The entries of one group, with their **exact** store names (kept from
    /// the store list — never reassembled), in display order: the bare password
    /// first, the entry roles in store order in the middle, TOTP last.
    pub(super) fn group_entries(&self, group: &g::Group) -> Vec<(String, g::Role)> {
        let key = group.key();
        let mut members: Vec<(String, g::Role)> = self
            .names
            .iter()
            .filter_map(|name| {
                let parsed = g::parse(name);
                (parsed.key() == key).then(|| (name.clone(), parsed.member.role))
            })
            .collect();
        members.sort_by_key(|(_, role)| g::member_tier(role));
        members
    }

    /// The entries the entry level shows: the entered group's members, filtered
    /// by the current search (role label or name).
    pub(super) fn visible_members(&self) -> Vec<(String, g::Role)> {
        let Some(group) = self.entered_group() else {
            return Vec::new();
        };
        let needle = self.search.trim().to_ascii_lowercase();
        self.group_entries(&group)
            .into_iter()
            .filter(|(name, role)| needle.is_empty() || Self::entry_matches(name, role, &needle))
            .collect()
    }

    /// Whether one entry answers the search text: its name or its role label.
    fn entry_matches(name: &str, role: &g::Role, needle: &str) -> bool {
        name.to_ascii_lowercase().contains(needle)
            || role.label().to_ascii_lowercase().contains(needle)
    }

    /// The entered group, looked up by its key.
    pub(super) fn entered_group(&self) -> Option<g::Group> {
        let key = self.group.as_ref()?;
        self.groups().into_iter().find(|group| &group.key() == key)
    }

    /// The vault a name belongs to, as the filter stores it ("" when the name has
    /// no vault segment at all).
    pub(super) fn vault_of(name: &str) -> &str {
        w::split_vault(name).0.unwrap_or("")
    }

    /// Recompute the vault list after the names change, keeping the current
    /// filter only if that vault still exists.
    fn refresh_vaults(&mut self) {
        let mut vaults: Vec<String> = self
            .names
            .iter()
            .map(|name| Self::vault_of(name).to_string())
            .collect::<std::collections::BTreeSet<String>>()
            .into_iter()
            .collect();
        vaults
            .retain(|vault| !vault.is_empty() || self.names.iter().any(|name| !name.contains('/')));
        if let Some(filter) = &self.vault_filter {
            if !vaults.iter().any(|vault| vault == filter) {
                self.vault_filter = None;
            }
        }
        self.vaults = vaults;
    }

    /// The store name behind the entry selection — `None` at the group level,
    /// where the rows are groups and nothing is selected for the detail card.
    pub(super) fn selected_name(&self) -> Option<String> {
        // The group level has rows, not entries.
        self.group.as_ref()?;
        let index = self.selected?;
        self.visible_members()
            .get(index)
            .map(|(name, _)| name.clone())
    }

    pub(super) fn store_label(&self) -> String {
        self.store_path.display().to_string()
    }

    /// Whether the open store is the default one (`%USERPROFILE%\.secret`, or
    /// whatever `SECRET_STORE` names). The caption shows no subtitle for it: a
    /// title bar names the app, not the path (`docs/UI-CRITIQUE-R6.md` §3 item 2).
    ///
    /// An unreadable home directory answers `false`, i.e. the store is named — the
    /// honest direction, since we cannot know that it *is* the default one.
    pub(super) fn store_is_default(&self) -> bool {
        wsecret_core::store::default_path().is_ok_and(|path| path == self.store_path)
    }

    /// Whether the lock screen should be the "no vault on this PC" state instead of
    /// the passphrase form (`docs/UI-QA-R5.md` D-3). Only meaningful while locked:
    /// an open session proves the store exists.
    pub(super) fn store_missing(&self) -> bool {
        !self.store_present && self.session.is_none()
    }

    /// Re-probe the store file and return whether the answer changed.
    ///
    /// One `std::fs::metadata` call: the state must be able to turn itself off when
    /// the user creates the store in a terminal while this window is up
    /// (`docs/UI-REDESIGN.md` §3: "Then click the tray icon again").
    fn reprobe_store(&mut self) -> bool {
        let present = store_file_exists(&self.store_path);
        let changed = present != self.store_present;
        self.store_present = present;
        changed
    }

    /// The search placeholder follows the level (`docs/UI-GROUPING-NOTES.md`
    /// item 5): the group level searches groups, the entry level searches one
    /// group's entries. The counts live in [`Self::count_line`].
    pub(super) fn search_placeholder(&self) -> String {
        match self.entered_group() {
            Some(group) => format!("Search entries in {}", group.name),
            None => "Search groups".to_string(),
        }
    }

    /// The list's count line, one per level (`docs/UI-GROUPING-NOTES.md` item
    /// 5): `5 groups · 9 entries` at the group level, `4 entries in gmail`
    /// inside a group. While a query is active the visible counts take a
    /// `n of N` prefix; the vault filter and unreadable blocks stay trailing.
    pub(super) fn count_line(&self) -> String {
        let mut line = match self.entered_group() {
            Some(group) => {
                let total = group.members.len();
                let shown = self.visible_members().len();
                // Inside a group only the search filters (the vault filter
                // belongs to the group level).
                if self.search.trim().is_empty() {
                    format!("{} in {}", w::plural(total, "entry", "entries"), group.name)
                } else {
                    format!(
                        "{shown} of {} in {}",
                        w::plural(total, "entry", "entries"),
                        group.name
                    )
                }
            }
            None => {
                let groups = self.visible_groups();
                let total_groups = self.groups().len();
                let total_entries = self.names.len();
                let shown_entries: usize = groups.iter().map(|group| group.members.len()).sum();
                let group_count = w::plural(total_groups, "group", "groups");
                let entry_count = w::plural(total_entries, "entry", "entries");
                if self.query_active() {
                    format!(
                        "{} of {group_count} · {shown_entries} of {entry_count}",
                        groups.len()
                    )
                } else {
                    format!("{group_count} · {entry_count}")
                }
            }
        };
        if self.group.is_none() {
            if let Some(vault) = self.vault_filter.as_deref() {
                line.push_str(" · ");
                line.push_str(&w::vault_label(vault));
            }
        }
        if self.corrupt > 0 {
            line.push_str(&format!(" · {} unreadable", self.corrupt));
        }
        line
    }

    /// Whether a query is active at all — the precondition for every automatic
    /// selection (`docs/UI-REDESIGN.md` §7).
    pub(super) fn query_active(&self) -> bool {
        !self.search.trim().is_empty() || self.vault_filter.is_some()
    }

    /// The index the sole-match rule would select: `Some(0)` only when a query is
    /// active and exactly one row of the **current level** answers it (a group
    /// at the group level, an entry inside a group).
    ///
    /// Sole-match auto-select only ever moves the *selection*; it never decrypts
    /// into the clipboard (`docs/UI-REDESIGN.md` §5).
    pub(super) fn auto_select_index(&self) -> Option<usize> {
        if !self.query_active() {
            return None;
        }
        let count = if self.group.is_none() {
            self.visible_groups().len()
        } else {
            self.visible_members().len()
        };
        (count == 1).then_some(0)
    }

    /// Drop the TOTP snapshot, the name it belongs to and any failure. One place,
    /// so a stale `This code cannot be generated` can never outlive the
    /// selection it came from (`docs/UI-QA-R5.md` D-9).
    fn clear_totp(&mut self) {
        self.totp = None;
        self.totp_name = None;
        self.totp_error = None;
    }

    /// Apply the sole-match rule after the query changed. Returns whether the
    /// selection moved (the caller re-arms the TOTP tick). Level-aware: the
    /// group level only moves its highlight.
    fn apply_auto_select(&mut self) -> bool {
        let Some(index) = self.auto_select_index() else {
            return false;
        };
        if self.group.is_none() {
            if self.group_selected == Some(index) {
                return false;
            }
            self.group_selected = Some(index);
            return true;
        }
        if self.selected == Some(index) {
            return false;
        }
        self.selected = Some(index);
        self.clear_totp();
        true
    }

    /// Enter a group by its [`g::Group::key`]. The state change on its own (so
    /// the tests can drive it without a toolkit context); the caller re-arms
    /// the TOTP tick. The group's password entry is selected on entry — the
    /// item's designated entry is the one the user came for (`docs/UI-GROUPING-NOTES.md`
    /// item 3); a group without one starts on its first entry.
    fn apply_enter_group(&mut self, key: &str) -> bool {
        let Some(group) = self.groups().into_iter().find(|group| group.key() == key) else {
            return false;
        };
        self.group = Some(key.to_string());
        // A fresh level is a fresh query: the search text of the group level
        // must not silently filter the entries (D39).
        self.search.clear();
        self.group_selected = None;
        self.clear_totp();
        let members = self.group_entries(&group);
        self.selected = if members.is_empty() {
            None
        } else {
            Some(
                members
                    .iter()
                    .position(|(_, role)| *role == g::Role::Password)
                    .unwrap_or(0),
            )
        };
        true
    }

    /// [`Self::apply_enter_group`] plus the two things that need a component
    /// context: the TOTP tick of the auto-selected entry and the search caret.
    fn enter_group(&mut self, key: &str, context: &ComponentContext<Self>) {
        if self.apply_enter_group(key) {
            self.schedule_tick(context);
            self.focus_search();
        }
    }

    /// Leave the entered group — back to the group list. A level change clears
    /// the query and both selections (D39).
    fn leave_group(&mut self) {
        self.group = None;
        self.selected = None;
        self.group_selected = None;
        self.search.clear();
        self.clear_totp();
    }

    /// One vault-chip change: it leaves any entered group (item 6 — the vault
    /// filter belongs to the group level), resets both selections and
    /// re-applies the sole-match rule. Returns whether the selection moved
    /// (the caller re-arms the TOTP tick).
    fn apply_vault_filter(&mut self, vault: Option<String>) -> bool {
        if vault == self.vault_filter {
            return false;
        }
        if self.group.is_some() {
            self.leave_group();
        }
        self.vault_filter = vault;
        self.selected = None;
        self.group_selected = None;
        self.clear_totp();
        self.apply_auto_select()
    }

    /// A refresh is about to re-read the names: it leaves any entered group
    /// (item 6) — the group is a view over the names being re-read.
    fn note_refresh(&mut self) {
        if self.group.is_some() {
            self.leave_group();
        }
    }

    /// `docs/UI-REDESIGN.md` §1 decision 13: the bar is shown dozens of times a
    /// day, so the list refreshes **once per show** — a manual button would be a
    /// UI for a bug. `Ctrl+R` stays for scripts.
    ///
    /// Returns whether this call owns the refresh (false when this show already
    /// refreshed). The tests pin the once-per-show part; the caller spawns the
    /// task, because only it has a component context.
    pub(super) fn show_refresh_slot(&mut self) -> bool {
        if self.refreshed_for_show {
            return false;
        }
        self.refreshed_for_show = true;
        true
    }

    /// Mark the start of a new show (window visible again, page re-entered).
    pub(super) fn note_shown(&mut self) {
        self.refreshed_for_show = false;
        self.shown_at = Some(Instant::now());
    }

    /// Focus the search field once per show — not once per render, which would
    /// steal the caret from the passphrase box (`docs/UI-REDESIGN.md` §7).
    fn focus_search(&self) {
        let _ = self.search_focus.request_focus();
    }

    /// Queue the next click-away poll while the vault is open — or, while the
    /// "no vault on this PC" state is up, the next store re-probe. Both ride the
    /// same 250 ms beat so there is only one chain.
    ///
    /// Never armed in `--smoke` mode: automation cannot give the window the
    /// foreground, so the click-away watch would hide the very window the
    /// evidence script is photographing (`docs/APP-UX.md` §5.1), and the re-probe
    /// would swap the state under the camera.
    fn schedule_auto_hide(&self, context: &ComponentContext<Self>) {
        if self.input.smoke || (self.session.is_none() && !self.store_missing()) {
            return;
        }
        let _ = context.spawn_background(|token| {
            if !token.is_cancelled() {
                std::thread::sleep(AUTO_HIDE_POLL);
            }
            Msg::AutoHideTick
        });
    }

    /// One click-away decision: hide the bar when another window owns the
    /// foreground, no reveal window is open, and the bar has had its grace period.
    ///
    /// `Escape` is not in `AcceleratorKey`, so a flyout that cannot be dismissed is
    /// not Win11 (`docs/UI-REDESIGN.md` §1 decision 16). Nothing here touches the
    /// session: hiding is not locking.
    fn apply_auto_hide(&mut self, context: &ComponentContext<Self>) {
        if self.input.smoke {
            return;
        }
        if self.session.is_none() {
            // Locked with no store: nothing to hide, but the 250 ms beat keeps
            // re-probing, so `wsecret init` in a terminal turns this state back
            // into the passphrase form without restarting the app
            // (`docs/UI-QA-R5.md` D-3). One `metadata` call per beat, and the
            // chain stops as soon as the store is found.
            if self.store_missing() && !self.reprobe_store() {
                self.schedule_auto_hide(context);
            }
            return;
        }
        let hwnd = sys::find_own_window(Some(MAIN_TITLE));
        if hwnd == sys::NO_HWND {
            return;
        }
        let visible = sys::is_visible(hwnd);
        if visible {
            let since_show = self.shown_at.map(|at| at.elapsed()).unwrap_or_default();
            let mine = sys::foreground_window() == hwnd;
            if should_auto_hide(mine, super::reveal::reveal_window_open(), since_show) {
                crate::tray::hide_window(hwnd);
                self.hidden = true;
            } else if self.hidden {
                // The tray icon (or a script) showed it again: this is a new show.
                self.hidden = false;
                self.note_shown();
                self.focus_search();
                if self.show_refresh_slot() {
                    self.spawn_refresh(context);
                }
            }
        }
        self.schedule_auto_hide(context);
    }

    /// Spawn one store re-read (`Ctrl+R`, refresh-on-show). A refresh leaves
    /// any entered group (item 6): the names it is about to re-read are the
    /// level this group is a view over.
    fn spawn_refresh(&mut self, context: &ComponentContext<Self>) {
        self.note_refresh();
        let Some(session) = self.session.clone() else {
            return;
        };
        let _ =
            context.spawn_background(move |_token| Msg::Refreshed(Box::new(vault::list(&session))));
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
        //
        // SECURITY-R5 W-12: the read-back is repeated here, not trusted from the
        // start-up probe — a WinUI `HWND` that was re-created would otherwise carry a
        // cached `true` with no affinity behind it.
        let smoke = self.input.smoke;
        if let Some(ready) = self.window_ready.as_mut() {
            recheck_capture(smoke, ready, || {
                sys::exclude_from_capture(sys::find_own_window(Some(MAIN_TITLE)))
            });
        }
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

    fn start_hello_unlock(&mut self, context: &ComponentContext<Self>) {
        if self.unlocking {
            return;
        }
        // The same capture gate as the passphrase path: this window shows
        // secrets only after `WDA_EXCLUDEFROMCAPTURE` is read back
        // (REVIEW-R3 R3-5, SECURITY-R5 W-12).
        let smoke = self.input.smoke;
        if let Some(ready) = self.window_ready.as_mut() {
            recheck_capture(smoke, ready, || {
                sys::exclude_from_capture(sys::find_own_window(Some(MAIN_TITLE)))
            });
        }
        if let Err(reason) = capture_gate(self.input.smoke, self.window_ready.as_ref()) {
            self.unlock_error = Some(reason);
            return;
        }
        self.begin_unlock_attempt();
        let path = self.store_path.clone();
        // The Windows Security dialog is anchored to this window
        // (`docs/WINDOWS-HELLO-API.md` §2.B: without an HWND it lands at (0,0)).
        let hwnd = sys::find_own_window(Some(MAIN_TITLE));
        let hwnd = (hwnd != sys::NO_HWND).then_some(hwnd);
        if smoke && smoke_action() == "hello" {
            // The render-only stub (`docs/WINDOWS-HELLO-PLAN.md` step 3's gate,
            // `WSECRET_SMOKE_ACTION=hello`): no Hello hardware is involved — the
            // throwaway smoke store opens with the smoke passphrase and the
            // result goes through the exact pipeline below.
            let passphrase = wsecret_core::Zeroizing::new(self.passphrase.as_bytes().to_vec());
            let _ = context.spawn_background(move |_token| {
                let outcome =
                    vault::hello_unlock_simulated(&path, &passphrase).and_then(|session| {
                        let session = Arc::new(session);
                        let list = vault::list(&session)?;
                        Ok((session, list))
                    });
                Msg::Unlocked(Box::new(outcome))
            });
            return;
        }
        // `hello::unlock` blocks on the Hello gesture (`NCryptDecrypt`), so it
        // runs here on a background thread — never the UI thread (item 2).
        let _ = context.spawn_background(move |_token| {
            let outcome = vault::hello_unlock(&path, hwnd).and_then(|session| {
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
    /// is what stops the error line from being wiped within one frame of a
    /// failed unlock (and it also keeps the caret, `DEVIATIONS.md` D29).
    ///
    /// A real edit also must **not** clear `unlock_error`: the error is cleared
    /// only on a successful unlock or the start of a new attempt
    /// ([`Self::begin_unlock_attempt`]) — never by a keystroke.
    /// Returns whether a real edit happened.
    fn apply_passphrase_changed(&mut self, value: String) -> bool {
        if self.passphrase.as_str() == value.as_str() {
            return false;
        }
        self.passphrase = wsecret_core::Zeroizing::new(value);
        true
    }

    /// Drop the passphrase from the model.
    ///
    /// The view binds the box two-way (`.password(self.passphrase)`), so this is
    /// also what empties the field: the next render writes `""`, and XAML only
    /// applies it because the value really changed. While the user types, the
    /// callback keeps the model equal to the box's text, so the planned write is
    /// value-equal and XAML discards it — the caret is never touched
    /// (`docs/DEVIATIONS.md` D29).
    fn clear_passphrase(&mut self) {
        self.passphrase = wsecret_core::Zeroizing::new(String::new());
    }

    /// Smoke-only stand-in for a keystroke (`WSECRET_SMOKE_ACTION=retype`).
    ///
    /// Unlike [`Self::apply_passphrase_changed`] this **clears**
    /// `passphrase_field`, so the view writes the value into the `PasswordBox`
    /// and the screenshot shows the retyped characters as dots. Nothing else
    /// changes: the error line is not touched, which is what the shot proves.
    fn apply_simulated_typing(&mut self, value: String) {
        self.passphrase = wsecret_core::Zeroizing::new(value);
    }

    /// The start of a *new* unlock attempt: the one moment typing-side state may
    /// clear the previous error (post-audit fix 1, `docs/UI-DESIGN.md` §11).
    fn begin_unlock_attempt(&mut self) {
        self.unlocking = true;
        self.unlock_error = None;
    }

    /// The standing key-gone sentence of the 'key gone' state (`DEVIATIONS.md`
    /// D41): the inline error line names the reason and the re-enrol command
    /// until the user's next attempt replaces it — and a lock brings it back,
    /// because the fact did not go away.
    fn seed_key_gone(&mut self) {
        if self.hello == HelloPlate::KeyGone && self.unlock_error.is_none() && !self.unlocking {
            self.unlock_error = Some(key_gone_line());
        }
    }

    /// Apply the start-up probe's answer (D41). Not an unlock — the Hello
    /// gesture happens only on the plate's click, never on start-up (item 4):
    /// this only decides the plate, rewrites the note and seeds the key-gone
    /// sentence.
    fn apply_probe(&mut self, probe: SilentProbe) {
        self.hello = probe.hello;
        self.silent = probe.note;
        self.seed_key_gone();
    }

    fn finish_unlock(
        &mut self,
        outcome: Result<(SharedSession, ListResult), String>,
        context: &ComponentContext<Self>,
    ) {
        self.unlocking = false;
        match outcome {
            Ok((session, list)) => {
                self.apply_unlock(session, list);
                // A fresh unlock is a new "show" (`docs/UI-REDESIGN.md` §7): the
                // search box takes focus once, the list is already loaded so
                // refresh-on-show has nothing to do, and the click-away watch starts.
                self.note_shown();
                let _ = self.show_refresh_slot();
                self.focus_search();
                self.schedule_auto_hide(context);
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
                // Keep what was typed: the box still shows it, so the next
                // attempt can reuse or correct it (the shot `r5-failed-unlock`
                // proves the typo stays visible).
                self.unlock_error = Some(error);
            }
        }
    }

    /// The state half of a successful unlock (extracted from `finish_unlock` so
    /// the tests can drive the unlock pipeline — including the simulated Hello
    /// unlock — without a toolkit context). Both unlock paths land here:
    /// list, vault chips, groups, passphrase cleared (`DEVIATIONS.md` D41).
    fn apply_unlock(&mut self, session: SharedSession, list: ListResult) {
        // Fix 1: a successful unlock clears the error; a failed one
        // keeps it up (set below) until a new attempt.
        self.unlock_error = None;
        let entries = list.names.len();
        // SECURITY-R4 R4-05: a store whose `opslimit` is not the default can be
        // a tampered store (and then the list above is empty). The warning
        // replaces the ordinary status line and is printed in smoke mode too,
        // so the one visible signal is not lost.
        let opslimit_warning = session.opslimit_warning();
        // The count lives in the search placeholder; the status line is
        // reserved for things the user must read (a non-default opslimit,
        // unreadable entries).
        self.status = match (&opslimit_warning, list.corrupt) {
            (Some(warning), _) => warning.clone(),
            (None, 0) => String::new(),
            (None, corrupt) => {
                format!("{entries} entries listed, {corrupt} could not be read")
            }
        };
        // `DEVIATIONS.md` D29/D30: this store is keyed by the pre-fix
        // console line ending. It opens, but the user must know, and the
        // status line is the one place a note like this belongs.
        if session.legacy_passphrase() {
            let note = "this store was keyed by an older build (D30) — re-import to clean it";
            self.status = if self.status.is_empty() {
                note.to_string()
            } else {
                format!("{}; {note}", self.status)
            };
            if self.input.smoke {
                println!("SMOKE legacy_passphrase=true");
            }
        }
        if self.input.smoke {
            if let Some(warning) = &opslimit_warning {
                println!("SMOKE opslimit_warning={warning}");
            }
        }
        self.names = list.names;
        self.corrupt = list.corrupt;
        self.search.clear();
        self.vault_filter = None;
        self.refresh_vaults();
        self.selected = None;
        self.group_selected = None;
        self.group = None;
        self.clear_totp();
        self.page = Page::Vault;
        self.clear_passphrase();
        self.session = Some(session);
        if self.input.smoke {
            println!(
                "SMOKE unlock_ms={} entries={}",
                self.started.elapsed().as_millis(),
                entries
            );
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
    /// `SimulatedTyping` messages after a failed unlock, standing in for the user
    /// retyping — WinUI input cannot be injected from automation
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
                Msg::SimulatedTyping(typed.to_string())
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
        // `WSECRET_SMOKE_VAULT=Dev` picks a vault before the shot is taken, so the
        // chip row can be photographed in its filtered state.
        if let Ok(vault) = std::env::var("WSECRET_SMOKE_VAULT") {
            if self.vaults.iter().any(|name| name == &vault) {
                self.vault_filter = Some(vault);
            }
        }
        // `WSECRET_SMOKE_GROUP=<name>` enters the named group before the action
        // runs, so both levels are reachable from automation (`docs/APP-UX.md`
        // §5). Actions move view state only and print no extra `SMOKE` lines —
        // the output shape is unchanged.
        if let Ok(name) = std::env::var("WSECRET_SMOKE_GROUP") {
            self.smoke_enter_group(context, &name);
        }
        match smoke_action().as_str() {
            "ssh" => self.page = Page::Ssh,
            // Enter the first visible group (or the one `WSECRET_SMOKE_GROUP`
            // already chose) — the group-level evidence.
            "group" => {
                if self.group.is_none() {
                    self.smoke_open_entries(context);
                }
            }
            "reveal" => {
                if self.smoke_open_entries(context) {
                    self.smoke_select(context, 0);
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
            "select" => {
                if self.smoke_open_entries(context) {
                    self.smoke_select(context, 0);
                }
            }
            // Select the TOTP entry of the entered group (or of the first group
            // that has one), so the code card can be photographed.
            "totp" => self.smoke_select_totp(context),
            // A visible query that matches nothing, so the screenshot can show the
            // real filtered state (of whichever level is on screen).
            "nomatch" => self.search = "zzz".to_string(),
            // Evidence hooks (`docs/UI-DESIGN-IMPL.md` §10): set the pointer-chrome
            // state directly so the hover/press plates can be photographed. The
            // screenshot session is locked on this host (input injection cannot
            // reach the window at all — measured), so this is the only way to
            // render the exact state the `on_pointer_*` callbacks set. View state
            // only; prints nothing, so the `--smoke` output shape is unchanged.
            "hover" => self.hover = Some(Surface::Row(1)),
            "press" => self.press = Some(Surface::Row(2)),
            _ => {}
        }
    }

    /// Smoke-only: enter the group whose title is `name` (the first one, when
    /// two vaults hold the same title).
    fn smoke_enter_group(&mut self, context: &ComponentContext<Self>, name: &str) {
        let key = self
            .visible_groups()
            .iter()
            .find(|group| group.name == name)
            .map(|group| group.key());
        if let Some(key) = key {
            self.enter_group(&key, context);
        }
    }

    /// Smoke-only: make sure an entry level is on screen (enter the first
    /// visible group unless one is already entered). Returns whether there is
    /// anything to photograph.
    fn smoke_open_entries(&mut self, context: &ComponentContext<Self>) -> bool {
        if self.group.is_some() {
            return true;
        }
        let key = self.visible_groups().first().map(|group| group.key());
        match key {
            Some(key) => {
                self.enter_group(&key, context);
                true
            }
            None => false,
        }
    }

    /// Smoke-only: select the TOTP entry at the entry level (entering the first
    /// group that has one first).
    fn smoke_select_totp(&mut self, context: &ComponentContext<Self>) {
        if self.group.is_none() {
            let key = self
                .visible_groups()
                .iter()
                .find(|group| group.has_totp())
                .map(|group| group.key());
            if let Some(key) = key {
                self.enter_group(&key, context);
            }
        }
        let index = self
            .visible_members()
            .iter()
            .position(|(_, role)| *role == g::Role::Totp);
        if let Some(index) = index {
            self.smoke_select(context, index);
        }
    }

    /// Smoke-only: select one entry row so the detail card can be photographed.
    fn smoke_select(&mut self, context: &ComponentContext<Self>, index: usize) {
        if index < self.visible_members().len() {
            self.selected = Some(index);
            self.clear_totp();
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
                wsecret_ops::clipboard::remember_pending(stamp);
                // The countdown in the status bar (`docs/UI-REDESIGN.md` §1
                // decision 17): a fresh copy retires the previous chain.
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
        // REVIEW-R3 R3-6: "Lock" was clicked while the decrypt was running.
        // Opening the reveal window now would show a secret from a locked vault.
        if !still_current(epoch, self.epoch, self.session.is_some()) {
            self.status = "the vault was locked before the reveal finished".to_string();
            return;
        }
        match outcome {
            Ok(input) => {
                let root = View::component::<RevealView>(input);
                if context.open_window(root) {
                    // The long form (it hides on focus loss, capture exclusion is
                    // applied before the secret is drawn) lives in the reveal
                    // window's own caption; the status bar says what happened
                    // (`docs/UI-CRITIQUE-R6.md` §2 item 1).
                    self.status = "Reveal window open".to_string();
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
        self.vaults.clear();
        self.vault_filter = None;
        self.search.clear();
        self.selected = None;
        self.group_selected = None;
        self.group = None;
        self.clear_totp();
        // The passphrase must not outlive the vault, and the next lock screen gets
        // a fresh field (D29): clearing the model alone would leave the old text
        // in the box and let "Unlock" retry with it.
        self.clear_passphrase();
        self.ssh = SshState::default();
        self.clipboard_stamp = None;
        self.clipboard_note = None;
        // The standing key-gone sentence (D41) comes back with the lock screen:
        // a lock lands the user on the same state the start-up probe showed.
        self.seed_key_gone();
        // Locking ends the show: the click-away watch stops (the next unlock
        // re-arms it) and the refresh slot is free again.
        self.refreshed_for_show = false;
        self.shown_at = None;
        self.status = match evicted.error {
            Some(error) => format!(
                "locked, but the agent kept some keys: {error} ({} evicted)",
                w::plural(evicted.removed, "key", "keys")
            ),
            // One word: the bar reports the state, not the eviction machinery. A
            // store with nothing loaded has nothing to evict.
            None => "Locked".to_string(),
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
        let name = report.name;
        match report.result {
            Ok(Some(snapshot)) => {
                self.totp = Some(snapshot);
                self.totp_name = Some(name);
                self.totp_error = None;
                self.schedule_tick(context);
            }
            Ok(None) => self.clear_totp(),
            Err(error) => {
                // The card is the channel: the sentence goes in the well and
                // `Copy code` goes disabled — a copy of it in the status line
                // would be the same words twice (`docs/UI-QA-R5.md` D-9).
                self.clear_totp();
                self.totp_name = Some(name);
                self.totp_error = Some(totp_reason(&error));
            }
        }
    }

    /// Pointer chrome on a surface plate (hover/press — `docs/UI-AUDIT-R2.md`
    /// §4 item 3). Purely presentational: it only decides which surface tone
    /// the next view paints. It may never touch the selection, any secret, or
    /// any I/O — a hover re-render is not an interaction with the vault.
    fn apply_pointer(&mut self, event: SurfaceEvent) {
        match event {
            SurfaceEvent::Over(surface) => self.hover = Some(surface),
            SurfaceEvent::Left(surface) => {
                // Guarded by identity: a stale `Left(A)` that arrives after
                // `Over(B)` must not wipe the new hover.
                if self.hover == Some(surface) {
                    self.hover = None;
                }
                if self.press == Some(surface) {
                    self.press = None;
                }
            }
            SurfaceEvent::Down(surface) => self.press = Some(surface),
            SurfaceEvent::Up(surface) => {
                if self.press == Some(surface) {
                    self.press = None;
                }
            }
        }
    }
}

fn base_shell(
    input: &ShellInput,
    started: Instant,
    forced_theme: Option<ColorScheme>,
    hello_forced: Option<HelloPlate>,
    store_present: bool,
) -> Shell {
    Shell {
        input: input.clone(),
        store_path: input.store_path.clone(),
        store_present,
        silent: String::new(),
        hello: hello_forced.unwrap_or(HelloPlate::Hidden),
        hello_forced,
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
        vaults: Vec::new(),
        vault_filter: None,
        corrupt: 0,
        search: String::new(),
        selected: None,
        group_selected: None,
        group: None,
        totp: None,
        totp_name: None,
        totp_error: None,
        hover: None,
        press: None,
        scheme: forced_theme.unwrap_or(ColorScheme::Dark),
        forced_theme,
        page: Page::Vault,
        ssh: SshState::default(),
        clipboard_stamp: None,
        clipboard_note: None,
        clipboard_left: None,
        clip_serial: 0,
        status: String::new(),
        search_focus: ElementRef::new(),
        refreshed_for_show: false,
        shown_at: None,
        hidden: false,
        smoke_reported: false,
    }
}

impl Component for Shell {
    type Input = ShellInput;
    type Message = Msg;

    fn create(input: &ShellInput, context: &ComponentContext<Self>) -> Self {
        if input.prototype.is_some() {
            return base_shell(input, Instant::now(), None, None, false);
        }
        let started = Instant::now();
        // The unlock-tier probe (D41): the Hello status decides the plate and
        // the note. A probe, never an unlock — the Hello gesture happens only on
        // the plate's click (item 4).
        let probe_path = input.store_path.clone();
        let _ = context.spawn_background(move |_token| {
            Msg::SilentProbed(Box::new(probe_silent_unlock(probe_path)))
        });
        let smoke = input.smoke;
        let _ = context.spawn_background(move |_token| {
            Msg::WindowReady(Box::new(probe_window(started, smoke)))
        });

        // Evidence hook (`docs/UI-DESIGN-IMPL.md` §10): pin the theme in smoke mode
        // so the light column of the token table can be photographed.
        let forced_theme = if input.smoke {
            match std::env::var("WSECRET_SMOKE_THEME").as_deref() {
                Ok("light") => Some(ColorScheme::Light),
                Ok("dark") => Some(ColorScheme::Dark),
                _ => None,
            }
        } else {
            None
        };

        // The store is missing: put the "no vault on this PC" state up instead of
        // the passphrase form (`docs/UI-QA-R5.md` D-3), and start the 250 ms beat
        // that re-probes the path, so `wsecret init` in a terminal turns the state
        // back into the form without a restart. Not armed under `--smoke`: the
        // evidence capture must see the state it asked for.
        let store_present = store_file_exists(&input.store_path);
        // Evidence hook (item 5): `WSECRET_SMOKE_HELLO=enrolled|usable|gone`
        // pins the plate state so the three lock-screen states can be
        // photographed without Hello hardware. Never read outside `--smoke`.
        let hello_forced = if input.smoke {
            std::env::var("WSECRET_SMOKE_HELLO")
                .ok()
                .and_then(|value| forced_hello_state(&value))
        } else {
            None
        };
        let mut shell = base_shell(input, started, forced_theme, hello_forced, store_present);
        shell.seed_key_gone();
        if !store_present && !input.smoke {
            shell.schedule_auto_hide(context);
        }
        shell
    }

    fn update(&mut self, message: Msg, context: &ComponentContext<Self>) {
        match message {
            Msg::PassphraseChanged(value) => {
                self.apply_passphrase_changed(value.0);
            }
            Msg::SimulatedTyping(value) => self.apply_simulated_typing(value),
            Msg::Unlock => self.start_unlock(context),
            Msg::HelloUnlock => self.start_hello_unlock(context),
            Msg::Unlocked(outcome) => self.finish_unlock(*outcome, context),
            Msg::SilentProbed(probe) => {
                // The forced smoke state pins the plate (`WSECRET_SMOKE_HELLO`):
                // the real probe must not answer over it.
                if self.hello_forced.is_none() {
                    self.apply_probe(*probe);
                }
            }
            Msg::Lock => self.start_lock(context),
            Msg::Locked(evicted) => self.finish_lock(*evicted),

            Msg::VaultFilter(vault) => {
                // One surviving row is selected for the user (selection only).
                if self.apply_vault_filter(vault) {
                    self.schedule_tick(context);
                }
            }

            Msg::SearchChanged(value) => {
                // The `AutoSuggestBox` echoes its own text back through this
                // message on a re-render pass (the same round-trip the
                // `PasswordBox` does, post-audit fix 1). The echo must be a
                // no-op — otherwise a pointer-chrome re-render would clear the
                // selection below within one frame.
                if value == self.search {
                    return;
                }
                self.search = value;
                self.selected = None;
                self.group_selected = None;
                self.clear_totp();
                if self.apply_auto_select() {
                    self.schedule_tick(context);
                }
            }
            Msg::SelectFirstMatch => {
                // `Enter` in the search field (and on the page grid at the
                // group level) — never a copy (`docs/UI-REDESIGN.md` §5).
                if self.group.is_none() {
                    // Group level: `Enter` opens a group — the highlighted one,
                    // else the first that answers (item 3).
                    let groups = self.visible_groups();
                    let index = self
                        .group_selected
                        .filter(|index| *index < groups.len())
                        .unwrap_or(0);
                    if let Some(group) = groups.get(index) {
                        let key = group.key();
                        self.enter_group(&key, context);
                    }
                } else if self.query_active() && !self.visible_members().is_empty() {
                    self.selected = Some(0);
                    self.clear_totp();
                    self.schedule_tick(context);
                }
            }
            Msg::AutoHideTick => self.apply_auto_hide(context),
            Msg::Select(index) => {
                // Entry-level only: the group level highlights through
                // `SelectGroup`, and a stale selection event from the entry
                // list that arrives after a leave is dropped here.
                if self.group.is_none() {
                    return;
                }
                self.selected = index;
                self.clear_totp();
                self.schedule_tick(context);
            }
            Msg::SelectGroup(index) => {
                // Group-level only (the mirror of `Msg::Select`'s guard).
                if self.group.is_some() {
                    return;
                }
                self.group_selected = index;
            }
            Msg::EnterGroup(key) => self.enter_group(&key, context),
            Msg::LeaveGroup => self.leave_group(),
            Msg::Refresh => self.spawn_refresh(context),
            Msg::Refreshed(outcome) => match *outcome {
                // REVIEW-R3 R3-18: an in-flight refresh must not repopulate the
                // list after a lock (the names are not secrets, but "lock drops the
                // vault" should be true of the state too).
                _ if self.session.is_none() => {}
                Ok(list) => {
                    self.status = format!("{} entries", list.names.len());
                    self.names = list.names;
                    self.corrupt = list.corrupt;
                    self.refresh_vaults();
                    // The names changed under the entered group: leave it if it
                    // no longer exists, clamp both selections otherwise.
                    if self.group.is_some() && self.entered_group().is_none() {
                        self.leave_group();
                    }
                    if self
                        .selected
                        .is_some_and(|index| index >= self.visible_members().len())
                    {
                        self.selected = None;
                        self.clear_totp();
                    }
                    if self
                        .group_selected
                        .is_some_and(|index| index >= self.visible_groups().len())
                    {
                        self.group_selected = None;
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
                wsecret_ops::clipboard::forget_pending();
                self.clipboard_stamp = None;
                self.clipboard_left = None;
                let message = outcome.message();
                self.clipboard_note = Some(message.clone());
                self.status = message;
            }

            Msg::Reveal => self.start_reveal(context),
            Msg::Revealed(epoch, outcome) => self.finish_reveal(epoch, *outcome, context),

            Msg::Page(page) => {
                if self.page != page {
                    self.page = page;
                    // Switching pages is a new show for that page: refresh once and
                    // put the caret where the user will type next.
                    self.note_shown();
                    if self.show_refresh_slot() {
                        self.spawn_refresh(context);
                    }
                }
                if page == Page::Ssh {
                    self.schedule_ssh_refresh(context);
                } else {
                    self.focus_search();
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
            Msg::SshNameChanged(value) => self.ssh.name_input = value,
            Msg::SshPathChanged(value) => self.ssh.path_input = value,
            Msg::SshAct(action) => self.start_ssh_action(action, context),
            Msg::SshSelectAnd(index, action) => {
                // A card button acts on its own card — no separate selection step.
                self.ssh.selected = Some(index);
                self.start_ssh_action(action, context);
            }
            Msg::SshAction(action) => {
                // The status line is the only place an action result is reported:
                // the `Last action` InfoBar was 60 DIP of the bar for the same
                // sentence (`docs/UI-REDESIGN.md` §3).
                self.ssh.busy = false;
                self.status = action.message;
                if action.ok {
                    self.ssh.name_input.clear();
                    self.schedule_ssh_refresh(context);
                }
            }

            Msg::WindowReady(outcome) => match *outcome {
                Ok(ready) => {
                    self.window_ready = Some(ready);
                    // The caption icon is set once the window is painted: WinUI
                    // assigns its own icon during creation, so an earlier
                    // WM_SETICON is overwritten (measured).
                    let hwnd = sys::find_own_window(Some(MAIN_TITLE));
                    if hwnd != sys::NO_HWND {
                        crate::tray::set_window_icon(hwnd);
                    }
                    // The smoke path never waits for a click: it unlocks with the
                    // throwaway passphrase as soon as the window exists — and
                    // `WSECRET_SMOKE_ACTION=hello` runs the Hello pipeline's
                    // render-only stub instead (item 5).
                    if self.input.smoke && self.session.is_none() && !self.unlocking {
                        if smoke_action() == "hello" {
                            self.start_hello_unlock(context);
                        } else {
                            self.start_unlock(context);
                        }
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
            Msg::Pointer(event) => {
                // A press and a release on the same row is a click on it. At the
                // group level a click enters the group (item 3); at the entry
                // level the native selection already handles clicks.
                let clicked = match event {
                    SurfaceEvent::Up(surface) if self.press == Some(surface) => Some(surface),
                    _ => None,
                };
                self.apply_pointer(event);
                if self.group.is_none() {
                    if let Some(Surface::Row(index)) = clicked {
                        if let Some(group) = self.visible_groups().get(index) {
                            let key = group.key();
                            self.enter_group(&key, context);
                        }
                    }
                }
            }
            Msg::ColorSchemeChanged(scheme) => {
                if self.forced_theme.is_none() {
                    self.scheme = scheme;
                }
            }
            Msg::SmokeLock => self.start_lock(context),
            Msg::SmokeClose => {
                let _ = context.window().request_close();
            }
        }
    }

    fn view(&self, input: &ShellInput, context: &mut ViewContext<Self>) -> View {
        if let Some(options) = &input.prototype {
            return View::component::<crate::ui::passwords::PasswordsApp>(options.clone());
        }
        context.window_title(MAIN_TITLE);
        // The plate tones are theme-adaptive: the observation fires once at
        // start-up with the real scheme and again on every theme change.
        context.on_color_scheme(context.callback(Msg::ColorSchemeChanged));
        // `WSECRET_SMOKE_NOFX=1` is the "transparency effects off" proof for the
        // lock-screen contrast check (`docs/UI-REDESIGN.md` §8 C1): the same
        // window, painted over the solid fallback instead of Acrylic.
        let no_fx = self.input.smoke && std::env::var_os("WSECRET_SMOKE_NOFX").is_some();
        let theme = match self.forced_theme {
            Some(ColorScheme::Light) => WindowTheme::Light,
            Some(ColorScheme::Dark) => WindowTheme::Dark,
            None => WindowTheme::System,
        };
        context.window_visuals(
            WindowVisuals::new()
                // Acrylic is Win11's panel/flyout material and this window is a
                // tray bar (D26). It is the only blur the pinned toolkit can
                // express; the S0 probe decided the material, see
                // `docs/UI-DESIGN-IMPL.md` §10.
                .backdrop(if no_fx {
                    WindowBackdrop::None
                } else {
                    WindowBackdrop::Acrylic
                })
                .theme(theme)
                .client_size(t::WINDOW_WIDTH, crate::tray::initial_client_height())
                .constraints(WindowConstraints {
                    min_width: Some(t::WINDOW_MIN_WIDTH),
                    min_height: Some(t::WINDOW_MIN_HEIGHT),
                    max_width: None,
                    max_height: None,
                }),
        );
        self.root(context)
    }
}

/// Does the store file exist? One `std::fs::metadata` call, never the store open.
///
/// This is the only file I/O on the UI thread, and it is deliberate: the "no vault
/// on this PC" state has to be up **before** the passphrase is asked for, so a
/// background probe would paint the form and then swap it out — the exact defect
/// `docs/UI-QA-R5.md` D-3 describes. A `metadata` on a local path costs
/// microseconds and touches no key material; the KDF still only runs in the unlock
/// task (`docs/DEVIATIONS.md` D34).
fn store_file_exists(path: &Path) -> bool {
    std::fs::metadata(path)
        .map(|meta| meta.is_file())
        .unwrap_or(false)
}

/// The sidecar of the helper's DPAPI tier: `<store>.unlock.dpapi`, the same
/// suffix `wsecret-session`'s `--enrol-dpapi` writes (`unlock.rs` asserts it).
/// Only its **existence** is read here — the note names it honestly when one is
/// left over (`DEVIATIONS.md` D41).
const DPAPI_SUFFIX: &str = ".unlock.dpapi";

/// Where the helper's DPAPI sidecar for `store_path` would be, when it exists.
fn dpapi_sidecar(store_path: &Path) -> Option<PathBuf> {
    let mut name = store_path.as_os_str().to_os_string();
    name.push(DPAPI_SUFFIX);
    let path = PathBuf::from(name);
    path.is_file().then_some(path)
}

/// Probe the non-passphrase unlock tiers, off the UI thread (`DEVIATIONS.md`
/// D41): the Windows Hello status for this store (which decides the plate) and
/// whether a stale DPAPI sidecar from the helper's tier is still beside the
/// store. Never an unlock and never a prompt — `hello::status` reads the
/// sidecar and the KSP key's metadata only.
fn probe_silent_unlock(store_path: PathBuf) -> SilentProbe {
    let hello = vault::hello_probe(&store_path)
        .map(|status| hello_plate(&status))
        .unwrap_or(HelloPlate::Hidden);
    let note = silent_note(hello, dpapi_sidecar(&store_path).as_deref());
    SilentProbe { hello, note }
}

/// The plate decision from an injected `hello::status` report (item 1): the
/// plate renders **only** when the report says the whole tier is usable (the
/// blob binds this store, the key matches its fingerprint, the per-use gate is
/// proven). A sidecar alone — the plan's looser "iff enrolled" — never shows it.
fn hello_plate(status: &wsecret_ops::hello::Status) -> HelloPlate {
    use wsecret_ops::hello::{BlobStatus, KeyStatus};
    if status.usable() {
        return HelloPlate::Usable;
    }
    // The 'key gone' state is about *our* enrolment: a blob that binds this
    // store whose key no longer exists (TPM clear, PIN reset, `--hello-remove`).
    let ours = matches!(&status.blob, BlobStatus::Usable(info) if info.binds_store);
    if ours && matches!(status.key, KeyStatus::Gone) {
        HelloPlate::KeyGone
    } else {
        HelloPlate::Hidden
    }
}

/// `WSECRET_SMOKE_HELLO=enrolled|usable|gone` (item 5): force the three plate
/// states for screenshots — `usable` renders the plate, `enrolled` is an
/// enrolment the status does not call usable (no plate, the form exactly as it
/// is), `gone` is the enrolment whose key is gone (no plate, the key-gone line).
/// Never read outside `--smoke`.
fn forced_hello_state(value: &str) -> Option<HelloPlate> {
    match value {
        "usable" => Some(HelloPlate::Usable),
        "enrolled" => Some(HelloPlate::Hidden),
        "gone" => Some(HelloPlate::KeyGone),
        _ => None,
    }
}

/// The 'key gone' state's sentence (`DEVIATIONS.md` D41) — the same human voice
/// a failed plate click uses (`vault::hello_failure`), aimed at the standing
/// fact rather than at one attempt.
fn key_gone_line() -> String {
    "Windows Hello cannot unlock this vault: the enrolled key is gone (TPM clear, PIN reset or \
     --hello-remove). Type the passphrase — run wsecret-session --enrol-hello to enrol again."
        .to_string()
}

/// The lock screen's standing note (`DEVIATIONS.md` D41 — item 3's rewrite of
/// the stale `probe_silent_unlock` text). The long form behind the `Passphrase`
/// label's tooltip. Three cases, in order: Hello usable → say so; a stale DPAPI
/// sidecar → name it honestly (D40's decision 2 deletes it on Hello enrolment,
/// but a refused enrolment or a pre-Hello machine may leave one); otherwise the
/// standing fact that the passphrase is always required.
fn silent_note(hello: HelloPlate, dpapi: Option<&Path>) -> String {
    let mut parts: Vec<String> = Vec::new();
    match hello {
        HelloPlate::Usable => parts.push("Unlock with Windows Hello is available.".to_string()),
        HelloPlate::KeyGone => parts.push(key_gone_line()),
        HelloPlate::Hidden => {}
    }
    if let Some(path) = dpapi {
        parts.push(stale_dpapi_clause(path));
    }
    if parts.is_empty() {
        parts.push("No silent unlock: the passphrase is always required.".to_string());
    }
    parts.join(" ")
}

/// The honest name of a leftover DPAPI sidecar (item 3): it is the helper's
/// silent tier, Hello enrolment deletes it, and while it is there the weakest
/// tier still wins (`docs/WINDOWS-HELLO-PLAN.md` risk 4).
fn stale_dpapi_clause(path: &Path) -> String {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());
    format!(
        "Silent unlock (DPAPI): a stale {name} is still beside the store — enrolling with Windows \
         Hello (wsecret-session --enrol-hello) deletes it and a refused enrolment leaves it \
         behind; while it is there the logon helper can still unlock silently with it, so delete \
         it to close the silent tier."
    )
}

/// The reason a TOTP code is missing, without the vault's own preamble.
///
/// `vault::totp` prefixes its failure with "this TOTP secret cannot be read: ",
/// which is the same news the detail card already leads with
/// (`This code cannot be generated: …`), so the prefix would read as a stutter
/// (`docs/UI-QA-R5.md` D-9). Only the prefix is removed — never the cause.
fn totp_reason(error: &str) -> String {
    error
        .strip_prefix("this TOTP secret cannot be read: ")
        .unwrap_or(error)
        .to_string()
}

/// Whether a background result still belongs to the current vault generation.
///
/// REVIEW-R3 R3-6: `Copy`/`Reveal` spawn a task that decrypts off the UI thread. If
/// "Lock" is clicked while it runs, the result arrives after `session` was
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

/// Re-establish and re-verify `WDA_EXCLUDEFROMCAPTURE` on the window that is about
/// to show a secret (SECURITY-R5 W-12).
///
/// The affinity is applied **once**, when the window first appears, and the answer is
/// cached in [`WindowReady::capture_excluded`]. That one-shot fact is not enough:
/// WinUI owns the `HWND`, and a re-created window (a DPI/theme change, a hide/show
/// cycle) does not inherit the affinity — the cached `true` would then vouch for a
/// protection that no longer exists. So the read-back is repeated immediately before
/// every unlock, through [`sys::exclude_from_capture`], which applies the affinity
/// and reads it back; a failure is recorded so [`capture_gate`] refuses the unlock
/// (fail closed, exactly like the start-up case).
///
/// `probe` is a parameter so the re-check is testable without a window.
fn recheck_capture(
    smoke: bool,
    ready: &mut WindowReady,
    probe: impl FnOnce() -> Result<u32, String>,
) {
    if smoke {
        // The smoke path deliberately leaves the window capturable so automation can
        // photograph it (`docs/APP-UX.md` §5.2); re-probing would only record a state
        // that path must not have.
        return;
    }
    ready.capture_excluded = probe().is_ok();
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
            // The tray bar: bottom-right of the work area, with a tray icon that
            // toggles it (D26). `--smoke` keeps the window where automation can
            // photograph it and starts no icon.
            crate::tray::place_bottom_right(hwnd);
            // The window's own corner is 8 DIP, so the largest radius inside the
            // window is 8 too (concentric rule, `docs/UI-REDESIGN.md` §1 dec. 8).
            crate::tray::round_window_corner(hwnd);
            crate::tray::set_window_icon(hwnd);
            // `WSECRET_APP_TRAY=1` starts the icon in `--smoke` too, so the tray
            // path can be exercised by automation (the app then exits normally).
            if !smoke || std::env::var_os("WSECRET_APP_TRAY").is_some() {
                crate::tray::start(hwnd);
            }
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
        mut prototype,
    } = options;
    let store_path = match (&store, prototype.as_ref()) {
        (Some(path), _) => path.clone(),
        (None, Some(options)) if options.demo => PathBuf::new(),
        _ => wsecret_core::store::default_path()
            .map_err(|error| format!("no store path: {error}"))?,
    };
    if let Some(options) = prototype.as_mut().filter(|options| !options.demo) {
        options.store_path = Some(store_path.clone());
    }
    if smoke {
        // Parked for `Shell::create`, which empties the cell; the buffer below is
        // wiped by its `Zeroizing` drop right away.
        park_smoke_passphrase(passphrase.to_vec());
    }
    drop(passphrase);
    let input = ShellInput {
        store_path,
        smoke,
        prototype,
    };
    let outcome = App::run_component::<Shell>(input);
    // REVIEW-R3 R3-11: the 30-second clear is a sleeping task, so closing the
    // window first would leave the secret on the clipboard for good. Run the same
    // verified clear once, on the way out.
    if let Some(outcome) = wsecret_ops::clipboard::clear_pending() {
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
                prototype: None,
            },
            store_path: PathBuf::from("store"),
            silent: String::new(),
            started: Instant::now(),
            window_ready: None,
            epoch: 0,
            tick_serial: 0,
            store_present: true,
            passphrase: wsecret_core::Zeroizing::new(String::new()),
            unlock_error: None,
            unlocking: false,
            hello: HelloPlate::Hidden,
            hello_forced: None,
            session: None,
            locking: false,
            names: Vec::new(),
            vaults: Vec::new(),
            vault_filter: None,
            corrupt: 0,
            search: String::new(),
            selected: None,
            group_selected: None,
            group: None,
            totp: None,
            totp_name: None,
            totp_error: None,
            hover: None,
            press: None,
            scheme: ColorScheme::Dark,
            forced_theme: None,
            page: Page::Vault,
            ssh: SshState::default(),
            clipboard_stamp: None,
            clipboard_note: None,
            clipboard_left: None,
            clip_serial: 0,
            status: String::new(),
            search_focus: ElementRef::new(),
            refreshed_for_show: false,
            shown_at: None,
            hidden: false,
            smoke_reported: false,
        }
    }

    /// `docs/UI-QA-R5.md` D-3: a missing store is a **state**, not a failure to
    /// discover after the KDF. The probe is one `metadata` call, it is honest about
    /// a directory sitting where the store should be, and the state only replaces
    /// the form while there is no session (an open store proves it exists).
    #[test]
    fn r5_d3_a_missing_store_is_a_state_the_probe_reports_and_can_retract() {
        let dir = std::env::temp_dir().join(format!("wsecret-app-d3-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store_path = dir.join("store");

        // Nothing there yet: the state is up.
        assert!(!store_file_exists(&store_path));
        let mut shell = locked_shell();
        shell.store_path = store_path.clone();
        shell.store_present = false;
        assert!(shell.store_missing());

        // The user creates the store in a terminal while the window is up: the
        // re-probe (the 250 ms beat) turns the state off without a restart, which
        // is what the state's own sentence asks the user to do.
        let mut store =
            wsecret_core::Store::create(&store_path, wsecret_core::format::MIN_OPSLIMIT).unwrap();
        let key = store.unlock(b"passphrase");
        store
            .insert(
                &key,
                &wsecret_core::Entry::new(b"gmail", b"hunter2").unwrap(),
            )
            .unwrap();
        drop(store);
        assert!(store_file_exists(&store_path));
        assert!(
            shell.reprobe_store(),
            "the probe did not notice the new store"
        );
        assert!(!shell.store_missing());

        // A directory is not a store file, and a path that does not exist is not a
        // store either: both keep the state up rather than promising an unlock.
        assert!(!store_file_exists(&dir));
        assert!(!store_file_exists(&dir.join("nested").join("missing")));

        // A session wins over the probe: an open store proves the store exists, so
        // the unlock form is never hidden from someone who is already unlocked.
        let session = crate::vault::unlock(&store_path, b"passphrase").unwrap();
        shell.session = Some(std::sync::Arc::new(session));
        shell.store_present = false;
        assert!(!shell.store_missing());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `docs/UI-QA-R5.md` D-9: the card leads with `This code cannot be
    /// generated: …`, so the vault's own preamble must not repeat it — and an
    /// unknown shape is passed through whole, because dropping a cause would be
    /// worse than a stutter.
    #[test]
    fn the_totp_reason_drops_only_the_vault_preamble() {
        assert_eq!(
            totp_reason("this TOTP secret cannot be read: Invalid secret"),
            "Invalid secret"
        );
        assert_eq!(
            totp_reason("select an entry first"),
            "select an entry first"
        );
        assert_eq!(totp_reason(""), "");
    }

    /// Post-audit fix 1 (`docs/UI-DESIGN.md` §11): the failed-unlock error was
    /// invisible because `Msg::PassphraseChanged` cleared it — and the
    /// `PasswordBox` echoes its own value back through that message on every
    /// view pass, so the error was wiped within one frame of being set. The
    /// echo must be ignored, and neither echo nor keystroke may clear the
    /// error: only a successful unlock or a new attempt may.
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

        // The only two transitions that may clear the error: a successful
        // unlock, or a new attempt.
        shell.unlock_error = Some("stale".to_string());
        shell.begin_unlock_attempt();
        assert!(
            shell.unlock_error.is_none(),
            "a new attempt clears the error"
        );
        assert!(shell.unlocking);
    }

    /// `docs/UI-REDESIGN.md` S5 / `DEVIATIONS.md` D29: a keystroke is a no-op
    /// write-back (the model equals the box's text, so the planned property write
    /// is value-equal and XAML drops it), the smoke `retype` stand-in drives the
    /// box through the same two-way binding, and neither touches the error line.
    #[test]
    fn the_smoke_retype_reaches_the_box_and_keeps_the_error() {
        let mut shell = locked_shell();
        shell.unlock_error = Some("wrong passphrase".to_string());
        // A real keystroke: the model follows the box.
        assert!(shell.apply_passphrase_changed("w".to_string()));
        assert_eq!(shell.passphrase.as_str(), "w");
        // The same value again is a no-op: no state change, no write.
        assert!(!shell.apply_passphrase_changed("w".to_string()));
        // The simulated typing drives the model, so the bound property follows.
        shell.apply_simulated_typing("wr".to_string());
        assert_eq!(shell.passphrase.as_str(), "wr");
        assert!(shell.unlock_error.is_some());
        // Clearing empties both.
        shell.clear_passphrase();
        assert_eq!(shell.passphrase.as_str(), "");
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

    /// SECURITY-R5 W-12: the affinity is re-read before every unlock, so a window
    /// that was re-created (or lost the affinity) cannot be vouched for by the
    /// start-up answer. This is the case the old one-shot flag got wrong.
    #[test]
    fn r5_w12_the_capture_exclusion_is_reverified_before_a_later_unlock() {
        // Start-up said yes…
        let mut started = ready(true);
        // …and the re-check before the second unlock says yes too: nothing changes.
        recheck_capture(false, &mut started, || Ok(0x11));
        assert!(started.capture_excluded);
        assert!(capture_gate(false, Some(&started)).is_ok());

        // Now the window has been re-created without the affinity: the cached
        // `true` must be replaced by the new answer, and the unlock refused.
        let mut recreated = ready(true);
        recheck_capture(false, &mut recreated, || {
            Err("GetWindowDisplayAffinity was refused".to_string())
        });
        assert!(!recreated.capture_excluded);
        let refused = capture_gate(false, Some(&recreated)).unwrap_err();
        assert!(refused.contains("WDA_EXCLUDEFROMCAPTURE"), "{refused}");

        // The smoke path never re-probes, so its flag is exactly what it was.
        let mut smoke = ready(false);
        recheck_capture(true, &mut smoke, || panic!("the smoke path must not probe"));
        assert!(!smoke.capture_excluded);
    }

    /// REVIEW-R3 R3-6: a result that arrives after "Lock" belongs to the old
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

    /// `docs/UI-REDESIGN.md` S7: **the sole-match rule selects, and only when the
    /// query leaves exactly one row** — one group at the group level, one entry
    /// inside a group (`docs/UI-GROUPING-NOTES.md` item 4). An empty query never
    /// auto-selects (that would turn opening the bar into "decrypt the first
    /// thing"), and two matches never do either.
    #[test]
    fn auto_select_only_when_exactly_one_match() {
        let mut shell = locked_shell();
        shell.names = vec![
            "Dev/github".to_string(),
            "Dev/github/username".to_string(),
            "Dev/deploy".to_string(),
            "Private/gmail".to_string(),
        ];
        // No query, no filter: nothing is selected for the user.
        assert_eq!(shell.auto_select_index(), None);
        // One matching group by search text.
        shell.search = "gith".to_string();
        assert_eq!(shell.auto_select_index(), Some(0));
        // Two matches: the user chooses.
        shell.search = "Dev/".to_string();
        assert_eq!(shell.auto_select_index(), None);
        shell.search = "deploy".to_string();
        assert_eq!(shell.auto_select_index(), Some(0));
        // A vault chip that leaves one group is a query too.
        shell.search.clear();
        shell.vault_filter = Some("Private".to_string());
        assert_eq!(shell.auto_select_index(), Some(0));
        shell.vault_filter = Some("Dev".to_string());
        assert_eq!(shell.auto_select_index(), None);
        // A query with no match selects nothing at all.
        shell.search = "zzz".to_string();
        assert_eq!(shell.auto_select_index(), None);
        // Inside a group the rule is the same, one level down: role or name.
        shell.search.clear();
        shell.vault_filter = None;
        shell.apply_enter_group("Dev/github");
        assert_eq!(shell.auto_select_index(), None, "no query, no auto-select");
        shell.search = "user".to_string();
        assert_eq!(shell.auto_select_index(), Some(0));
        shell.search = "Dev".to_string();
        assert_eq!(shell.auto_select_index(), None, "two entries answer");
    }

    /// `docs/UI-REDESIGN.md` S7: refresh happens **once per show** — the unlock
    /// already read the list, a page switch re-reads it, and a re-render never
    /// does.
    #[test]
    fn refresh_happens_once_per_show() {
        let mut shell = locked_shell();
        shell.note_shown();
        assert!(
            shell.show_refresh_slot(),
            "the first caller owns the refresh"
        );
        assert!(!shell.show_refresh_slot(), "a second caller does not");
        assert!(!shell.show_refresh_slot());
        // A new show (window shown again, page switched) opens the slot again.
        shell.note_shown();
        assert!(shell.show_refresh_slot());
        assert!(!shell.show_refresh_slot());
    }

    /// The pointer-free companion of the auto-hide rule: a reveal window owns the
    /// foreground, so it must never cause the vault window behind it to hide.
    #[test]
    fn auto_hide_never_hides_while_reveal_is_open() {
        let long = Duration::from_secs(30);
        let grace = Duration::from_millis(10);
        // Another window in front, no reveal: hide (after the grace period).
        assert!(should_auto_hide(false, false, long));
        // The reveal window is up: never hide, even though it has the foreground.
        assert!(!should_auto_hide(false, true, long));
        // Our own window has focus: never hide.
        assert!(!should_auto_hide(true, false, long));
        // The grace period protects a window that has not been activated yet.
        assert!(!should_auto_hide(false, false, grace));
        assert!(AUTO_HIDE_GRACE > grace);
        assert_eq!(AUTO_HIDE_POLL, Duration::from_millis(250));
    }

    /// The placeholder and the count line follow the level
    /// (`docs/UI-GROUPING-NOTES.md` item 5): `Search groups` / `Search entries
    /// in gmail`, `5 groups · 9 entries` / `4 entries in gmail`, all counts
    /// through `w::plural`.
    #[test]
    fn the_placeholder_and_the_count_line_follow_the_level() {
        let mut shell = locked_shell();
        shell.names = fixture_names();
        // Group level: both tiers in one line.
        assert_eq!(shell.search_placeholder(), "Search groups");
        assert_eq!(shell.count_line(), "5 groups · 9 entries");
        // A query filters the groups; the line says `n of N`.
        shell.search = "git".to_string();
        assert_eq!(shell.count_line(), "1 of 5 groups · 3 of 9 entries");
        shell.search.clear();
        // The vault filter is a trailing fragment (the old placeholder's rule).
        shell.vault_filter = Some("Dev".to_string());
        assert_eq!(shell.count_line(), "1 of 5 groups · 3 of 9 entries · Dev");
        shell.vault_filter = None;
        // A name with no vault segment is labelled `Other`, like its chip.
        shell.vault_filter = Some(String::new());
        assert_eq!(shell.count_line(), "1 of 5 groups · 1 of 9 entries · Other");
        shell.vault_filter = None;
        // Unreadable blocks stay a trailing fragment too.
        shell.corrupt = 2;
        assert_eq!(shell.count_line(), "5 groups · 9 entries · 2 unreadable");
        shell.corrupt = 0;
        // Entry level: one group's entries, named.
        shell.apply_enter_group("Private/gmail");
        assert_eq!(shell.search_placeholder(), "Search entries in gmail");
        assert_eq!(shell.count_line(), "2 entries in gmail");
        shell.search = "note".to_string();
        assert_eq!(shell.count_line(), "1 of 2 entries in gmail");
        // Grammatical at one: `1 group · 1 entry`, never `1 entries`
        // (`docs/UI-CRITIQUE-R6.md` §2 item 1).
        shell.leave_group();
        shell.names = vec!["work".to_string()];
        assert_eq!(shell.count_line(), "1 group · 1 entry");
        shell.apply_enter_group("work");
        assert_eq!(shell.count_line(), "1 entry in work");
    }

    /// The fixture store (`…\Temp\ui-vaults\store`) in store order — the nine
    /// names every UI screenshot of this repo is taken against.
    fn fixture_names() -> Vec<String> {
        [
            "Private/gmail",
            "Private/gmail/notes",
            "Dev/github",
            "Dev/github/username",
            "totp32/Dev/github",
            "Shared/amazon",
            "Shared/amazon/username",
            "Games/steam",
            "work",
        ]
        .iter()
        .map(|name| (*name).to_string())
        .collect()
    }

    /// Item 3: entering a group lands on its password entry — the bare group
    /// name is the item's designated entry. A group without one starts on its
    /// first entry, and an unknown key changes nothing.
    #[test]
    fn entering_a_group_auto_selects_its_password_entry() {
        let mut shell = locked_shell();
        shell.names = fixture_names();
        assert!(shell.apply_enter_group("Private/gmail"));
        assert_eq!(shell.group.as_deref(), Some("Private/gmail"));
        assert_eq!(shell.selected, Some(0));
        assert_eq!(shell.selected_name().as_deref(), Some("Private/gmail"));
        // The entry rows carry the exact store names — `totp32/` included.
        assert!(shell.apply_enter_group("Dev/github"));
        let members = shell.visible_members();
        assert_eq!(members.len(), 3);
        assert_eq!(members[2].0, "totp32/Dev/github");
        assert_eq!(members[2].1.label(), "One-time password");
        assert_eq!(shell.selected_name().as_deref(), Some("Dev/github"));
        // Unknown keys change nothing.
        assert!(!shell.apply_enter_group("Private/nope"));
        assert_eq!(shell.group.as_deref(), Some("Dev/github"));
        // A group without a bare password entry starts on its first entry.
        shell.names = vec![
            "Private/gmail/username".to_string(),
            "Private/gmail/notes".to_string(),
        ];
        assert!(shell.apply_enter_group("Private/gmail"));
        assert_eq!(shell.selected, Some(0));
        assert_eq!(
            shell.selected_name().as_deref(),
            Some("Private/gmail/username")
        );
    }

    /// Item 4/6: a level change clears the query and both selections; the group
    /// level has no entry selection at all.
    #[test]
    fn entering_and_leaving_a_group_reset_the_level_state() {
        let mut shell = locked_shell();
        shell.names = fixture_names();
        shell.search = "g".to_string();
        shell.group_selected = Some(2);
        shell.apply_enter_group("Private/gmail");
        assert_eq!(shell.search, "", "the entry level starts unfiltered");
        assert_eq!(shell.group_selected, None);
        shell.selected = Some(1);
        shell.leave_group();
        assert_eq!(shell.group, None);
        assert_eq!(shell.selected, None);
        assert_eq!(
            shell.selected_name(),
            None,
            "the group level has rows, not entries"
        );
    }

    /// Item 6: lock, refresh and the vault chip leave any entered group.
    #[test]
    fn lock_refresh_and_the_vault_chip_leave_an_entered_group() {
        let mut shell = locked_shell();
        shell.names = fixture_names();
        shell.apply_enter_group("Private/gmail");
        shell.note_refresh();
        assert_eq!(shell.group, None, "a refresh leaves");

        shell.apply_enter_group("Private/gmail");
        shell.apply_vault_filter(Some("Dev".to_string()));
        assert_eq!(shell.group, None, "a vault chip change leaves");
        assert_eq!(shell.vault_filter, Some("Dev".to_string()));

        shell.apply_enter_group("Dev/github");
        shell.finish_lock(vault::Evicted {
            removed: 0,
            not_loaded: 0,
            error: None,
        });
        assert_eq!(shell.group, None, "the lock leaves");
        assert!(shell.names.is_empty(), "and drops the vault");
    }

    /// Item 4: the search filters the level it is on — groups by name or member
    /// name/role, entries by role or name.
    #[test]
    fn search_filters_the_level_you_are_on() {
        let mut shell = locked_shell();
        shell.names = fixture_names();
        let keys = |shell: &Shell| -> Vec<String> {
            shell
                .visible_groups()
                .iter()
                .map(super::super::grouping::Group::key)
                .collect()
        };
        // By group name…
        shell.search = "git".to_string();
        assert_eq!(keys(&shell), vec!["Dev/github"]);
        // …by a member's name or role…
        shell.search = "notes".to_string();
        assert_eq!(keys(&shell), vec!["Private/gmail"]);
        // …and every group answers its members' password role.
        shell.search = "password".to_string();
        assert_eq!(keys(&shell).len(), 5);
        // Entry level: role or name, never the other groups' rows.
        shell.search.clear();
        shell.apply_enter_group("Private/gmail");
        shell.search = "user".to_string();
        assert!(shell.visible_members().is_empty(), "gmail has no username");
        shell.search = "note".to_string();
        let members = shell.visible_members();
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].1.label(), "Notes");
    }

    /// R2 polish (`docs/UI-AUDIT-R2.md` §4 item 3): the pointer chrome on the
    /// surface plates is presentational state — it must set and clear exactly
    /// the surface it is about and never anything else (the selection and the
    /// vault state are untouched by hover/press).
    #[test]
    fn pointer_chrome_only_touches_the_surface_it_is_about() {
        let mut shell = locked_shell();
        let row1 = Surface::Row(1);
        let row2 = Surface::Row(2);

        shell.apply_pointer(SurfaceEvent::Over(row1));
        assert_eq!(shell.hover, Some(row1));
        // A stale exit for an older surface must not wipe the new hover.
        shell.apply_pointer(SurfaceEvent::Over(row2));
        shell.apply_pointer(SurfaceEvent::Left(row1));
        assert_eq!(shell.hover, Some(row2));
        shell.apply_pointer(SurfaceEvent::Left(row2));
        assert_eq!(shell.hover, None);

        // Press is bound to its surface too, and a release elsewhere does not
        // clear it — only the matching release or exit does.
        shell.apply_pointer(SurfaceEvent::Down(row1));
        assert_eq!(shell.press, Some(row1));
        shell.apply_pointer(SurfaceEvent::Up(Surface::Row(3)));
        assert_eq!(
            shell.press,
            Some(row1),
            "a release elsewhere leaves it pressed"
        );
        shell.apply_pointer(SurfaceEvent::Up(row1));
        assert_eq!(shell.press, None);

        // An exit also cancels a press (the pointer left mid-click).
        shell.apply_pointer(SurfaceEvent::Down(row2));
        shell.apply_pointer(SurfaceEvent::Left(row2));
        assert_eq!(shell.press, None);
        assert_eq!(shell.hover, None);

        // Nothing else moved: the chrome is presentational only.
        assert_eq!(shell.selected, None);
        assert!(shell.names.is_empty());
    }

    /// D41 item 1: the plate-visibility decision from an injected `hello::status`
    /// report — the plate renders only when the report says the whole tier is
    /// **usable**; a sidecar alone never shows it, and the key-gone state is its
    /// own face. The three smoke knobs force the three states (item 5).
    #[test]
    fn the_plate_follows_the_injected_hello_status() {
        use wsecret_ops::hello::{BlobInfo, BlobStatus, GateState, KeyStatus, Scheme, Status};

        let gate_ok = GateState {
            ngc_cache_type: Some(1),
            pin_cache_is_gesture_required: Some(1),
            key_usage: Some(wsecret_ops::hello::NCRYPT_ALLOW_DECRYPT_FLAG),
        };
        let blob = |binds| {
            BlobStatus::Usable(BlobInfo {
                scheme: Scheme::Pkcs1,
                wrapped_len: 256,
                fingerprint: [7; 32],
                binds_store: binds,
            })
        };
        let status = |blob, key| Status { blob, key };
        let present = |gate, fingerprint| KeyStatus::Present { gate, fingerprint };

        // Usable: the blob binds this store, the key matches its fingerprint and
        // the gate is proven — the one state that renders the plate.
        assert_eq!(
            hello_plate(&status(blob(true), present(gate_ok, Some([7; 32])))),
            HelloPlate::Usable
        );
        // The gate did not read back (a Windows build dropped the property):
        // no plate.
        let no_gate = GateState {
            ngc_cache_type: None,
            pin_cache_is_gesture_required: Some(1),
            key_usage: Some(wsecret_ops::hello::NCRYPT_ALLOW_DECRYPT_FLAG),
        };
        assert_eq!(
            hello_plate(&status(blob(true), present(no_gate, Some([7; 32])))),
            HelloPlate::Hidden
        );
        // Substituted key (fingerprint mismatch): no plate.
        assert_eq!(
            hello_plate(&status(blob(true), present(gate_ok, Some([9; 32])))),
            HelloPlate::Hidden
        );
        // Blob sealed for a different store: no plate.
        assert_eq!(
            hello_plate(&status(blob(false), present(gate_ok, Some([7; 32])))),
            HelloPlate::Hidden
        );
        // Our enrolment is on disk but its key is gone: the 'key gone' state.
        assert_eq!(
            hello_plate(&status(blob(true), KeyStatus::Gone)),
            HelloPlate::KeyGone
        );
        // Nothing enrolled at all — the form stays exactly as it is.
        assert_eq!(
            hello_plate(&status(BlobStatus::Missing, KeyStatus::Gone)),
            HelloPlate::Hidden
        );
        assert_eq!(
            hello_plate(&status(BlobStatus::Missing, KeyStatus::Unavailable)),
            HelloPlate::Hidden
        );
        // A torn or foreign blob is not an enrolment.
        assert_eq!(
            hello_plate(&status(BlobStatus::Unusable("torn"), KeyStatus::Gone)),
            HelloPlate::Hidden
        );

        // The three forced states (item 5) — one per screenshot.
        assert_eq!(forced_hello_state("usable"), Some(HelloPlate::Usable));
        assert_eq!(forced_hello_state("enrolled"), Some(HelloPlate::Hidden));
        assert_eq!(forced_hello_state("gone"), Some(HelloPlate::KeyGone));
        assert_eq!(forced_hello_state("nonsense"), None);
        assert_eq!(forced_hello_state(""), None);
    }

    /// D41 item 3: the stale note is rewritten to reflect reality — Hello usable
    /// says so; a leftover DPAPI sidecar is named honestly (the real suffix, the
    /// deletion rule, the weakest-tier consequence); otherwise the standing
    /// passphrase fact. The two old lies never come back.
    #[test]
    fn the_note_reflects_which_unlock_tiers_exist() {
        let dpapi = PathBuf::from(r"C:\Users\momo-\.secret.unlock.dpapi");
        assert_eq!(
            silent_note(HelloPlate::Usable, None),
            "Unlock with Windows Hello is available."
        );
        let stale = silent_note(HelloPlate::Hidden, Some(&dpapi));
        assert!(stale.contains(".unlock.dpapi"), "{stale}");
        assert!(stale.contains("stale"), "{stale}");
        assert!(stale.contains("wsecret-session --enrol-hello"), "{stale}");
        assert!(
            stale.contains("logon helper can still unlock silently"),
            "{stale}"
        );
        let plain = silent_note(HelloPlate::Hidden, None);
        assert_eq!(
            plain,
            "No silent unlock: the passphrase is always required."
        );
        // The key-gone state names itself — in the same voice as a failed click.
        let gone = silent_note(HelloPlate::KeyGone, Some(&dpapi));
        assert!(gone.contains("key is gone"), "{gone}");
        assert!(gone.contains(".unlock.dpapi"), "{gone}");
        // The stale text of the old probe is gone for good.
        for note in [
            silent_note(HelloPlate::Usable, Some(&dpapi)),
            stale,
            gone,
            plain,
        ] {
            assert!(!note.contains("store-key.dpapi"), "{note}");
            assert!(!note.contains("no silent tier in this build"), "{note}");
        }
    }

    /// D41 item 4: the start-up probe is a probe, never an unlock — it moves the
    /// plate and the note and (in the 'key gone' state) seeds the one visible
    /// sentence; it never opens a session and never starts an attempt. And the
    /// key-gone sentence comes back with every lock, because the fact did not go
    /// away.
    #[test]
    fn the_probe_decides_the_plate_and_never_unlocks() {
        let mut shell = locked_shell();
        shell.apply_probe(SilentProbe {
            hello: HelloPlate::Usable,
            note: "Unlock with Windows Hello is available.".to_string(),
        });
        assert_eq!(shell.hello, HelloPlate::Usable);
        assert_eq!(shell.silent, "Unlock with Windows Hello is available.");
        assert!(shell.session.is_none(), "the probe must not unlock");
        assert!(!shell.unlocking, "the probe must not start an attempt");
        assert!(shell.unlock_error.is_none());

        shell.apply_probe(SilentProbe {
            hello: HelloPlate::KeyGone,
            note: "whatever the note says".to_string(),
        });
        assert_eq!(shell.unlock_error, Some(key_gone_line()));

        // A new attempt replaces the standing sentence …
        shell.begin_unlock_attempt();
        assert!(shell.unlock_error.is_none());
        // … and a lock brings it back.
        shell.unlocking = false;
        shell.finish_lock(vault::Evicted {
            removed: 0,
            not_loaded: 0,
            error: None,
        });
        assert_eq!(shell.unlock_error, Some(key_gone_line()));
    }

    /// D41 item 6: the lock-screen state after a simulated Hello unlock — the
    /// same `Msg::Unlocked` pipeline a passphrase unlock uses (session in,
    /// names, vault chips and groups up, passphrase cleared), and `Lock` clears
    /// the in-memory key again whatever unlocked it (item 4).
    #[test]
    fn the_lock_screen_state_after_a_simulated_hello_unlock() {
        let dir = std::env::temp_dir().join(format!("wsecret-app-hello-ui-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store_path = dir.join("store");
        let mut store =
            wsecret_core::Store::create(&store_path, wsecret_core::format::MIN_OPSLIMIT).unwrap();
        let key = store.unlock(b"passphrase");
        for name in ["Private/gmail", "Dev/github", "work"] {
            store
                .insert(
                    &key,
                    &wsecret_core::Entry::new(name.as_bytes(), b"hunter2").unwrap(),
                )
                .unwrap();
        }
        drop(store);

        let mut shell = locked_shell();
        shell.store_path = store_path.clone();
        shell.passphrase = wsecret_core::Zeroizing::new("passphrase".to_string());
        let session = vault::hello_unlock_simulated(&store_path, b"passphrase").unwrap();
        assert!(!session.legacy_passphrase());
        let session = SharedSession::from(session);
        let list = vault::list(&session).unwrap();
        shell.apply_unlock(session, list);

        // The unlock pipeline landed: session, names, vault chips, groups.
        assert!(shell.session.is_some(), "the vault is open");
        assert_eq!(shell.names.len(), 3);
        assert_eq!(shell.vaults.len(), 3);
        assert_eq!(shell.groups().len(), 3);
        assert_eq!(shell.count_line(), "3 groups · 3 entries");
        assert!(
            shell.passphrase.as_str().is_empty(),
            "the passphrase must not outlive the unlock"
        );
        assert!(shell.unlock_error.is_none());
        assert_eq!(shell.page, Page::Vault);

        // Lock clears the in-memory key regardless of how it was unlocked.
        shell.finish_lock(vault::Evicted {
            removed: 0,
            not_loaded: 0,
            error: None,
        });
        assert!(shell.session.is_none(), "Lock drops the key");
        assert!(shell.names.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
