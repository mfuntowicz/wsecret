//! The driver: wires the state machine, the unlock tiers, the push engine and the
//! tray together.
//!
//! Everything here is still platform-neutral — the Win32 calls are behind
//! [`crate::sys`] and the traits ([`AgentOps`](crate::push::AgentOps),
//! [`Clock`], [`Notifier`], [`UnlockProvider`]) — so the whole session flow is
//! unit-tested with fakes.
//!
//! # The flow
//!
//! ```text
//! WTS_SESSION_UNLOCK / tray "Unlock" / --once
//!      │
//!      ├─ Event::UnlockRequested ──▶ Effect::Unlock
//!      │        open the store read-only, ask the unlock tier for the key,
//!      │        select the stored SSH keys, push them, drop the store key
//!      └─ Event::Unlocked { keys }
//!
//! WTS_SESSION_LOCK / LOGOFF / DISCONNECT / idle / tray "Lock"
//!      │
//!      ├─ Event::… ──▶ Effect::Evict
//!      └─ remove exactly the public blobs this process pushed
//! ```
//!
//! # Two deliberate choices
//!
//! * **The store key is not kept.** After the push it is dropped (and wiped), so
//!   the helper does not sit on the vault key for hours. The price is that "Load
//!   keys" while unlocked unlocks again — silent with DPAPI, one prompt with the
//!   passphrase tier.
//! * **The store is opened per unlock, not held.** `wsecret-core` opens the store
//!   with no write sharing (`docs/DEVIATIONS.md` D10), so a resident helper that
//!   held the handle would make every `wsecret set` fail with "open in another
//!   process". Opening for the duration of an unlock keeps the CLI usable.

use std::fmt;
use std::path::{Path, PathBuf};

use wsecret_core::Store;

use crate::autostart;
use crate::clock::{Clock, SystemClock};
use crate::error::{Error, Result};
use crate::keys;
use crate::log::Logger;
use crate::machine::{Effect, Event, Policy, SessionMachine, SessionState};
use crate::notifier::{Notifier, NullNotifier};
use crate::push::{AgentOps, PipeAgent, PushEngine};
use crate::sys::{self, WindowEvents};
use crate::tray::{
    TrayStatus, MENU_AUTOSTART, MENU_LOAD, MENU_LOCK, MENU_OPEN_APP, MENU_QUIT, MENU_UNLOAD,
    MENU_UNLOCK,
};
use crate::unlock::UnlockProvider;

/// What one batch of effects accomplished.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RunReport {
    /// Keys pushed into the agent.
    pub pushed: usize,
    /// Keys removed from the agent.
    pub evicted: usize,
}

/// The session driver.
pub struct Helper {
    store_path: PathBuf,
    provider: Box<dyn UnlockProvider>,
    push: PushEngine,
    agent: Box<dyn AgentOps>,
    clock: Box<dyn Clock>,
    log: Logger,
    notifier: Box<dyn Notifier>,
    machine: SessionMachine,
    /// `(entry name, public blob)` for the keys this helper loaded, for the status
    /// output of `--once`. Names are only printed on stdout by that mode and only
    /// logged at `--verbose`.
    loaded: Vec<(String, Vec<u8>)>,
}

impl fmt::Debug for Helper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Helper")
            .field("store_path", &self.store_path)
            .field("tier", &self.provider.tier())
            .field("pushed", &self.push.len())
            .field("state", &self.machine.state())
            .field("keys_loaded", &self.machine.keys_loaded())
            .field("verbose", &self.log.is_verbose())
            .finish()
    }
}

impl Helper {
    /// Build a helper. Everything platform-specific is injected.
    pub fn new(
        store_path: PathBuf,
        provider: Box<dyn UnlockProvider>,
        agent: Box<dyn AgentOps>,
        clock: Box<dyn Clock>,
        log: Logger,
        policy: Policy,
    ) -> Helper {
        let now = clock.now();
        Helper {
            store_path,
            provider,
            push: PushEngine::new(),
            agent,
            clock,
            log,
            notifier: Box::new(NullNotifier),
            machine: SessionMachine::new(policy, now),
            loaded: Vec::new(),
        }
    }

    /// A helper with the real clock and the real agent, for the binary.
    pub fn for_process(
        store_path: PathBuf,
        provider: Box<dyn UnlockProvider>,
        log: Logger,
        policy: Policy,
    ) -> Helper {
        Helper::new(
            store_path,
            provider,
            Box::new(PipeAgent::new()),
            Box::new(SystemClock),
            log,
            policy,
        )
    }

    /// Replace the notifier (the tray installs itself once its window exists).
    pub fn set_notifier(&mut self, notifier: Box<dyn Notifier>) {
        self.notifier = notifier;
    }

    /// The path of the store this helper unlocks.
    pub fn store_path(&self) -> &Path {
        &self.store_path
    }

    /// Allow or forbid a prompt that needs a human (SECURITY-R3 M-01).
    ///
    /// The resident helper turns this off after its startup unlock: the prompt runs
    /// on the window's message-loop thread, so while it waits every queued
    /// lock/logoff notification — and the eviction it triggers — waits behind it.
    pub fn set_interactive(&mut self, allowed: bool) {
        self.provider.set_interactive(allowed);
    }

    /// The unlock tier's name (`"dpapi"` / `"passphrase"`).
    pub fn tier(&self) -> &'static str {
        self.provider.tier()
    }

    /// The current state.
    pub fn state(&self) -> SessionState {
        self.machine.state()
    }

    /// The current tray status.
    pub fn status(&self) -> TrayStatus {
        TrayStatus {
            state: self.machine.state(),
            keys: self.machine.keys_loaded(),
        }
    }

    /// The machine, for the status output and for tests.
    pub fn machine(&self) -> &SessionMachine {
        &self.machine
    }

    /// The keys this helper loaded: `(entry name, public blob)`.
    pub fn loaded_keys(&self) -> &[(String, Vec<u8>)] {
        &self.loaded
    }

    /// Public blobs the agent currently holds (for `--once`'s status output).
    pub fn identities(&mut self) -> Result<Vec<Vec<u8>>> {
        self.agent.identities()
    }

    /// Unlock and push, if not already unlocked.
    pub fn unlock(&mut self) -> Result<RunReport> {
        let now = self.clock.now();
        let effects = self.machine.apply(Event::UnlockRequested, now);
        if effects.is_empty() {
            self.log.verbose("already unlocked; nothing to push");
            return Ok(RunReport::default());
        }
        self.run(effects)
    }

    /// Evict the keys this helper pushed.
    ///
    /// Always goes through [`Helper::run_evicting`]: the machine forgets
    /// `keys_loaded` the moment it transitions to `Locked`, so a failed eviction
    /// would otherwise never be retried by a later lock/logoff/idle
    /// (REVIEW-R3 R3-2).
    pub fn lock(&mut self) -> Result<RunReport> {
        let now = self.clock.now();
        let effects = self.machine.apply(Event::Lock, now);
        self.run_evicting(effects)
    }

    /// Push the stored keys again (the tray's "Load keys").
    ///
    /// While unlocked this re-unlocks first, because the store key is deliberately
    /// not kept in memory; the push engine makes it idempotent, so only keys that
    /// appeared since the last load are added.
    pub fn load_keys(&mut self) -> Result<RunReport> {
        if !self.machine.state().is_unlocked() {
            return self.unlock();
        }
        // REVIEW-R3 R3-14: a partial push must be rolled back here too, exactly
        // like the unlock path, or the machine's count is wrong and the tray
        // under-reports what is in the agent.
        let pushed = match self.unlock_and_push() {
            Ok(pushed) => pushed,
            Err(error) => {
                if let Err(evict_error) = self.do_evict() {
                    self.log.info(&format!(
                        "rollback after a failed key load also failed: {evict_error}; \
                         keys may still be in the agent"
                    ));
                    self.notifier.message(&format!(
                        "the keys could not be removed from the agent: {evict_error}"
                    ));
                }
                self.notify();
                return Err(error);
            }
        };
        let now = self.clock.now();
        self.machine.apply(
            Event::KeysLoaded {
                keys: self.push.len(),
            },
            now,
        );
        self.notify();
        Ok(RunReport { pushed, evicted: 0 })
    }

    /// Remove the keys this helper pushed, staying unlocked (the tray's "Unload
    /// keys"). A no-op success when nothing is loaded.
    pub fn unload_keys(&mut self) -> Result<RunReport> {
        let evicted = self.do_evict()?;
        self.notify();
        Ok(RunReport { pushed: 0, evicted })
    }

    /// The idle check, called from the window's timer.
    pub fn tick(&mut self) -> Result<RunReport> {
        let now = self.clock.now();
        if !self.machine.idle_due(now, self.clock.session_idle()) {
            // REVIEW-R3 R3-9: an `ssh-agent` service restart empties the agent
            // while the tray still says "unlocked, N keys". Reconcile the count
            // here (cheap: one round trip every 30 s, and only while unlocked).
            self.reconcile();
            return Ok(RunReport::default());
        }
        let idle = self
            .clock
            .session_idle()
            .unwrap_or_else(|| now.saturating_duration_since(self.machine.last_activity()));
        self.log.info(&format!(
            "idle for {}s (timeout {}s): evicting the keys",
            idle.as_secs(),
            self.machine
                .policy()
                .idle_timeout
                .map(|timeout| timeout.as_secs())
                .unwrap_or(0)
        ));
        let effects = self.machine.apply(Event::Idle, now);
        self.run_evicting(effects)
    }

    /// A `WM_WTSSESSION_CHANGE` event (lock, unlock, logoff, disconnect).
    pub fn session_event(&mut self, event: Event) -> Result<RunReport> {
        let now = self.clock.now();
        let effects = self.machine.apply(event, now);
        if effects.is_empty() {
            self.log
                .verbose(&format!("session event {event:?}: nothing to do"));
            return Ok(RunReport::default());
        }
        self.log
            .info(&format!("session event {event:?}: running {effects:?}"));
        if event.is_eviction() {
            self.run_evicting(effects)
        } else {
            self.run(effects)
        }
    }

    /// Run a batch of effects and refresh the notifier.
    fn run(&mut self, effects: Vec<Effect>) -> Result<RunReport> {
        let mut report = RunReport::default();
        for effect in effects {
            match effect {
                Effect::Unlock => report.pushed += self.do_unlock()?,
                Effect::Evict => report.evicted += self.do_evict()?,
            }
        }
        self.notify();
        Ok(report)
    }

    /// Run a batch of effects, then retry whatever eviction the push engine still
    /// owes (REVIEW-R3 R3-2).
    ///
    /// The state machine zeroes `keys_loaded` *before* the driver evicts, so after
    /// a failed `Effect::Evict` no later `Lock`/`Logoff`/`Idle`/`WM_DESTROY` would
    /// ever emit one again — the keys would stay usable in the machine-wide agent
    /// while the tray said "locked". The push engine keeps the failed blobs, so the
    /// retry is driven from there, and success is only reported when it is empty.
    fn run_evicting(&mut self, effects: Vec<Effect>) -> Result<RunReport> {
        let mut report = RunReport::default();
        let mut first_error: Option<Error> = None;
        for effect in effects {
            match effect {
                Effect::Unlock => match self.do_unlock() {
                    Ok(pushed) => report.pushed += pushed,
                    Err(error) => {
                        first_error.get_or_insert(error);
                    }
                },
                Effect::Evict => match self.do_evict() {
                    Ok(evicted) => report.evicted += evicted,
                    Err(error) => {
                        first_error.get_or_insert(error);
                    }
                },
            }
        }
        if !self.push.is_empty() {
            match self.do_evict() {
                Ok(evicted) => {
                    report.evicted += evicted;
                    // Everything is out now, so the earlier failure is moot.
                    first_error = None;
                }
                Err(error) => {
                    first_error = Some(error);
                }
            }
        }
        self.notify();
        match first_error {
            Some(error) => Err(error),
            None => Ok(report),
        }
    }

    /// The `Effect::Unlock` implementation.
    fn do_unlock(&mut self) -> Result<usize> {
        let now = self.clock.now();
        match self.unlock_and_push() {
            Ok(pushed) => {
                let keys = self.push.len();
                self.machine.apply(Event::Unlocked { keys }, now);
                self.log.info(&format!(
                    "unlocked with {} ({keys} {} loaded)",
                    self.provider.tier(),
                    if keys == 1 { "key" } else { "keys" }
                ));
                Ok(pushed)
            }
            Err(error) => {
                self.machine.apply(Event::UnlockFailed, now);
                // Fail closed: whatever a half-finished attempt may have pushed is
                // removed again. Evicting nothing is a no-op success.
                //
                // REVIEW-R3 R3-2: a *failed* rollback means keys are still live in
                // the machine-wide agent, so it must be reported, not swallowed.
                match self.do_evict() {
                    Ok(_) => {
                        self.log.info(&format!("unlock failed: {error}"));
                        self.notifier.message(&error.to_string());
                    }
                    Err(evict_error) => {
                        self.log.info(&format!(
                            "unlock failed: {error}; the rollback also failed: {evict_error}"
                        ));
                        self.notifier.message(&format!(
                            "{error} — and the keys that were already pushed could not be \
                             removed from the agent: {evict_error}"
                        ));
                    }
                }
                self.notify();
                Err(error)
            }
        }
    }

    /// Open the store, unlock it, select the SSH keys and push them.
    fn unlock_and_push(&mut self) -> Result<usize> {
        // REVIEW-R2 R2-1: the parser has no ceiling (parity with upstream), so an
        // unattended helper applies its own policy knob here — default 2^24, and
        // `--max-opslimit` / `WSECRET_MAX_OPSLIMIT` to change it.
        let store = Store::open_with_limit(&self.store_path, self.machine.policy().max_opslimit)?;
        // SECURITY-R4 R4-05: any `opslimit` that is not the upstream default is
        // announced, because a header edit makes the correct passphrase decrypt
        // nothing, and "unlocked, 0 keys" is otherwise indistinguishable from an
        // empty store.
        if let Some(warning) = store.opslimit_warning() {
            self.log.info(&warning);
        }
        let key = self.provider.unlock(&store)?;
        let keys = keys::collect(&store, &key)?;
        // The store handle (and the store key) are dropped here: the helper does
        // not sit on either while it waits for the next session event.
        drop(store);
        if keys.is_empty() {
            self.log.info("the store holds no SSH keys");
            self.loaded.clear();
            return Ok(0);
        }
        let pushed = self.push.load(self.agent.as_mut(), &keys, &self.log)?;
        self.loaded = keys
            .iter()
            .map(|key| (key.name().to_string(), key.public_blob().to_vec()))
            .collect();
        self.log
            .verbose(&format!("{pushed} of {} stored keys pushed", keys.len()));
        Ok(pushed)
    }

    /// The `Effect::Evict` implementation.
    fn do_evict(&mut self) -> Result<usize> {
        let evicted = self.push.evict(self.agent.as_mut())?;
        self.loaded.clear();
        let now = self.clock.now();
        self.machine.apply(Event::KeysEvicted, now);
        if evicted > 0 {
            self.log.info(&format!(
                "evicted {evicted} {} from the agent",
                if evicted == 1 { "key" } else { "keys" }
            ));
        } else {
            self.log.verbose("nothing to evict");
        }
        Ok(evicted)
    }

    /// Re-check that the keys we recorded are still in the agent.
    ///
    /// REVIEW-R3 R3-9: after `Restart-Service ssh-agent` the agent holds nothing
    /// and the helper never noticed, so the tray claimed keys that were gone and
    /// SSH failed at auth time with no hint. A missing blob is dropped from the
    /// record (it is not ours to evict any more) and the count is corrected.
    fn reconcile(&mut self) {
        if self.push.is_empty() {
            return;
        }
        let Ok(identities) = self.agent.identities() else {
            // The agent is unreachable: leave the record alone, the next evict
            // treats missing blobs as "already gone" anyway.
            return;
        };
        let dropped = self.push.retain_present(&identities);
        if dropped > 0 {
            self.log.info(&format!(
                "the agent lost {dropped} key(s) behind our back (service restart?); {} still \
                 loaded",
                self.push.len()
            ));
            let now = self.clock.now();
            self.machine.apply(
                Event::KeysLoaded {
                    keys: self.push.len(),
                },
                now,
            );
            self.notify();
        }
    }

    fn notify(&mut self) {
        let status = self.status();
        self.notifier.status(&status);
    }
}

impl Drop for Helper {
    /// REVIEW-R3 R3-3: last-chance eviction.
    ///
    /// `--once` used to exit with the keys still pushed whenever anything between
    /// `unlock()` and `lock()` failed (a `print_identities` agent error, or a
    /// panic), and only this process knew the blobs. Best effort, no logging: the
    /// process is going away.
    fn drop(&mut self) {
        if self.push.is_empty() {
            return;
        }
        let _ = self.push.evict(self.agent.as_mut());
    }
}

/// The tray window's event sink: the helper plus the few things only the window
/// knows (its handle, the autostart value name).
pub struct TrayApp {
    helper: Helper,
    hwnd: isize,
    autostart_value: String,
    unlock_on_start: bool,
}

impl fmt::Debug for TrayApp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrayApp")
            .field("helper", &self.helper)
            .field("hwnd", &self.hwnd)
            .field("autostart_value", &self.autostart_value)
            .finish()
    }
}

impl TrayApp {
    /// Wrap a helper in the tray application.
    pub fn new(helper: Helper) -> TrayApp {
        TrayApp {
            helper,
            hwnd: 0,
            autostart_value: autostart::VALUE_NAME.to_string(),
            unlock_on_start: true,
        }
    }

    /// Whether the helper unlocks as soon as its window exists (the logon case).
    #[must_use]
    pub fn with_startup_unlock(mut self, unlock: bool) -> TrayApp {
        self.unlock_on_start = unlock;
        self
    }

    /// Use a different `Run` value name (tests only, so they can never clobber the
    /// user's real autostart entry).
    #[must_use]
    pub fn with_autostart_value(mut self, value: &str) -> TrayApp {
        self.autostart_value = value.to_string();
        self
    }

    /// The helper inside (for `--once`, tests).
    pub fn helper(&self) -> &Helper {
        &self.helper
    }

    /// The helper inside, mutably.
    pub fn helper_mut(&mut self) -> &mut Helper {
        &mut self.helper
    }

    /// Toggle the `HKCU\…\Run` value (the tray's "Autostart" item).
    fn toggle_autostart(&mut self) {
        let installed = matches!(autostart::status_of(&self.autostart_value), Ok(Some(_)));
        let result = if installed {
            autostart::uninstall_value(&self.autostart_value).map(|removed| {
                if removed {
                    "autostart removed".to_string()
                } else {
                    "autostart was not installed".to_string()
                }
            })
        } else {
            let command = autostart::current_exe()
                .map(|exe| autostart::command_line(&exe, Some(self.helper.store_path())));
            match command {
                Ok(command) => autostart::install_as(&self.autostart_value, &command)
                    .map(|()| "autostart installed".to_string()),
                Err(error) => Err(error),
            }
        };
        match result {
            Ok(text) => self.helper.log.info(&text),
            Err(error) => {
                self.helper.log.info(&format!("autostart: {error}"));
                self.helper.notifier.message(&error.to_string());
            }
        }
    }

    /// Launch `wsecret-app.exe` if it sits next to this executable.
    fn open_app(&mut self) {
        match sys::app_path() {
            Some(path) => {
                if let Err(error) = sys::shell_open(&path) {
                    self.helper.log.info(&format!("{error}"));
                    self.helper.notifier.message(&error.to_string());
                }
            }
            None => {
                let text = "wsecret-app.exe was not found next to wsecret-session.exe";
                self.helper.log.info(text);
                self.helper.notifier.message(text);
            }
        }
    }

    fn report(&mut self, what: &str, result: Result<RunReport>) {
        match result {
            Ok(report) => self.helper.log.verbose(&format!(
                "{what}: pushed {}, evicted {}",
                report.pushed, report.evicted
            )),
            Err(error) => {
                self.helper.log.info(&format!("{what} failed: {error}"));
                self.helper.notifier.message(&error.to_string());
            }
        }
    }
}

impl WindowEvents for TrayApp {
    fn attach(&mut self, hwnd: isize) {
        self.hwnd = hwnd;
        self.helper
            .set_notifier(Box::new(sys::TrayNotifier::new(hwnd)));
        // The logon case: the helper is started because the user just logged on, so
        // unlock now. A failure (no console, wrong passphrase, agent stopped) is
        // reported and leaves the tray "locked" — the user can retry from the menu.
        if self.unlock_on_start {
            let result = self.helper.unlock();
            self.report("startup unlock", result);
        }
    }

    fn status(&self) -> TrayStatus {
        self.helper.status()
    }

    fn autostart(&self) -> bool {
        matches!(autostart::status_of(&self.autostart_value), Ok(Some(_)))
    }

    fn on_session_event(&mut self, event: Event) {
        let result = self.helper.session_event(event);
        self.report(&format!("session event {event:?}"), result);
    }

    fn on_command(&mut self, id: u32) {
        match id {
            MENU_UNLOCK => {
                let result = self.helper.unlock();
                self.report("unlock", result);
            }
            MENU_LOCK => {
                let result = self.helper.lock();
                self.report("lock", result);
            }
            MENU_LOAD => {
                let result = self.helper.load_keys();
                self.report("load keys", result);
            }
            MENU_UNLOAD => {
                let result = self.helper.unload_keys();
                self.report("unload keys", result);
            }
            MENU_AUTOSTART => self.toggle_autostart(),
            MENU_OPEN_APP => self.open_app(),
            MENU_QUIT => {
                let result = self.helper.lock();
                self.report("quit", result);
                sys::post_close(self.hwnd);
            }
            _ => self
                .helper
                .log
                .verbose(&format!("ignoring menu command {id}")),
        }
    }

    fn on_timer(&mut self) {
        let result = self.helper.tick();
        self.report("idle check", result);
    }

    fn on_warning(&mut self, text: &str) {
        self.helper.log.info(text);
        self.helper.notifier.message(text);
    }

    fn on_destroy(&mut self) {
        // Last chance to take the keys away: the helper is going away, so nothing
        // else will evict them.
        let result = self.helper.lock();
        self.report("shutdown", result);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use crate::clock::FakeClock;
    use crate::error::Error;
    use crate::machine::DEFAULT_IDLE_TIMEOUT;
    use crate::notifier::RecordingNotifier;
    use crate::push::FakeAgentOps;
    use crate::tray::MENU_AUTOSTART;
    use crate::unlock::{FakePrompter, PassphraseProvider, Prompter, SharedPrompter};
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::time::Duration;
    use wsecret_core::Zeroizing;
    use wsecret_core::{Entry, Store};
    use wsecret_ssh::{proto, SshKey};

    const PASSPHRASE: &[u8] = b"correct horse battery staple";

    /// A store with `keys` SSH keys and `others` ordinary secrets.
    fn temp_store(tag: &str, keys: usize, others: usize) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("wsecret-session-helper-{tag}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store");
        let mut store = Store::create(&path, wsecret_core::format::MIN_OPSLIMIT).unwrap();
        let store_key = store.unlock(PASSPHRASE);
        for index in 0..keys {
            let key = SshKey::generate_ed25519(&format!("wsecret-session-test-{index}")).unwrap();
            let public_key = key.public_key().unwrap();
            let mut body = proto::encode_add_identity(
                &key.ktype,
                public_key,
                &key.private_blob,
                &key.comment,
                None,
            )
            .unwrap();
            body.remove(0);
            store
                .insert(
                    &store_key,
                    &Entry::new(format!("ssh/key{index}").as_bytes(), &body).unwrap(),
                )
                .unwrap();
        }
        for index in 0..others {
            store
                .insert(
                    &store_key,
                    &Entry::new(format!("password{index}").as_bytes(), b"hunter2").unwrap(),
                )
                .unwrap();
        }
        path
    }

    /// A prompter that answers `default` once its scripted answers run out.
    #[derive(Debug)]
    struct ScriptedPrompter {
        inner: Rc<SharedPrompter>,
        default: Vec<u8>,
    }

    impl ScriptedPrompter {
        fn new(inner: Rc<SharedPrompter>, default: &[u8]) -> ScriptedPrompter {
            ScriptedPrompter {
                inner,
                default: default.to_vec(),
            }
        }
    }

    impl Prompter for ScriptedPrompter {
        fn prompt(&mut self, text: &str, max: usize) -> Result<Zeroizing<Vec<u8>>> {
            // `SharedPrompter` is interior-mutable, so a clone of the `Rc` is
            // enough to drive it.
            let mut inner = (*self.inner).clone();
            match inner.prompt(text, max) {
                Err(Error::InputClosed) => Ok(Zeroizing::new(self.default.clone())),
                other => other,
            }
        }
    }

    /// A shared fake agent so the test can inspect it after the helper ran.
    #[derive(Debug, Clone, Default)]
    struct SharedAgent(Rc<RefCell<FakeAgentOps>>);

    impl SharedAgent {
        fn new(agent: FakeAgentOps) -> SharedAgent {
            SharedAgent(Rc::new(RefCell::new(agent)))
        }

        fn held(&self) -> Vec<Vec<u8>> {
            self.0.borrow().held().to_vec()
        }

        fn removed(&self) -> Vec<Vec<u8>> {
            self.0.borrow().removed().to_vec()
        }
    }

    impl SharedAgent {
        /// Flip the "every remove fails" switch at runtime (REVIEW-R3 R3-2).
        fn set_failing_remove(&self, failing: bool) {
            self.0.borrow_mut().set_failing_remove(failing);
        }

        /// Flip the "identities fails" switch at runtime (REVIEW-R3 R3-3).
        fn set_failing_identities(&self, failing: bool) {
            self.0.borrow_mut().set_failing_identities(failing);
        }

        /// Empty the agent, as an `ssh-agent` service restart does (R3-9).
        fn restart(&self) {
            self.0.borrow_mut().restart();
        }

        /// Let `count` adds through and fail the rest (REVIEW-R3 R3-14).
        fn set_failing_add_after(&self, count: usize) {
            self.0.borrow_mut().set_failing_add_after(count);
        }
    }

    impl AgentOps for SharedAgent {
        fn identities(&mut self) -> Result<Vec<Vec<u8>>> {
            self.0.borrow_mut().identities()
        }

        fn add(&mut self, key: &SshKey) -> Result<()> {
            self.0.borrow_mut().add(key)
        }

        fn remove(&mut self, public_blob: &[u8]) -> Result<()> {
            self.0.borrow_mut().remove(public_blob)
        }
    }

    /// `Rc<FakeClock>` as a `Box<dyn Clock>`.
    #[derive(Debug)]
    struct ClockHandle(Rc<FakeClock>);

    impl Clock for ClockHandle {
        fn now(&self) -> std::time::Instant {
            self.0.now()
        }

        fn session_idle(&self) -> Option<Duration> {
            self.0.session_idle()
        }
    }

    /// `Rc<RefCell<RecordingNotifier>>` as a `Box<dyn Notifier>`.
    #[derive(Debug)]
    struct NotifierHandle(Rc<RefCell<RecordingNotifier>>);

    impl Notifier for NotifierHandle {
        fn status(&mut self, status: &TrayStatus) {
            self.0.borrow_mut().status(status);
        }

        fn message(&mut self, text: &str) {
            self.0.borrow_mut().message(text);
        }
    }

    struct Fixture {
        helper: Helper,
        agent: SharedAgent,
        clock: Rc<FakeClock>,
        notifier: Rc<RefCell<RecordingNotifier>>,
        prompter: Rc<SharedPrompter>,
        path: PathBuf,
    }

    impl Fixture {
        fn new(tag: &str, keys: usize, others: usize) -> Fixture {
            Fixture::with_agent(tag, keys, others, FakeAgentOps::new())
        }

        fn with_agent(tag: &str, keys: usize, others: usize, agent: FakeAgentOps) -> Fixture {
            let path = temp_store(tag, keys, others);
            let agent = SharedAgent::new(agent);
            let clock = Rc::new(FakeClock::new());
            let notifier = Rc::new(RefCell::new(RecordingNotifier::new()));
            let prompter = Rc::new(SharedPrompter::new(FakePrompter::new()));
            let mut helper = Helper::new(
                path.clone(),
                Box::new(PassphraseProvider::new(Box::new(ScriptedPrompter::new(
                    prompter.clone(),
                    PASSPHRASE,
                )))),
                Box::new(agent.clone()),
                Box::new(ClockHandle(clock.clone())),
                Logger::silent(),
                Policy::default(),
            );
            helper.set_notifier(Box::new(NotifierHandle(notifier.clone())));
            Fixture {
                helper,
                agent,
                clock,
                notifier,
                prompter,
                path,
            }
        }

        fn cleanup(self) {
            let dir = self
                .path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| self.path.clone());
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn unlock_pushes_every_stored_ssh_key_and_nothing_else() {
        let mut fixture = Fixture::new("push", 2, 3);
        let report = fixture.helper.unlock().unwrap();
        assert_eq!(report.pushed, 2);
        assert_eq!(fixture.agent.held().len(), 2, "only the SSH keys");
        assert_eq!(fixture.helper.state(), SessionState::Unlocked);
        assert_eq!(fixture.helper.status(), TrayStatus::unlocked(2));
        assert_eq!(fixture.helper.loaded_keys().len(), 2);
        assert_eq!(
            fixture.notifier.borrow().last_status(),
            Some(TrayStatus::unlocked(2))
        );
        fixture.cleanup();
    }

    #[test]
    fn lock_evicts_exactly_what_was_pushed() {
        let foreign = proto::encode_public_blob("ssh-ed25519", &[9u8; 32]).unwrap();
        let mut fixture = Fixture::with_agent(
            "evict",
            1,
            0,
            FakeAgentOps::new().with_identity(foreign.clone()),
        );
        fixture.helper.unlock().unwrap();
        assert_eq!(fixture.agent.held().len(), 2);
        let report = fixture.helper.lock().unwrap();
        assert_eq!(report.evicted, 1);
        assert_eq!(
            fixture.agent.held(),
            vec![foreign],
            "the pre-existing key survives"
        );
        assert_eq!(fixture.helper.state(), SessionState::Locked);
        assert_eq!(fixture.helper.status(), TrayStatus::locked());
        fixture.cleanup();
    }

    #[test]
    fn a_second_unlock_does_not_push_twice() {
        let mut fixture = Fixture::new("idempotent", 1, 0);
        fixture.helper.unlock().unwrap();
        let report = fixture.helper.unlock().unwrap();
        assert_eq!(report.pushed, 0);
        assert_eq!(fixture.agent.held().len(), 1);
        fixture.cleanup();
    }

    #[test]
    fn a_lock_with_nothing_loaded_is_a_no_op_success() {
        let mut fixture = Fixture::new("noop", 1, 0);
        let report = fixture.helper.lock().unwrap();
        assert_eq!(report, RunReport::default());
        assert!(fixture.agent.removed().is_empty());
        fixture.cleanup();
    }

    #[test]
    fn a_failed_unlock_leaves_the_helper_locked_and_reports_it() {
        let mut fixture = Fixture::new("failed", 1, 0);
        fixture.prompter.push_answer(b"wrong passphrase".to_vec());
        assert!(fixture.helper.unlock().is_err());
        assert_eq!(fixture.helper.state(), SessionState::Locked);
        assert_eq!(fixture.helper.status(), TrayStatus::locked());
        assert!(fixture.agent.held().is_empty());
        assert_eq!(fixture.helper.machine().failures(), 1);
        // The user is told, without a secret in the message.
        let messages = fixture.notifier.borrow().messages.clone();
        assert!(messages.iter().any(|text| text.contains("passphrase")));
        fixture.cleanup();
    }

    #[test]
    fn a_failed_push_evicts_the_partial_load_and_stays_locked() {
        let mut fixture =
            Fixture::with_agent("partial", 3, 0, FakeAgentOps::new().failing_add_after(1));
        assert!(fixture.helper.unlock().is_err());
        assert_eq!(fixture.helper.state(), SessionState::Locked);
        assert!(
            fixture.agent.held().is_empty(),
            "the one key that was pushed must be taken away again"
        );
        fixture.cleanup();
    }

    #[test]
    fn session_events_drive_the_same_transitions() {
        let mut fixture = Fixture::new("events", 1, 0);
        fixture
            .helper
            .session_event(Event::SessionUnlocked)
            .unwrap();
        assert_eq!(fixture.helper.state(), SessionState::Unlocked);
        fixture.helper.session_event(Event::Lock).unwrap();
        assert_eq!(fixture.helper.state(), SessionState::Locked);
        assert!(fixture.agent.held().is_empty());
        fixture.cleanup();
    }

    #[test]
    fn logoff_and_disconnect_evict() {
        for (tag, event) in [("logoff", Event::Logoff), ("disconnect", Event::Disconnect)] {
            let mut fixture = Fixture::new(tag, 1, 0);
            fixture.helper.unlock().unwrap();
            assert_eq!(fixture.agent.held().len(), 1);
            fixture.helper.session_event(event).unwrap();
            assert!(fixture.agent.held().is_empty(), "{tag} must evict");
            assert_eq!(fixture.helper.state(), SessionState::Locked);
            fixture.cleanup();
        }
    }

    #[test]
    fn the_idle_timeout_evicts_only_after_the_boundary() {
        let mut fixture = Fixture::new("idle", 1, 0);
        fixture.helper.unlock().unwrap();
        assert_eq!(fixture.agent.held().len(), 1);

        // One second short of the timeout: nothing happens.
        fixture
            .clock
            .advance(DEFAULT_IDLE_TIMEOUT - Duration::from_secs(1));
        assert_eq!(fixture.helper.tick().unwrap(), RunReport::default());
        assert_eq!(fixture.agent.held().len(), 1);

        // Exactly the timeout: evict.
        fixture.clock.advance(Duration::from_secs(1));
        let report = fixture.helper.tick().unwrap();
        assert_eq!(report.evicted, 1);
        assert!(fixture.agent.held().is_empty());
        assert_eq!(fixture.helper.state(), SessionState::Locked);
        fixture.cleanup();
    }

    #[test]
    fn an_active_session_is_never_evicted_by_the_idle_timer() {
        let mut fixture = Fixture::new("active", 1, 0);
        fixture.helper.unlock().unwrap();
        // The user keeps typing: the session idle time stays low even though the
        // helper has been unlocked for hours.
        fixture.clock.advance(Duration::from_secs(4 * 3600));
        fixture.clock.set_session_idle(Some(Duration::from_secs(5)));
        assert_eq!(fixture.helper.tick().unwrap(), RunReport::default());
        assert_eq!(fixture.agent.held().len(), 1);
        fixture.cleanup();
    }

    #[test]
    fn unload_keys_keeps_the_store_unlocked() {
        let mut fixture = Fixture::new("unload", 1, 0);
        fixture.helper.unlock().unwrap();
        let report = fixture.helper.unload_keys().unwrap();
        assert_eq!(report.evicted, 1);
        assert!(fixture.agent.held().is_empty());
        assert_eq!(
            fixture.helper.state(),
            SessionState::Unlocked,
            "unloading keys is not locking the store"
        );
        assert_eq!(fixture.helper.status(), TrayStatus::unlocked(0));
        fixture.cleanup();
    }

    #[test]
    fn load_keys_while_unlocked_adds_only_the_new_keys() {
        let mut fixture = Fixture::new("reload", 1, 0);
        fixture.helper.unlock().unwrap();
        assert_eq!(fixture.agent.held().len(), 1);
        // A key appears in the store while the helper is running.
        {
            let mut store = Store::open_rw(&fixture.path).unwrap();
            let store_key = store.unlock(PASSPHRASE);
            let key = SshKey::generate_ed25519("late").unwrap();
            let public_key = key.public_key().unwrap();
            let mut body = proto::encode_add_identity(
                &key.ktype,
                public_key,
                &key.private_blob,
                &key.comment,
                None,
            )
            .unwrap();
            body.remove(0);
            store
                .insert(&store_key, &Entry::new(b"ssh/late", &body).unwrap())
                .unwrap();
        }
        let report = fixture.helper.load_keys().unwrap();
        assert_eq!(report.pushed, 1, "only the new key");
        assert_eq!(fixture.agent.held().len(), 2);
        assert_eq!(fixture.helper.status(), TrayStatus::unlocked(2));
        fixture.cleanup();
    }

    #[test]
    fn load_keys_while_locked_unlocks_first() {
        let mut fixture = Fixture::new("load-locked", 1, 0);
        let report = fixture.helper.load_keys().unwrap();
        assert_eq!(report.pushed, 1);
        assert_eq!(fixture.helper.state(), SessionState::Unlocked);
        fixture.cleanup();
    }

    #[test]
    fn an_empty_store_unlocks_with_no_keys() {
        let mut fixture = Fixture::new("empty", 0, 2);
        let report = fixture.helper.unlock().unwrap();
        assert_eq!(report.pushed, 0);
        assert_eq!(fixture.helper.status(), TrayStatus::unlocked(0));
        assert!(fixture.agent.held().is_empty());
        fixture.cleanup();
    }

    /// REVIEW-R3 R3-2: a failed eviction used to be terminal. The machine had
    /// already forgotten the keys, so no later lock/logoff/idle ever emitted
    /// `Evict` again and the keys stayed usable in the machine-wide agent while
    /// everything said "locked". The retry must happen, and success must not be
    /// reported until the push engine is empty.
    #[test]
    fn r3_2_a_failed_eviction_is_retried_and_never_reported_as_locked() {
        let mut fixture = Fixture::new("evict-retry", 2, 0);
        fixture.helper.unlock().unwrap();
        assert_eq!(fixture.agent.held().len(), 2);

        // The agent starts refusing removals (transport error, protocol failure).
        fixture.agent.set_failing_remove(true);
        let report = fixture.helper.lock();
        assert!(report.is_err(), "a failed eviction must be an error");
        assert_eq!(fixture.agent.held().len(), 2, "the keys are still live");
        assert_eq!(fixture.helper.state(), SessionState::Locked);
        assert_eq!(
            fixture.helper.machine().keys_loaded(),
            0,
            "the machine has forgotten them — which is exactly why the retry lives in the engine"
        );

        // The agent recovers; the *next* lock must still try (the machine alone
        // would return no effects at all here).
        fixture.agent.set_failing_remove(false);
        let report = fixture.helper.lock().unwrap();
        assert_eq!(report.evicted, 2);
        assert!(fixture.agent.held().is_empty(), "the retry took them away");
        assert!(fixture.helper.machine().keys_loaded() == 0);
        fixture.cleanup();
    }

    /// REVIEW-R3 R3-2 (rollback half): a failed rollback after a failed unlock
    /// means keys are still live, so the user must be told.
    #[test]
    fn r3_2_a_failed_rollback_is_reported_not_swallowed() {
        let mut fixture =
            Fixture::with_agent("rollback", 3, 0, FakeAgentOps::new().failing_add_after(1));
        fixture.agent.set_failing_remove(true);
        assert!(fixture.helper.unlock().is_err());
        let messages = fixture.notifier.borrow().messages.clone();
        assert!(
            messages
                .iter()
                .any(|text| text.contains("could not be removed from the agent")),
            "{messages:?}"
        );
        assert_eq!(fixture.helper.state(), SessionState::Locked);
        fixture.cleanup();
    }

    /// REVIEW-R3 R3-3: `--once` must evict on every exit path, including the one
    /// where `print_identities` fails between `unlock()` and `lock()`.
    #[test]
    fn r3_3_an_agent_error_between_unlock_and_lock_still_evicts() {
        let mut fixture = Fixture::new("once-error", 2, 0);
        fixture.helper.unlock().unwrap();
        assert_eq!(fixture.agent.held().len(), 2);

        // `print_identities` fails (a pipe blip), exactly like `--once`.
        fixture.agent.set_failing_identities(true);
        let shown = fixture.helper.identities();
        assert!(shown.is_err(), "the status call fails");
        fixture.agent.set_failing_identities(false);

        // The eviction still runs, because it is not behind the `?`.
        let evicted = fixture.helper.lock().unwrap();
        assert_eq!(evicted.evicted, 2);
        assert!(fixture.agent.held().is_empty());
        fixture.cleanup();
    }

    /// REVIEW-R3 R3-3: and a panic (or any other early return) is caught by the
    /// `Drop` guard, which is the only thing left when the process goes away.
    #[test]
    fn r3_3_dropping_the_helper_evicts_what_it_pushed() {
        let mut fixture = Fixture::new("drop-guard", 2, 0);
        fixture.helper.unlock().unwrap();
        assert_eq!(fixture.agent.held().len(), 2);
        let agent = fixture.agent.clone();
        // Take the helper out and drop it: no `lock()` call at all.
        let helper = std::mem::replace(
            &mut fixture.helper,
            Helper::new(
                fixture.path.clone(),
                Box::new(PassphraseProvider::new(Box::new(FakePrompter::new()))),
                Box::new(agent.clone()),
                Box::new(FakeClock::new()),
                Logger::silent(),
                Policy::default(),
            ),
        );
        drop(helper);
        assert!(
            agent.held().is_empty(),
            "Drop must take the keys away when nothing else did"
        );
        fixture.cleanup();
    }

    /// REVIEW-R3 R3-9: an `ssh-agent` restart empties the agent; the idle tick must
    /// notice instead of claiming "unlocked, 2 keys" forever.
    #[test]
    fn r3_9_the_idle_tick_notices_an_agent_restart() {
        let mut fixture = Fixture::new("reconcile", 2, 0);
        fixture.helper.unlock().unwrap();
        assert_eq!(fixture.helper.status(), TrayStatus::unlocked(2));

        // The service restarts: our keys are gone, the record is stale.
        fixture.agent.restart();
        assert_eq!(fixture.helper.tick().unwrap(), RunReport::default());
        assert_eq!(
            fixture.helper.status(),
            TrayStatus::unlocked(0),
            "the count must follow the agent, not the stale record"
        );
        // Nothing is left to evict, so a lock is a clean no-op.
        assert_eq!(fixture.helper.lock().unwrap().evicted, 0);
        fixture.cleanup();
    }

    /// REVIEW-R3 R3-14: a partial push from "Load keys" must be rolled back, and
    /// the tray must not be left under-reporting what is in the agent.
    #[test]
    fn r3_14_a_failed_load_keys_rolls_back_the_partial_push() {
        let mut fixture = Fixture::new("load-rollback", 3, 0);
        fixture.helper.unlock().unwrap();
        assert_eq!(fixture.agent.held().len(), 3);
        // Start from an empty agent so the reload really has to push.
        fixture.helper.unload_keys().unwrap();
        assert!(fixture.agent.held().is_empty());
        assert_eq!(fixture.helper.machine().keys_loaded(), 0);

        // The agent now lets one add through and fails the rest.
        fixture.agent.set_failing_add_after(1);
        let report = fixture.helper.load_keys();
        assert!(report.is_err(), "a partial push is a failure");
        assert!(
            fixture.agent.held().is_empty(),
            "the one key that was pushed must be taken away again, not kept"
        );
        assert_eq!(
            fixture.helper.machine().keys_loaded(),
            0,
            "the count must not claim a partial load"
        );
        fixture.cleanup();
    }

    #[test]
    fn the_tray_app_dispatches_every_menu_command_without_panicking() {
        let path = temp_store("tray", 1, 0);
        let agent = SharedAgent::new(FakeAgentOps::new());
        let prompter = Rc::new(SharedPrompter::new(FakePrompter::new()));
        let mut helper = Helper::new(
            path.clone(),
            Box::new(PassphraseProvider::new(Box::new(ScriptedPrompter::new(
                prompter, PASSPHRASE,
            )))),
            Box::new(agent.clone()),
            Box::new(FakeClock::new()),
            Logger::silent(),
            Policy::default(),
        );
        helper.set_notifier(Box::new(NullNotifier));
        // A test-only value name, so this can never clobber the user's autostart.
        let value = format!("wsecret-session-selftest-{}", std::process::id());
        let mut app = TrayApp::new(helper).with_autostart_value(&value);
        app.attach(0);
        for id in [
            MENU_UNLOCK,
            MENU_LOCK,
            MENU_LOAD,
            MENU_UNLOAD,
            MENU_AUTOSTART,
            MENU_AUTOSTART,
            MENU_OPEN_APP,
            MENU_QUIT,
            999,
        ] {
            app.on_command(id);
        }
        app.on_timer();
        app.on_session_event(Event::Lock);
        app.on_destroy();
        assert_eq!(app.status(), TrayStatus::locked());
        let _ = autostart::uninstall_value(&value);
        let _ = std::fs::remove_dir_all(path.parent().unwrap_or(&path));
    }
}
