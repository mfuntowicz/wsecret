//! The session state machine — pure, no Win32, no I/O, no clock.
//!
//! Everything that decides *when* keys appear and disappear lives here, so the
//! rules can be tested exhaustively without a console, an agent or a window. The
//! driver ([`crate::helper`]) feeds it events and executes the [`Effect`]s it
//! returns; [`crate::sys`] only translates Win32 messages into [`Event`]s.
//!
//! ```text
//!            UnlockRequested / SessionUnlocked        Unlocked { keys }
//!   Locked ───────────────────────────────▶ (unlocking) ─────────────────▶ Unlocked
//!      ▲                                        │                             │
//!      │                                        │ UnlockFailed                │ Lock / Logoff
//!      │                                        ▼                             │ Disconnect / Idle
//!      └────────────────────────────────────────┴─────────────────────────────┘
//! ```
//!
//! There is deliberately **no `Unlocking` variant** in [`SessionState`]
//! (REVIEW-R3 R3-19). The `(unlocking)` box above is a note on the diagram, not a
//! state: every effect runs synchronously on the caller's thread (the window's
//! message loop, or the single thread of `--once`), so a second
//! `UnlockRequested` cannot arrive while an unlock is in flight. If this crate ever
//! grows a worker thread, that has to become a real third state — the comment is
//! here so the invariant is not rediscovered the hard way.
//!
//! The two properties that matter most, and are both tested:
//!
//! * **Idempotence** — unlocking twice pushes once; locking twice evicts once and
//!   the second lock is a no-op success.
//! * **Fail-closed** — a failed unlock leaves the machine `Locked` with zero keys
//!   counted, and evicts anything a half-finished attempt may have pushed.
//!
//! # Why the machine does not own the clock
//!
//! `apply` takes `now` as an argument. That keeps the module free of `Instant`-
//! reading side effects, makes the idle boundary testable to the nanosecond, and
//! means a test never sleeps.

use std::time::{Duration, Instant};

/// Default idle timeout: 15 minutes without keyboard/mouse input
/// (`docs/V1-ACCEPTANCE.md` F5).
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);

// `WM_WTSSESSION_CHANGE` notification codes, from `wtsapi32.h`. They are ABI
// constants rather than calls, so they live in the pure module: that is what makes
// [`Event::from_wts`] unit-testable without registering for notifications.
/// The console session was locked (`WTS_SESSION_LOCK`).
pub const WTS_SESSION_LOCK: u32 = 0x7;
/// The console session was unlocked (`WTS_SESSION_UNLOCK`).
pub const WTS_SESSION_UNLOCK: u32 = 0x8;
/// The user logged off (`WTS_SESSION_LOGOFF`).
pub const WTS_SESSION_LOGOFF: u32 = 0x6;
/// The session was disconnected, e.g. an RDP client went away
/// (`WTS_SESSION_DISCONNECT`).
pub const WTS_SESSION_DISCONNECT: u32 = 0x4;

/// Whether the store key is in memory and the keys are in the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    /// No store key held, no keys pushed by us.
    Locked,
    /// Unlocked: our keys are (or are being) pushed into the agent.
    Unlocked,
}

impl SessionState {
    /// Whether this state is [`SessionState::Unlocked`].
    pub fn is_unlocked(self) -> bool {
        matches!(self, SessionState::Unlocked)
    }
}

/// Everything that can move the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// The user asked to unlock: the tray's "Unlock" item, `--once`, or the
    /// "Load keys" item while locked.
    UnlockRequested,
    /// `WTS_SESSION_UNLOCK`: the user unlocked the workstation.
    SessionUnlocked,
    /// `WTS_SESSION_LOCK`, or the tray's "Lock (evict keys)" item.
    Lock,
    /// `WTS_SESSION_LOGOFF`.
    Logoff,
    /// `WTS_SESSION_DISCONNECT` (RDP/console disconnect).
    Disconnect,
    /// The idle timer expired (the driver decides, using [`SessionMachine::idle_due`]).
    Idle,
    /// The unlock provider returned a key and the push engine ran. `keys` is how
    /// many keys this helper pushed.
    Unlocked {
        /// Number of keys the push engine added to the agent.
        keys: usize,
    },
    /// The unlock provider or the push engine failed.
    UnlockFailed,
    /// Keys were pushed outside a transition (the tray's "Load keys").
    KeysLoaded {
        /// Number of keys this helper now holds in the agent.
        keys: usize,
    },
    /// Keys were removed outside a transition (the tray's "Unload keys").
    KeysEvicted,
}

impl Event {
    /// Translate a `WM_WTSSESSION_CHANGE` notification code into an event.
    ///
    /// Unknown codes (there are several more: remote connect, console connect,
    /// session reconnection…) return `None` and are ignored by the driver — a
    /// notification we do not understand must never change the state.
    pub fn from_wts(code: u32) -> Option<Event> {
        match code {
            WTS_SESSION_LOCK => Some(Event::Lock),
            WTS_SESSION_UNLOCK => Some(Event::SessionUnlocked),
            WTS_SESSION_LOGOFF => Some(Event::Logoff),
            WTS_SESSION_DISCONNECT => Some(Event::Disconnect),
            _ => None,
        }
    }

    /// Whether this event is one of the four that must evict.
    pub fn is_eviction(self) -> bool {
        matches!(
            self,
            Event::Lock | Event::Logoff | Event::Disconnect | Event::Idle
        )
    }
}

/// Whether the **startup** unlock may push keys now (SECURITY-R5 SA-3).
///
/// The helper's core claim is "keys exist only while the session is unlocked"
/// (`docs/SSH-ON-WINDOWS.md` §2). The startup unlock used to run before the WTS
/// notification was registered and never asked the OS whether the workstation
/// was locked, so a helper started by any same-user process while the screen was
/// locked unlocked the store and pushed the keys anyway.
///
/// Only a WTS-verified *unlocked* session may push; `Some(true)` is the attack
/// and `None` (the query failed) fails closed, exactly like
/// [`accept_session_notification`].
pub fn session_unlock_allowed(locked_now: Option<bool>) -> bool {
    locked_now == Some(false)
}

/// Whether a `WM_WTSSESSION_CHANGE` notification may be acted on
/// (SECURITY-R3 R3-H-01).
///
/// Win32 has no message authentication: any process running as this user can
/// `PostMessage` a `WM_WTSSESSION_CHANGE` to the helper's window, and the window
/// procedure cannot tell a real `WTSRegisterSessionNotification` delivery from a
/// forgery. A forged unlock used to push the keys into the agent with no user
/// gesture — even while the workstation was really locked — which voids the
/// helper's core claim ("the keys exist only while the session is unlocked").
///
/// There is no complete fix, but two cheap checks remove the useful attack:
///
/// * the notification must name **our** session (`lParam`) and that session must
///   have been identified (`own_session` is an `Option`, SA-8), and
/// * an **unlock** is only acted on when the OS says the session is really
///   unlocked (`locked_now == Some(false)`) *and* a lock was observed first
///   (`saw_lock`), so a single posted message can no longer conjure the keys.
///
/// Evictions are always accepted: removing keys is the safe direction, and
/// ignoring a real lock would be the worse failure.
///
/// The residue (a same-user process that can post a *lock* and then an *unlock*
/// while the session really is unlocked) is documented in `docs/RUNBOOK.md` §7:
/// such a process could already call `CryptUnprotectData` on the DPAPI blob.
pub fn accept_session_notification(
    event: Event,
    message_session: u32,
    own_session: Option<u32>,
    locked_now: Option<bool>,
    saw_lock: bool,
) -> bool {
    // SECURITY-R5 SA-8: `own_session` is the answer of [`crate::sys::own_session_id`],
    // which can fail. It used to be turned into `0` by `unwrap_or`, and `lParam = 0`
    // is a perfectly legal forged message (session 0, the services session), so a
    // failed query let a forgery pass the identity check. An unknown own session can
    // never *confirm* one, so an unlock is refused; an eviction is still taken,
    // because removing keys is the safe direction and a real lock must never be
    // dropped (the same asymmetry as `locked_now`).
    let same_session = own_session == Some(message_session);
    match event {
        Event::SessionUnlocked => same_session && locked_now == Some(false) && saw_lock,
        // Evicting is always safe, and a real lock must never be ignored.
        Event::Lock | Event::Logoff | Event::Disconnect | Event::Idle => {
            same_session || own_session.is_none()
        }
        // Not a session notification at all.
        _ => false,
    }
}

/// Whether a notification the window procedure has **already accepted** (
/// [`accept_session_notification`]) may arm the "a real lock was seen" latch.
///
/// SECURITY-R4 R4-02 (the residue R3-H-01 left behind): the latch used to be armed
/// by *any* accepted eviction, including a `WM_WTSSESSION_CHANGE`/`WTS_SESSION_LOCK`
/// that another process simply posted. Posting `LOCK` then `UNLOCK` while the session
/// is really unlocked therefore re-pushed the keys with no user gesture —
/// `tools/poc-r4/a02.py`.
///
/// The latch may only be armed by a lock the OS confirms: `locked_now` comes from
/// [`crate::sys::session_is_locked`], which asks `WTSQuerySessionInformationW(
/// WTSSessionInfoEx)`. Eviction still proceeds unconditionally (removing keys is the
/// safe direction); it just no longer authorises the opposite move. Every other
/// eviction (logoff, disconnect, idle) clears the latch, and "cannot verify" fails
/// closed.
pub fn arms_lock_latch(event: Event, locked_now: Option<bool>) -> bool {
    matches!(event, Event::Lock) && locked_now == Some(true)
}

/// What the driver must do after an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    /// Run the unlock provider, then push the stored SSH keys.
    Unlock,
    /// Remove exactly the keys this helper pushed.
    Evict,
}

/// The tunables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    /// Evict when the session has been idle this long. `None` disables the idle
    /// timeout entirely (`--idle-timeout 0`).
    pub idle_timeout: Option<Duration>,
    /// Re-unlock when the workstation is unlocked (`WTS_SESSION_UNLOCK`).
    ///
    /// On by default: with the DPAPI tier that is silent, which is the whole
    /// point of the tier. With the passphrase tier it means one prompt per
    /// unlock, which the user asked for by choosing that tier.
    pub reunlock_on_session_unlock: bool,
    /// Refuse a store whose `opslimit` is above this (REVIEW-R2 R2-1).
    ///
    /// The header parser has no ceiling — upstream has none either, so
    /// `secret init opslimit 50000000` is a legitimate store — but this helper
    /// unlocks *unattended*: a hostile or accidental header must not keep it
    /// deriving for hours with nobody watching. Defaults to
    /// [`wsecret_core::format::DEFAULT_MAX_OPSLIMIT`] (2^24, ~3 s); `None` means
    /// "no ceiling", and `--max-opslimit` sets it.
    pub max_opslimit: Option<u64>,
}

impl Default for Policy {
    fn default() -> Policy {
        Policy {
            idle_timeout: Some(DEFAULT_IDLE_TIMEOUT),
            reunlock_on_session_unlock: true,
            max_opslimit: Some(wsecret_core::format::DEFAULT_MAX_OPSLIMIT),
        }
    }
}

impl Policy {
    /// A policy with the given idle timeout (`None` disables it).
    pub fn with_idle_timeout(idle_timeout: Option<Duration>) -> Policy {
        Policy {
            idle_timeout,
            ..Policy::default()
        }
    }
}

/// The state machine.
#[derive(Debug)]
pub struct SessionMachine {
    state: SessionState,
    keys_loaded: usize,
    last_activity: Instant,
    policy: Policy,
    unlocks: u32,
    failures: u32,
}

impl SessionMachine {
    /// A machine that starts locked, with the given policy, at `now`.
    pub fn new(policy: Policy, now: Instant) -> SessionMachine {
        SessionMachine {
            state: SessionState::Locked,
            keys_loaded: 0,
            last_activity: now,
            policy,
            unlocks: 0,
            failures: 0,
        }
    }

    /// The current state.
    pub fn state(&self) -> SessionState {
        self.state
    }

    /// How many keys this helper pushed and still counts as loaded.
    pub fn keys_loaded(&self) -> usize {
        self.keys_loaded
    }

    /// The policy in force.
    pub fn policy(&self) -> Policy {
        self.policy
    }

    /// When the last successful unlock (or key load) happened.
    pub fn last_activity(&self) -> Instant {
        self.last_activity
    }

    /// How many unlocks succeeded so far (diagnostics only).
    pub fn unlocks(&self) -> u32 {
        self.unlocks
    }

    /// How many unlock attempts failed so far (diagnostics only).
    pub fn failures(&self) -> u32 {
        self.failures
    }

    /// Whether the idle timeout has expired.
    ///
    /// `session_idle` is the time since the user's last input, when the platform
    /// can tell ([`crate::clock::Clock::session_idle`]). When it cannot, the time
    /// since the last unlock is used instead — the conservative reading, because
    /// it evicts rather than keeps keys around.
    ///
    /// The boundary is inclusive: exactly `idle_timeout` counts as expired.
    pub fn idle_due(&self, now: Instant, session_idle: Option<Duration>) -> bool {
        let Some(timeout) = self.policy.idle_timeout else {
            return false;
        };
        if !self.state.is_unlocked() {
            return false;
        }
        let idle =
            session_idle.unwrap_or_else(|| now.saturating_duration_since(self.last_activity));
        idle >= timeout
    }

    /// Apply one event and return the effects the driver must run, in order.
    ///
    /// An empty vector means "nothing to do" — which is the answer for a second
    /// unlock while unlocked, a lock while already locked with nothing loaded,
    /// and any event the policy says to ignore.
    pub fn apply(&mut self, event: Event, now: Instant) -> Vec<Effect> {
        match event {
            Event::UnlockRequested | Event::SessionUnlocked => {
                if event == Event::SessionUnlocked && !self.policy.reunlock_on_session_unlock {
                    return Vec::new();
                }
                if self.state.is_unlocked() {
                    // Idempotent: a second unlock must not push a second copy.
                    return Vec::new();
                }
                // The state only becomes `Unlocked` when the driver reports
                // `Unlocked { .. }`, so a failed attempt is indistinguishable from
                // "never tried" and leaves the machine locked.
                vec![Effect::Unlock]
            }
            Event::Unlocked { keys } => {
                self.state = SessionState::Unlocked;
                self.keys_loaded = keys;
                self.last_activity = now;
                self.unlocks = self.unlocks.saturating_add(1);
                Vec::new()
            }
            Event::UnlockFailed => {
                self.state = SessionState::Locked;
                self.failures = self.failures.saturating_add(1);
                let had = std::mem::take(&mut self.keys_loaded);
                if had > 0 {
                    // A half-finished attempt may have pushed something: evict it.
                    vec![Effect::Evict]
                } else {
                    Vec::new()
                }
            }
            Event::Lock | Event::Logoff | Event::Disconnect | Event::Idle => {
                let was_unlocked = self.state.is_unlocked();
                let had = std::mem::take(&mut self.keys_loaded);
                self.state = SessionState::Locked;
                if was_unlocked || had > 0 {
                    vec![Effect::Evict]
                } else {
                    // Nothing loaded: an unload with nothing loaded is a no-op
                    // success, so no agent round trip is needed at all.
                    Vec::new()
                }
            }
            Event::KeysLoaded { keys } => {
                self.keys_loaded = keys;
                self.last_activity = now;
                Vec::new()
            }
            Event::KeysEvicted => {
                self.keys_loaded = 0;
                Vec::new()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    /// A fixed instant so tests never depend on the wall clock.
    fn t0() -> Instant {
        Instant::now()
    }

    fn machine() -> SessionMachine {
        SessionMachine::new(Policy::default(), t0())
    }

    /// Drive the machine through a successful unlock.
    fn unlock(machine: &mut SessionMachine, keys: usize) {
        let now = t0();
        assert_eq!(
            machine.apply(Event::UnlockRequested, now),
            vec![Effect::Unlock]
        );
        assert_eq!(
            machine.state(),
            SessionState::Locked,
            "the state only changes when the driver reports success"
        );
        assert!(machine.apply(Event::Unlocked { keys }, now).is_empty());
        assert_eq!(machine.state(), SessionState::Unlocked);
        assert_eq!(machine.keys_loaded(), keys);
    }

    /// SECURITY-R3 R3-H-01: the tray window is a remote control unless the
    /// notification is checked against reality. Evictions always pass (the safe
    /// direction); an unlock needs our session, a verified unlocked state and a
    /// lock seen first. SECURITY-R5 SA-8 moved "our session" into an `Option`, so a
    /// failed `own_session_id()` cannot turn a forged `lParam = 0` into our session.
    #[test]
    fn sec_r3_h01_a_forged_unlock_is_refused_but_a_lock_is_never_ignored() {
        let own = 7u32;
        let ours = Some(own);
        // A real lock→unlock pair in our own session, with the OS agreeing.
        assert!(accept_session_notification(
            Event::Lock,
            own,
            ours,
            None,
            false
        ));
        assert!(accept_session_notification(
            Event::SessionUnlocked,
            own,
            ours,
            Some(false),
            true
        ));
        // A forged unlock with no lock before it: refused.
        assert!(!accept_session_notification(
            Event::SessionUnlocked,
            own,
            ours,
            Some(false),
            false
        ));
        // A forged unlock while the workstation is really locked: refused — this
        // is the attack that pushed the keys with no user gesture.
        assert!(!accept_session_notification(
            Event::SessionUnlocked,
            own,
            ours,
            Some(true),
            true
        ));
        // The OS cannot tell: fail closed for the unlock direction.
        assert!(!accept_session_notification(
            Event::SessionUnlocked,
            own,
            ours,
            None,
            true
        ));
        // A notification for another session: refused, in both directions.
        assert!(!accept_session_notification(
            Event::SessionUnlocked,
            own + 1,
            ours,
            Some(false),
            true
        ));
        assert!(!accept_session_notification(
            Event::Lock,
            own + 1,
            ours,
            None,
            false
        ));
        // Evictions are accepted even when the state cannot be verified: a real
        // lock must never be dropped because the query failed.
        for event in [Event::Lock, Event::Logoff, Event::Disconnect, Event::Idle] {
            assert!(accept_session_notification(event, own, ours, None, false));
        }
        // Anything that is not a session notification is not accepted here.
        assert!(!accept_session_notification(
            Event::UnlockRequested,
            own,
            ours,
            Some(false),
            true
        ));
    }

    /// SECURITY-R5 SA-8: when `own_session_id()` fails, there is no session to
    /// compare against. A forged `lParam = 0` (session 0 — the services session) used
    /// to pass the check because the failure was mapped to `0`; now it cannot confirm
    /// anything, so the unlock direction is refused while evictions still run (a real
    /// lock must never be dropped).
    #[test]
    fn sa8_an_unknown_own_session_never_confirms_an_unlock() {
        for forged in [0u32, 7] {
            assert!(
                !accept_session_notification(
                    Event::SessionUnlocked,
                    forged,
                    None,
                    Some(false),
                    true
                ),
                "a forged session {forged} must not unlock while our session is unknown"
            );
        }
        // Eviction is the safe direction: still accepted with no own session.
        for event in [Event::Lock, Event::Logoff, Event::Disconnect, Event::Idle] {
            assert!(accept_session_notification(event, 0, None, None, false));
        }
        // With a known session the normal rule is unchanged (no regression).
        assert!(!accept_session_notification(
            Event::Lock,
            0,
            Some(7),
            None,
            false
        ));
    }

    /// SECURITY-R4 R4-02 (the R3-H-01 residue): the "a lock was seen" latch may
    /// only be armed by a lock the OS confirms. A posted `LOCK` still evicts (the
    /// safe direction), but it must not authorise the posted `UNLOCK` that follows
    /// it — `tools/poc-r4/a02.py` re-pushed the keys exactly that way.
    #[test]
    fn r4_02_the_lock_latch_needs_a_wts_verified_lock() {
        let own = 7u32;

        // The attack: a forged LOCK while the session is really unlocked.
        // It evicts (accepted), but it does not arm the latch…
        assert!(accept_session_notification(
            Event::Lock,
            own,
            Some(own),
            Some(false),
            false
        ));
        assert!(!arms_lock_latch(Event::Lock, Some(false)));
        // …so the forged UNLOCK that follows is refused, even though the OS agrees
        // the session is unlocked right now.
        assert!(!accept_session_notification(
            Event::SessionUnlocked,
            own,
            Some(own),
            Some(false),
            false
        ));

        // A real lock/unlock cycle still re-pushes: the verified lock arms it.
        assert!(arms_lock_latch(Event::Lock, Some(true)));
        assert!(accept_session_notification(
            Event::SessionUnlocked,
            own,
            Some(own),
            Some(false),
            true
        ));

        // The OS cannot tell whether the session is locked: fail closed.
        assert!(!arms_lock_latch(Event::Lock, None));

        // Logoff, disconnect and the idle timer must clear the latch, never set it
        // (a later notification for this session must not ride on an old lock).
        for event in [Event::Logoff, Event::Disconnect, Event::Idle] {
            for locked in [None, Some(true), Some(false)] {
                assert!(!arms_lock_latch(event, locked), "{event:?} {locked:?}");
            }
        }
        // Only `Lock` can arm it, whatever the OS says.
        assert!(!arms_lock_latch(Event::UnlockRequested, Some(true)));
        assert!(!arms_lock_latch(Event::SessionUnlocked, Some(true)));
    }

    /// SECURITY-R5 SA-3: the startup unlock must refuse while the workstation is
    /// locked, and a failed lock-state query fails closed.
    #[test]
    fn r5_sa3_the_startup_unlock_requires_a_verified_unlocked_session() {
        assert!(session_unlock_allowed(Some(false)));
        assert!(!session_unlock_allowed(Some(true)));
        assert!(!session_unlock_allowed(None));
    }

    /// REVIEW-R2 R2-1: the unattended helper refuses an absurd `opslimit` by
    /// default, and a configured value accepts it.
    #[test]
    fn r2_1_the_policy_ceiling_defaults_to_the_documented_value() {
        let policy = Policy::default();
        assert_eq!(
            policy.max_opslimit,
            Some(wsecret_core::format::DEFAULT_MAX_OPSLIMIT)
        );
        assert_eq!(policy.max_opslimit, Some(1 << 24));
        // The default refuses an upstream store above it…
        let big = wsecret_core::Header::new([0u8; 32], 50_000_000);
        assert!(big.check_ceiling(policy.max_opslimit).is_err());
        // …and a configured value accepts it.
        let configured = Policy {
            max_opslimit: Some(50_000_000),
            ..Policy::default()
        };
        assert!(big.check_ceiling(configured.max_opslimit).is_ok());
        // `None` is "no ceiling", which is what an interactive caller uses.
        assert!(big.check_ceiling(None).is_ok());
    }

    #[test]
    fn unlock_pushes_and_marks_the_state_unlocked() {
        let mut machine = machine();
        unlock(&mut machine, 2);
        assert_eq!(machine.unlocks(), 1);
        assert_eq!(machine.failures(), 0);
    }

    #[test]
    fn lock_evicts_and_returns_to_locked() {
        let mut machine = machine();
        unlock(&mut machine, 2);
        assert_eq!(machine.apply(Event::Lock, t0()), vec![Effect::Evict]);
        assert_eq!(machine.state(), SessionState::Locked);
        assert_eq!(machine.keys_loaded(), 0);
    }

    #[test]
    fn logoff_evicts() {
        let mut machine = machine();
        unlock(&mut machine, 1);
        assert_eq!(machine.apply(Event::Logoff, t0()), vec![Effect::Evict]);
        assert_eq!(machine.state(), SessionState::Locked);
    }

    #[test]
    fn disconnect_evicts() {
        let mut machine = machine();
        unlock(&mut machine, 1);
        assert_eq!(machine.apply(Event::Disconnect, t0()), vec![Effect::Evict]);
        assert_eq!(machine.state(), SessionState::Locked);
    }

    #[test]
    fn idle_evicts_once_the_policy_says_so() {
        let now = t0();
        let mut machine = SessionMachine::new(
            Policy::with_idle_timeout(Some(Duration::from_secs(60))),
            now,
        );
        unlock(&mut machine, 1);
        // Measured from the unlock, which is when the idle clock starts.
        let unlocked_at = machine.last_activity();
        assert!(!machine.idle_due(unlocked_at + Duration::from_secs(59), None));
        assert!(machine.idle_due(unlocked_at + Duration::from_secs(60), None));
        assert_eq!(
            machine.apply(Event::Idle, unlocked_at + Duration::from_secs(60)),
            vec![Effect::Evict]
        );
        assert_eq!(machine.state(), SessionState::Locked);
    }

    #[test]
    fn a_double_unlock_is_idempotent() {
        let mut machine = machine();
        unlock(&mut machine, 1);
        // The second request produces no effect at all: no second push.
        assert!(machine.apply(Event::UnlockRequested, t0()).is_empty());
        assert!(machine.apply(Event::SessionUnlocked, t0()).is_empty());
        assert_eq!(machine.state(), SessionState::Unlocked);
        assert_eq!(machine.keys_loaded(), 1);
        assert_eq!(machine.unlocks(), 1);
    }

    #[test]
    fn a_double_lock_is_a_no_op_success() {
        let mut machine = machine();
        unlock(&mut machine, 1);
        assert_eq!(machine.apply(Event::Lock, t0()), vec![Effect::Evict]);
        // Nothing loaded any more: no second agent round trip.
        assert!(machine.apply(Event::Lock, t0()).is_empty());
        assert!(machine.apply(Event::Logoff, t0()).is_empty());
        assert!(machine.apply(Event::Idle, t0()).is_empty());
        assert_eq!(machine.state(), SessionState::Locked);
    }

    #[test]
    fn a_failed_unlock_leaves_the_state_locked() {
        let mut machine = machine();
        assert_eq!(
            machine.apply(Event::UnlockRequested, t0()),
            vec![Effect::Unlock]
        );
        assert!(machine.apply(Event::UnlockFailed, t0()).is_empty());
        assert_eq!(machine.state(), SessionState::Locked);
        assert_eq!(machine.keys_loaded(), 0);
        assert_eq!(machine.failures(), 1);
        assert_eq!(machine.unlocks(), 0);
        // And a later attempt is allowed again.
        assert_eq!(
            machine.apply(Event::UnlockRequested, t0()),
            vec![Effect::Unlock]
        );
    }

    #[test]
    fn a_failed_unlock_after_a_partial_push_evicts() {
        let mut machine = machine();
        // The driver reported a partial load, then the push of the next key failed.
        assert!(machine
            .apply(Event::KeysLoaded { keys: 1 }, t0())
            .is_empty());
        assert_eq!(
            machine.apply(Event::UnlockFailed, t0()),
            vec![Effect::Evict],
            "keys pushed by a failed attempt must not be left behind"
        );
        assert_eq!(machine.keys_loaded(), 0);
        assert_eq!(machine.state(), SessionState::Locked);
    }

    #[test]
    fn the_idle_boundary_is_inclusive_and_measured_in_nanoseconds() {
        let now = t0();
        let timeout = Duration::from_secs(900);
        let mut machine = SessionMachine::new(Policy::with_idle_timeout(Some(timeout)), now);
        unlock(&mut machine, 1);

        assert!(!machine.idle_due(now, Some(timeout - Duration::from_nanos(1))));
        assert!(machine.idle_due(now, Some(timeout)), "exactly the timeout");
        assert!(machine.idle_due(now, Some(timeout + Duration::from_nanos(1))));
        // Zero idle time never expires, even long after the unlock.
        assert!(!machine.idle_due(now + timeout * 10, Some(Duration::ZERO)));
    }

    #[test]
    fn without_a_session_idle_reading_the_time_since_unlock_is_used() {
        let now = t0();
        let timeout = Duration::from_secs(60);
        let mut machine = SessionMachine::new(Policy::with_idle_timeout(Some(timeout)), now);
        // The unlock happens 10 s after construction.
        let unlocked_at = now + Duration::from_secs(10);
        assert!(machine
            .apply(Event::Unlocked { keys: 1 }, unlocked_at)
            .is_empty());
        assert!(!machine.idle_due(unlocked_at + Duration::from_secs(59), None));
        assert!(machine.idle_due(unlocked_at + Duration::from_secs(60), None));
    }

    #[test]
    fn an_idle_timeout_of_none_never_expires() {
        let now = t0();
        let mut machine = SessionMachine::new(Policy::with_idle_timeout(None), now);
        unlock(&mut machine, 1);
        assert!(!machine.idle_due(now + Duration::from_secs(86_400), Some(Duration::MAX)));
        assert!(!machine.idle_due(now + Duration::from_secs(86_400), None));
    }

    #[test]
    fn idle_while_locked_does_nothing() {
        let now = t0();
        let mut machine =
            SessionMachine::new(Policy::with_idle_timeout(Some(Duration::from_secs(1))), now);
        assert!(!machine.idle_due(now + Duration::from_secs(10), None));
        assert!(machine.apply(Event::Idle, now).is_empty());
    }

    #[test]
    fn session_unlock_re_unlocks_only_when_the_policy_allows_it() {
        let now = t0();
        let mut machine = SessionMachine::new(Policy::default(), now);
        unlock(&mut machine, 1);
        machine.apply(Event::Lock, now);
        assert_eq!(
            machine.apply(Event::SessionUnlocked, now),
            vec![Effect::Unlock]
        );

        let mut quiet = SessionMachine::new(
            Policy {
                reunlock_on_session_unlock: false,
                ..Policy::default()
            },
            now,
        );
        unlock(&mut quiet, 1);
        quiet.apply(Event::Lock, now);
        assert!(
            quiet.apply(Event::SessionUnlocked, now).is_empty(),
            "the policy forbids re-unlocking on session unlock"
        );
        assert_eq!(quiet.state(), SessionState::Locked);
        // The explicit tray action still works.
        assert_eq!(
            quiet.apply(Event::UnlockRequested, now),
            vec![Effect::Unlock]
        );
    }

    #[test]
    fn key_load_and_evict_events_track_the_count_without_changing_the_state() {
        let mut machine = machine();
        unlock(&mut machine, 0);
        assert!(machine
            .apply(Event::KeysLoaded { keys: 3 }, t0())
            .is_empty());
        assert_eq!(machine.keys_loaded(), 3);
        assert_eq!(machine.state(), SessionState::Unlocked);
        assert!(machine.apply(Event::KeysEvicted, t0()).is_empty());
        assert_eq!(machine.keys_loaded(), 0);
        assert_eq!(machine.state(), SessionState::Unlocked);
    }

    #[test]
    fn only_the_four_eviction_events_evict() {
        assert!(Event::Lock.is_eviction());
        assert!(Event::Logoff.is_eviction());
        assert!(Event::Disconnect.is_eviction());
        assert!(Event::Idle.is_eviction());
        assert!(!Event::UnlockRequested.is_eviction());
        assert!(!Event::SessionUnlocked.is_eviction());
        assert!(!Event::UnlockFailed.is_eviction());
        assert!(!Event::KeysLoaded { keys: 1 }.is_eviction());
        assert!(!Event::KeysEvicted.is_eviction());
    }

    #[test]
    fn the_wts_codes_map_to_the_documented_events() {
        assert_eq!(Event::from_wts(WTS_SESSION_LOCK), Some(Event::Lock));
        assert_eq!(
            Event::from_wts(WTS_SESSION_UNLOCK),
            Some(Event::SessionUnlocked)
        );
        assert_eq!(Event::from_wts(WTS_SESSION_LOGOFF), Some(Event::Logoff));
        assert_eq!(
            Event::from_wts(WTS_SESSION_DISCONNECT),
            Some(Event::Disconnect)
        );
        // WTS_CONSOLE_CONNECT (0x1), WTS_REMOTE_CONNECT (0x3),
        // WTS_SESSION_CREATE (0xA) and nonsense are ignored.
        for code in [0x1u32, 0x3, 0x5, 0x9, 0xA, 0xFFFF] {
            assert_eq!(Event::from_wts(code), None, "code {code:#x}");
        }
        // The ABI values themselves, so a typo cannot pass silently.
        assert_eq!((WTS_SESSION_LOCK, WTS_SESSION_UNLOCK), (7, 8));
        assert_eq!((WTS_SESSION_LOGOFF, WTS_SESSION_DISCONNECT), (6, 4));
    }

    #[test]
    fn the_default_policy_is_the_documented_fifteen_minutes() {
        let policy = Policy::default();
        assert_eq!(policy.idle_timeout, Some(Duration::from_secs(15 * 60)));
        assert_eq!(DEFAULT_IDLE_TIMEOUT, Duration::from_secs(900));
        assert!(policy.reunlock_on_session_unlock);
    }

    #[test]
    fn a_full_session_lifecycle_ends_locked_with_nothing_loaded() {
        let now = t0();
        let mut machine = SessionMachine::new(
            Policy::with_idle_timeout(Some(Duration::from_secs(900))),
            now,
        );
        let mut effects = Vec::new();
        let mut clock = now;
        for event in [
            Event::UnlockRequested,
            Event::Unlocked { keys: 2 },
            Event::SessionUnlocked, // already unlocked: no-op
            Event::Lock,
            Event::SessionUnlocked, // re-unlock
            Event::Unlocked { keys: 2 },
            Event::Logoff,
        ] {
            clock += Duration::from_secs(1);
            effects.extend(machine.apply(event, clock));
        }
        assert_eq!(
            effects,
            vec![Effect::Unlock, Effect::Evict, Effect::Unlock, Effect::Evict]
        );
        assert_eq!(machine.state(), SessionState::Locked);
        assert_eq!(machine.keys_loaded(), 0);
    }
}
