//! Time, behind a trait so the state machine never reads the clock itself.
//!
//! Two different notions of "now" matter to the helper and they are not the same
//! thing:
//!
//! * [`Clock::now`] — a monotonic instant, used to measure "how long has this
//!   helper been unlocked".
//! * [`Clock::session_idle`] — "how long has the *user* been away", i.e. the time
//!   since the last keyboard/mouse input in this session (`GetLastInputInfo` on
//!   Windows). A headless helper cannot see input events, so this is the only way
//!   an idle timeout can mean what users expect: evict the keys of an abandoned
//!   session, not the keys of somebody who is working.
//!
//! [`FakeClock`] drives both from a test, with no sleeping and no wall clock.

use std::cell::Cell;
use std::time::{Duration, Instant};

/// The two clocks the helper needs.
pub trait Clock {
    /// A monotonic instant ("now").
    fn now(&self) -> Instant;

    /// How long the session has been idle (no keyboard/mouse input).
    ///
    /// `None` when the platform cannot tell — the state machine then falls back
    /// to "time since the last unlock", which is the conservative reading.
    fn session_idle(&self) -> Option<Duration>;
}

/// The real clock: `Instant::now` plus `GetLastInputInfo`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn session_idle(&self) -> Option<Duration> {
        crate::sys::session_idle()
    }
}

/// A clock a test moves by hand.
///
/// The base instant is fixed at construction, so two `FakeClock`s started at the
/// same moment agree; `advance` moves both notions of time unless the test sets
/// the session idle time explicitly.
#[derive(Debug)]
pub struct FakeClock {
    base: Instant,
    offset: Cell<Duration>,
    session_idle: Cell<Option<Duration>>,
}

impl FakeClock {
    /// A clock frozen at `Instant::now()`, idle time unknown.
    pub fn new() -> FakeClock {
        FakeClock::from_instant(Instant::now())
    }

    /// A clock frozen at `start`, idle time unknown.
    pub fn from_instant(start: Instant) -> FakeClock {
        FakeClock {
            base: start,
            offset: Cell::new(Duration::ZERO),
            session_idle: Cell::new(None),
        }
    }

    /// Move both notions of time forward.
    pub fn advance(&self, by: Duration) {
        self.offset.set(self.offset.get() + by);
        self.session_idle
            .set(self.session_idle.get().map(|idle| idle + by));
    }

    /// Set the "time since the last user input" the next `session_idle` reports.
    pub fn set_session_idle(&self, idle: Option<Duration>) {
        self.session_idle.set(idle);
    }
}

impl Default for FakeClock {
    fn default() -> FakeClock {
        FakeClock::new()
    }
}

impl Clock for FakeClock {
    fn now(&self) -> Instant {
        self.base + self.offset.get()
    }

    fn session_idle(&self) -> Option<Duration> {
        self.session_idle.get()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn a_fake_clock_only_moves_when_told_to() {
        let clock = FakeClock::new();
        let start = clock.now();
        assert_eq!(clock.now(), start);
        clock.advance(Duration::from_secs(5));
        assert_eq!(clock.now(), start + Duration::from_secs(5));
    }

    #[test]
    fn advancing_moves_the_session_idle_time_too() {
        let clock = FakeClock::new();
        assert_eq!(clock.session_idle(), None, "unknown by default");
        clock.set_session_idle(Some(Duration::from_secs(1)));
        clock.advance(Duration::from_secs(2));
        assert_eq!(clock.session_idle(), Some(Duration::from_secs(3)));
        // An explicitly unknown idle time stays unknown.
        clock.set_session_idle(None);
        clock.advance(Duration::from_secs(2));
        assert_eq!(clock.session_idle(), None);
    }

    #[test]
    fn the_system_clock_is_monotonic_and_reports_some_idle_time_on_windows() {
        let clock = SystemClock;
        let first = clock.now();
        let second = clock.now();
        assert!(second >= first);
        #[cfg(windows)]
        assert!(
            clock.session_idle().is_some(),
            "GetLastInputInfo must answer on a real session"
        );
        #[cfg(not(windows))]
        assert_eq!(clock.session_idle(), None);
    }
}
