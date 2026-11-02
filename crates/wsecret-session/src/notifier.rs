//! The `Notifier` seam: how the helper tells the user what it is doing.
//!
//! The helper must not know whether it is running with a tray icon, headless
//! (`--no-tray`) or under a test, so every user-visible update goes through this
//! trait:
//!
//! * [`Notifier::status`] — the state changed; refresh the tooltip/status line.
//! * [`Notifier::message`] — one line of news ("the ssh-agent is not running").
//!
//! The real implementation is [`crate::sys::TrayNotifier`], which posts a message
//! to the tray window; [`NullNotifier`] is the headless one and
//! [`RecordingNotifier`] is what the tests assert against.

use crate::tray::TrayStatus;

/// Somewhere to show the helper's state.
pub trait Notifier: std::fmt::Debug {
    /// The state changed.
    fn status(&mut self, status: &TrayStatus);

    /// One line of news for the user. Never a secret, never a key name.
    fn message(&mut self, text: &str);
}

/// A notifier that throws everything away (`--no-tray`, `--once`).
#[derive(Debug, Clone, Copy, Default)]
pub struct NullNotifier;

impl Notifier for NullNotifier {
    fn status(&mut self, _status: &TrayStatus) {}

    fn message(&mut self, _text: &str) {}
}

/// A notifier that remembers what it was told, for tests.
#[derive(Debug, Clone, Default)]
pub struct RecordingNotifier {
    /// Every status pushed, in order.
    pub statuses: Vec<TrayStatus>,
    /// Every message pushed, in order.
    pub messages: Vec<String>,
}

impl RecordingNotifier {
    /// An empty recording notifier.
    pub fn new() -> RecordingNotifier {
        RecordingNotifier::default()
    }

    /// The most recent status, if any.
    pub fn last_status(&self) -> Option<TrayStatus> {
        self.statuses.last().copied()
    }
}

impl Notifier for RecordingNotifier {
    fn status(&mut self, status: &TrayStatus) {
        self.statuses.push(*status);
    }

    fn message(&mut self, text: &str) {
        self.messages.push(text.to_string());
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use crate::machine::SessionState;

    #[test]
    fn the_recording_notifier_keeps_order_and_the_last_status() {
        let mut notifier = RecordingNotifier::new();
        notifier.status(&TrayStatus::locked());
        notifier.message("unlocking");
        notifier.status(&TrayStatus::unlocked(2));
        assert_eq!(notifier.statuses.len(), 2);
        assert_eq!(notifier.last_status(), Some(TrayStatus::unlocked(2)));
        assert_eq!(notifier.messages, vec!["unlocking".to_string()]);
        assert_eq!(notifier.statuses[0].state, SessionState::Locked);
    }

    #[test]
    fn the_null_notifier_swallows_everything() {
        let mut notifier = NullNotifier;
        notifier.status(&TrayStatus::unlocked(9));
        notifier.message("nothing to see");
    }
}
