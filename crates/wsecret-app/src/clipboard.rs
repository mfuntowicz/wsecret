//! Copy-to-clipboard policy: put it there, and take it back only if it is still ours.
//!
//! The rule from `PROJECT.md` §3 and `docs/V1-ACCEPTANCE.md` F7 is that a copied
//! secret is cleared after 30 seconds **only if the clipboard still holds what we
//! put there** — clobbering something the user copied in the meantime would be
//! worse than leaving ours behind.
//!
//! To do that without keeping the secret in memory for half a minute, the copy
//! stores a 20-byte [`fingerprint`](crate::secret::fingerprint) of the exact text it
//! wrote. Verification reads the clipboard, fingerprints it, compares in constant
//! time, and clears on a match.

use wsecret_core::Zeroizing;

use crate::secret::{constant_time_eq, fingerprint};
use crate::sys;

/// The fingerprint of the copy that is still waiting for its 30-second clear.
///
/// REVIEW-R3 R3-11: the timer is a sleeping background task, so closing the window
/// before it fires used to leave the secret on the clipboard until something else
/// overwrote it. The pending stamp lives here (process-wide) so the teardown can
/// run the same verified clear once, on the way out.
static PENDING: std::sync::Mutex<Option<[u8; 20]>> = std::sync::Mutex::new(None);

/// Remember that a copy is on the clipboard and owes a clear.
pub fn remember_pending(stamp: [u8; 20]) {
    if let Ok(mut slot) = PENDING.lock() {
        *slot = Some(stamp);
    }
}

/// Forget the pending copy (it was cleared, or it is no longer ours).
pub fn forget_pending() {
    if let Ok(mut slot) = PENDING.lock() {
        *slot = None;
    }
}

/// Run the verified clear for a pending copy, if there is one.
///
/// Called from the teardown path, so a secret copied five seconds before the window
/// closed does not outlive the process (REVIEW-R3 R3-11). Returns `None` when there
/// was nothing pending.
pub fn clear_pending() -> Option<ClearOutcome> {
    let stamp = PENDING.lock().ok().and_then(|mut slot| slot.take())?;
    Some(clear_if_unchanged(&stamp))
}

/// What the 30-second check decided.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClearOutcome {
    /// The clipboard still held our text and was emptied.
    Cleared,
    /// The clipboard no longer holds any text.
    AlreadyEmpty,
    /// The clipboard holds something else now; it was left alone.
    LeftAlone,
    /// The clipboard could not be opened or emptied.
    Unavailable(String),
}

impl ClearOutcome {
    /// A one-line status-bar message.
    pub fn message(&self) -> String {
        match self {
            Self::Cleared => "clipboard cleared (30 s)".to_string(),
            Self::AlreadyEmpty => "clipboard was already empty".to_string(),
            Self::LeftAlone => "clipboard kept: it no longer held the copied secret".to_string(),
            Self::Unavailable(reason) => format!("clipboard not cleared: {reason}"),
        }
    }
}

/// Copy `text` to the clipboard and return the fingerprint of what was written.
///
/// The text is a rendered secret; the fingerprint is what the caller keeps.
pub fn copy(text: &str) -> Result<[u8; 20], String> {
    sys::clipboard_set_text(text)?;
    Ok(fingerprint(text.as_bytes()))
}

/// Clear the clipboard if it still holds the text with `expected` fingerprint.
pub fn clear_if_unchanged(expected: &[u8; 20]) -> ClearOutcome {
    let current = match sys::clipboard_read_text() {
        Ok(Some(text)) => text,
        Ok(None) => return ClearOutcome::AlreadyEmpty,
        Err(reason) => return ClearOutcome::Unavailable(reason),
    };
    if !constant_time_eq(&fingerprint(&current), expected) {
        return ClearOutcome::LeftAlone;
    }
    // `current` is dropped (wiped) before the clear so the comparison buffer is
    // gone even if emptying the clipboard fails.
    let current: Zeroizing<Vec<u8>> = current;
    drop(current);
    match sys::clipboard_clear() {
        Ok(()) => ClearOutcome::Cleared,
        Err(reason) => ClearOutcome::Unavailable(reason),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    fn lock() -> std::sync::MutexGuard<'static, ()> {
        crate::sys::CLIPBOARD_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// REVIEW-R3 R3-11: a copy that is still pending when the app exits is cleared
    /// on the way out instead of living on the clipboard forever.
    #[test]
    fn r3_11_a_pending_copy_is_cleared_at_teardown() {
        let _guard = lock();
        if sys::clipboard_set_text("a secret copied just before exit").is_err() {
            println!("skipping: clipboard unavailable in this session");
            return;
        }
        let stamp = fingerprint(b"a secret copied just before exit");
        remember_pending(stamp);
        let outcome = clear_pending().expect("there was a pending copy");
        assert_eq!(outcome, ClearOutcome::Cleared);
        // Nothing is pending any more, so a second call is a no-op.
        assert!(clear_pending().is_none());
        // And a copy that is no longer ours is left alone.
        if sys::clipboard_set_text("the user copied this").is_err() {
            return;
        }
        remember_pending(fingerprint(b"the secret we copied"));
        assert_eq!(
            clear_pending(),
            Some(ClearOutcome::LeftAlone),
            "a foreign clipboard must never be cleared"
        );
        forget_pending();
        let _ = sys::clipboard_clear();
    }

    #[test]
    fn a_foreign_clipboard_is_left_alone() {
        let _guard = lock();
        if sys::clipboard_set_text("something the user copied").is_err() {
            println!("skipping: clipboard unavailable in this session");
            return;
        }
        let ours = fingerprint(b"the secret we copied");
        assert_eq!(clear_if_unchanged(&ours), ClearOutcome::LeftAlone);
        // And it is still there.
        let read = sys::clipboard_read_text().unwrap().unwrap();
        assert_eq!(read.as_slice(), b"something the user copied");
        let _ = sys::clipboard_clear();
    }

    #[test]
    fn our_own_text_is_cleared() {
        let _guard = lock();
        let secret = "correct horse battery staple";
        let Ok(stamp) = copy(secret) else {
            println!("skipping: clipboard unavailable in this session");
            return;
        };
        assert_eq!(clear_if_unchanged(&stamp), ClearOutcome::Cleared);
        assert!(sys::clipboard_read_text().unwrap().is_none());
    }

    #[test]
    fn an_empty_clipboard_is_reported_not_cleared() {
        let _guard = lock();
        if sys::clipboard_clear().is_err() {
            println!("skipping: clipboard unavailable in this session");
            return;
        }
        assert_eq!(
            clear_if_unchanged(&fingerprint(b"anything")),
            ClearOutcome::AlreadyEmpty
        );
    }

    #[test]
    fn outcomes_explain_themselves() {
        assert!(ClearOutcome::Cleared.message().contains("cleared"));
        assert!(ClearOutcome::LeftAlone.message().contains("kept"));
        assert!(ClearOutcome::Unavailable("locked".to_string())
            .message()
            .contains("locked"));
    }
}
