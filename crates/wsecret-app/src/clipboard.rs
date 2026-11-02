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
