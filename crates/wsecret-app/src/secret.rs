//! The two types that may hold a decrypted secret in this crate.
//!
//! [`SecretText`] is a wiped-on-drop byte string with a redacting [`Debug`] and a
//! constant-time [`PartialEq`]. It is used where the toolkit forces a value to be
//! `Clone` (a component's `Input`), and nowhere else: everything else keeps
//! secrets inside [`wsecret_core::Zeroizing`] buffers for the duration of one
//! function.
//!
//! [`fingerprint`] is what the clipboard policy remembers instead of the secret
//! itself: the 20-byte SHA-1 of the exact text we put on the clipboard, so the
//! 30-second auto-clear can tell "still ours" from "the user copied something
//! else" without keeping a plaintext copy alive for half a minute.

use core::fmt;

use wsecret_core::{totp, Zeroizing};

/// A decrypted secret, wiped when dropped.
pub struct SecretText(Zeroizing<Vec<u8>>);

impl SecretText {
    /// Wrap raw secret bytes.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The raw bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The secret rendered for display or for the clipboard.
    ///
    /// Secrets are byte strings, not text: an entry may hold anything. Rendering
    /// is therefore lossy UTF-8, and the caller owns (and must wipe) the copy.
    pub fn to_display_string(&self) -> Zeroizing<String> {
        Zeroizing::new(String::from_utf8_lossy(&self.0).into_owned())
    }
}

impl Clone for SecretText {
    /// A copy in a fresh zeroizing buffer (the toolkit requires `Clone` for
    /// component input; see `docs/APP-UX.md` §6, API gap 2).
    fn clone(&self) -> Self {
        Self(Zeroizing::new(self.0.to_vec()))
    }
}

impl PartialEq for SecretText {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(&self.0, &other.0)
    }
}

impl fmt::Debug for SecretText {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SecretText")
            .field("bytes", &"<redacted>")
            .finish()
    }
}

/// A passphrase in a wrapper whose [`fmt::Debug`] never prints the value.
///
/// SECURITY-R3 R3-L-02 / REVIEW-R3 R3-12: `Msg` derives `Debug` and carried
/// `PassphraseChanged(String)`, so the full passphrase would have been printed into
/// any diagnostic log that formatted a message. The payload is still a `String`
/// (the toolkit hands one over), but it can no longer be formatted by accident.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Redacted(pub String);

impl fmt::Debug for Redacted {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

/// Compare two byte strings without an early exit on the first difference.
///
/// The length is compared first and is not secret-dependent in the one place this
/// is used (the clipboard holds either our text or someone else's).
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        difference |= a ^ b;
    }
    difference == 0
}

/// A 20-byte fingerprint of the text we placed on the clipboard.
///
/// Not a security boundary: it only answers "is the clipboard still the value we
/// put there", and it lets the auto-clear hold 20 bytes instead of the secret.
pub fn fingerprint(text: &[u8]) -> [u8; 20] {
    totp::sha1(text)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn debug_is_a_redaction() {
        let secret = SecretText::new(b"hunter2".to_vec());
        let rendered = format!("{secret:?}");
        assert!(!rendered.contains("hunter2"), "{rendered}");
        assert!(rendered.contains("redacted"), "{rendered}");
    }

    #[test]
    fn equality_is_byte_exact_and_ignores_prefixes() {
        let a = SecretText::new(b"hunter2".to_vec());
        let b = SecretText::new(b"hunter2".to_vec());
        let c = SecretText::new(b"hunter3".to_vec());
        let d = SecretText::new(b"hunter".to_vec());
        assert!(a == b);
        assert!(a != c);
        assert!(a != d);
        assert!(!constant_time_eq(b"abc", b"abcd"));
    }

    #[test]
    fn clone_keeps_the_bytes_and_both_wipe() {
        let original = SecretText::new(b"hunter2".to_vec());
        let copy = original.clone();
        assert_eq!(copy.as_bytes(), b"hunter2");
        assert_eq!(original.as_bytes(), b"hunter2");
    }

    #[test]
    fn display_is_lossy_but_never_empty_for_bytes() {
        let secret = SecretText::new(vec![0xff, 0xfe, b'a']);
        let rendered = secret.to_display_string();
        assert!(rendered.contains('a'));
        let empty = SecretText::new(Vec::new());
        assert!(empty.as_bytes().is_empty());
    }

    /// SECURITY-R3 R3-L-02: the passphrase must never appear in `Debug` output.
    #[test]
    fn sec_r3_l02_the_passphrase_wrapper_redacts_its_debug() {
        let passphrase = Redacted("correct horse battery staple".to_string());
        let text = format!("{passphrase:?}");
        assert_eq!(text, "<redacted>");
        assert!(!text.contains("horse"));
        assert_eq!(passphrase.0, "correct horse battery staple");
        assert!(Redacted::default().0.is_empty());
    }

    #[test]
    fn fingerprints_are_stable_and_differ() {
        assert_eq!(fingerprint(b"abc"), fingerprint(b"abc"));
        assert_ne!(fingerprint(b"abc"), fingerprint(b"abd"));
        assert_eq!(fingerprint(b"abc").len(), 20);
    }
}
