//! One typed error for the whole core.
//!
//! Two rules are enforced by construction and by review:
//!
//! 1. A message never contains secret bytes, ciphertext, or a key name. Key names
//!    are encrypted in the store, so echoing them back would leak them into logs,
//!    crash reports and shell history.
//! 2. Nothing on a user-reachable path panics; every failure is one of these
//!    variants.

use std::fmt;
use std::io;

/// Result alias used throughout the crate.
pub type Result<T> = std::result::Result<T, Error>;

/// Everything that can go wrong in `wsecret-core`.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// An operating-system I/O error (the path is never included by us).
    Io(io::Error),
    /// The operation exists but is not implemented on this platform.
    Unsupported(&'static str),
    /// The store file already exists (`init` must not overwrite it).
    StoreExists,
    /// The store file does not exist.
    StoreNotFound,
    /// The store file is shorter than one 512-byte block.
    StoreTruncated,
    /// The store header carries a version this build does not understand.
    UnknownVersion(u8),
    /// The store was opened read-only but a write was attempted.
    ReadOnlyStore,
    /// Another process holds the store (or the byte range being written).
    StoreLocked,
    /// The key name was empty.
    EmptyKey,
    /// The key name is longer than 255 bytes.
    KeyTooLong,
    /// The key name contains a byte `<= ' '` (space, control character, NUL).
    KeySpecialChars,
    /// Key + secret do not fit into one 476-byte entry plaintext.
    EntryTooBig,
    /// A decrypted entry does not follow the layout in `PROJECT.md` §1.1.
    EntryMalformed,
    /// No entry with that key name exists.
    SecretNotFound,
    /// An entry with that key name already exists.
    SecretExists,
    /// The confirmation passphrase derived a different store key.
    PassphraseMismatch,
    /// `pass` was called without any subkey.
    NoPassArgs,
    /// The iteration count is below the upstream minimum of 100.
    OpslimitTooSmall(u64),
    /// The iteration count is above [`format::MAX_OPSLIMIT`](crate::format::MAX_OPSLIMIT).
    ///
    /// A header is attacker-writable, so an unbounded count is refused instead of
    /// turning every unlock into a multi-year computation (SECURITY-R1 H-01).
    OpslimitTooBig(u64),
    /// The default store path could not be determined from the environment.
    NoStorePath,
    /// A base32 character outside `A-Z`, `2-7` (and not a terminator) was found.
    InvalidBase32,
    /// A base32 TOTP secret decodes to more than 63 bytes.
    TotpTooBig,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "i/o error: {e}"),
            Error::Unsupported(what) => write!(f, "{what} is not supported on this platform"),
            Error::StoreExists => f.write_str("the secret store already exists"),
            Error::StoreNotFound => f.write_str("the secret store doesn't exist"),
            Error::StoreTruncated => f.write_str("the secret store is truncated or unreadable"),
            Error::UnknownVersion(v) => write!(f, "unknown store version {v}"),
            Error::ReadOnlyStore => f.write_str("the secret store was opened read-only"),
            Error::StoreLocked => f.write_str("the secret store is locked by another process"),
            Error::EmptyKey => f.write_str("empty keys are not allowed"),
            Error::KeyTooLong => write!(f, "keys are limited to {} bytes", crate::format::KEY_MAX),
            Error::KeySpecialChars => f.write_str("special characters are not allowed in keys"),
            Error::EntryTooBig => f.write_str("entry too big"),
            Error::EntryMalformed => f.write_str("entry is malformed"),
            Error::SecretNotFound => f.write_str("secret not found"),
            Error::SecretExists => f.write_str("secret already exists"),
            Error::PassphraseMismatch => f.write_str("passphrases don't match"),
            Error::NoPassArgs => f.write_str("at least one subkey is required"),
            Error::OpslimitTooSmall(min) => {
                write!(f, "opslimit must be at least {min}")
            }
            Error::OpslimitTooBig(max) => write!(
                f,
                "the store's opslimit is above this build's limit of {max}; refusing to derive a key"
            ),
            Error::NoStorePath => {
                f.write_str("no store path: set SECRET_STORE or a home directory")
            }
            Error::InvalidBase32 => f.write_str("invalid base32 character"),
            Error::TotpTooBig => f.write_str("TOTP secret too big"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn display_is_actionable_and_leaks_nothing() {
        let e = Error::EmptyKey;
        assert_eq!(e.to_string(), "empty keys are not allowed");
        assert!(Error::KeyTooLong.to_string().contains("255"));
        assert!(Error::UnknownVersion(7).to_string().contains('7'));
        assert!(Error::Unsupported("byte-range locking")
            .to_string()
            .contains("not supported"));
        let big = Error::OpslimitTooBig(crate::format::MAX_OPSLIMIT).to_string();
        assert!(big.contains("opslimit"), "{big}");
        assert!(big.contains("16777216"), "{big}");
    }

    #[test]
    fn io_errors_are_sourced() {
        let e = Error::from(io::Error::other("boom"));
        assert!(std::error::Error::source(&e).is_some());
        assert!(e.to_string().contains("boom"));
        assert!(std::error::Error::source(&Error::EmptyKey).is_none());
    }

    #[test]
    fn messages_never_mention_key_material() {
        // Guards the review rule: no variant formats attacker-controlled names.
        for e in [
            Error::KeySpecialChars,
            Error::SecretNotFound,
            Error::SecretExists,
            Error::PassphraseMismatch,
        ] {
            let msg = e.to_string();
            assert!(!msg.contains("hunter2"));
            assert!(!msg.contains('%'), "no format placeholders leak: {msg}");
        }
    }
}
