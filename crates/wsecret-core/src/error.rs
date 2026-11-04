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
    /// The iteration count is above the ceiling the caller configured.
    ///
    /// Not a format rule: the header parser has no ceiling (upstream has none
    /// either, REVIEW-R2 R2-1). This is what an unattended caller's policy knob
    /// returns (`format::DEFAULT_MAX_OPSLIMIT` by default) so a hostile header
    /// cannot wedge a logon helper that nobody is watching.
    OpslimitTooBig(u64),
    /// Deriving a key for this `opslimit` would take longer than the caller's
    /// wall-clock budget (SECURITY-R4 R4-04, deviation D19).
    ///
    /// Also a policy value, not a format rule: the parser accepts every value
    /// upstream accepts, and this refusal happens *before* any derivation, so a
    /// hostile header costs a file read instead of a hang.
    OpslimitTooSlow {
        /// The iteration count found in the header.
        opslimit: u64,
        /// The budget the caller applied, in whole seconds.
        budget_secs: u64,
    },
    /// The store path is a Windows device, not a file (SECURITY-R4 R4-03).
    ///
    /// `CON` blocks forever on an open (nobody can type), `NUL` silently discards
    /// writes, and `\\.\…` reaches the device namespace — none of them is a store.
    DevicePath {
        /// The path that was refused (a path is not a key name, `PROJECT.md` §3.7).
        path: String,
    },
    /// The default store path could not be determined from the environment.
    NoStorePath,
    /// The write reached the store file, but the durability barrier
    /// (`FlushFileBuffers`) failed (SECURITY-R5 CS-2).
    ///
    /// The bytes are in the file; what is missing is the guarantee that they
    /// survive a power loss. Reported instead of returning success, because a
    /// caller that prints "saved" here would promise durability the kernel did not
    /// grant.
    SyncFailed(io::Error),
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
            Error::StoreExists => f.write_str("Secret store already exists"),
            Error::StoreNotFound => f.write_str("Secret store doesn't exist"),
            Error::StoreTruncated => f.write_str("the secret store is truncated or unreadable"),
            Error::UnknownVersion(v) => write!(f, "Unkown version {v}"),
            Error::ReadOnlyStore => f.write_str("the secret store was opened read-only"),
            Error::StoreLocked => f.write_str("the secret store is locked by another process"),
            Error::EmptyKey => f.write_str("Empty keys are not allowed"),
            Error::KeyTooLong => write!(f, "Keys are limited to {} bytes", crate::format::KEY_MAX),
            Error::KeySpecialChars => f.write_str("Special characaters are not allowed in keys"),
            Error::EntryTooBig => f.write_str("Entry too big!"),
            Error::EntryMalformed => f.write_str("entry is malformed"),
            Error::SecretNotFound => f.write_str("Secret not found"),
            Error::SecretExists => f.write_str("Secret exists!"),
            Error::PassphraseMismatch => f.write_str("Passphrases don't match!"),
            Error::NoPassArgs => f.write_str("at least one subkey is required"),
            Error::OpslimitTooSmall(min) => {
                write!(f, "opslimit must be at least {min}")
            }
            Error::OpslimitTooBig(max) => write!(
                f,
                "the store's opslimit is above the configured limit of {max}; refusing to derive a \
                 key (raise it with --max-opslimit or WSECRET_MAX_OPSLIMIT if this store is yours)"
            ),
            Error::OpslimitTooSlow {
                opslimit,
                budget_secs,
            } => {
                // SECURITY-R4 R4-04: name the value, the estimate, the budget and
                // the escape hatch. Refused instantly, before any derivation.
                let seconds = crate::format::estimated_kdf_time(*opslimit).as_secs();
                write!(
                    f,
                    "the store's opslimit is {opslimit}: the key derivation would take about \
                     {seconds} s, above the {budget_secs} s budget; refusing to derive a key \
                     (pass --max-opslimit {opslimit}, or --max-opslimit 0 for no limit, if this \
                     store is yours)"
                )
            }
            Error::DevicePath { path } => write!(
                f,
                "{path} is a device, not a secret store: CON, NUL, COM1-9, LPT1-9 and the \\\\.\\ \
                 namespace are refused because opening one blocks forever or discards writes; \
                 use a real file path (SECRET_STORE, --store)"
            ),
            Error::NoStorePath => {
                f.write_str("no store path: set SECRET_STORE or a home directory")
            }
            Error::InvalidBase32 => f.write_str("Invalid base32 character"),
            Error::TotpTooBig => f.write_str("TOTP too big"),
            Error::SyncFailed(error) => write!(
                f,
                "the write reached the store but could not be flushed to disk, so a power loss \
                 may still lose it: {error}"
            ),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            Error::SyncFailed(e) => Some(e),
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
        assert_eq!(e.to_string(), "Empty keys are not allowed");
        assert!(Error::KeyTooLong.to_string().contains("255"));
        assert!(Error::UnknownVersion(7).to_string().contains('7'));
        assert!(Error::Unsupported("byte-range locking")
            .to_string()
            .contains("not supported"));
        let big = Error::OpslimitTooBig(crate::format::DEFAULT_MAX_OPSLIMIT).to_string();
        assert!(big.contains("opslimit"), "{big}");
        assert!(big.contains("16777216"), "{big}");
        assert!(big.contains("--max-opslimit"), "actionable: {big}");
        // SECURITY-R4 R4-04 / R4-03: both new refusals are actionable too.
        let slow = Error::OpslimitTooSlow {
            opslimit: u64::MAX,
            budget_secs: 60,
        }
        .to_string();
        assert!(slow.contains("18446744073709551615"), "{slow}");
        assert!(slow.contains("--max-opslimit"), "actionable: {slow}");
        assert!(slow.contains("budget"), "{slow}");
        let device = Error::DevicePath {
            path: "CON".to_string(),
        }
        .to_string();
        assert!(device.contains("device"), "{device}");
        assert!(device.contains("SECRET_STORE"), "actionable: {device}");
    }

    #[test]
    fn io_errors_are_sourced() {
        let e = Error::from(io::Error::other("boom"));
        assert!(std::error::Error::source(&e).is_some());
        assert!(e.to_string().contains("boom"));
        assert!(std::error::Error::source(&Error::EmptyKey).is_none());
    }

    /// REVIEW-R2 R2-5: upstream's wording, minus the key name that `PROJECT.md`
    /// §3.7 forbids. Upstream's own typos are kept (`Unkown`, `characaters`):
    /// F1 asks for the same output bytes, and a "fixed" spelling is a drift a
    /// side-by-side transcript would show.
    #[test]
    fn r2_5_messages_are_upstreams_wording_without_the_key_name() {
        // (ours, upstream's format string with `%s` removed)
        let table = [
            (Error::EmptyKey, "Empty keys are not allowed"),
            (Error::KeyTooLong, "Keys are limited to 255 bytes"),
            (
                Error::KeySpecialChars,
                "Special characaters are not allowed in keys",
            ),
            (Error::EntryTooBig, "Entry too big!"),
            (Error::SecretNotFound, "Secret not found"),
            (Error::SecretExists, "Secret exists!"),
            (Error::PassphraseMismatch, "Passphrases don't match!"),
            (Error::UnknownVersion(7), "Unkown version 7"),
            (Error::TotpTooBig, "TOTP too big"),
            (Error::InvalidBase32, "Invalid base32 character"),
            (Error::StoreExists, "Secret store already exists"),
            (Error::StoreNotFound, "Secret store doesn't exist"),
        ];
        for (error, expected) in table {
            assert_eq!(error.to_string(), expected);
        }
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
