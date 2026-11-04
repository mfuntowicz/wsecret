//! One typed error for the session helper.
//!
//! Two rules, the same ones `wsecret-core` and `wsecret-ssh` follow
//! (`PROJECT.md` §3.7):
//!
//! 1. A message never contains secret bytes, a ciphertext, or a key name. Key
//!    names are encrypted inside the store, so echoing one back would leak it into
//!    a log, a crash report or a shell transcript.
//! 2. Nothing on a user-reachable path panics; every failure is a variant here.

use std::fmt;
use std::io;

/// Result alias used throughout the crate.
pub type Result<T> = std::result::Result<T, Error>;

/// Everything that can go wrong in `wsecret-session`.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// A `wsecret-core` failure (store open, header, scan).
    Core(wsecret_core::Error),
    /// A `wsecret-ssh` failure (agent protocol, key shape).
    Ssh(wsecret_ssh::Error),
    /// An operating-system call failed. `what` says what we were doing.
    Io {
        /// What we were doing, in plain words.
        what: &'static str,
        /// The underlying operating-system error.
        source: io::Error,
    },
    /// The operation exists but this platform cannot do it.
    Unsupported(&'static str),
    /// The flyout asked for an entry while the helper is locked.
    Locked,
    /// The session is locked (or its lock state cannot be verified), so the
    /// helper must not unlock or push keys (SECURITY-R5 SA-3).
    SessionLocked,
    /// The passphrase derived a key that decrypts nothing in this store.
    ///
    /// A helper cannot ask "retype it to confirm" (there is nobody at the
    /// console at logon), so a key that opens nothing is treated as a failed
    /// unlock instead of a silent "unlocked, 0 keys".
    WrongPassphrase,
    /// The DPAPI blob is not one of ours, is truncated, or belongs to another
    /// store.
    SealedBlob(&'static str),
    /// A Windows Hello tier failure (`wsecret-ops::hello`).
    Hello(wsecret_ops::hello::Error),
    /// The console could not be used for a prompt.
    Console(&'static str),
    /// The typed line did not fit the upstream 128-byte buffer.
    InputTooLong,
    /// The typed line contained a byte below `' '`.
    InvalidInput,
    /// End of input before a newline (upstream exits 0; the helper reports it).
    InputClosed,
    /// A prompt was needed but prompting is forbidden in this mode
    /// (SECURITY-R3 M-01: a resident helper must never block its message loop).
    PromptBlocked,
    /// Another `wsecret-session` already holds the single-instance mutex.
    AlreadyRunning,
    /// The single-instance mutex exists but no helper window does: somebody else
    /// created it (SECURITY-R3 R3-L-04).
    MutexSquatted,
    /// A `Run` value with this name already exists and holds different data
    /// (REVIEW-R3 R3-8).
    AutostartConflict {
        /// The value name inside `HKCU\...\Run`.
        name: String,
    },
    /// The command line could not be understood.
    Usage(String),
}

impl Error {
    /// Wrap an operating-system error with what we were doing.
    pub fn io(what: &'static str, source: io::Error) -> Error {
        Error::Io { what, source }
    }

    /// Whether the helper should keep running after this error.
    ///
    /// A wrong passphrase, a closed prompt or an unreachable agent are things the
    /// user can fix and retry; a broken store or a bad command line are not.
    pub fn is_transient(&self) -> bool {
        matches!(
            self,
            Error::Ssh(_) | Error::WrongPassphrase | Error::InputClosed | Error::Console(_)
        )
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Core(error) => write!(f, "secret store: {error}"),
            Error::Ssh(error) => write!(f, "ssh agent: {error}"),
            Error::Io { what, source } => write!(f, "{what}: {source}"),
            Error::Unsupported(what) => write!(f, "{what} is not supported on this platform"),
            Error::Locked => f.write_str("the helper is locked"),
            Error::SessionLocked => f.write_str(
                "the workstation session is locked (or its lock state cannot be verified); \
                 keys are not loaded while the session is locked",
            ),
            Error::WrongPassphrase => f.write_str(
                "the passphrase decrypted nothing in this store; check it and try again",
            ),
            Error::SealedBlob(reason) => {
                write!(f, "the DPAPI unlock blob is unusable: {reason}")
            }
            // Every Hello failure names the fallback (plan step 4's gate): the
            // passphrase tier is untouched by anything Hello can do.
            Error::Hello(error) => {
                write!(
                    f,
                    "windows hello: {error}; the passphrase still opens this store"
                )
            }
            Error::Console(reason) => write!(f, "no console for the passphrase prompt: {reason}"),
            Error::InputTooLong => f.write_str("input too long"),
            Error::InvalidInput => f.write_str("invalid input"),
            Error::PromptBlocked => f.write_str(
                // SECURITY-R5 SA-2: this message used to advise the tray's "Unlock"
                // item, which was blocked by the very same rule. The truthful
                // advice is to restart the helper (its startup unlock may prompt)
                // or to enrol the silent tier.
                "this unlock needs a passphrase, and the resident helper asks for one only \
                 during its startup unlock: a prompt inside the window procedure would \
                 block the lock/logoff eviction watchdog. Restart it from Windows \
                 Terminal (`wsecret-session --passphrase`) if you want to type the \
                 passphrase, or run `wsecret-session --enrol-dpapi` once for a silent \
                 unlock",
            ),
            Error::InputClosed => f.write_str(
                "no passphrase was entered; if no console is available at logon, run \
                 `wsecret-session --enrol-dpapi` once to enable the silent DPAPI unlock",
            ),
            Error::AlreadyRunning => {
                f.write_str("another wsecret-session is already running in this session")
            }
            Error::MutexSquatted => f.write_str(
                "the single-instance mutex Local\\wsecret-session is taken but no \
                 wsecret-session tray window exists: either another helper is running with \
                 --no-tray, or another process created the mutex. If you did not start a helper, \
                 find and stop that process (it runs as you) — until then no keys are loaded",
            ),
            Error::AutostartConflict { name } => write!(
                f,
                "the autostart value {name} already exists with different data; remove it first \
                 (reg delete HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v {name}) \
                 or install with a different name"
            ),
            Error::Usage(text) => f.write_str(text),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Core(error) => Some(error),
            Error::Ssh(error) => Some(error),
            Error::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

impl From<wsecret_core::Error> for Error {
    fn from(error: wsecret_core::Error) -> Error {
        Error::Core(error)
    }
}

impl From<wsecret_ssh::Error> for Error {
    fn from(error: wsecret_ssh::Error) -> Error {
        Error::Ssh(error)
    }
}

impl From<wsecret_ops::hello::Error> for Error {
    fn from(error: wsecret_ops::hello::Error) -> Error {
        Error::Hello(error)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn messages_are_actionable_and_never_carry_key_material() {
        let text = Error::InputClosed.to_string();
        assert!(text.contains("--enrol-dpapi"), "{text}");
        assert!(Error::WrongPassphrase.to_string().contains("passphrase"));
        assert!(Error::AlreadyRunning
            .to_string()
            .contains("already running"));
        // The wrapped errors keep their own (already redacted) wording.
        let core = Error::from(wsecret_core::Error::SecretNotFound);
        assert_eq!(core.to_string(), "secret store: Secret not found");
    }

    /// SECURITY-R5 SA-2: the refusal used to advise the tray's "Unlock" item, which
    /// the very same rule blocks. It now names the one unlock that can prompt (the
    /// startup one) and the two ways out that really work.
    #[test]
    fn r5_sa2_the_blocked_prompt_names_a_path_that_works() {
        let text = Error::PromptBlocked.to_string();
        assert!(text.contains("startup unlock"), "{text}");
        assert!(text.contains("--passphrase"), "{text}");
        assert!(text.contains("--enrol-dpapi"), "{text}");
        assert!(
            !text.contains("tray's"),
            "the tray's Unlock item is the same blocked path: {text}"
        );
        assert!(text.contains("lock/logoff"), "it explains why: {text}");
        // No secret, no store path, no key name.
        assert!(!text.contains("hunter2"), "{text}");
    }

    #[test]
    fn io_errors_keep_their_context() {
        let error = Error::io("writing the unlock blob", io::Error::from_raw_os_error(5));
        let text = error.to_string();
        assert!(text.starts_with("writing the unlock blob:"), "{text}");
        assert!(std::error::Error::source(&error).is_some());
    }

    /// SECURITY-R3 R3-L-04: a squatted mutex used to be a silent availability kill.
    /// The diagnostic must name both possibilities, because a headless helper and a
    /// squatter look identical from inside the second process.
    #[test]
    fn sec_r3_l04_a_squatted_mutex_is_diagnosed() {
        let text = Error::MutexSquatted.to_string();
        assert!(text.contains("Local\\wsecret-session"), "{text}");
        assert!(text.contains("--no-tray"), "{text}");
        assert!(text.contains("no keys are loaded"), "{text}");
    }

    #[test]
    fn only_user_fixable_errors_are_transient() {
        assert!(Error::WrongPassphrase.is_transient());
        assert!(Error::InputClosed.is_transient());
        assert!(Error::Console("none").is_transient());
        assert!(!Error::AlreadyRunning.is_transient());
        assert!(!Error::io("x", io::Error::other("y")).is_transient());
        assert!(!Error::from(wsecret_core::Error::StoreNotFound).is_transient());
    }
}
