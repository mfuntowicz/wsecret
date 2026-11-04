//! Typed errors, and the single place a fatal message is rendered.
//!
//! # One format, documented once
//!
//! Every failure that is not an `argz` usage error is printed to **stderr** as
//! exactly one line and exits with code **1**:
//!
//! ```text
//! Fatal: <message>
//! ```
//!
//! `<message>` is the [`Display`](fmt::Display) text of [`Error`]. It never
//! contains a key name, a secret, a ciphertext or a length of secret material
//! (`PROJECT.md` §3.7); where upstream printed the key name we print the bare
//! reason instead (`Fatal: secret not found` rather than `Fatal: Secret foo not
//! found`). Two upstream strings are kept verbatim because users see them today
//! and they leak nothing: `Input too long!` and `Invalid input!`.
//!
//! Usage errors from the `argz` layer are *not* fatal: they are printed by
//! [`crate::argz`] with upstream's exact wording (`Option x is unknown`) and exit
//! with **255**, exactly like `argz_main` does upstream.
//!
//! Empty interactive input is neither: it exits **0** with no message at all
//! (upstream `s_exit(0)`), which is [`Failure::Abort`].

use std::fmt;
use std::io;

/// What a command handler returns: `Ok(n)` is upstream `argz`'s "unconsumed
/// trailing argument count" (0 on success, negative for a usage error).
pub type Outcome = Result<i32, Failure>;

/// Why a command stopped.
#[derive(Debug)]
pub enum Failure {
    /// Upstream `s_exit(0)`: empty input, or a path that cannot prompt. Silent.
    Abort,
    /// Upstream `s_fatal(...)`: `Fatal: <message>` on stderr, exit code 1.
    Fatal(Error),
}

impl Failure {
    /// Wrap a typed error as a fatal failure.
    pub fn fatal(error: impl Into<Error>) -> Self {
        Failure::Fatal(error.into())
    }
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Failure::Fatal(error)
    }
}

impl From<wsecret_core::Error> for Failure {
    fn from(error: wsecret_core::Error) -> Self {
        Failure::Fatal(Error::Core(error))
    }
}

impl From<wsecret_ssh::Error> for Failure {
    fn from(error: wsecret_ssh::Error) -> Self {
        Failure::Fatal(Error::Ssh(error))
    }
}

/// Everything that can go wrong on a user path.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// A store / format / crypto error from `wsecret-core`.
    Core(wsecret_core::Error),
    /// An agent / key-container error from `wsecret-ssh`.
    Ssh(wsecret_ssh::Error),
    /// A file operation we performed ourselves (never carries a secret).
    Io {
        /// What we were doing, e.g. `"reading the key file"`.
        what: &'static str,
        /// The underlying operating-system error.
        source: io::Error,
    },
    /// Another `wsecret` (or another prompt in this process) holds the console.
    ConsoleBusy,
    /// The console failed in a way we cannot fall back from.
    Console {
        /// What we were doing.
        what: &'static str,
        /// The underlying operating-system error.
        source: io::Error,
    },
    /// Upstream `s_fatal("Input too long!")`: a prompt line exceeded its buffer.
    InputTooLong,
    /// Upstream `s_fatal("Invalid input!")`: a prompt line contained a byte
    /// below `' '`.
    InvalidInput,
    /// The command line itself was unusable (never echoes a key name).
    Arguments(&'static str),
    /// The store file does not exist. Upstream prints the path
    /// (`Secret store %s doesn't exist`), and so do we: a path is not a key name,
    /// and without it the message does not say *which* store was expected
    /// (REVIEW-R2 R2-5).
    StoreNotFound {
        /// The path that was tried.
        path: String,
    },
    /// A 1Password export that could not be imported (`DEVIATIONS.md` D28).
    Import(wsecret_import::pux::Error),
    /// The import plan cannot be stored as-is (audit R5 `IP-1`): reported before
    /// anything is written, never as a partial import.
    ImportPlan {
        /// 1-based position of the offending entry in the plan.
        index: usize,
        /// How many entries the plan holds.
        total: usize,
        /// Why the store would refuse it.
        reason: String,
    },
    /// A stored SSH key entry does not decode to the agent wire form.
    StoredKey(&'static str),
    /// The named secret exists but is not an SSH key.
    NotAnSshKey,
    /// `--shred` was not confirmed; nothing was imported and nothing deleted.
    ShredNotConfirmed,
    /// `--non-interactive` (or `WSECRET_NONINTERACTIVE=1`) and this command
    /// would have needed a prompt (deviation D18).
    NonInteractive,
    /// `SECRET_NO_CONSOLE=1` with a terminal on stdin: the line would be echoed,
    /// so the prompt is refused instead (REVIEW-R2 R2-4).
    NoConsoleEcho,
    /// Some of the requested keys could not be loaded or unloaded.
    PartialFailure {
        /// How many keys failed.
        failed: usize,
        /// How many were attempted.
        total: usize,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            // REVIEW-R1 R1-6: the store is opened with no sharing, so a second
            // writer fails instead of serialising like upstream. Say what to do.
            Error::Core(wsecret_core::Error::StoreLocked) => f.write_str(
                "the secret store is open in another wsecret process; wait for it to finish \
                 and retry",
            ),
            Error::Core(error) => error.fmt(f),
            Error::Ssh(error) => error.fmt(f),
            Error::Import(error) => error.fmt(f),
            Error::ImportPlan {
                index,
                total,
                reason,
            } => write!(
                f,
                "the import plan is not storable (entry {index} of {total}: {reason}); nothing was                  written"
            ),
            Error::Io { what, source } => write!(f, "{what}: {source}"),
            Error::ConsoleBusy => f.write_str(
                "another wsecret prompt is holding the console; wait for it to finish and retry",
            ),
            Error::Console { what, source } => write!(f, "{what}: {source}"),
            Error::InputTooLong => f.write_str("Input too long!"),
            Error::InvalidInput => f.write_str("Invalid input!"),
            Error::Arguments(why) => f.write_str(why),
            Error::StoreNotFound { path } => write!(f, "Secret store {path} doesn't exist"),
            Error::StoredKey(why) => write!(f, "the stored SSH key is unusable: {why}"),
            Error::NotAnSshKey => {
                f.write_str("that secret is not an SSH key created by 'ssh gen' or 'ssh import'")
            }
            Error::NonInteractive => f.write_str(
                "this command needs a prompt and --non-interactive is set; unset it, or set                  SECRET_NO_CONSOLE=1 and pipe the passphrase on stdin (e.g. `printf '%s\n'                  \"$PW\" | wsecret show KEY`), or use `wsecret-session` with a DPAPI enrolment for                  unattended unlocks",
            ),
            Error::NoConsoleEcho => f.write_str(
                "SECRET_NO_CONSOLE is set but stdin is a terminal, so the passphrase would be                  echoed; unset SECRET_NO_CONSOLE to type it with echo off, or pipe it on stdin                  (e.g. `printf '%s\n' \"$PW\" | wsecret show KEY`)",
            ),
            Error::ShredNotConfirmed => {
                f.write_str("shredding was not confirmed; nothing was imported or deleted")
            }
            Error::PartialFailure { failed, total } => {
                write!(f, "{failed} of {total} keys failed")
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Core(error) => Some(error),
            Error::Ssh(error) => Some(error),
            Error::Io { source, .. } | Error::Console { source, .. } => Some(source),
            _ => None,
        }
    }
}

impl Error {
    /// Wrap an [`io::Error`] with a fixed, secret-free description of the action.
    pub fn io(what: &'static str, source: io::Error) -> Self {
        Error::Io { what, source }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn upstream_strings_are_kept_verbatim() {
        assert_eq!(Error::InputTooLong.to_string(), "Input too long!");
        assert_eq!(Error::InvalidInput.to_string(), "Invalid input!");
    }

    #[test]
    fn core_errors_are_forwarded_and_leak_nothing() {
        let error = Error::Core(wsecret_core::Error::SecretNotFound);
        assert_eq!(error.to_string(), "Secret not found");
        assert!(!error.to_string().contains("gmail"));
        assert!(std::error::Error::source(&error).is_some());
    }

    #[test]
    fn io_errors_name_the_action_not_the_path() {
        let error = Error::io("reading the key file", io::Error::from_raw_os_error(2));
        let text = error.to_string();
        assert!(text.starts_with("reading the key file: "), "{text}");
        assert!(!text.contains("id_ed25519"));
    }

    #[test]
    fn console_busy_is_actionable() {
        let text = Error::ConsoleBusy.to_string();
        assert!(text.contains("retry"), "{text}");
    }

    /// REVIEW-R1 R1-6: the exclusive-open deviation must reach the user as advice,
    /// not as a bare "locked".
    #[test]
    fn r1_6_a_locked_store_says_what_to_do() {
        let text = Error::Core(wsecret_core::Error::StoreLocked).to_string();
        assert!(text.contains("another wsecret process"), "{text}");
        assert!(text.contains("retry"), "{text}");
        assert!(!text.contains("hunter2"));
    }

    /// REVIEW-R2 R2-4 / deviation D18: both refusals must name the alternatives,
    /// because the whole point is that an agent must not sit and wait for a
    /// prompt that nobody will answer.
    #[test]
    fn r2_4_prompt_refusals_are_actionable() {
        let non_interactive = Error::NonInteractive.to_string();
        assert!(
            non_interactive.contains("--non-interactive"),
            "{non_interactive}"
        );
        assert!(
            non_interactive.contains("SECRET_NO_CONSOLE"),
            "{non_interactive}"
        );
        assert!(non_interactive.contains("stdin"), "{non_interactive}");
        let echo = Error::NoConsoleEcho.to_string();
        assert!(echo.contains("SECRET_NO_CONSOLE"), "{echo}");
        assert!(echo.contains("pipe it on stdin"), "{echo}");
        // Neither refuses without saying what to do instead.
        for text in [non_interactive, echo] {
            assert!(
                text.contains("unset") || text.contains("unset it"),
                "{text}"
            );
        }
    }

    /// REVIEW-R2 R2-5: upstream's `Secret store %s doesn't exist`, with the path.
    #[test]
    fn r2_5_a_missing_store_names_the_path() {
        let text = Error::StoreNotFound {
            path: r"C:\Users\me\.secret".to_string(),
        }
        .to_string();
        assert_eq!(text, r"Secret store C:\Users\me\.secret doesn't exist");
    }

    #[test]
    fn partial_failure_reports_both_counts() {
        let text = Error::PartialFailure {
            failed: 1,
            total: 3,
        }
        .to_string();
        assert_eq!(text, "1 of 3 keys failed");
    }
}
