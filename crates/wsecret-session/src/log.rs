//! The `--verbose` logger: stderr only, never a file, never a secret.
//!
//! `PROJECT.md` §3.1 and `V1-ACCEPTANCE.md` S5: no secret may reach a log, a
//! `Debug` impl or an error message. This module is the only writer, so the rule
//! has exactly one place to be audited:
//!
//! * [`Logger::info`] prints a one-line status message (unlock tier, eviction
//!   reason, counts). Never a key name.
//! * [`Logger::verbose`] prints the same kind of message plus key *names* — the
//!   names are encrypted inside the store, so they are only shown when the user
//!   asked for `--verbose`.
//!
//! Nothing here can print key material: the API takes `&str`, and the call sites
//! are audited to build those strings from names, counts and tier labels only.

use std::io::Write;

/// Prefix of every log line, so a mixed console stream stays readable.
pub const PREFIX: &str = "wsecret-session: ";

/// A stderr logger with a verbosity switch.
#[derive(Debug, Clone, Copy, Default)]
pub struct Logger {
    verbose: bool,
    enabled: bool,
}

impl Logger {
    /// A logger that prints status lines only (the default).
    pub const fn quiet() -> Logger {
        Logger {
            verbose: false,
            enabled: true,
        }
    }

    /// A logger that prints nothing at all (tests, `--once` with no `--verbose`).
    pub const fn silent() -> Logger {
        Logger {
            verbose: false,
            enabled: false,
        }
    }

    /// A logger that also prints per-key detail (`--verbose`).
    pub const fn with_verbose(verbose: bool) -> Logger {
        Logger {
            verbose,
            enabled: true,
        }
    }

    /// Whether per-key detail is enabled.
    pub fn is_verbose(&self) -> bool {
        self.verbose
    }

    /// Print one status line to stderr, unless the logger is disabled.
    ///
    /// A dead stderr must never take the helper down (the process may have been
    /// started by Task Scheduler with no console at all), so write errors are
    /// ignored on purpose.
    pub fn info(&self, text: &str) {
        self.write(text);
    }

    /// Print one status line only when `--verbose` was given.
    pub fn verbose(&self, text: &str) {
        if self.verbose {
            self.write(text);
        }
    }

    fn write(&self, text: &str) {
        if !self.enabled {
            return;
        }
        let mut stderr = std::io::stderr();
        let _ = writeln!(stderr, "{PREFIX}{text}");
        let _ = stderr.flush();
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn the_verbosity_switch_is_recorded() {
        assert!(!Logger::quiet().is_verbose());
        assert!(Logger::with_verbose(true).is_verbose());
        assert!(!Logger::with_verbose(false).is_verbose());
        assert!(!Logger::silent().is_verbose());
        assert!(!Logger::default().is_verbose());
    }

    #[test]
    fn writing_never_panics_even_without_a_console() {
        // The test harness has a stderr; the point is that the calls return
        // normally and cannot panic on a write error.
        Logger::with_verbose(true).info("status line");
        Logger::with_verbose(true).verbose("per-key detail");
        Logger::quiet().verbose("dropped");
        Logger::silent().info("dropped too");
    }
}
