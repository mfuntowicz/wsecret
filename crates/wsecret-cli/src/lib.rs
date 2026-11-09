//! `wsecret-cli` — the user-facing command surface of `wsecret`.
//!
//! It is the only crate that talks to a terminal, and the only one that decides
//! exit codes. Everything it does with secrets goes through [`wsecret_core`];
//! everything it does with SSH keys goes through [`wsecret_ssh`].
//!
//! # Commands
//!
//! ```text
//!   init            Initialize secret
//!   list            List all secrets for a given passphrase
//!   show            Print a secret
//!   dump            Dump a raw secret
//!   new             Generate a new random secret
//!   set             Set a new secret
//!   renew           Regenerate an existing secret
//!   update          Update an existing secret
//!   pass            Print a deterministic secret
//!   ssh             Manage SSH keys in the Windows agent
//!   version         Show version
//! ```
//!
//! `ssh` has its own table: `gen`, `import`, `load`, `status`, `unload`,
//! `export`. The POSIX `agent` command is replaced by it (`docs/DEVIATIONS.md`
//! D1).
//!
//! # Exit codes (upstream parity)
//!
//! | code | when |
//! |---|---|
//! | `0` | success, and also empty interactive input (upstream `s_exit(0)`) |
//! | `1` | a fatal error: exactly one `Fatal: <message>` line on stderr |
//! | `254` | the `help` protocol (upstream `argz` returns `-2`, and `exit(-2)` is 254) |
//! | `255` | any other `argz` usage error |
//!
//! `help` is 254, not 255: upstream's `argz` returns `-2` for the help path and
//! `main` hands it straight to the C runtime, which truncates it to 254. A
//! `renew help` / `update help` with a piped stdout exits **0** instead, because
//! upstream's `s_print_keys(NULL, 0)` reaches `s_exit(0)` when it cannot obtain a
//! passphrase (REVIEW-R2 R2-3).
//!
//! `argz` errors keep upstream's wording and go to stderr (`Option x is
//! unknown`, `Option x is not compatible with y`, `Option opslimit must be a
//! number greater than or equal to 10000`, …). The `Fatal: ` format is documented
//! in [`error`].
//!
//! # Parity notes
//!
//! Four places where the C interface and this one are not literally the same
//! string of tokens, all deliberate:
//!
//! 1. `init` also accepts the bare numeric form (`init 12000`). Upstream only
//!    takes the option by name (`init opslimit 12000`); a lone number is
//!    unambiguous, so it is accepted as a superset and nothing else changes.
//! 2. `set` takes exactly one name, and so do `new` and `renew`; a *rename* is
//!    `update KEY NEWKEY`, which is what upstream does
//!    (`argc != 2 && (op || argc != 3)`). `update KEY NEWKEY` with empty input
//!    keeps the previous secret, and `update KEY DELETED:KEY` is upstream's
//!    documented way to mark an entry deleted. A rename *onto an existing name*
//!    is refused before anything is written (upstream silently stores a second
//!    entry with that name and loses the old one), so a failed rename can never
//!    cost data.
//! 3. Fatal messages never contain a key name (`PROJECT.md` §3.7), so upstream's
//!    `Secret foo not found` becomes `Fatal: secret not found`.
//! 4. `version` prints this build's version, not upstream's `0.19`.
//!
//! `show help` / `dump help` with a piped stdout keep upstream's
//! completion path (`s_print_keys(NULL, 0)`): it never prompts, and because
//! deviation D1 removed the trusted-zone agent there is no way to unlock without
//! a prompt, so it exits 0 with no output — exactly upstream without an agent.
//!
//! # Options (`-h`/`--help`, unknown `--…` tokens — V-R4-1, deviation D21)
//!
//! Upstream has no option syntax at all: every token that is not a command name
//! is a key name, so a mistyped `--flag` was silently used as one and the command
//! opened the store and blocked forever at the passphrase prompt (V-R4-1). Two
//! rules fix that without touching the upstream grammar (see `App::pre_parse` and
//! `docs/DEVIATIONS.md` D21):
//!
//! 1. `-h`/`--help` as the *first* argument after a command prints that command's
//!    usage on stdout and exits **0** — no store access, no prompt. The root
//!    (`wsecret -h`, `wsecret --help`) prints the command table. This is the only
//!    special case for a single-dash token.
//! 2. In any argument slot, a token beginning with `--` that is not an option the
//!    command accepts there is rejected **before the store is opened** with
//!    `Option <token> is unknown` on stderr and exit 255, upstream's existing
//!    unknown-option wording. Single-dash tokens are never options: upstream
//!    treats `-x` as a key name and a stored key may legally begin with `-`, so
//!    `show -x` and friends keep addressing such keys unchanged.
//!
//! Upstream's `help` token protocol is untouched and wins over both rules.
//!
//! # Environment
//!
//! | variable | meaning |
//! |---|---|
//! | `SECRET_STORE` | store path; default `%USERPROFILE%\.secret` |
//! | `SECRET_NO_CONSOLE` | never open `CONIN$`/`CONOUT$`; prompts read stdin (CI, tests) |
//! | `SECRET_FORCE_TTY` | treat stdout as a terminal (`docs/WINDOWS-MAPPING.md` §3.5) |
//! | `WSECRET_SSH_AUTH_SOCK` | explicit agent endpoint override; `SSH_AUTH_SOCK` is ignored (D16) |
//! | `WSECRET_MAX_OPSLIMIT` | refuse a store whose `opslimit` is above this (deviation D17) |
//! | `WSECRET_NONINTERACTIVE` | never prompt: fail with exit 1 instead (deviation D18) |
//!
//! # Testability
//!
//! [`App`] takes its store path, its [`term::Term`] and its agent connection as
//! constructor arguments, so the dispatch logic is tested with a scripted
//! terminal, a temporary store and an in-memory SSH agent — no console, no real
//! agent, no user secrets.
//!
//! # Safety
//!
//! `#![deny(unsafe_code)]` at the root; the single `#[allow(unsafe_code)]` is on
//! the private `sys` module, which holds the Win32 declarations. Every `unsafe` block there
//! carries a `// SAFETY:` comment.

#![deny(unsafe_code)]
#![warn(missing_docs)]
#![warn(missing_debug_implementations)]

use std::ffi::OsString;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use wsecret_core::Zeroizing;
use wsecret_ssh::Agent;

pub mod argz;
pub mod commands;
pub mod error;
pub mod ssh;
pub mod term;
pub mod transport;
mod vault;

#[allow(unsafe_code)]
mod sys;

use crate::error::{Error, Failure, Outcome};
use crate::term::{RealTerm, Term, PASSPHRASE_MAX};
use crate::transport::{Connector, Transport};

/// The command surface: a store path, a terminal and a way to reach the agent.
pub struct App {
    store_path: PathBuf,
    /// The terminal. Commands read it directly; tests inject a scripted one.
    pub(crate) term: Box<dyn Term>,
    connect: Connector,
    /// Policy ceiling on the store's `opslimit` (`--max-opslimit`, D17).
    ///
    /// `None` means "no explicit ceiling": the KDF **time budget** below applies
    /// instead (deviation D19).
    max_opslimit: Option<u64>,
    /// Wall-clock budget for one key derivation, used when no explicit ceiling was
    /// configured (SECURITY-R4 R4-04, deviation D19). `None` = no budget.
    kdf_budget: Option<Duration>,
    /// `--non-interactive`: a prompt that would need a human fails instead (D18).
    non_interactive: bool,
    /// Whether the slow-`opslimit` warning was already printed (once per process).
    warned_opslimit: bool,
}

impl fmt::Debug for App {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("App")
            .field("store_path", &self.store_path)
            .field("term", &self.term)
            .field("max_opslimit", &self.max_opslimit)
            .field("kdf_budget", &self.kdf_budget)
            .field("non_interactive", &self.non_interactive)
            .finish_non_exhaustive()
    }
}

impl App {
    /// Build an `App` around an explicit store path, terminal and agent connector.
    ///
    /// Defaults are the parity ones plus the round-4 DoS guard: no explicit
    /// `opslimit` ceiling, a [`wsecret_core::format::DEFAULT_KDF_BUDGET`] time
    /// budget (deviation D19), and prompts allowed. The budget means a hostile
    /// header cannot hang the process, while every store upstream can create still
    /// opens (50 000 000 is ~7.6 s).
    pub fn new(store_path: impl Into<PathBuf>, term: Box<dyn Term>, connect: Connector) -> App {
        App {
            store_path: store_path.into(),
            term,
            connect,
            max_opslimit: None,
            kdf_budget: Some(wsecret_core::format::DEFAULT_KDF_BUDGET),
            non_interactive: false,
            warned_opslimit: false,
        }
    }

    /// Set the policy ceiling on the store's `opslimit` (`--max-opslimit`, D17).
    ///
    /// `Some(_)` replaces the time budget with an explicit numeric ceiling: naming
    /// a number is the user saying how much derivation time they accept. `Some(0)`
    /// is "no explicit ceiling" (R4-16 — the helper documents `0` the same way), so
    /// the KDF time budget stays in force; there is no way to turn both guards off
    /// from the environment.
    #[must_use]
    pub fn with_max_opslimit(mut self, max: Option<u64>) -> App {
        match max {
            Some(0) | None => {
                self.max_opslimit = None;
                self.kdf_budget = Some(wsecret_core::format::DEFAULT_KDF_BUDGET);
            }
            Some(max) => {
                self.max_opslimit = Some(max);
                self.kdf_budget = None;
            }
        }
        self
    }

    /// Set the wall-clock budget directly (tests and the no-ceiling case).
    #[must_use]
    pub fn with_kdf_budget(mut self, budget: Option<Duration>) -> App {
        self.kdf_budget = budget;
        self
    }

    /// In-place form of [`App::with_max_opslimit`], used by the option parser.
    pub(crate) fn apply_max_opslimit(&mut self, max: Option<u64>) {
        match max {
            Some(0) | None => {
                self.max_opslimit = None;
                self.kdf_budget = Some(wsecret_core::format::DEFAULT_KDF_BUDGET);
            }
            Some(max) => {
                self.max_opslimit = Some(max);
                self.kdf_budget = None;
            }
        }
    }

    /// Whether prompts are forbidden.
    pub fn is_non_interactive(&self) -> bool {
        self.non_interactive
    }

    /// Forbid prompts: anything that would need one fails with exit 1 (D18).
    #[must_use]
    pub fn with_non_interactive(mut self, non_interactive: bool) -> App {
        self.non_interactive = non_interactive;
        self
    }

    /// The policy ceiling currently in force (`None` = no explicit ceiling).
    pub fn max_opslimit(&self) -> Option<u64> {
        self.max_opslimit
    }

    /// The wall-clock budget in force (`None` = no budget).
    pub fn kdf_budget(&self) -> Option<Duration> {
        self.kdf_budget
    }

    /// Refuse an `opslimit` before any key is derived (SECURITY-R4 R4-04).
    ///
    /// Two policy knobs, never a format rule: an explicit `--max-opslimit` is a
    /// numeric ceiling (and disables the budget), otherwise the budget turns the
    /// header value into an estimated wall-clock time with the measured
    /// 152 ns/iteration cost and refuses an overrun instantly (deviation D19).
    pub(crate) fn check_opslimit(&self, opslimit: u64) -> Result<(), Failure> {
        if let Some(max) = self.max_opslimit {
            if opslimit > max {
                return Err(Failure::Fatal(Error::Core(
                    wsecret_core::Error::OpslimitTooBig(max),
                )));
            }
            return Ok(());
        }
        wsecret_core::format::check_kdf_budget(opslimit, self.kdf_budget)
            .map_err(|error| Failure::Fatal(Error::Core(error)))
    }

    /// Print the "this opslimit is slow" warning once, on stderr.
    pub(crate) fn warn_slow_opslimit(&mut self, opslimit: u64) -> Result<(), Failure> {
        if self.warned_opslimit {
            return Ok(());
        }
        let Some(warning) = wsecret_core::format::opslimit_warning(opslimit) else {
            return Ok(());
        };
        self.warned_opslimit = true;
        let mut line = warning;
        line.push('\n');
        self.err(line.as_bytes())
    }

    /// Ask for input, refusing when `--non-interactive` is set and the prompt
    /// would need a human (REVIEW-R2 R2-4).
    pub(crate) fn prompt(&mut self, text: &str, max: usize) -> Result<Zeroizing<Vec<u8>>, Failure> {
        if self.non_interactive && self.term.prompt_is_interactive() {
            return Err(Failure::Fatal(Error::NonInteractive));
        }
        self.term.prompt(text, max)
    }

    /// The store file this invocation works on.
    pub fn store_path(&self) -> &Path {
        &self.store_path
    }

    /// Write to stdout.
    pub(crate) fn out(&mut self, bytes: &[u8]) -> Result<(), Failure> {
        self.term.out(bytes)
    }

    /// Write one line to stdout.
    pub(crate) fn out_line(&mut self, text: &str) -> Result<(), Failure> {
        self.term.out(text.as_bytes())
    }

    /// Write to stderr.
    pub(crate) fn err(&mut self, bytes: &[u8]) -> Result<(), Failure> {
        self.term.err(bytes)
    }

    /// Ask for a passphrase; empty input aborts with exit code 0.
    pub(crate) fn ask_passphrase(&mut self, prompt: &str) -> Result<Zeroizing<Vec<u8>>, Failure> {
        let input = self.prompt(prompt, PASSPHRASE_MAX)?;
        if input.is_empty() {
            return Err(Failure::Abort);
        }
        Ok(input)
    }

    /// Open the SSH agent through the injected connector, at the default endpoint.
    pub(crate) fn connect_agent(&mut self) -> Result<Agent<Transport>, Failure> {
        self.connect_agent_at(None)
    }

    /// Open the SSH agent at `endpoint` (the `--agent <pipe>` flag), or at the
    /// default pipe when it is `None`.
    ///
    /// SECURITY-R4 R4-01: only an explicit per-invocation argument gets here. No
    /// environment variable is consulted anywhere on this path.
    pub(crate) fn connect_agent_at(
        &mut self,
        endpoint: Option<&str>,
    ) -> Result<Agent<Transport>, Failure> {
        (self.connect)(endpoint).map_err(|error| Failure::Fatal(Error::Ssh(error)))
    }

    /// Parse and run one command line (`argv[0]` is the program name).
    ///
    /// This is upstream `main`: no arguments prints the table and succeeds, then
    /// `argz_main` decides. The two wsecret-only global options (`--max-opslimit`,
    /// `--non-interactive`) are removed from `argv` first, so the `argz` port keeps
    /// seeing exactly the upstream shape (deviations D17/D18). The V-R4-1
    /// pre-parse then answers `-h`/`--help` and rejects unknown `--` options
    /// *before any handler can open the store* (deviation D21).
    pub fn dispatch(&mut self, argv: &[String]) -> Outcome {
        let argv = match self.take_global_options(argv) {
            Ok(argv) => argv,
            Err(code) => return Ok(code),
        };
        if argv.len() <= 1 {
            argz::print_table(self, commands::TOP_TABLE)?;
            return Ok(0);
        }
        if let Some(outcome) = self.pre_parse(&argv) {
            return outcome;
        }
        argz::argz_main(self, &argv, commands::TOP_TABLE)
    }

    /// Strip the wsecret-only global options out of `argv`.
    ///
    /// Returns the remaining argument vector, or the `argz` code to use when the
    /// option itself was malformed (-1, i.e. exit 255).
    fn take_global_options(&mut self, argv: &[String]) -> Result<Vec<String>, i32> {
        let mut kept: Vec<String> = Vec::with_capacity(argv.len());
        let mut index = 0usize;
        while index < argv.len() {
            let token = argv.get(index).map(String::as_str).unwrap_or_default();
            let value = if token == "--max-opslimit" {
                argv.get(index + 1).cloned()
            } else {
                token.strip_prefix("--max-opslimit=").map(str::to_string)
            };
            match (token, value) {
                ("--non-interactive", _) => {
                    self.non_interactive = true;
                    index += 1;
                }
                (_, Some(value)) => match argz::parse_ull(&value) {
                    Ok(parsed) => {
                        // R4-16 consistency: `0` means "no explicit ceiling" in
                        // both binaries (the helper documents `0` the same way).
                        // The KDF time budget then still applies, so `0` is not a
                        // way to hand the process a 2^64-1 header.
                        self.apply_max_opslimit(Some(parsed));
                        index += if token == "--max-opslimit" { 2 } else { 1 };
                    }
                    Err(_) => {
                        let _ = self.err(b"Option --max-opslimit is not a valid number\n");
                        return Err(-1);
                    }
                },
                ("--max-opslimit", None) => {
                    let _ = self.err(b"Option --max-opslimit requires a number\n");
                    return Err(-1);
                }
                _ => {
                    kept.push(argv.get(index).cloned().unwrap_or_default());
                    index += 1;
                }
            }
        }
        Ok(kept)
    }

    /// V-R4-1 (deviation D21): answer `-h`/`--help` and reject unknown `--`
    /// options *before* any handler runs. Returns `Some` when the command line
    /// was decided here, `None` to hand the (unchanged) token stream to `argz`.
    ///
    /// The rule, stated once (also in `docs/DEVIATIONS.md` D21):
    ///
    /// 1. A literal `help` token anywhere in the arguments makes this whole
    ///    function a no-op: upstream's `argz_help` protocol is reproduced byte
    ///    for byte and wins (`wsecret help` → 254, `show help` → the upstream
    ///    usage/completion path, `ssh gen help` → the R2-9 behaviour, …).
    /// 2. `-h`/`--help` as the **first** argument after a command prints that
    ///    command's usage on stdout and exits 0, without touching the store; the
    ///    root prints the command table. This is the *only* special case for a
    ///    single-dash token.
    /// 3. In any argument slot, a token beginning with `--` that is not an
    ///    option this command accepts there (and is not the value of one) is an
    ///    unknown option: `Option <token> is unknown` on stderr, exit 255,
    ///    before the store is opened — upstream's existing wording for the same
    ///    mistake. Single-dash tokens are **never** options: upstream treats
    ///    `-x` as a key name and a stored key may legally begin with `-`, so
    ///    `show -x`, `set -dash-key`, `pass -x`, `update -a -b` keep working.
    ///    (The `--`-prefixed namespace is reserved for options by rule 3; that
    ///    sacrifice is deviation D21.)
    fn pre_parse(&mut self, argv: &[String]) -> Option<Outcome> {
        // Rule 1: the upstream `help` protocol is untouched and takes precedence.
        if argv[1..].iter().any(|token| token == "help") {
            return None;
        }
        // Rule 2, root: `wsecret -h` / `wsecret --help` print the command table.
        if is_help_flag(argv.get(1).map(String::as_str).unwrap_or_default()) {
            let _ = argz::print_table(self, commands::TOP_TABLE);
            return Some(Ok(0));
        }
        // Resolve the command path down to the argument slice that follows it.
        // A path that matches no table is left to `argz`, which already reports
        // its first unrecognised token as `Option x is unknown`.
        let (command, sub, args): (&str, Option<&str>, &[String]) = if argv[1] == "ssh" {
            match argv.get(2).map(String::as_str) {
                Some(sub) if ssh::SSH_TABLE.iter().any(|c| c.name == sub) => {
                    ("ssh", Some(sub), &argv[3..])
                }
                _ => ("ssh", None, &argv[2..]),
            }
        } else if commands::TOP_TABLE
            .iter()
            .any(|c| c.name == argv[1].as_str())
        {
            (argv[1].as_str(), None, &argv[2..])
        } else {
            return None;
        };
        // Rule 2, sub-commands: `wsecret show --help`, `wsecret ssh gen -h`, …
        if args.first().is_some_and(|arg| is_help_flag(arg.as_str())) {
            return Some(self.print_usage(command, sub));
        }
        // Rule 3: the unknown-`--` guard.
        if let Some(token) = unknown_option(command, sub, args) {
            let _ = self.err(format!("Option {token} is unknown\n").as_bytes());
            return Some(Ok(-1));
        }
        None
    }

    /// The `-h`/`--help` answer for one command path (V-R4-1): the sub-command
    /// table for the `ssh` dispatcher, one `Usage:` line for every leaf.
    ///
    /// The writes are best effort — upstream's `printf` ignores write errors and
    /// so does this help path, which promises exit 0 even with stdout closed.
    fn print_usage(&mut self, command: &str, sub: Option<&str>) -> Outcome {
        if command == "ssh" && sub.is_none() {
            let _ = argz::print_table(self, ssh::SSH_TABLE);
            return Ok(0);
        }
        if let Some(line) = usage_line(command, sub) {
            let _ = self.out(line.as_bytes());
        }
        Ok(0)
    }

    /// Run a command line and return the process exit code.
    ///
    /// Negative `argz` results keep upstream's C semantics: `-2` (the `help`
    /// protocol) becomes **254** because upstream returns it from `main` and the C
    /// runtime truncates it to 8 bits, and every other negative becomes 255.
    /// [`Failure::Abort`] becomes 0, and a fatal error is printed here — and only
    /// here — as `Fatal: <message>`.
    pub fn run(&mut self, argv: &[String]) -> i32 {
        match self.dispatch(argv) {
            Ok(code) if code < 0 => 256 + code,
            Ok(code) => code,
            Err(Failure::Abort) => 0,
            Err(Failure::Fatal(error)) => {
                let line = format!("Fatal: {error}\n");
                let _ = self.term.err(line.as_bytes());
                1
            }
        }
    }
}

/// V-R4-1: is this token the first-argument help flag?
///
/// `-h` and `--help` only; every other single-dash token is an ordinary argument
/// (a stored key may legally begin with `-`).
fn is_help_flag(token: &str) -> bool {
    token == "-h" || token == "--help"
}

/// The usage line `-h`/`--help` prints for one command path (V-R4-1).
///
/// `None` means "this path's usage is its sub-command table" (only `ssh`). The
/// wording is the same `Usage: …` line each command's usage-error path prints.
fn usage_line(command: &str, sub: Option<&str>) -> Option<&'static str> {
    match (command, sub) {
        ("ssh", None) => None,
        ("ssh", Some("gen")) => Some("Usage: ssh gen NAME\n"),
        ("ssh", Some("import")) => Some("Usage: ssh import NAME PATH [--shred]\n"),
        ("ssh", Some("load")) => Some("Usage: ssh load [NAME...] [--agent <pipe>]\n"),
        ("ssh", Some("status")) => Some("Usage: ssh status\n"),
        ("ssh", Some("unload")) => Some("Usage: ssh unload [NAME...]\n"),
        ("ssh", Some("export")) => Some("Usage: ssh export NAME [--public-only]\n"),
        ("init", _) => Some("Usage: init [opslimit N]\n"),
        ("list", _) => Some("Usage: list [NEEDLE]\n"),
        ("show", _) => Some("Usage: show KEY\n"),
        ("dump", _) => Some("Usage: dump KEY\n"),
        ("new", _) => Some("Usage: new KEY\n"),
        ("set", _) => Some("Usage: set KEY\n"),
        ("renew", _) => Some("Usage: renew KEY\n"),
        ("update", _) => Some("Usage: update KEY NEWKEY\n"),
        ("pass", _) => Some("Usage: pass KEY [SUBKEY...]\n"),
        ("version", _) => Some("Usage: version\n"),
        _ => None,
    }
}

/// V-R4-1: find the first token in one command's arguments that begins with
/// `--` and is not an option this command accepts in this slot (rule 3 of
/// [`App::pre_parse`]). The returned token must be reported as
/// `Option <token> is unknown` before the store is opened.
///
/// The option grammar is exactly the wsecret one already documented elsewhere:
/// `ssh load`'s `--agent <pipe>` / `--agent=<pipe>` (its value is data),
/// `ssh import`'s `--shred` and `ssh export`'s `--public-only` in their existing
/// flag slots, and `init`'s `opslimit <n>` (the number is data, and `argz_ull`
/// reports its own errors for it). Everything else — including `-h`/`--help`
/// outside the first slot — is not an option at all, and single-dash tokens are
/// never options (upstream treats `-x` as a key name).
fn unknown_option<'a>(command: &str, sub: Option<&str>, args: &'a [String]) -> Option<&'a str> {
    let mut index = 0usize;
    while index < args.len() {
        let token = args[index].as_str();
        if command == "init" && token == "opslimit" {
            // `init opslimit N`: the next token is the numeric value (data).
            index += 2;
            continue;
        }
        if !token.starts_with("--") {
            // A single-dash token is an ordinary argument (a key name, a needle,
            // a subkey, …): a stored key may legally begin with `-`.
            index += 1;
            continue;
        }
        let accepted = match (command, sub) {
            ("ssh", Some("load")) => token == "--agent" || token.starts_with("--agent="),
            ("ssh", Some("import")) => token == "--shred" && index == 2,
            ("ssh", Some("export")) => token == "--public-only" && index == 1,
            // `import FILE [--apply] [--overwrite] [--prefix=P] [--no-*]`: every
            // one of them is a flag of its own (D28).
            ("import", _) => {
                matches!(
                    token,
                    "--apply"
                        | "--overwrite"
                        | "--no-notes"
                        | "--no-usernames"
                        | "--no-urls"
                        | "--no-fields"
                ) || token.starts_with("--prefix=")
            }
            _ => false,
        };
        if !accepted {
            return Some(token);
        }
        if token == "--agent" {
            // `--agent <pipe>`: the next token is the pipe name (data).
            index += 2;
        } else {
            index += 1;
        }
    }
    None
}

/// The real program: environment store path, real terminal, real agent.
///
/// Non-UTF-8 arguments are rejected with a fatal message instead of being mangled
/// (`docs/WINDOWS-MAPPING.md` §4.1).
pub fn run_env(args: impl IntoIterator<Item = OsString>) -> i32 {
    let mut argv: Vec<String> = Vec::new();
    for arg in args {
        match arg.into_string() {
            Ok(arg) => argv.push(arg),
            Err(_) => {
                let _ = std::io::Write::write_all(
                    &mut std::io::stderr(),
                    b"Fatal: arguments must be valid UTF-8\n",
                );
                return 1;
            }
        }
    }
    let store_path = match wsecret_core::store::default_path() {
        Ok(path) => path,
        Err(error) => {
            let line = format!("Fatal: {error}\n");
            let _ = std::io::Write::write_all(&mut std::io::stderr(), line.as_bytes());
            return 1;
        }
    };
    let mut app = App::new(
        store_path,
        Box::new(RealTerm::from_env()),
        Box::new(transport::connect),
    );
    // The two wsecret-only knobs are also settable from the environment, so a
    // wrapper script or a CI job can set them once (deviations D17/D18).
    if let Some(value) = std::env::var_os(term::ENV_MAX_OPSLIMIT) {
        let value = value.to_string_lossy();
        match argz::parse_ull(&value) {
            Ok(parsed) => app = app.with_max_opslimit(Some(parsed)),
            Err(_) => {
                let line = format!(
                    "Fatal: {} must be a number, not {value:?}\n",
                    term::ENV_MAX_OPSLIMIT
                );
                let _ = std::io::Write::write_all(&mut std::io::stderr(), line.as_bytes());
                return 1;
            }
        }
    }
    let non_interactive =
        std::env::var_os(term::ENV_NONINTERACTIVE).is_some_and(|value| !value.is_empty());
    app = app.with_non_interactive(non_interactive);
    app.run(&argv)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use crate::term::{FakeTerm, SharedTerm};
    use crate::transport::SharedFake;
    use wsecret_core::format::BLOCK;

    /// A throw-away directory for real store files.
    struct TestDir(PathBuf);

    impl TestDir {
        fn new(tag: &str) -> TestDir {
            let path = std::env::temp_dir().join(format!(
                "wsecret-cli-{tag}-{}-{:?}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ));
            std::fs::create_dir_all(&path).expect("create temp dir");
            TestDir(path)
        }

        fn file(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// One `App` wired to a temp store, a scripted terminal and a fake agent.
    struct Harness {
        dir: TestDir,
        store: PathBuf,
        term: SharedTerm,
        agent: SharedFake,
        app: App,
    }

    impl Harness {
        fn new(tag: &str) -> Harness {
            let dir = TestDir::new(tag);
            let store = dir.file("store");
            let term = SharedTerm::new(FakeTerm::new());
            let agent = SharedFake::new();
            let probe = agent.clone();
            let app = App::new(
                store.clone(),
                Box::new(term.clone()),
                Box::new(move |_endpoint| Ok(Agent::new(Transport::Fake(probe.clone())))),
            );
            Harness {
                dir,
                store,
                term,
                agent,
                app,
            }
        }

        /// A harness whose agent endpoint is unreachable.
        fn without_agent(tag: &str) -> Harness {
            let dir = TestDir::new(tag);
            let store = dir.file("store");
            let term = SharedTerm::new(FakeTerm::new());
            let app = App::new(
                store.clone(),
                Box::new(term.clone()),
                Box::new(|_endpoint| {
                    Err(wsecret_ssh::Error::AgentUnavailable(
                        "the ssh-agent service is not running".to_string(),
                    ))
                }),
            );
            Harness {
                dir,
                store,
                term,
                agent: SharedFake::new(),
                app,
            }
        }

        fn run(&mut self, args: &[&str]) -> i32 {
            // Assertions are per command, so start from a clean output buffer.
            self.term.clear_output();
            let mut argv = vec!["wsecret".to_string()];
            argv.extend(args.iter().map(|arg| arg.to_string()));
            self.app.run(&argv)
        }

        /// Queue one prompt answer.
        fn answer(&self, answer: impl Into<Vec<u8>>) {
            self.term.push_answer(answer);
        }

        /// Queue bytes for a raw stdin read.
        fn stdin(&self, bytes: impl AsRef<[u8]>) {
            self.term.push_stdin(bytes);
        }

        fn stdout(&self) -> String {
            self.term.stdout()
        }

        fn stderr(&self) -> String {
            self.term.stderr()
        }

        fn size(&self) -> u64 {
            std::fs::metadata(&self.store)
                .map(|meta| meta.len())
                .unwrap_or(0)
        }

        fn blocks(&self) -> u64 {
            self.size() / BLOCK as u64
        }

        /// `init` + one `set` with the passphrase `pw`, for the tests that need a
        /// store with a known passphrase.
        fn init_and_set(&mut self, name: &str, secret: &str) {
            assert_eq!(self.run(&["init"]), 0);
            self.answer("pw");
            self.answer("pw");
            self.stdin(secret);
            assert_eq!(self.run(&["set", name]), 0, "{}", self.stderr());
        }
    }

    #[test]
    fn no_arguments_prints_the_command_list_and_exits_zero() {
        let mut harness = Harness::new("table");
        assert_eq!(harness.run(&[]), 0);
        let out = harness.stdout();
        assert!(
            out.contains("  init            Initialize secret\n"),
            "{out}"
        );
        assert!(out.contains("  ssh             Manage SSH keys"), "{out}");
        assert!(
            out.contains("  import          Import a 1Password"),
            "{out}"
        );
        assert_eq!(out.lines().count(), 12);
        assert!(harness.stderr().is_empty());
    }

    /// REVIEW-R2 R2-3: upstream's `argz` returns `-2` for the `help` protocol and
    /// `main` hands that straight to the C runtime, which truncates it to **254**.
    #[test]
    fn r2_3_a_help_token_prints_the_table_and_exits_254() {
        let mut harness = Harness::new("help");
        assert_eq!(harness.run(&["help"]), 254);
        assert!(harness.stdout().contains("  list            "));
        assert!(harness.stderr().is_empty());

        // `init help` also prints the option table, like upstream's nested argz.
        let mut harness = Harness::new("help-init");
        assert_eq!(harness.run(&["init", "help"]), 254);
        let out = harness.stdout();
        assert!(
            out.contains("  opslimit        Number of iterations"),
            "{out}"
        );
        assert!(out.contains("  version         Show version"), "{out}");
    }

    #[test]
    fn an_unknown_command_is_reported_on_stderr_and_exits_255() {
        let mut harness = Harness::new("unknown");
        assert_eq!(harness.run(&["bogus"]), 255);
        assert_eq!(harness.stderr(), "Option bogus is unknown\n");
        assert!(harness.stdout().is_empty());
        assert_eq!(harness.size(), 0, "nothing may be created");
    }

    #[test]
    fn two_commands_are_mutually_exclusive() {
        let mut harness = Harness::new("group");
        assert_eq!(harness.run(&["version", "list"]), 255);
        assert_eq!(
            harness.stderr(),
            "Option list is not compatible with version\n"
        );
    }

    #[test]
    fn version_prints_the_package_version() {
        let mut harness = Harness::new("version");
        assert_eq!(harness.run(&["version"]), 0);
        assert_eq!(harness.stdout(), format!("{}\n", commands::VERSION));
        // A trailing argument is an argz error, not a version.
        let mut harness = Harness::new("version-extra");
        assert_eq!(harness.run(&["version", "extra"]), 255);
        assert_eq!(harness.stderr(), "Option extra is unknown\n");
        assert!(harness.stdout().is_empty());
    }

    #[test]
    fn init_writes_exactly_one_header_block() {
        let mut harness = Harness::new("init");
        assert_eq!(harness.run(&["init"]), 0);
        assert_eq!(harness.size(), BLOCK as u64);
        let raw = std::fs::read(&harness.store).unwrap();
        assert_eq!(raw[0], 0, "version");
        assert_eq!(&raw[33..41], &100_000u64.to_le_bytes(), "default opslimit");
        assert!(harness.stdout().is_empty());
    }

    #[test]
    fn init_takes_an_opslimit_and_rejects_a_small_one() {
        let mut harness = Harness::new("opslimit");
        assert_eq!(harness.run(&["init", "20000"]), 0);
        let raw = std::fs::read(&harness.store).unwrap();
        assert_eq!(&raw[33..41], &20_000u64.to_le_bytes());

        let mut harness = Harness::new("opslimit-small");
        assert_eq!(harness.run(&["init", "99"]), 255);
        assert_eq!(
            harness.stderr(),
            "Option opslimit must be a number greater than or equal to 10000\n"
        );
        assert_eq!(harness.size(), 0);

        let mut harness = Harness::new("opslimit-text");
        assert_eq!(harness.run(&["init", "opslimit", "many"]), 255);
        assert_eq!(harness.stderr(), "Option opslimit is not a valid number\n");
        // A bare token that is not a number is still an unknown option.
        let mut harness = Harness::new("opslimit-bogus");
        assert_eq!(harness.run(&["init", "many"]), 255);
        assert_eq!(harness.stderr(), "Option many is unknown\n");
        assert_eq!(harness.size(), 0);
    }

    /// REVIEW-R2 R2-1 (revision of deviation D13): upstream's `argz_ull opslimit`
    /// has `.min = 10000` and **no** `.max`, so `secret init opslimit 50000000`
    /// creates a legitimate store. `init` must accept it here too (and warn); only
    /// the opt-in ceiling may refuse.
    #[test]
    fn r2_1_init_accepts_an_upstream_opslimit_above_the_warn_threshold() {
        let mut harness = Harness::new("opslimit-big");
        assert_eq!(
            harness.run(&["init", "50000000"]),
            0,
            "{}",
            harness.stderr()
        );
        assert_eq!(harness.size(), BLOCK as u64);
        let raw = std::fs::read(&harness.store).unwrap();
        assert_eq!(&raw[33..41], &50_000_000u64.to_le_bytes());
        let warning = harness.stderr();
        assert!(warning.starts_with("warning: "), "{warning}");
        assert!(warning.contains("50000000"), "{warning}");

        // SECURITY-R4 R4-05: every value except the default is announced now, so
        // the threshold value gets a quiet `note:` instead of silence. (R2-1 pinned
        // "warn above 2^24"; the round-4 fix made the below-default direction loud
        // as well, because a silent empty vault is the tamper signal.)
        let mut harness = Harness::new("opslimit-warn-ok");
        assert_eq!(harness.run(&["init", "16777216"]), 0);
        let note = harness.stderr();
        assert!(note.starts_with("note: "), "{note}");
        assert!(note.contains("16777216"), "{note}");

        // …while the upstream default stays silent.
        let mut harness = Harness::new("opslimit-default-silent");
        assert_eq!(harness.run(&["init"]), 0);
        assert!(harness.stderr().is_empty(), "{}", harness.stderr());
    }

    /// REVIEW-R2 R2-1: `--max-opslimit` is the explicit opt-in ceiling, so an
    /// unattended caller can refuse absurd values without losing parity.
    #[test]
    fn r2_1_max_opslimit_refuses_while_the_default_only_warns() {
        let mut harness = Harness::new("max-opslimit-init");
        // The default is "no ceiling": a big value is created and warned about.
        assert_eq!(
            harness.run(&["init", "50000000"]),
            0,
            "{}",
            harness.stderr()
        );
        assert!(harness.stderr().starts_with("warning: "));

        // With a ceiling, `init` refuses and writes nothing.
        let mut harness = Harness::new("max-opslimit-refuse");
        harness.max_opslimit(Some(10_000));
        assert_eq!(harness.run(&["init", "10001"]), 1);
        assert!(
            harness
                .stderr()
                .contains("above the configured limit of 1000"),
            "{}",
            harness.stderr()
        );
        assert_eq!(harness.size(), 0, "nothing may be created");
        assert_eq!(harness.run(&["init", "10000"]), 0, "{}", harness.stderr());

        // Opening a store above the ceiling is refused before any prompt.
        let mut harness = Harness::new("max-opslimit-open");
        assert_eq!(harness.run(&["init", "50000000"]), 0);
        harness.max_opslimit(Some(1000));
        assert_eq!(harness.run(&["list"]), 1);
        let fatal = harness.stderr();
        assert!(fatal.contains("above the configured limit"), "{fatal}");
        assert!(fatal.contains("--max-opslimit"), "{fatal}");
        assert!(
            harness.term.prompts().is_empty(),
            "the refusal must happen before the prompt"
        );

        // …and the same store opens again once the ceiling is raised.
        harness.max_opslimit(Some(50_000_000));
        harness.answer("pw");
        assert_eq!(harness.run(&["list"]), 0, "{}", harness.stderr());
    }

    /// REVIEW-R2 R2-2: `show` on a TOTP-named key whose secret cannot produce a
    /// code prints **nothing** (upstream `s_totp` returns before printing), while a
    /// non-TOTP name still prints the secret.
    #[test]
    fn r2_2_show_prints_nothing_for_an_unprintable_totp_secret() {
        let mut harness = Harness::new("totp-unprintable");
        assert_eq!(harness.run(&["init"]), 0);
        harness.answer("pw");
        harness.answer("pw");
        // 65 raw bytes: upstream's `s_totp` refuses `len > 64`.
        let long = "R".repeat(65);
        harness.stdin(&long);
        assert_eq!(harness.run(&["set", "mytotp"]), 0, "{}", harness.stderr());

        harness.answer("pw");
        assert_eq!(harness.run(&["show", "mytotp"]), 1);
        assert_eq!(harness.stdout(), "", "upstream prints nothing at all");

        // A fatal invalid-code result emits no secret bytes on a terminal either.
        harness.term.set_stdout_tty(true);
        harness.answer("pw");
        assert_eq!(harness.run(&["show", "mytotp"]), 1);
        assert_eq!(harness.stdout(), "");

        // `dump` is not TOTP-aware, so it still prints the raw secret.
        harness.term.set_stdout_tty(false);
        harness.answer("pw");
        assert_eq!(harness.run(&["dump", "mytotp"]), 0);
        assert_eq!(harness.stdout(), long);

        // A base32 TOTP name whose secret decodes to zero bytes prints nothing.
        harness.answer("pw");
        harness.stdin("=");
        assert_eq!(harness.run(&["set", "x/totp32"]), 0, "{}", harness.stderr());
        harness.answer("pw");
        assert_eq!(harness.run(&["show", "x/totp32"]), 1);
        assert_eq!(harness.stdout(), "");

        // A name that is not a TOTP name still prints the secret, as upstream does
        // (note: `nototp` would match `totp`, so the name must avoid the substring).
        harness.answer("pw");
        harness.stdin("plain");
        assert_eq!(harness.run(&["set", "plain"]), 0, "{}", harness.stderr());
        harness.answer("pw");
        assert_eq!(harness.run(&["show", "plain"]), 0);
        assert_eq!(harness.stdout(), "plain");
    }

    /// REVIEW-R2 R2-3: `renew help` / `update help` with a piped stdout reach
    /// upstream's `s_print_keys(NULL, 0)` -> `s_exit(0)`, so they exit **0**; the
    /// `create` variants (`set help`, `new help`) exit 255.
    #[test]
    fn r2_3_renew_and_update_help_exit_zero_when_piped() {
        let mut harness = Harness::new("help-renew");
        harness.init_and_set("k", "v");
        for command in ["renew", "update"] {
            assert_eq!(harness.run(&[command, "help"]), 0, "{command} help");
            assert!(harness.stdout().is_empty(), "{command} prints nothing");
            assert!(harness.stderr().is_empty(), "{command} says nothing");
        }
        for command in ["set", "new"] {
            assert_eq!(harness.run(&[command, "help"]), 255, "{command} help");
        }
        // On a terminal all four print the usage line and exit 255.
        harness.term.set_stdout_tty(true);
        for command in ["renew", "update", "set", "new"] {
            assert_eq!(harness.run(&[command, "help"]), 255, "{command} help");
            assert!(
                harness
                    .stdout()
                    .starts_with(&format!("Usage: {command} KEY")),
                "{}",
                harness.stdout()
            );
        }
    }

    /// REVIEW-R2 R2-4 / deviation D18: `--non-interactive` fails immediately
    /// instead of waiting for a prompt nobody will answer.
    #[test]
    fn r2_4_non_interactive_refuses_to_prompt() {
        let mut harness = Harness::new("non-interactive");
        harness.init_and_set("k", "v");
        harness.term.set_stdin_tty(true);
        harness.non_interactive(true);
        let before = harness.term.prompts().len();
        assert_eq!(harness.run(&["show", "k"]), 1);
        let fatal = harness.stderr();
        assert!(fatal.contains("--non-interactive"), "{fatal}");
        assert!(fatal.contains("SECRET_NO_CONSOLE"), "{fatal}");
        assert_eq!(
            harness.term.prompts().len(),
            before,
            "no prompt may be attempted"
        );

        // With a piped stdin the prompt is not interactive, so it still works.
        harness.term.set_stdin_tty(false);
        harness.answer("pw");
        assert_eq!(harness.run(&["show", "k"]), 0, "{}", harness.stderr());
        assert_eq!(harness.stdout(), "v");
    }

    /// REVIEW-R2 R2-6: a line of exactly `max` characters is `Input too long!`,
    /// because upstream's `read(fd, buf, size)` needs room for the newline too.
    #[test]
    fn r2_6_a_full_length_line_is_input_too_long() {
        use crate::sys::LineError;
        use crate::term::validate_line;
        let mut full = Zeroizing::new(vec![b'a'; 128]);
        full.push(b'\n');
        assert!(matches!(validate_line(full, 128), Err(LineError::TooLong)));
        // 127 + CRLF (what a Windows console returns) is accepted.
        let mut console = Zeroizing::new(vec![b'a'; 127]);
        console.extend_from_slice(b"\r\n");
        assert_eq!(validate_line(console, 128).unwrap().len(), 127);
    }

    /// REVIEW-R2 R2-9: `argz_help` scans every token, so `ssh gen help` is a help
    /// request, not `Option help is unknown`.
    #[test]
    fn r2_9_ssh_help_is_recognised_in_any_position() {
        let mut harness = Harness::new("ssh-help-token");
        harness.term.set_stdout_tty(true);
        assert_eq!(harness.run(&["ssh", "gen", "help"]), 255);
        assert!(
            harness
                .stdout()
                .contains("  gen             Generate an ed25519 key"),
            "{}",
            harness.stdout()
        );
        assert!(harness.stderr().is_empty(), "{}", harness.stderr());
        // Piped with more than one argument: nothing at all, like `agent x help`.
        harness.term.set_stdout_tty(false);
        assert_eq!(harness.run(&["ssh", "gen", "help"]), 255);
        assert!(harness.stdout().is_empty());
        assert!(harness.stderr().is_empty());
    }

    #[test]
    fn init_refuses_to_overwrite_and_never_prompts() {
        let mut harness = Harness::new("init-twice");
        assert_eq!(harness.run(&["init"]), 0);
        assert_eq!(harness.run(&["init"]), 1);
        assert_eq!(harness.stderr(), "Fatal: Secret store already exists\n");
        assert!(harness.term.prompts().is_empty(), "no passphrase asked");
    }

    #[test]
    fn set_show_list_and_pass_round_trip() {
        let mut harness = Harness::new("round-trip");
        harness.init_and_set("gmail", "hunter2");
        // A fresh store asks for the passphrase twice, exactly like upstream.
        assert_eq!(
            harness.term.prompts(),
            vec![
                "Passphrase: ".to_string(),
                "No secrets stored with this passphrase.\nPlease, retype it to confirm: "
                    .to_string()
            ]
        );

        harness.answer("pw");
        assert_eq!(harness.run(&["show", "gmail"]), 0);
        assert_eq!(harness.stdout(), "hunter2", "no trailing newline off a tty");

        harness.answer("pw");
        assert_eq!(harness.run(&["list"]), 0);
        assert_eq!(harness.stdout(), "gmail\n");

        harness.answer("pw");
        assert_eq!(harness.run(&["list", "MAIL"]), 0);
        assert_eq!(harness.stdout(), "gmail\n", "ASCII case folding");

        harness.answer("pw");
        assert_eq!(harness.run(&["pass", "gmail"]), 0);
        let derived = harness.stdout();
        assert!(
            !derived.is_empty() && derived.len() <= 25,
            "upstream quirk: at most 25 chars, got {derived:?}"
        );
        assert!(derived.bytes().all(|byte| (b'!'..=b'~').contains(&byte)));
    }

    #[test]
    fn show_on_a_terminal_adds_the_trailing_newline() {
        let mut harness = Harness::new("show-tty");
        harness.term.set_stdout_tty(true);
        harness.init_and_set("k", "v");
        harness.answer("pw");
        assert_eq!(harness.run(&["show", "k"]), 0);
        assert_eq!(harness.stdout(), "v\n");
    }

    #[test]
    fn dump_prints_the_raw_secret_and_never_a_totp_code() {
        let mut harness = Harness::new("dump");
        assert_eq!(harness.run(&["init"]), 0);
        harness.answer("pw");
        harness.answer("pw");
        harness.stdin("JBSWY3DPEHPK3PXP");
        assert_eq!(harness.run(&["set", "x/totp32"]), 0);

        harness.answer("pw");
        assert_eq!(harness.run(&["dump", "x/totp32"]), 0);
        assert_eq!(harness.stdout(), "JBSWY3DPEHPK3PXP");

        harness.answer("pw");
        assert_eq!(harness.run(&["show", "x/totp32"]), 0);
        let code = harness.stdout();
        assert_eq!(code.len(), 6, "{code:?}");
        assert!(code.bytes().all(|byte| byte.is_ascii_digit()));
    }

    #[test]
    fn show_of_a_missing_key_is_fatal_and_names_nothing() {
        let mut harness = Harness::new("missing");
        harness.init_and_set("gmail", "hunter2");
        harness.answer("pw");
        assert_eq!(harness.run(&["show", "absent"]), 1);
        assert_eq!(harness.stderr(), "Fatal: Secret not found\n");
        assert!(!harness.stderr().contains("absent"));
        assert!(harness.stdout().is_empty());
    }

    #[test]
    fn update_onto_an_existing_name_keeps_the_source_intact() {
        // Upstream would write a second entry with the target name and lose the
        // source name; refusing keeps both entries and the store size.
        let mut harness = Harness::new("rename-collision");
        harness.init_and_set("a", "one");
        harness.answer("pw");
        harness.stdin("two");
        assert_eq!(harness.run(&["set", "b"]), 0);

        harness.answer("pw");
        harness.stdin("uno");
        assert_eq!(harness.run(&["update", "a", "b"]), 1);
        assert_eq!(
            harness.stderr(),
            "Fatal: Secret exists!
"
        );
        assert_eq!(harness.blocks(), 3, "nothing was written");

        // Both entries survive, unchanged.
        harness.answer("pw");
        assert_eq!(harness.run(&["show", "a"]), 0);
        assert_eq!(harness.stdout(), "one");
        harness.answer("pw");
        assert_eq!(harness.run(&["show", "b"]), 0);
        assert_eq!(harness.stdout(), "two");
    }

    #[test]
    fn set_of_an_existing_key_is_fatal() {
        let mut harness = Harness::new("duplicate");
        harness.init_and_set("gmail", "hunter2");
        harness.answer("pw");
        harness.stdin("other");
        assert_eq!(harness.run(&["set", "gmail"]), 1);
        assert_eq!(harness.stderr(), "Fatal: Secret exists!\n");
        assert_eq!(harness.blocks(), 2, "nothing written");
    }

    #[test]
    fn empty_input_aborts_with_exit_code_zero() {
        let mut harness = Harness::new("empty");
        assert_eq!(harness.run(&["init"]), 0);
        // No passphrase at all.
        assert_eq!(harness.run(&["list"]), 0);
        assert!(harness.stdout().is_empty());
        assert!(harness.stderr().is_empty());
        // An empty secret.
        harness.answer("pw");
        harness.answer("pw");
        assert_eq!(harness.run(&["set", "k"]), 0);
        assert_eq!(harness.blocks(), 1, "nothing written");
    }

    #[test]
    fn a_wrong_confirmation_passphrase_is_fatal() {
        let mut harness = Harness::new("confirm");
        assert_eq!(harness.run(&["init"]), 0);
        harness.answer("pw");
        harness.answer("not-pw");
        harness.stdin("secret");
        assert_eq!(harness.run(&["set", "k"]), 1);
        assert_eq!(harness.stderr(), "Fatal: Passphrases don't match!\n");
        assert_eq!(harness.blocks(), 1);
    }

    #[test]
    fn a_wrong_passphrase_on_a_populated_store_says_not_found() {
        let mut harness = Harness::new("wrong-pass");
        harness.init_and_set("gmail", "hunter2");
        harness.answer("nope");
        assert_eq!(harness.run(&["show", "gmail"]), 1);
        assert_eq!(harness.stderr(), "Fatal: Secret not found\n");
    }

    #[test]
    fn update_renames_in_place_without_growing_the_file() {
        let mut harness = Harness::new("rename");
        harness.init_and_set("a", "one");
        harness.answer("pw");
        harness.stdin("two");
        assert_eq!(harness.run(&["set", "b"]), 0);
        assert_eq!(harness.blocks(), 3);

        harness.answer("pw");
        harness.stdin("uno");
        assert_eq!(harness.run(&["update", "a", "c"]), 0);
        assert_eq!(harness.blocks(), 3, "upstream writes the same slot");

        harness.answer("pw");
        assert_eq!(harness.run(&["list"]), 0);
        assert_eq!(harness.stdout(), "c\nb\n");
        harness.answer("pw");
        assert_eq!(harness.run(&["show", "c"]), 0);
        assert_eq!(harness.stdout(), "uno");
    }

    /// REVIEW-R1 R1-1: upstream's `update KEY NEWKEY` writes the new name into the
    /// old entry's block. Composing remove+insert (what the CLI had to do before
    /// `Store::replace_at` existed) leaves a `DELETED:` tombstone that `list`
    /// prints, and it can reuse an *older* tombstone slot instead.
    #[test]
    fn r1_1_update_renames_in_place_without_a_tombstone() {
        let mut harness = Harness::new("rename-no-tombstone");
        harness.init_and_set("a", "one");
        harness.answer("pw");
        harness.stdin("two");
        assert_eq!(harness.run(&["set", "b"]), 0);
        // An older tombstone sits before `a`; a remove+insert rename would take it.
        harness.answer("pw");
        assert_eq!(harness.run(&["update", "b", "DELETED:b"]), 0);
        let before = harness.blocks();
        assert_eq!(before, 3);

        harness.answer("pw");
        assert_eq!(harness.run(&["update", "a", "c"]), 0);
        assert_eq!(harness.blocks(), before, "same block, no growth");

        harness.answer("pw");
        assert_eq!(harness.run(&["list"]), 0);
        assert_eq!(
            harness.stdout(),
            "c
DELETED:b
",
            "the rename must not add a tombstone nor consume the existing one"
        );
        harness.answer("pw");
        assert_eq!(harness.run(&["show", "c"]), 0);
        assert_eq!(harness.stdout(), "one");
    }

    /// REVIEW-R1 R1-5: a block that decrypts but does not decode is user data we
    /// cannot read. `list` keeps upstream's stdout exactly, and says so on stderr
    /// instead of hiding it.
    #[test]
    fn r1_5_list_warns_about_unreadable_entries() {
        use wsecret_core::format;

        let mut harness = Harness::new("corrupt-warning");
        harness.init_and_set("good", "v");
        assert_eq!(harness.blocks(), 2);

        // Append a block encrypted with the real key whose key name has a space.
        let store = wsecret_core::Store::open(&harness.store).unwrap();
        let key = store.unlock(b"pw");
        let mut plain = vec![0u8; format::ENTRY_PLAINTEXT];
        plain[0..2].copy_from_slice(&1u16.to_le_bytes());
        plain[2..6].copy_from_slice(b"a b ");
        plain[6] = b'x';
        let cipher = hydrogen_sys::secretbox_encrypt(
            &plain,
            format::SECRETBOX_MSG_ID,
            &format::CTX_SECRET,
            key.as_bytes(),
        );
        drop(store);
        let mut raw = std::fs::read(&harness.store).unwrap();
        raw.extend_from_slice(&cipher);
        std::fs::write(&harness.store, &raw).unwrap();

        harness.answer("pw");
        assert_eq!(harness.run(&["list"]), 0);
        assert_eq!(
            harness.stdout(),
            "good
",
            "stdout is unchanged"
        );
        assert_eq!(
            harness.stderr(),
            "warning: 1 of 2 entries could not be read and are missing from this list
"
        );

        // A healthy store says nothing at all.
        let mut harness = Harness::new("healthy-list");
        harness.init_and_set("good", "v");
        harness.answer("pw");
        assert_eq!(harness.run(&["list"]), 0);
        assert_eq!(
            harness.stdout(),
            "good
"
        );
        assert!(harness.stderr().is_empty());
    }

    #[test]
    fn update_with_empty_input_keeps_the_old_secret() {
        let mut harness = Harness::new("update-empty");
        harness.init_and_set("a", "one");
        harness.answer("pw");
        // No stdin bytes at all: the old secret is copied under the new name.
        assert_eq!(harness.run(&["update", "a", "b"]), 0);
        harness.answer("pw");
        assert_eq!(harness.run(&["show", "b"]), 0);
        assert_eq!(harness.stdout(), "one");
    }

    #[test]
    fn update_without_a_new_name_and_no_input_writes_nothing() {
        let mut harness = Harness::new("update-noop");
        harness.init_and_set("a", "one");
        harness.answer("pw");
        assert_eq!(harness.run(&["update", "a"]), 0);
        assert_eq!(harness.blocks(), 2);
        harness.answer("pw");
        assert_eq!(harness.run(&["show", "a"]), 0);
        assert_eq!(harness.stdout(), "one");
    }

    #[test]
    fn a_deleted_slot_is_reused_by_the_next_write() {
        let mut harness = Harness::new("deleted");
        harness.init_and_set("a", "one");
        harness.answer("pw");
        harness.stdin("two");
        assert_eq!(harness.run(&["set", "b"]), 0);
        assert_eq!(harness.blocks(), 3);

        // Upstream's documented delete idiom: rename the key to DELETED:<name>.
        harness.answer("pw");
        assert_eq!(harness.run(&["update", "a", "DELETED:a"]), 0);
        assert_eq!(harness.blocks(), 3, "the tombstone reuses the slot");

        // The next creation takes the tombstone's slot, so the file does not grow.
        harness.answer("pw");
        harness.stdin("three");
        assert_eq!(harness.run(&["set", "c"]), 0);
        assert_eq!(harness.blocks(), 3);
        harness.answer("pw");
        assert_eq!(harness.run(&["list"]), 0);
        assert_eq!(harness.stdout(), "c\nb\n");
    }

    #[test]
    fn renew_regenerates_an_existing_secret_in_place() {
        let mut harness = Harness::new("renew");
        harness.init_and_set("k", "old");
        harness.answer("pw");
        assert_eq!(harness.run(&["renew", "k"]), 0);
        let generated = harness.stdout();
        assert_eq!(generated.len(), 25, "{generated:?}");
        assert_eq!(harness.blocks(), 2);
        harness.answer("pw");
        assert_eq!(harness.run(&["show", "k"]), 0);
        assert_eq!(harness.stdout(), generated);
    }

    #[test]
    fn new_generates_a_secret_and_requires_a_free_name() {
        let mut harness = Harness::new("new");
        assert_eq!(harness.run(&["init"]), 0);
        harness.answer("pw");
        harness.answer("pw");
        assert_eq!(harness.run(&["new", "k"]), 0);
        assert_eq!(harness.stdout().len(), 25);
        harness.answer("pw");
        assert_eq!(harness.run(&["new", "k"]), 1);
        assert_eq!(harness.stderr(), "Fatal: Secret exists!\n");
    }

    #[test]
    fn usage_errors_only_print_on_a_terminal() {
        // Upstream prints `Usage: …` only when stdout is a tty.
        let mut harness = Harness::new("usage-pipe");
        assert_eq!(harness.run(&["show"]), 255);
        assert!(harness.stdout().is_empty());

        let mut harness = Harness::new("usage-tty");
        harness.term.set_stdout_tty(true);
        assert_eq!(harness.run(&["show"]), 255);
        assert_eq!(harness.stdout(), "Usage: show KEY\n");
        assert_eq!(harness.run(&["list", "a", "b"]), 255);
        assert_eq!(harness.stdout(), "Usage: list [NEEDLE]\n");
        assert_eq!(harness.run(&["pass"]), 255);
        assert_eq!(harness.stdout(), "Usage: pass KEY [SUBKEY...]\n");
    }

    #[test]
    fn the_completion_path_never_prompts() {
        // `show help` with a piped stdout is upstream's `s_print_keys(NULL, 0)`:
        // without the trusted-zone agent there is no way to unlock, so it exits 0.
        let mut harness = Harness::new("completion");
        harness.init_and_set("gmail", "hunter2");
        assert_eq!(harness.run(&["show", "help"]), 0);
        assert!(harness.stdout().is_empty());
        assert!(harness.term.prompts().len() == 2, "only set prompted");
    }

    #[test]
    fn ssh_gen_load_status_unload_against_a_fake_agent() {
        let mut harness = Harness::new("ssh-cycle");
        assert_eq!(harness.run(&["init"]), 0);
        harness.answer("pw");
        harness.answer("pw");
        assert_eq!(harness.run(&["ssh", "gen", "work"]), 0);
        let generated = harness.stdout();
        assert!(generated.starts_with("ssh-ed25519 AAAA"), "{generated}");
        assert!(generated.ends_with(" work\n"), "{generated}");

        // The private key never leaves the store: one 512-byte block per entry.
        assert_eq!(harness.blocks(), 2);

        harness.answer("pw");
        assert_eq!(harness.run(&["ssh", "load"]), 0);
        assert!(harness.stdout().starts_with("work: loaded ssh-ed25519 "));
        assert_eq!(harness.agent.public_blobs().len(), 1);

        // A second load is idempotent in the agent.
        harness.answer("pw");
        assert_eq!(harness.run(&["ssh", "load", "work"]), 0);
        assert_eq!(harness.agent.public_blobs().len(), 1);

        // An unrelated key must never be touched.
        harness.agent_push_other();
        harness.answer("pw");
        assert_eq!(harness.run(&["ssh", "status"]), 0);
        let status = harness.stdout();
        assert!(status.contains("[wsecret:work] ssh-ed25519 "), "{status}");
        assert!(status.contains("[other] ssh-ed25519 "), "{status}");
        assert_eq!(harness.agent.public_blobs().len(), 2);

        harness.answer("pw");
        assert_eq!(harness.run(&["ssh", "unload"]), 0);
        assert!(harness.stdout().contains("work: unloaded"));
        assert_eq!(
            harness.agent.public_blobs().len(),
            1,
            "only ours was removed"
        );
    }

    #[test]
    fn ssh_load_names_the_key_that_is_not_an_ssh_key() {
        let mut harness = Harness::new("ssh-not-a-key");
        harness.init_and_set("plain", "hunter2");
        harness.answer("pw");
        assert_eq!(harness.run(&["ssh", "load", "plain"]), 1);
        assert!(
            harness.stderr().contains("not an SSH key"),
            "{}",
            harness.stderr()
        );
        assert!(harness.stderr().starts_with("Fatal: "));
    }

    #[test]
    fn ssh_load_reports_an_unreachable_agent() {
        let mut harness = Harness::without_agent("ssh-no-agent");
        assert_eq!(harness.run(&["init"]), 0);
        harness.answer("pw");
        harness.answer("pw");
        assert_eq!(harness.run(&["ssh", "gen", "work"]), 0);
        harness.answer("pw");
        assert_eq!(harness.run(&["ssh", "load"]), 1);
        assert_eq!(
            harness.stderr(),
            "Fatal: no SSH agent available: the ssh-agent service is not running\n"
        );
    }

    #[test]
    fn ssh_export_prints_the_public_line_or_the_private_key() {
        let mut harness = Harness::new("ssh-export");
        assert_eq!(harness.run(&["init"]), 0);
        harness.answer("pw");
        harness.answer("pw");
        assert_eq!(harness.run(&["ssh", "gen", "work"]), 0);
        let public = harness.stdout();

        harness.answer("pw");
        assert_eq!(harness.run(&["ssh", "export", "work", "--public-only"]), 0);
        assert_eq!(harness.stdout(), public);

        harness.answer("pw");
        assert_eq!(harness.run(&["ssh", "export", "work"]), 0);
        let pem = harness.stdout();
        assert!(
            pem.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n"),
            "{pem}"
        );
        assert!(pem.ends_with("-----END OPENSSH PRIVATE KEY-----\n"));
        // …and it parses back into the same key.
        let reparsed = wsecret_ssh::SshKey::from_openssh_private_key(pem.as_bytes()).unwrap();
        assert_eq!(reparsed.public_openssh_line() + "\n", public);
    }

    #[test]
    fn ssh_import_stores_a_key_and_refuses_a_second_copy() {
        let mut harness = Harness::new("ssh-import");
        assert_eq!(harness.run(&["init"]), 0);
        let key = wsecret_ssh::SshKey::generate_ed25519("imported").unwrap();
        let pem = key.to_openssh_private_key_pem().unwrap();
        let path = harness.dir.file("id_ed25519");
        std::fs::write(&path, pem.as_bytes()).unwrap();
        let path_text = path.to_str().unwrap().to_string();

        harness.answer("pw");
        harness.answer("pw");
        assert_eq!(harness.run(&["ssh", "import", "legacy", &path_text]), 0);
        assert!(harness.stdout().starts_with("ssh-ed25519 "));
        assert!(path.exists(), "the source is kept without --shred");

        harness.answer("pw");
        assert_eq!(harness.run(&["ssh", "import", "legacy", &path_text]), 1);
        assert_eq!(harness.stderr(), "Fatal: Secret exists!\n");
    }

    #[test]
    fn ssh_import_shreds_only_after_a_confirmation() {
        let mut harness = Harness::new("ssh-shred");
        assert_eq!(harness.run(&["init"]), 0);
        let key = wsecret_ssh::SshKey::generate_ed25519("shred").unwrap();
        let pem = key.to_openssh_private_key_pem().unwrap();
        let path = harness.dir.file("id_ed25519");
        std::fs::write(&path, pem.as_bytes()).unwrap();
        let path_text = path.to_str().unwrap().to_string();

        // Declined: nothing imported, nothing deleted.
        harness.answer("no");
        assert_eq!(
            harness.run(&["ssh", "import", "k", &path_text, "--shred"]),
            1
        );
        assert!(
            harness
                .stderr()
                .ends_with("Fatal: shredding was not confirmed; nothing was imported or deleted\n"),
            "{}",
            harness.stderr()
        );
        assert!(harness.stderr().contains("warning: --shred will overwrite"));
        assert!(path.exists());
        assert_eq!(harness.blocks(), 1);

        // Confirmed: imported, then overwritten and deleted.
        harness.answer("yes");
        harness.answer("pw");
        harness.answer("pw");
        assert_eq!(
            harness.run(&["ssh", "import", "k", &path_text, "--shred"]),
            0
        );
        assert!(!path.exists(), "the source is gone");
        assert_eq!(harness.blocks(), 2);
    }

    #[test]
    fn ssh_usage_is_printed_for_a_terminal_and_cmd_when_piped() {
        let mut harness = Harness::new("ssh-usage-pipe");
        assert_eq!(harness.run(&["ssh"]), 255);
        assert_eq!(harness.stdout(), "CMD\n");

        let mut harness = Harness::new("ssh-usage-tty");
        harness.term.set_stdout_tty(true);
        assert_eq!(harness.run(&["ssh"]), 255);
        let out = harness.stdout();
        assert!(
            out.contains("  gen             Generate an ed25519 key"),
            "{out}"
        );
        assert!(
            out.contains("  export          Print a stored key"),
            "{out}"
        );

        let mut harness = Harness::new("ssh-usage-sub");
        harness.term.set_stdout_tty(true);
        assert_eq!(harness.run(&["ssh", "gen"]), 255);
        assert_eq!(harness.stdout(), "Usage: ssh gen NAME\n");
        // `argz_help` scans every token (REVIEW-R2 R2-9), so this prints the
        // sub-command table rather than `Usage: ssh gen NAME`.
        assert_eq!(harness.run(&["ssh", "gen", "help"]), 255);
        assert!(
            harness
                .stdout()
                .contains("  gen             Generate an ed25519 key"),
            "{}",
            harness.stdout()
        );
    }

    impl Harness {
        /// Rebuild the app with an `opslimit` policy ceiling (REVIEW-R2 R2-1).
        fn max_opslimit(&mut self, max: Option<u64>) {
            let probe = self.agent.clone();
            self.app = App::new(
                self.store.clone(),
                Box::new(self.term.clone()),
                Box::new(move |_endpoint| Ok(Agent::new(Transport::Fake(probe.clone())))),
            )
            .with_max_opslimit(max);
        }

        /// Rebuild the app with `--non-interactive` (deviation D18).
        fn non_interactive(&mut self, value: bool) {
            let probe = self.agent.clone();
            self.app = App::new(
                self.store.clone(),
                Box::new(self.term.clone()),
                Box::new(move |_endpoint| Ok(Agent::new(Transport::Fake(probe.clone())))),
            )
            .with_non_interactive(value);
        }

        /// Preload an unrelated identity, as if another tool had loaded a key.
        fn agent_push_other(&mut self) {
            let blob = wsecret_ssh::proto::encode_public_blob("ssh-ed25519", &[9u8; 32]).unwrap();
            let fake = std::mem::take(&mut self.agent).with_identity(blob, "user@host");
            self.agent = fake;
            let probe = self.agent.clone();
            self.app = App::new(
                self.store.clone(),
                Box::new(self.term.clone()),
                Box::new(move |_endpoint| Ok(Agent::new(Transport::Fake(probe.clone())))),
            );
        }
    }

    /// Overwrite the header `opslimit` the way a file writer (sync client, backup,
    /// malware) would — SECURITY-R4 R4-04/R4-05 both start from this.
    fn patch_opslimit(store: &std::path::Path, value: u64) {
        let mut raw = std::fs::read(store).unwrap();
        raw[wsecret_core::format::HEADER_OPSLIMIT_OFFSET..wsecret_core::format::HEADER_USED]
            .copy_from_slice(&value.to_le_bytes());
        std::fs::write(store, &raw).unwrap();
    }

    /// SECURITY-R4 R4-01 (the round-4 HIGH): the endpoint a key goes to is never
    /// taken from the environment. The connector is asked for `None` (the default
    /// pipe + service check) unless the user named a pipe **on this command line**.
    #[test]
    fn r4_01_ssh_load_takes_the_endpoint_only_from_an_explicit_agent_flag() {
        use std::cell::RefCell;
        use std::rc::Rc;

        let dir = TestDir::new("r4-01-agent");
        let store = dir.file("store");
        let term = SharedTerm::new(FakeTerm::new());
        let agent = SharedFake::new();
        let probe = agent.clone();
        let seen: Rc<RefCell<Vec<Option<String>>>> = Rc::new(RefCell::new(Vec::new()));
        let recorder = seen.clone();
        let mut app = App::new(
            store.clone(),
            Box::new(term.clone()),
            Box::new(move |endpoint| {
                recorder.borrow_mut().push(endpoint.map(str::to_string));
                Ok(Agent::new(Transport::Fake(probe.clone())))
            }),
        );
        let mut run = |args: &[&str]| {
            term.clear_output();
            let mut argv = vec!["wsecret".to_string()];
            argv.extend(args.iter().map(|arg| arg.to_string()));
            app.run(&argv)
        };
        assert_eq!(run(&["init"]), 0);
        term.push_answer("pw");
        term.push_answer("pw");
        assert_eq!(run(&["ssh", "gen", "work"]), 0);

        // Default: the connector is asked for the default endpoint (None), no
        // matter what the environment says — the resolution lives in
        // `wsecret-ssh::agent::tests::r4_01_*`, and this asserts the CLI never has
        // another source for it.
        term.push_answer("pw");
        assert_eq!(run(&["ssh", "load"]), 0, "{}", term.stderr());
        assert_eq!(seen.borrow().as_slice(), &[None]);
        assert_eq!(agent.public_blobs().len(), 1);

        // An explicit per-invocation endpoint is honoured.
        term.push_answer("pw");
        assert_eq!(
            run(&["ssh", "load", "--agent", r"\\.\pipe\pageant"]),
            0,
            "{}",
            term.stderr()
        );
        assert_eq!(
            seen.borrow().as_slice(),
            &[None, Some(r"\\.\pipe\pageant".to_string())]
        );

        // Names and the flag can be mixed; `--agent=<pipe>` works too.
        term.push_answer("pw");
        assert_eq!(
            run(&["ssh", "load", "work", r"--agent=\\.\pipe\other"]),
            0,
            "{}",
            term.stderr()
        );
        assert_eq!(
            seen.borrow().last(),
            Some(&Some(r"\\.\pipe\other".to_string()))
        );

        // A missing value is a usage error, not a silent default.
        assert_eq!(run(&["ssh", "load", "--agent"]), 255);
        assert!(
            term.stderr().contains("--agent requires a pipe name"),
            "{}",
            term.stderr()
        );
    }

    /// SECURITY-R4 R4-03 (V1-ACCEPTANCE S3): `SECRET_STORE=CON` used to hang the
    /// CLI forever. It is a typed, instant refusal now — no prompt, no open.
    #[test]
    fn r4_03_a_device_store_path_is_refused_instantly() {
        let term = SharedTerm::new(FakeTerm::new());
        let mut app = App::new(
            "CON",
            Box::new(term.clone()),
            Box::new(|_endpoint| Err(wsecret_ssh::Error::AgentUnavailable("unused".to_string()))),
        );
        let started = std::time::Instant::now();
        let rc = app.run(&["wsecret".to_string(), "list".to_string()]);
        assert_eq!(rc, 1);
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        let fatal = term.stderr();
        assert!(fatal.contains("is a device"), "{fatal}");
        assert!(fatal.contains("SECRET_STORE"), "{fatal}");
        assert!(term.prompts().is_empty(), "no passphrase may be asked");

        // `init` on a device is refused too (nothing may be written).
        let term = SharedTerm::new(FakeTerm::new());
        let mut app = App::new("NUL", Box::new(term.clone()), Box::new(|_| unreachable!()));
        assert_eq!(app.run(&["wsecret".to_string(), "init".to_string()]), 1);
        assert!(term.stderr().contains("is a device"), "{}", term.stderr());
    }

    /// SECURITY-R4 R4-04 (V1-ACCEPTANCE S4): a `2^64-1` header is refused in well
    /// under a second, before the KDF and before the prompt; the upstream-legal
    /// 50 000 000 store still opens; `--max-opslimit 0` is "no explicit ceiling"
    /// (R4-16), not "deny everything".
    #[test]
    fn r4_04_a_hostile_opslimit_is_refused_and_max_opslimit_zero_is_not_deny_all() {
        let mut harness = Harness::new("r4-04-hostile");
        harness.init_and_set("k", "v");
        patch_opslimit(&harness.store, u64::MAX);
        let started = std::time::Instant::now();
        assert_eq!(harness.run(&["list"]), 1);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "the refusal must not derive anything: {:?}",
            started.elapsed()
        );
        let fatal = harness.stderr();
        assert!(fatal.contains("opslimit"), "{fatal}");
        assert!(fatal.contains("budget"), "{fatal}");
        assert!(fatal.contains("--max-opslimit"), "{fatal}");
        assert!(
            harness.term.prompts().len() == 2,
            "only the two init prompts happened"
        );

        // An explicit numeric ceiling replaces the budget: naming the value the
        // store holds is consent (and `None` was already tested in R2-1).
        let mut harness = Harness::new("r4-04-explicit");
        assert_eq!(harness.run(&["init", "50000000"]), 0);
        harness.max_opslimit(Some(50_000_000));
        harness.answer("pw");
        harness.answer("pw");
        assert_eq!(harness.run(&["list"]), 0, "{}", harness.stderr());

        // R4-16: `0` means "no explicit ceiling" in both binaries — the time
        // budget (not a deny-all) is what remains in force.
        let mut harness = Harness::new("r4-16-zero");
        harness.max_opslimit(Some(0));
        assert!(harness.app.max_opslimit().is_none());
        assert_eq!(
            harness.app.kdf_budget(),
            Some(wsecret_core::format::DEFAULT_KDF_BUDGET)
        );
        assert_eq!(harness.run(&["init"]), 0, "{}", harness.stderr());
        harness.answer("pw");
        harness.answer("pw");
        assert_eq!(harness.run(&["list"]), 0, "{}", harness.stderr());
    }

    /// SECURITY-R4 R4-05: a store whose header was patched to `opslimit 10000`
    /// succeeds with exit 0 and an empty list — so the *warning* is the only signal,
    /// and it must name the value.
    #[test]
    fn r4_05_a_patched_opslimit_is_named_on_stderr() {
        let mut harness = Harness::new("r4-05-patched");
        harness.init_and_set("b02/entry", "secret");
        patch_opslimit(&harness.store, 10_000);

        harness.answer("pw");
        assert_eq!(harness.run(&["list"]), 0);
        assert_eq!(harness.stdout(), "");
        let warning = harness.stderr();
        assert!(warning.starts_with("warning: "), "{warning}");
        assert!(warning.contains("100"), "{warning}");
        assert!(warning.contains("tampered"), "{warning}");

        // `init 10000` is announced too (the work order's b03 case).
        let mut harness = Harness::new("r4-05-init-low");
        assert_eq!(harness.run(&["init", "10000"]), 0);
        let warning = harness.stderr();
        assert!(warning.contains("100"), "{warning}");
        assert!(warning.contains("below the default"), "{warning}");
    }

    /// SECURITY-R4 R4-09: a new entry may not be stored under the tombstone prefix —
    /// the next write would silently reuse and overwrite it. Upstream's documented
    /// delete idiom (`update KEY DELETED:KEY`) still works.
    #[test]
    fn r4_09_a_deleted_prefix_name_cannot_be_created() {
        let mut harness = Harness::new("r4-09");
        harness.init_and_set("treasure", "gold");
        harness.answer("pw");
        harness.stdin("fake");
        assert_eq!(harness.run(&["set", "DELETED:treasure"]), 1);
        assert!(
            harness.stderr().contains("DELETED:"),
            "{}",
            harness.stderr()
        );
        assert_eq!(harness.blocks(), 2, "nothing may be written");

        // `new` and `renew` refuse it as well.
        harness.answer("pw");
        assert_eq!(harness.run(&["new", "DELETED:x"]), 1);
        harness.answer("pw");
        assert_eq!(harness.run(&["renew", "DELETED:x"]), 1);

        // The documented delete still works, and the tombstone still shows up.
        harness.answer("pw");
        assert_eq!(harness.run(&["update", "treasure", "DELETED:treasure"]), 0);
        harness.answer("pw");
        assert_eq!(harness.run(&["list"]), 0);
        assert_eq!(harness.stdout(), "DELETED:treasure\n");
    }

    /// SECURITY-R4 R4-07 (the cheap half): a duplicated/replayed block makes a name
    /// appear twice, which a store written by wsecret never does. stdout keeps
    /// upstream's bytes; the alarm goes to stderr.
    #[test]
    fn r4_07_a_duplicated_block_is_called_out() {
        let mut harness = Harness::new("r4-07-dup");
        harness.init_and_set("alpha", "one");
        let raw = std::fs::read(&harness.store).unwrap();
        let mut duplicated = raw.clone();
        duplicated.extend_from_slice(&raw[512..1024]);
        std::fs::write(&harness.store, &duplicated).unwrap();

        harness.answer("pw");
        assert_eq!(harness.run(&["list"]), 0);
        assert_eq!(harness.stdout(), "alpha\nalpha\n");
        let warning = harness.stderr();
        assert!(warning.contains("more than once"), "{warning}");
        assert!(warning.contains("tampered"), "{warning}");
    }
}
