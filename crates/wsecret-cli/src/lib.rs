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
//! | `255` | an `argz` usage error, and the `help` protocol |
//!
//! `argz` errors keep upstream's wording and go to stderr (`Option x is
//! unknown`, `Option x is not compatible with y`, `Option opslimit must be a
//! number greater than or equal to 100`, …). The `Fatal: ` format is documented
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
//! # Environment
//!
//! | variable | meaning |
//! |---|---|
//! | `SECRET_STORE` | store path; default `%USERPROFILE%\.secret` |
//! | `SECRET_NO_CONSOLE` | never open `CONIN$`/`CONOUT$`; prompts read stdin (CI, tests) |
//! | `SECRET_FORCE_TTY` | treat stdout as a terminal (`docs/WINDOWS-MAPPING.md` §3.5) |
//! | `WSECRET_SSH_AUTH_SOCK` | explicit agent endpoint override; `SSH_AUTH_SOCK` is ignored (D16) |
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
}

impl fmt::Debug for App {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("App")
            .field("store_path", &self.store_path)
            .field("term", &self.term)
            .finish_non_exhaustive()
    }
}

impl App {
    /// Build an `App` around an explicit store path, terminal and agent connector.
    pub fn new(store_path: impl Into<PathBuf>, term: Box<dyn Term>, connect: Connector) -> App {
        App {
            store_path: store_path.into(),
            term,
            connect,
        }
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
        let input = self.term.prompt(prompt, PASSPHRASE_MAX)?;
        if input.is_empty() {
            return Err(Failure::Abort);
        }
        Ok(input)
    }

    /// Open the SSH agent through the injected connector.
    pub(crate) fn connect_agent(&mut self) -> Result<Agent<Transport>, Failure> {
        (self.connect)().map_err(|error| Failure::Fatal(Error::Ssh(error)))
    }

    /// Parse and run one command line (`argv[0]` is the program name).
    ///
    /// This is upstream `main`: no arguments prints the table and succeeds, then
    /// `argz_main` decides.
    pub fn dispatch(&mut self, argv: &[String]) -> Outcome {
        if argv.len() <= 1 {
            argz::print_table(self, commands::TOP_TABLE)?;
            return Ok(0);
        }
        argz::argz_main(self, argv, commands::TOP_TABLE)
    }

    /// Run a command line and return the process exit code.
    ///
    /// Negative `argz` results become 255 (`docs/WINDOWS-MAPPING.md` §4.4),
    /// [`Failure::Abort`] becomes 0, and a fatal error is printed here — and only
    /// here — as `Fatal: <message>`.
    pub fn run(&mut self, argv: &[String]) -> i32 {
        match self.dispatch(argv) {
            Ok(code) if code < 0 => 255,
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
        Box::new(transport::connect_default),
    );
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
                Box::new(move || Ok(Agent::new(Transport::Fake(probe.clone())))),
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
                Box::new(|| {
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
        assert_eq!(out.lines().count(), 11);
        assert!(harness.stderr().is_empty());
    }

    #[test]
    fn a_help_token_prints_the_table_and_exits_255() {
        let mut harness = Harness::new("help");
        assert_eq!(harness.run(&["help"]), 255);
        assert!(harness.stdout().contains("  list            "));
        assert!(harness.stderr().is_empty());

        // `init help` also prints the option table, like upstream's nested argz.
        let mut harness = Harness::new("help-init");
        assert_eq!(harness.run(&["init", "help"]), 255);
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
        assert_eq!(&raw[33..41], &10_000u64.to_le_bytes(), "default opslimit");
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
            "Option opslimit must be a number greater than or equal to 100\n"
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

    /// SECURITY-R1 H-01 (deviation D13): a count this build would refuse to derive
    /// with must be refused at `init`, not baked into a store nobody can open.
    #[test]
    fn sec_r1_h01_init_refuses_an_opslimit_above_the_limit() {
        let mut harness = Harness::new("opslimit-max");
        let started = std::time::Instant::now();
        assert_eq!(harness.run(&["init", "16777217"]), 1);
        assert!(
            harness.stderr().contains("above this build's limit"),
            "{}",
            harness.stderr()
        );
        assert_eq!(harness.size(), 0, "nothing may be created");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "the rejection must not derive anything"
        );

        // The largest accepted value is created (and stays openable).
        let mut harness = Harness::new("opslimit-max-ok");
        assert_eq!(harness.run(&["init", "16777216"]), 0);
        assert_eq!(harness.size(), BLOCK as u64);
    }

    #[test]
    fn init_refuses_to_overwrite_and_never_prompts() {
        let mut harness = Harness::new("init-twice");
        assert_eq!(harness.run(&["init"]), 0);
        assert_eq!(harness.run(&["init"]), 1);
        assert_eq!(harness.stderr(), "Fatal: the secret store already exists\n");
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
        assert_eq!(harness.stderr(), "Fatal: secret not found\n");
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
            "Fatal: secret already exists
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
        assert_eq!(harness.stderr(), "Fatal: secret already exists\n");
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
        assert_eq!(harness.stderr(), "Fatal: passphrases don't match\n");
        assert_eq!(harness.blocks(), 1);
    }

    #[test]
    fn a_wrong_passphrase_on_a_populated_store_says_not_found() {
        let mut harness = Harness::new("wrong-pass");
        harness.init_and_set("gmail", "hunter2");
        harness.answer("nope");
        assert_eq!(harness.run(&["show", "gmail"]), 1);
        assert_eq!(harness.stderr(), "Fatal: secret not found\n");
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
        assert_eq!(harness.stderr(), "Fatal: secret already exists\n");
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
        assert_eq!(harness.stderr(), "Fatal: secret already exists\n");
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
        assert_eq!(harness.run(&["ssh", "gen", "help"]), 255);
        assert_eq!(harness.stdout(), "Usage: ssh gen NAME\n");
    }

    impl Harness {
        /// Preload an unrelated identity, as if another tool had loaded a key.
        fn agent_push_other(&mut self) {
            let blob = wsecret_ssh::proto::encode_public_blob("ssh-ed25519", &[9u8; 32]).unwrap();
            let fake = std::mem::take(&mut self.agent).with_identity(blob, "user@host");
            self.agent = fake;
            let probe = self.agent.clone();
            self.app = App::new(
                self.store.clone(),
                Box::new(self.term.clone()),
                Box::new(move || Ok(Agent::new(Transport::Fake(probe.clone())))),
            );
        }
    }
}
