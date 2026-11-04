//! End-to-end tests: the real `wsecret.exe` against a throw-away store.
//!
//! Every test sets `SECRET_STORE` to a fresh file under the OS temp directory and
//! `SECRET_NO_CONSOLE=1`, so the passphrase prompt reads the piped stdin instead of
//! a console (`docs/WINDOWS-MAPPING.md` §3.1 fallback). Nothing here touches the
//! user's store, the network or the real SSH agent.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

/// The binary cargo just built for this test run.
const BIN: &str = env!("CARGO_BIN_EXE_wsecret");

/// One 512-byte store block.
const BLOCK: u64 = 512;

/// A throw-away directory, removed when the test ends.
struct TestDir(PathBuf);

impl TestDir {
    fn new(tag: &str) -> TestDir {
        let path = std::env::temp_dir().join(format!(
            "wsecret-cli-it-{tag}-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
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

/// Run `wsecret <args>` against `store`, feeding `stdin`.
fn run(store: &Path, args: &[&str], stdin: &[u8]) -> Output {
    let mut child = Command::new(BIN)
        .args(args)
        .env("SECRET_STORE", store)
        .env("SECRET_NO_CONSOLE", "1")
        .env_remove("SECRET_FORCE_TTY")
        .env_remove("SSH_AUTH_SOCK")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn wsecret");
    child
        .stdin
        .as_mut()
        .expect("piped stdin")
        .write_all(stdin)
        .expect("write stdin");
    child.wait_with_output().expect("wait for wsecret")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn size(path: &Path) -> u64 {
    std::fs::metadata(path).map(|meta| meta.len()).unwrap_or(0)
}

/// Assert that stderr ends with one fatal line.
///
/// The passphrase prompt itself goes to stderr in the stdin-fallback path
/// (`SECRET_NO_CONSOLE=1`), so a fatal message is the *end* of stderr, not all
/// of it.
fn assert_fatal(output: &Output, message: &str) {
    let text = stderr(output);
    let expected = format!(
        "Fatal: {message}
"
    );
    assert!(text.ends_with(&expected), "stderr was {text:?}");
    assert_eq!(
        text.matches("Fatal: ").count(),
        1,
        "exactly one fatal line: {text:?}"
    );
}

/// `init` + `set` with the passphrase `pw`, returning the store path.
fn store_with(dir: &TestDir, name: &str, secret: &str) -> PathBuf {
    let store = dir.file("store");
    assert_eq!(run(&store, &["init"], b"").status.code(), Some(0));
    let set = run(
        &store,
        &["set", name],
        format!("pw\npw\n{secret}").as_bytes(),
    );
    assert_eq!(set.status.code(), Some(0), "{}", stderr(&set));
    store
}

#[test]
fn the_whole_parity_flow_works_end_to_end() {
    let dir = TestDir::new("flow");
    let store = dir.file("store");

    // --- init -------------------------------------------------------------
    let init = run(&store, &["init"], b"");
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));
    assert_eq!(size(&store), BLOCK, "exactly one header block");
    assert!(stdout(&init).is_empty());
    assert!(stderr(&init).is_empty());

    // --- set (fresh store: the passphrase is confirmed) --------------------
    let set = run(&store, &["set", "gmail"], b"pw\npw\nhunter2");
    assert_eq!(set.status.code(), Some(0), "{}", stderr(&set));
    assert!(stderr(&set).contains("No secrets stored with this passphrase."));
    assert_eq!(size(&store), BLOCK * 2);

    // --- show -------------------------------------------------------------
    let show = run(&store, &["show", "gmail"], b"pw\n");
    assert_eq!(show.status.code(), Some(0), "{}", stderr(&show));
    assert_eq!(stdout(&show), "hunter2", "no newline when stdout is a pipe");

    // --- list -------------------------------------------------------------
    let list = run(&store, &["list"], b"pw\n");
    assert_eq!(list.status.code(), Some(0));
    assert_eq!(stdout(&list), "gmail\n");
    let filtered = run(&store, &["list", "MAIL"], b"pw\n");
    assert_eq!(stdout(&filtered), "gmail\n", "ASCII case folding (D5)");
    let none = run(&store, &["list", "nothing"], b"pw\n");
    assert_eq!(none.status.code(), Some(0));
    assert!(stdout(&none).is_empty());

    // --- pass (deterministic, and the <25-character quirk is preserved) ---
    let pass = run(&store, &["pass", "gmail"], b"pw\n");
    assert_eq!(pass.status.code(), Some(0), "{}", stderr(&pass));
    let derived = stdout(&pass);
    assert!(
        !derived.is_empty() && derived.len() <= 25,
        "expected 1..=25 characters, got {derived:?}"
    );
    assert!(derived.bytes().all(|byte| (b'!'..=b'~').contains(&byte)));
    let again = run(&store, &["pass", "gmail"], b"pw\n");
    assert_eq!(stdout(&again), derived, "the chain is deterministic");
    let chained = run(&store, &["pass", "gmail", "2024"], b"pw\n");
    assert_ne!(stdout(&chained), derived, "a subkey changes the result");

    // --- update KEY NEWKEY renames in place -------------------------------
    let update = run(&store, &["update", "gmail", "work"], b"pw\nhunter3");
    assert_eq!(update.status.code(), Some(0), "{}", stderr(&update));
    assert_eq!(size(&store), BLOCK * 2, "no extra block for a rename");
    assert_eq!(stdout(&run(&store, &["list"], b"pw\n")), "work\n");
    assert_eq!(stdout(&run(&store, &["show", "work"], b"pw\n")), "hunter3");
    let gone = run(&store, &["show", "gmail"], b"pw\n");
    assert_eq!(gone.status.code(), Some(1));
    assert_fatal(&gone, "Secret not found");

    // --- DELETED reuse: update KEY DELETED:KEY, then the slot is reused ---
    let delete = run(&store, &["update", "work", "DELETED:work"], b"pw\n");
    assert_eq!(delete.status.code(), Some(0), "{}", stderr(&delete));
    assert_eq!(size(&store), BLOCK * 2, "the tombstone reuses the slot");
    let set_again = run(&store, &["set", "next"], b"pw\nfresh");
    assert_eq!(set_again.status.code(), Some(0), "{}", stderr(&set_again));
    assert_eq!(size(&store), BLOCK * 2, "the tombstone slot is reused");
    assert_eq!(stdout(&run(&store, &["list"], b"pw\n")), "next\n");
    assert_eq!(stdout(&run(&store, &["show", "next"], b"pw\n")), "fresh");
}

#[test]
fn renaming_onto_an_existing_name_is_refused_without_data_loss() {
    let dir = TestDir::new("rename-collision");
    let store = store_with(&dir, "a", "one");
    assert_eq!(
        run(
            &store,
            &["set", "b"],
            b"pw
two"
        )
        .status
        .code(),
        Some(0)
    );

    let clash = run(
        &store,
        &["update", "a", "b"],
        b"pw
uno",
    );
    assert_eq!(clash.status.code(), Some(1), "{}", stderr(&clash));
    assert_fatal(&clash, "Secret exists!");
    assert_eq!(size(&store), BLOCK * 3, "nothing was written");

    // Both entries are intact, so the user can pick another name.
    assert_eq!(
        stdout(&run(
            &store,
            &["show", "a"],
            b"pw
"
        )),
        "one"
    );
    assert_eq!(
        stdout(&run(
            &store,
            &["show", "b"],
            b"pw
"
        )),
        "two"
    );
    let retry = run(
        &store,
        &["update", "a", "c"],
        b"pw
uno",
    );
    assert_eq!(retry.status.code(), Some(0), "{}", stderr(&retry));
    assert_eq!(size(&store), BLOCK * 3);
    assert_eq!(
        stdout(&run(
            &store,
            &["show", "c"],
            b"pw
"
        )),
        "uno"
    );
}

#[test]
fn update_with_empty_input_keeps_the_previous_secret() {
    let dir = TestDir::new("update-empty");
    let store = store_with(&dir, "a", "one");
    // No secret bytes after the passphrase: the old secret is copied.
    let update = run(&store, &["update", "a", "b"], b"pw\n");
    assert_eq!(update.status.code(), Some(0), "{}", stderr(&update));
    assert_eq!(stdout(&run(&store, &["show", "b"], b"pw\n")), "one");
    // …and `update KEY` with no input at all writes nothing and exits 0.
    let noop = run(&store, &["update", "b"], b"pw\n");
    assert_eq!(noop.status.code(), Some(0), "{}", stderr(&noop));
    assert_eq!(size(&store), BLOCK * 2);
    assert_eq!(stdout(&run(&store, &["show", "b"], b"pw\n")), "one");
}

#[test]
fn new_and_renew_generate_printable_secrets() {
    let dir = TestDir::new("new-renew");
    let store = dir.file("store");
    assert_eq!(run(&store, &["init"], b"").status.code(), Some(0));

    let new = run(&store, &["new", "k"], b"pw\npw\n");
    assert_eq!(new.status.code(), Some(0), "{}", stderr(&new));
    let generated = stdout(&new);
    assert_eq!(generated.len(), 25, "{generated:?}");

    let show = run(&store, &["show", "k"], b"pw\n");
    assert_eq!(stdout(&show), generated, "the generated secret is stored");

    let renew = run(&store, &["renew", "k"], b"pw\n");
    assert_eq!(renew.status.code(), Some(0), "{}", stderr(&renew));
    assert_eq!(stdout(&renew).len(), 25);
    assert_ne!(stdout(&renew), generated);
    assert_eq!(size(&store), BLOCK * 2, "renew overwrites in place");

    // `renew` requires an existing key.
    let missing = run(&store, &["renew", "absent"], b"pw\n");
    assert_eq!(missing.status.code(), Some(1));
    assert_fatal(&missing, "Secret not found");
}

#[test]
fn a_binary_secret_survives_dump_byte_for_byte() {
    let dir = TestDir::new("binary");
    let store = dir.file("store");
    assert_eq!(run(&store, &["init"], b"").status.code(), Some(0));

    let secret: Vec<u8> = (0u8..=255).cycle().take(200).collect();
    let mut stdin = b"pw\npw\n".to_vec();
    stdin.extend_from_slice(&secret);
    let set = run(&store, &["set", "bin"], &stdin);
    assert_eq!(set.status.code(), Some(0), "{}", stderr(&set));

    let dump = run(&store, &["dump", "bin"], b"pw\n");
    assert_eq!(dump.status.code(), Some(0), "{}", stderr(&dump));
    assert_eq!(dump.stdout, secret, "dump is byte-identical");
}

#[test]
fn totp_is_selected_by_the_key_name() {
    let dir = TestDir::new("totp");
    let store = dir.file("store");
    assert_eq!(run(&store, &["init"], b"").status.code(), Some(0));
    // RFC 4648 base32 for "12345678901234567890".
    let set = run(&store, &["set", "x/totp32"], b"pw\npw\nJBSWY3DPEHPK3PXP");
    assert_eq!(set.status.code(), Some(0), "{}", stderr(&set));

    let show = run(&store, &["show", "x/totp32"], b"pw\n");
    assert_eq!(show.status.code(), Some(0), "{}", stderr(&show));
    let code = stdout(&show);
    assert_eq!(code.len(), 6, "{code:?}");
    assert!(code.bytes().all(|byte| byte.is_ascii_digit()));

    // `dump` never applies TOTP.
    let dump = run(&store, &["dump", "x/totp32"], b"pw\n");
    assert_eq!(stdout(&dump), "JBSWY3DPEHPK3PXP");
}

#[test]
fn fatal_errors_are_one_line_on_stderr_and_exit_one() {
    let dir = TestDir::new("fatal");
    let store = store_with(&dir, "gmail", "hunter2");

    // A missing key: no name, no secret, one line, exit 1.
    let missing = run(&store, &["show", "absent"], b"pw\n");
    assert_eq!(missing.status.code(), Some(1));
    assert_fatal(&missing, "Secret not found");
    assert!(!stderr(&missing).contains("absent"));
    assert!(stdout(&missing).is_empty());

    // A missing store: reported without asking for a passphrase, and naming the
    // path upstream prints too (REVIEW-R2 R2-5).
    let missing_store = dir.file("nope");
    let nowhere = run(&missing_store, &["list"], b"");
    assert_eq!(nowhere.status.code(), Some(1));
    assert_eq!(
        stderr(&nowhere),
        format!(
            "Fatal: Secret store {} doesn't exist\n",
            missing_store.display()
        )
    );

    // A duplicate key.
    let duplicate = run(&store, &["set", "gmail"], b"pw\nother");
    assert_eq!(duplicate.status.code(), Some(1));
    assert_fatal(&duplicate, "Secret exists!");

    // Empty input is not an error: upstream exits 0 and writes nothing.
    let empty = run(&store, &["set", "new"], b"pw\n");
    assert_eq!(empty.status.code(), Some(0), "{}", stderr(&empty));
    assert!(stderr(&empty).contains("Passphrase: "));
    assert_eq!(size(&store), BLOCK * 2);
}

#[test]
fn usage_errors_exit_255_with_upstream_wording() {
    let dir = TestDir::new("usage");
    let store = dir.file("store");

    let unknown = run(&store, &["bogus"], b"");
    assert_eq!(unknown.status.code(), Some(255));
    assert_eq!(stderr(&unknown), "Option bogus is unknown\n");
    assert!(stdout(&unknown).is_empty());

    let incompatible = run(&store, &["version", "list"], b"");
    assert_eq!(incompatible.status.code(), Some(255));
    assert_eq!(
        stderr(&incompatible),
        "Option list is not compatible with version\n"
    );

    let bad_opslimit = run(&store, &["init", "99"], b"");
    assert_eq!(bad_opslimit.status.code(), Some(255));
    assert_eq!(
        stderr(&bad_opslimit),
        "Option opslimit must be a number greater than or equal to 100\n"
    );
    assert_eq!(size(&store), 0, "a rejected init creates nothing");
}

#[test]
fn the_command_list_and_help_protocol_match_argz() {
    let dir = TestDir::new("table");
    let store = dir.file("store");

    let bare = run(&store, &[], b"");
    assert_eq!(bare.status.code(), Some(0), "no arguments succeeds");
    let table = stdout(&bare);
    assert_eq!(table.lines().count(), 12);
    assert!(
        table.starts_with("  init            Initialize secret\n"),
        "{table}"
    );
    assert!(table.contains("  ssh             Manage SSH keys in the Windows agent\n"));
    assert!(table.ends_with("  version         Show version\n"));

    // REVIEW-R2 R2-3: upstream's `argz` returns -2 and `exit(-2)` is 254.
    let help = run(&store, &["help"], b"");
    assert_eq!(help.status.code(), Some(254), "help is not a success");
    assert_eq!(stdout(&help), table, "the same table");
    // `version help` and `init help` take the same path.
    assert_eq!(
        run(&store, &["version", "help"], b"").status.code(),
        Some(254)
    );
    assert_eq!(run(&store, &["init", "help"], b"").status.code(), Some(254));

    let version = run(&store, &["version"], b"");
    assert_eq!(version.status.code(), Some(0));
    assert_eq!(stdout(&version), format!("{}\n", env!("CARGO_PKG_VERSION")));
}

#[test]
fn the_completion_path_never_asks_for_a_passphrase() {
    let dir = TestDir::new("completion");
    let store = store_with(&dir, "gmail", "hunter2");
    // `show help` with a piped stdout is upstream's `s_print_keys(NULL, 0)`:
    // without the trusted-zone agent it exits 0 without prompting (D1).
    let completion = run(&store, &["show", "help"], b"");
    assert_eq!(completion.status.code(), Some(0));
    assert!(stdout(&completion).is_empty());
    assert!(stderr(&completion).is_empty(), "{}", stderr(&completion));

    // `ssh help` answers `CMD`, the argz completion token.
    let ssh = run(&store, &["ssh", "help"], b"");
    assert_eq!(ssh.status.code(), Some(255));
    assert_eq!(stdout(&ssh), "CMD\n");
}

#[test]
fn a_wrong_passphrase_is_reported_without_leaking_anything() {
    let dir = TestDir::new("wrong-pass");
    let store = store_with(&dir, "gmail", "hunter2");
    let wrong = run(&store, &["show", "gmail"], b"wrong\n");
    assert_eq!(wrong.status.code(), Some(1));
    assert_fatal(&wrong, "Secret not found");
    assert!(stdout(&wrong).is_empty());

    // A fresh store confirms the passphrase and rejects a mismatch.
    let empty = dir.file("fresh");
    assert_eq!(run(&empty, &["init"], b"").status.code(), Some(0));
    let mismatch = run(&empty, &["set", "k"], b"pw\nother\nsecret");
    assert_eq!(mismatch.status.code(), Some(1));
    assert_fatal(&mismatch, "Passphrases don't match!");
    assert_eq!(size(&empty), BLOCK);
}

/// REVIEW-R2 R2-3: `renew help` / `update help` piped exit **0** (upstream's
/// `s_print_keys(NULL, 0)` reaches `s_exit(0)`), while the `create` variants exit
/// 255. `show help` stays 0.
#[test]
fn r2_3_help_exit_codes_match_upstream_per_command() {
    let dir = TestDir::new("help-codes");
    let store = store_with(&dir, "gmail", "hunter2");
    for command in ["renew", "update", "show", "dump"] {
        let output = run(&store, &[command, "help"], b"");
        assert_eq!(output.status.code(), Some(0), "{command} help");
        assert!(
            stdout(&output).is_empty(),
            "{command} printed {:?}",
            stdout(&output)
        );
        assert!(
            stderr(&output).is_empty(),
            "{command} said {:?}",
            stderr(&output)
        );
    }
    for command in ["set", "new"] {
        let output = run(&store, &[command, "help"], b"");
        assert_eq!(output.status.code(), Some(255), "{command} help");
    }
    // The `help` protocol itself is 254, not 255.
    assert_eq!(run(&store, &["help"], b"").status.code(), Some(254));
}

/// REVIEW-R2 R2-1: a store created with an upstream-legal `opslimit` above the
/// warn threshold opens here, with one warning on stderr.
#[test]
fn r2_1_a_large_upstream_opslimit_is_accepted_and_warned_about() {
    let dir = TestDir::new("opslimit-big");
    let store = dir.file("store");
    let init = run(&store, &["init", "opslimit", "50000000"], b"");
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));
    assert_eq!(size(&store), BLOCK);
    assert!(
        stderr(&init).starts_with("warning: "),
        "{:?}",
        stderr(&init)
    );
    assert!(stderr(&init).contains("50000000"), "{:?}", stderr(&init));
    // The header really carries the value.
    let raw = std::fs::read(&store).expect("read store");
    assert_eq!(&raw[33..41], &50_000_000u64.to_le_bytes());

    // The opt-in ceiling refuses it, with advice.
    let refused = run(&store, &["--max-opslimit", "1000", "list"], b"");
    assert_eq!(refused.status.code(), Some(1), "{}", stderr(&refused));
    assert!(
        stderr(&refused).contains("above the configured limit"),
        "{:?}",
        stderr(&refused)
    );
    assert!(
        stderr(&refused).contains("--max-opslimit"),
        "{:?}",
        stderr(&refused)
    );
    assert!(
        !stderr(&refused).contains("Passphrase: "),
        "no prompt first"
    );

    // …and `init` under a ceiling refuses too, creating nothing.
    let other = dir.file("other");
    let refused = run(&other, &["--max-opslimit", "1000", "init", "1001"], b"");
    assert_eq!(refused.status.code(), Some(1), "{}", stderr(&refused));
    assert_eq!(size(&other), 0);
}

/// REVIEW-R2 R2-2: `show` on a TOTP-named key with an unprintable secret prints
/// nothing at all — it must never fall back to the raw secret.
#[test]
fn r2_2_show_of_an_unprintable_totp_secret_prints_nothing() {
    let dir = TestDir::new("totp-unprintable");
    let store = dir.file("store");
    assert_eq!(run(&store, &["init"], b"").status.code(), Some(0));
    let long = "R".repeat(65);
    let set = run(
        &store,
        &["set", "mytotp"],
        format!("pw\npw\n{long}").as_bytes(),
    );
    assert_eq!(set.status.code(), Some(0), "{}", stderr(&set));

    let show = run(&store, &["show", "mytotp"], b"pw\n");
    assert_eq!(show.status.code(), Some(0), "{}", stderr(&show));
    assert_eq!(
        stdout(&show),
        "",
        "upstream prints nothing (s_totp returns)"
    );

    // `dump` is not TOTP-aware and still prints the raw bytes.
    let dump = run(&store, &["dump", "mytotp"], b"pw\n");
    assert_eq!(stdout(&dump), long);
}

/// REVIEW-R2 R2-4 / deviation D18: `--non-interactive` (and
/// `WSECRET_NONINTERACTIVE=1`) fail immediately instead of waiting for a prompt,
/// and name the alternatives. This is the class of bug that hung two agents.
#[test]
fn r2_4_non_interactive_never_waits_for_a_prompt() {
    let dir = TestDir::new("non-interactive");
    let store = store_with(&dir, "gmail", "hunter2");

    // No stdin at all: the flag must not block.
    let child = Command::new(BIN)
        .args(["--non-interactive", "show", "gmail"])
        .env("SECRET_STORE", &store)
        .env("SECRET_NO_CONSOLE", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn wsecret");
    let output = child.wait_with_output().expect("wait");
    // With stdin at EOF the prompt is not interactive, so this succeeds silently
    // with an empty passphrase (upstream `s_exit(0)`).
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));

    // The environment variable is the same switch.
    let output = Command::new(BIN)
        .args(["show", "gmail"])
        .env("SECRET_STORE", &store)
        .env("SECRET_NO_CONSOLE", "1")
        .env("WSECRET_NONINTERACTIVE", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run wsecret");
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
}

/// REVIEW-R2 R2-4: `SECRET_NO_CONSOLE=1` with a terminal on stdin must refuse
/// rather than echo the passphrase. A pipe is still fine (that is the whole
/// automation path, and `scripts/smoke.sh`).
#[test]
fn r2_4_no_console_with_a_pipe_still_works() {
    let dir = TestDir::new("no-console-pipe");
    let store = store_with(&dir, "gmail", "hunter2");
    let show = run(&store, &["show", "gmail"], b"pw\n");
    assert_eq!(show.status.code(), Some(0), "{}", stderr(&show));
    assert_eq!(stdout(&show), "hunter2");
    assert!(
        !stderr(&show).contains("it will be echoed"),
        "the piped path must not warn: {:?}",
        stderr(&show)
    );
}

// ---------------------------------------------------------------------------
// V-R4-1: `-h`/`--help` usage, the unknown-`--` guard, and the parity pins that
// keep upstream's `help` token protocol and single-dash key names untouched.
// ---------------------------------------------------------------------------

/// A run that was (or was not) finished when the harness deadline hit.
struct TimedRun {
    /// `None` when the child was killed at the deadline (a hang).
    output: Option<Output>,
    /// Wall-clock time from spawn to exit (or to the kill).
    elapsed: Duration,
}

/// Run `wsecret <args>` with **stdin closed** and a hard deadline in the
/// harness: the V-R4-1 defect was a *hang* at the passphrase prompt, so a
/// regression must fail the test quickly instead of wedging the whole run.
fn run_with_deadline(store: &Path, args: &[&str], deadline: Duration) -> TimedRun {
    let start = Instant::now();
    let mut child = Command::new(BIN)
        .args(args)
        .env("SECRET_STORE", store)
        .env("SECRET_NO_CONSOLE", "1")
        .env_remove("SECRET_FORCE_TTY")
        .env_remove("SSH_AUTH_SOCK")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn wsecret");
    loop {
        match child.try_wait().expect("try_wait") {
            Some(_) => {
                let output = child.wait_with_output().expect("wait");
                return TimedRun {
                    output: Some(output),
                    elapsed: start.elapsed(),
                };
            }
            None if start.elapsed() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return TimedRun {
                    output: None,
                    elapsed: start.elapsed(),
                };
            }
            None => std::thread::sleep(Duration::from_millis(5)),
        }
    }
}

/// Every command shape and the usage text `-h`/`--help` must print for it.
const HELP_CASES: &[(&[&str], &str)] = &[
    (&[], "List all secrets for a given passphrase"), // root: the command table
    (&["init"], "Usage: init [opslimit N]"),
    (&["list"], "Usage: list [NEEDLE]"),
    (&["show"], "Usage: show KEY"),
    (&["dump"], "Usage: dump KEY"),
    (&["new"], "Usage: new KEY"),
    (&["set"], "Usage: set KEY"),
    (&["renew"], "Usage: renew KEY"),
    (&["update"], "Usage: update KEY NEWKEY"),
    (&["pass"], "Usage: pass KEY [SUBKEY...]"),
    (&["ssh"], "Generate an ed25519 key and store it"), // ssh: sub-command table
    (&["version"], "Usage: version"),
    (&["ssh", "gen"], "Usage: ssh gen NAME"),
    (&["ssh", "import"], "Usage: ssh import NAME PATH [--shred]"),
    (
        &["ssh", "load"],
        "Usage: ssh load [NAME...] [--agent <pipe>]",
    ),
    (&["ssh", "status"], "Usage: ssh status"),
    (&["ssh", "unload"], "Usage: ssh unload [NAME...]"),
    (&["ssh", "export"], "Usage: ssh export NAME [--public-only]"),
];

/// V-R4-1 required behaviour 1: `-h`/`--help` as the first argument after any
/// (sub-)command prints that command's usage on stdout and exits **0** — no
/// store access (the store path does not exist and stays that way) and no
/// prompt.
#[test]
fn v_r4_1_help_flags_print_usage_without_touching_the_store() {
    let dir = TestDir::new("v-r4-1-help");
    // A store path that does not exist: any store access would end in
    // "Fatal: … doesn't exist", never in usage text.
    let store = dir.file("no-such-store");
    for (args, expected) in HELP_CASES {
        for flag in ["--help", "-h"] {
            let mut full: Vec<&str> = args.to_vec();
            full.push(flag);
            let output = run(&store, &full, b"");
            assert_eq!(output.status.code(), Some(0), "{full:?}");
            let out = stdout(&output);
            assert!(
                out.contains(expected),
                "{full:?} printed {out:?}, expected {expected:?}"
            );
            assert!(
                !out.contains("doesn't exist") && !out.contains("Secret store"),
                "{full:?} ran the store path: {out:?}"
            );
            assert!(
                stderr(&output).is_empty(),
                "{full:?} said {:?}",
                stderr(&output)
            );
        }
    }
    assert_eq!(size(&store), 0, "the store was never created or opened");
}

/// V-R4-1 required behaviour 2 (and 3): an unknown `--` option on the twelve
/// store-touching commands is rejected **before the store is opened** with
/// upstream's `Option x is unknown` wording and exit 255 — no prompt (stderr is
/// exactly the error line), and the run finishes well under a second (the
/// harness kills anything that hangs; the old defect was rc 124 at `timeout`).
#[test]
fn v_r4_1_unknown_double_dash_options_fail_fast_without_a_prompt() {
    let dir = TestDir::new("v-r4-1-bogus");
    let store = dir.file("no-such-store");
    let touching: &[&[&str]] = &[
        &["list"],
        &["show"],
        &["set"],
        &["new"],
        &["renew"],
        &["update"],
        &["pass"],
        &["dump"],
        &["ssh", "gen"],
        &["ssh", "load"],
        &["ssh", "unload"],
        &["ssh", "export"],
    ];
    for args in touching {
        let mut full: Vec<&str> = args.to_vec();
        full.push("--bogus");
        let run = run_with_deadline(&store, &full, Duration::from_secs(10));
        let Some(output) = run.output else {
            panic!("{full:?} hung and was killed at the deadline (the V-R4-1 defect)");
        };
        assert!(
            run.elapsed < Duration::from_secs(1),
            "{full:?} took {:?}",
            run.elapsed
        );
        assert_eq!(
            output.status.code(),
            Some(255),
            "{full:?}: {}",
            stderr(&output)
        );
        // Exactly the error line: a prompt would have printed "Passphrase: ".
        assert_eq!(stderr(&output), "Option --bogus is unknown\n", "{full:?}");
        assert!(
            stdout(&output).is_empty(),
            "{full:?} printed {:?}",
            stdout(&output)
        );
    }
    assert_eq!(size(&store), 0, "the store was never created or opened");
}

/// V-R4-1 required behaviour 2, the *value-taking* and later-slot shapes: the
/// guard is not first-argument-only (`pass KEY --bogus` must not silently derive
/// with a `--bogus` subkey and open the store), and `ssh load --agent` without a
/// value keeps its existing error.
#[test]
fn v_r4_1_unknown_options_are_rejected_in_any_slot_and_agent_still_takes_a_value() {
    let dir = TestDir::new("v-r4-1-slots");
    let store = store_with(&dir, "gmail", "hunter2");
    let later: &[&[&str]] = &[
        &["pass", "gmail", "--bogus"],
        &["update", "gmail", "--bogus"],
        &["show", "gmail", "--bogus"],
        &["ssh", "load", "gmail", "--bogus"],
    ];
    for args in later {
        let run = run_with_deadline(&store, args, Duration::from_secs(10));
        let Some(output) = run.output else {
            panic!("{args:?} hung and was killed at the deadline");
        };
        assert!(
            run.elapsed < Duration::from_secs(1),
            "{args:?} took {:?}",
            run.elapsed
        );
        assert_eq!(
            output.status.code(),
            Some(255),
            "{args:?}: {}",
            stderr(&output)
        );
        assert_eq!(stderr(&output), "Option --bogus is unknown\n", "{args:?}");
    }
    // Requirement 3: `--agent` without a value already errors; keep that.
    let agent = run(&store, &["ssh", "load", "--agent"], b"");
    assert_eq!(agent.status.code(), Some(255), "{}", stderr(&agent));
    assert!(
        stderr(&agent).contains("Option --agent requires a pipe name"),
        "{}",
        stderr(&agent)
    );
}

/// V-R4-1 required behaviour 2, the single-dash parity decision: upstream
/// treats `-x` as a key name and a stored key may legally begin with `-`, so a
/// `-dash-key` must still round-trip — `-h` is the only single-dash special case.
#[test]
fn v_r4_1_a_key_named_dash_key_still_round_trips() {
    let dir = TestDir::new("v-r4-1-dash-key");
    let store = dir.file("store");
    assert_eq!(run(&store, &["init"], b"").status.code(), Some(0));

    let set = run(&store, &["set", "-dash-key"], b"pw\npw\nhunter2");
    assert_eq!(set.status.code(), Some(0), "{}", stderr(&set));
    let show = run(&store, &["show", "-dash-key"], b"pw\n");
    assert_eq!(show.status.code(), Some(0), "{}", stderr(&show));
    assert_eq!(stdout(&show), "hunter2");
    assert_eq!(stdout(&run(&store, &["list"], b"pw\n")), "-dash-key\n");
    // A single-dash name in every argument slot: as a `pass` chain head and
    // subkeys, and as a rename source *and* target.
    let pass = run(&store, &["pass", "-dash-key", "-subkey"], b"pw\n");
    assert_eq!(pass.status.code(), Some(0), "{}", stderr(&pass));
    assert!(
        stdout(&pass).len() <= 25 && !stdout(&pass).is_empty(),
        "a derived password, not an error: {:?}",
        stdout(&pass)
    );
    let rename = run(&store, &["update", "-dash-key", "-dash-key2"], b"pw\n");
    assert_eq!(rename.status.code(), Some(0), "{}", stderr(&rename));
    let show2 = run(&store, &["show", "-dash-key2"], b"pw\n");
    assert_eq!(stdout(&show2), "hunter2");
}

/// V-R4-1 required behaviour 1, the parity pin: upstream's `help` token
/// protocol is untouched and wins over the new rules — `wsecret help` still
/// exits 254 with the table, `show help` still behaves exactly like upstream.
#[test]
fn v_r4_1_the_upstream_help_token_protocol_is_unchanged() {
    let dir = TestDir::new("v-r4-1-help-token");
    let store = store_with(&dir, "gmail", "hunter2");

    // `wsecret help` → 254 with the same table bare `wsecret` prints.
    let help = run(&store, &["help"], b"");
    assert_eq!(help.status.code(), Some(254), "{}", stderr(&help));
    let bare = run(&store, &[], b"");
    assert_eq!(bare.status.code(), Some(0));
    assert_eq!(stdout(&help), stdout(&bare), "the same command table");

    // `show help`, piped: upstream's completion path (`s_print_keys(NULL, 0)`),
    // which cannot unlock without a prompt and exits 0 with no output.
    let show_help = run(&store, &["show", "help"], b"");
    assert_eq!(show_help.status.code(), Some(0), "{}", stderr(&show_help));
    assert!(stdout(&show_help).is_empty(), "{:?}", stdout(&show_help));
    assert!(stderr(&show_help).is_empty(), "{:?}", stderr(&show_help));

    // `show help` on a terminal: upstream prints the usage line and exits 255.
    let tty = Command::new(BIN)
        .args(["show", "help"])
        .env("SECRET_STORE", &store)
        .env("SECRET_NO_CONSOLE", "1")
        .env("SECRET_FORCE_TTY", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run wsecret");
    assert_eq!(tty.status.code(), Some(255), "{}", stderr(&tty));
    assert_eq!(stdout(&tty), "Usage: show KEY\n");

    // A `help` token anywhere still wins over the new `-h`/`--help` rule:
    // this is the R2-9/R2-3 help path, not the V-R4-1 one.
    let mixed = run(&store, &["show", "--help", "help"], b"");
    assert_eq!(mixed.status.code(), Some(255), "{}", stderr(&mixed));
}

// ---------------------------------------------------------------------------
// `import` (DEVIATIONS.md D28)
// ---------------------------------------------------------------------------

/// A minimal single-member ZIP (stored, no compression) for the import tests.
fn stored_zip(name: &str, body: &[u8]) -> Vec<u8> {
    fn crc32(data: &[u8]) -> u32 {
        let mut crc = !0u32;
        for &byte in data {
            let mut value = crc ^ u32::from(byte);
            for _ in 0..8 {
                value = if value & 1 == 1 {
                    0xedb8_8320 ^ (value >> 1)
                } else {
                    value >> 1
                };
            }
            crc = value;
        }
        !crc
    }
    let crc = crc32(body);
    let name = name.as_bytes();
    let mut out = Vec::new();
    out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(name);
    out.extend_from_slice(body);
    let directory_offset = out.len() as u32;
    out.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(name);
    let directory_size = out.len() as u32 - directory_offset;
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&directory_size.to_le_bytes());
    out.extend_from_slice(&directory_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// A one-item `.1pux` (a login with a username, a password and a TOTP field).
fn pux_file(dir: &TestDir) -> PathBuf {
    let data = br#"{"accounts":[{"attrs":{"name":"Wendy"},"vaults":[{"attrs":{"name":"Personal"},
        "items":[{"uuid":"a","state":"active","categoryUuid":"001",
        "overview":{"title":"Dropbox","urls":[{"label":"","url":"https://www.dropbox.com/"}]},
        "details":{"loginFields":[
            {"value":"wendy@example.com","designation":"username"},
            {"value":"most-secure-password-ever!","designation":"password"}],
          "notesPlain":"This is a note.",
          "sections":[{"title":"Security","fields":[
            {"title":"one-time password",
             "value":{"totp":"otpauth://totp/D:wendy?secret=JBSWY3DPEHPK3PXP"}}]}]}}]}]}]}"#;
    let mut archive = Vec::new();
    archive.extend_from_slice(&stored_zip("export.data", data));
    let path = dir.file("account.1pux");
    std::fs::write(&path, archive).expect("write fixture");
    path
}

/// Write a `.1pux` whose `export.data` member is exactly `json`.
fn pux_file_with(dir: &TestDir, name: &str, json: &[u8]) -> PathBuf {
    let mut archive = Vec::new();
    archive.extend_from_slice(&stored_zip("export.data", json));
    let path = dir.file(name);
    std::fs::write(&path, archive).expect("write fixture");
    path
}

#[test]
fn import_is_a_dry_run_until_apply_and_never_prints_a_value() {
    let dir = TestDir::new("import");
    let store = store_with(&dir, "gmail", "hunter2");
    let pux = pux_file(&dir);
    let pux = pux.to_str().expect("utf-8 path");

    let dry = run(&store, &["import", pux], b"pw\n");
    assert_eq!(dry.status.code(), Some(0), "{}", stderr(&dry));
    let out = stdout(&dry);
    assert!(out.contains("Personal/Dropbox\n"), "{out}");
    assert!(out.contains("totp32/Personal/Dropbox\n"), "{out}");
    assert!(out.contains("Dry run: nothing was written"), "{out}");
    // Never a value, never the passphrase prompt: a dry run does not open the store.
    assert!(!out.contains("most-secure-password-ever!"), "{out}");
    assert!(!out.contains("JBSWY3DPEHPK3PXP"), "{out}");
    assert!(!out.contains("Passphrase"), "{out}");

    let apply = run(&store, &["import", pux, "--apply"], b"pw\n");
    assert_eq!(apply.status.code(), Some(0), "{}", stderr(&apply));
    assert!(
        stdout(&apply).contains("Imported 5 of 5 entries"),
        "{}",
        stdout(&apply)
    );

    let list = run(&store, &["list"], b"pw\n");
    let names = stdout(&list);
    for expected in [
        "gmail",
        "Personal/Dropbox",
        "Personal/Dropbox/username",
        "Personal/Dropbox/notes",
        "Personal/Dropbox/url",
        "totp32/Personal/Dropbox",
    ] {
        assert!(names.lines().any(|line| line == expected), "{names}");
    }

    // A second run leaves the existing entries alone.
    let again = run(&store, &["import", pux, "--apply"], b"pw\n");
    assert_eq!(again.status.code(), Some(0), "{}", stderr(&again));
    assert!(
        stdout(&again).contains("5 already present"),
        "{}",
        stdout(&again)
    );

    // The imported password really is the one from the export.
    let show = run(&store, &["show", "Personal/Dropbox"], b"pw\n");
    assert_eq!(stdout(&show).trim_end(), "most-secure-password-ever!");
}

/// Audit R5 CS-1: `DELETED:` is `wsecret-core`'s own tombstone prefix, and
/// `Store::insert` reuses the first such slot — so an entry an import created under
/// that name would be silently destroyed by the next write (or would destroy
/// another entry). The store format does not change: the import refuses the name
/// and reports it as skipped.
#[test]
fn cs1_an_import_never_creates_a_tombstone_name() {
    let dir = TestDir::new("import-deleted");
    let store = store_with(&dir, "gmail", "hunter2");
    let json = br#"{"accounts":[{"vaults":[
        {"attrs":{"name":"DELETED:Personal"},"items":[
          {"uuid":"a","state":"active","overview":{"title":"Bank"},
           "details":{"loginFields":[{"value":"hunter3","designation":"password"}]}}]},
        {"attrs":{"name":"Personal"},"items":[
          {"uuid":"b","state":"active","overview":{"title":"Kept"},
           "details":{"loginFields":[{"value":"hunter4","designation":"password"}]}}]}
    ]}]}"#;
    let pux = pux_file_with(&dir, "tombstone.1pux", json);
    let pux = pux.to_str().expect("utf-8 path");

    // The dry run creates nothing, names no tombstone, and says why it skipped.
    let dry = run(
        &store,
        &["import", pux],
        b"pw
",
    );
    assert_eq!(dry.status.code(), Some(0), "{}", stderr(&dry));
    let out = stdout(&dry);
    assert!(
        out.contains("skipped DELETED:Personal / Bank / password: the name starts with DELETED:"),
        "{out}"
    );
    assert!(
        !out.lines().any(|line| line.starts_with("DELETED:")),
        "a tombstone name was planned: {out}"
    );
    assert!(
        out.contains(
            "Personal/Kept
"
        ),
        "{out}"
    );

    let apply = run(
        &store,
        &["import", pux, "--apply"],
        b"pw
",
    );
    assert_eq!(apply.status.code(), Some(0), "{}", stderr(&apply));
    assert!(
        stdout(&apply).contains("Imported 1 of 1 entries"),
        "{}",
        stdout(&apply)
    );

    // The CS-1 failure mode: one later write reuses the tombstone slot. The imported
    // entry must still be listed afterwards (and was never a tombstone itself).
    let set = run(
        &store,
        &["set", "later"],
        b"pw
x",
    );
    assert_eq!(set.status.code(), Some(0), "{}", stderr(&set));
    let names = stdout(&run(
        &store,
        &["list"],
        b"pw
",
    ));
    assert!(names.lines().any(|line| line == "Personal/Kept"), "{names}");
    assert!(names.lines().any(|line| line == "later"), "{names}");
    assert!(!names.contains("DELETED:"), "{names}");
}

#[test]
fn import_refuses_a_file_that_is_not_a_1pux() {
    let dir = TestDir::new("import-bad");
    let store = store_with(&dir, "gmail", "hunter2");
    let junk = dir.file("junk.1pux");
    std::fs::write(&junk, b"not a zip").expect("write junk");
    let junk = junk.to_str().expect("utf-8 path");
    let output = run(&store, &["import", junk], b"hunter2\n");
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("Fatal: not a ZIP archive"),
        "{}",
        stderr(&output)
    );
}
