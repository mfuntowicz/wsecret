//! PROJECT.md §6.1, the prompt-with-no-console rule, as a regression test.
//!
//! A passphrase prompt needs a human. When there is **no console** (Explorer,
//! autostart, a service, this test) and stdin is closed, `wsecret-session` must
//! fail fast with a typed, actionable error — never sit on `CONIN$` or stdin
//! for ever. Two agents lost an hour each to that class of hang; this test
//! makes it a one-second failure instead.
//!
//! The test detaches its own process from the console first (`FreeConsole`):
//! the GUI-subsystem child attaches to its *parent's* console on startup (the
//! text-output plumbing), so "no console" has to be real or the child would
//! find this test's console and wait for a human to type. The child is also
//! spawned `DETACHED_PROCESS` with a closed stdin, so there is no input route
//! at all.
#![cfg(windows)]
// Tests may unwrap freely; the library must not.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use wsecret_core::{format, Entry, Store};

/// `DETACHED_PROCESS`: the child never inherits or attaches to a console.
const DETACHED_PROCESS: u32 = 0x0000_0008;

/// The binary cargo built for this integration test.
const SESSION: &str = env!("CARGO_BIN_EXE_wsecret-session");

#[link(name = "kernel32")]
extern "system" {
    fn FreeConsole() -> i32;
}

/// A temporary directory that cleans itself up.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> TempDir {
        let path =
            std::env::temp_dir().join(format!("wsecret-noconsole-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("temp dir");
        TempDir(path)
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A fresh store with one entry, so the run reaches the passphrase prompt.
fn fresh_store(path: &Path) -> PathBuf {
    let mut store = Store::create(path, format::MIN_OPSLIMIT).expect("create the store");
    let key = store.unlock(b"not the passphrase the run will offer");
    store
        .insert(&key, &Entry::new(b"it/test", b"value").expect("entry"))
        .expect("insert the entry");
    drop(store);
    path.to_path_buf()
}

/// Spawn detached with a closed stdin and require a fast, non-hanging exit.
/// Returns the combined result: exit code, stdout, stderr, elapsed.
fn run_without_console(args: &[&str]) -> (Option<i32>, String, String, Duration) {
    let mut child = Command::new(SESSION)
        .args(args)
        .creation_flags(DETACHED_PROCESS)
        // The prompter must discover "no console" on its own — no opt-out env.
        .env_remove("SECRET_NO_CONSOLE")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn the binary");
    let started = Instant::now();
    let budget = Duration::from_secs(1);
    loop {
        match child.try_wait().expect("wait") {
            Some(_) => break,
            None if started.elapsed() >= budget => {
                let _ = child.kill();
                let _ = child.wait();
                panic!(
                    "wsecret-session {args:?} hung on a prompt with no console and a closed \
                     stdin (PROJECT.md §6.1); killed after {budget:?}"
                );
            }
            None => std::thread::sleep(Duration::from_millis(5)),
        }
    }
    let output = child.wait_with_output().expect("collect the output");
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
        started.elapsed(),
    )
}

#[test]
fn a_passphrase_prompt_with_no_console_fails_fast_with_a_typed_error() {
    // Detach this test process from its console *before* spawning anything:
    // `AttachConsole(ATTACH_PARENT_PROCESS)` in the child would otherwise find
    // the console of the terminal this test runs from and block on it.
    // SAFETY: no arguments; detaching affects only this test binary's console
    // attachment, and every test here communicates over pipes.
    unsafe {
        FreeConsole();
    }

    let dir = TempDir::new("prompt");
    let store = fresh_store(&dir.join("store"));

    // `--enrol-dpapi` has no single-instance mutex, so the typed error is
    // deterministic even when a real helper is running in this session.
    let mut args = vec!["--enrol-dpapi", "--store"];
    let store = store.to_str().expect("ascii temp path").to_string();
    args.push(&store);
    let (code, _stdout, stderr, elapsed) = run_without_console(&args);
    assert!(
        elapsed < Duration::from_secs(1),
        "the no-console prompt path must fail in well under a second, took {elapsed:?}"
    );
    assert_ne!(code, Some(0), "a prompt that cannot happen is a failure");
    assert!(
        stderr.contains("wsecret-session: "),
        "the error must be printed on stderr: {stderr}"
    );
    assert!(
        stderr.contains("no passphrase was entered")
            || stderr.contains("no console for the passphrase prompt"),
        "the error must say what to do about it: {stderr}"
    );

    // `--once` goes through the same prompt; it is allowed to short-circuit on
    // the single-instance mutex (another helper running), but it must never
    // hang either way.
    let mut args = vec!["--once", "--store"];
    args.push(&store);
    let (code, _stdout, stderr, elapsed) = run_without_console(&args);
    assert!(
        elapsed < Duration::from_secs(1),
        "--once must not hang with no console and a closed stdin, took {elapsed:?}"
    );
    assert!(
        stderr.contains("wsecret-session: ") || stderr.contains("already running"),
        "the user must be told why nothing happened: {stderr}"
    );
    assert_ne!(
        code, None,
        "the process must exit, not be killed by the test"
    );
}
