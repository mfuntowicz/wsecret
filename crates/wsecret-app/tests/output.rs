//! The GUI-subsystem switch must not cost the process its text output.
//!
//! Everything here runs the real binary with **piped** stdout/stderr and
//! asserts the exact text a terminal user, a test or CI would see. Before
//! `windows_subsystem = "windows"` the console subsystem printed all of this by
//! default; the `sys::console::attach_parent` plumbing must keep every line
//! alive through a pipe (a naive `AttachConsole` would clobber the pipes and
//! silently kill this output — that regression is exactly what these tests
//! catch).
#![cfg(windows)]
// Tests may unwrap freely; the library must not.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use wsecret_core::{format, Entry, Store};

/// The binary cargo built for this integration test.
const APP: &str = env!("CARGO_BIN_EXE_wsecret-app");

/// Keep in sync with `cli::SMOKE_PASSPHRASE` — `--smoke`'s default passphrase.
const SMOKE_PASSPHRASE: &[u8] = b"wsecret smoke test passphrase";

/// A temporary directory that cleans itself up.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> TempDir {
        let path =
            std::env::temp_dir().join(format!("wsecret-app-out-{tag}-{}", std::process::id()));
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

/// Run `args` with piped stdout/stderr and a closed stdin, killing the process
/// after `deadline` so a regression that hangs fails loudly instead of stalling
/// the test run for ever.
fn run_piped(args: &[&str], deadline: Duration) -> Output {
    let mut child = Command::new(APP)
        .args(args)
        .env("SECRET_NO_CONSOLE", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn the binary");
    let started = Instant::now();
    loop {
        match child.try_wait().expect("wait") {
            Some(_) => break,
            None if started.elapsed() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("wsecret-app {args:?} did not exit within {deadline:?}");
            }
            None => std::thread::sleep(Duration::from_millis(10)),
        }
    }
    child.wait_with_output().expect("collect the output")
}

/// A throwaway store the smoke passphrase can unlock, with one entry in it
/// (the app refuses to report success for a store nothing decrypts in).
fn smoke_store(path: &Path) -> PathBuf {
    let mut store = Store::create(path, format::MIN_OPSLIMIT).expect("create the store");
    let key = store.unlock(SMOKE_PASSPHRASE);
    store
        .insert(
            &key,
            &Entry::new(b"smoke/test", b"secret-value").expect("entry"),
        )
        .expect("insert the entry");
    drop(store);
    path.to_path_buf()
}

/// Run the smoke path against `store` with the documented quick-close knob
/// (`WSECRET_SMOKE_HOLD_MS`) and return its output.
fn smoke_run(store: &str, hold_ms: &str) -> Output {
    let mut child = Command::new(APP)
        .args(["--smoke", "--store", store])
        .env("SECRET_NO_CONSOLE", "1")
        .env("WSECRET_SMOKE_HOLD_MS", hold_ms)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn the binary");
    let started = Instant::now();
    let deadline = Duration::from_secs(60);
    loop {
        match child.try_wait().expect("wait") {
            Some(_) => break,
            None if started.elapsed() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("wsecret-app --smoke did not exit within {deadline:?}");
            }
            None => std::thread::sleep(Duration::from_millis(20)),
        }
    }
    child.wait_with_output().expect("collect the output")
}

/// The `key=<digits>` value of one `SMOKE` line (no regex crate here).
fn smoke_number(haystack: &str, key: &str) -> Option<u64> {
    let start = haystack.find(key)? + key.len();
    let digits: String = haystack[start..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().ok()
}

/// Post-audit fix 5 (`docs/UI-DESIGN.md` §11): **the paint budget is
/// enforced, not aspirational.** The audit measured `paint_ms` ≥ 400 in 6 of
/// 29 runs (min 159, median 188, max 487) while `tests/output.rs` asserted
/// nothing about the budget at all.
///
/// Five sequential smoke runs are measured here and **every one** must be
/// `paint_ms < 400` — the budget is asserted per run, never weakened to an
/// average. The measured distribution is printed so
/// `docs/UI-DESIGN-IMPL.md` §6 can record it. The tail the audit saw was
/// cold-start contention (worst on the first invocation after idle); the
/// steady-state distribution measured while building this test was
/// min 190 / median 213 / max 239 over 29 runs, so 400 leaves ~1.7x headroom
/// even before harness contention is considered.
#[test]
fn fix5_paint_budget_is_enforced_under_400_ms() {
    let dir = TempDir::new("paint");
    let store = smoke_store(&dir.join("store"));
    let store = store.to_str().expect("ascii temp path").to_string();
    let runs = 5;
    let mut paints: Vec<u64> = Vec::new();
    for run in 0..runs {
        let output = smoke_run(&store, "50");
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("WinUI 3 could not start") {
            println!("skipped: {stderr}");
            return;
        }
        assert!(
            output.status.success(),
            "run {run} exits 0: {:?}",
            output.status.code()
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        let paint = smoke_number(&stdout, "paint_ms=")
            .unwrap_or_else(|| panic!("run {run} printed no paint_ms: {stdout}"));
        paints.push(paint);
    }
    let mut sorted = paints.clone();
    sorted.sort_unstable();
    let median = sorted[sorted.len() / 2];
    println!(
        "paint_ms over {} sequential runs: {:?} (min {}, median {median}, max {})",
        runs,
        paints,
        sorted[0],
        sorted[sorted.len() - 1]
    );
    for (run, paint) in paints.iter().enumerate() {
        assert!(
            *paint < 400,
            "paint budget blown on run {run}: paint_ms={paint} — all runs: {paints:?}"
        );
    }
}

#[test]
fn help_prints_the_usage_through_a_pipe() {
    let output = run_piped(&["--help"], Duration::from_secs(10));
    assert!(
        output.status.success(),
        "--help exits 0: {:?}",
        output.status.code()
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("wsecret-app"), "{stdout}");
    assert!(stdout.contains("Usage:"), "{stdout}");
    assert!(stdout.contains("--smoke"), "{stdout}");
}

#[test]
fn a_usage_error_is_visible_on_stderr_through_a_pipe() {
    let output = run_piped(&["--nope"], Duration::from_secs(10));
    assert_eq!(output.status.code(), Some(2), "a usage error exits 2");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("unknown argument"), "{stderr}");
    assert!(stderr.contains("Usage:"), "{stderr}");
}

#[test]
fn smoke_prints_its_measurements_through_a_pipe_and_exits_0() {
    let dir = TempDir::new("smoke");
    let store = smoke_store(&dir.join("store"));
    let store = store.to_str().expect("ascii temp path").to_string();
    // The documented knob (`docs/APP-UX.md` §5.1): close the window quickly.
    let mut child = Command::new(APP)
        .args(["--smoke", "--store", &store])
        .env("SECRET_NO_CONSOLE", "1")
        .env("WSECRET_SMOKE_HOLD_MS", "50")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn the binary");
    let started = Instant::now();
    let deadline = Duration::from_secs(60);
    loop {
        match child.try_wait().expect("wait") {
            Some(_) => break,
            None if started.elapsed() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("wsecret-app --smoke did not exit within {deadline:?}");
            }
            None => std::thread::sleep(Duration::from_millis(20)),
        }
    }
    let output = child.wait_with_output().expect("collect the output");
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    if stderr.contains("WinUI 3 could not start") {
        // The machine has no Windows App Runtime 2.4+; the smoke path cannot
        // run here at all. Print the reason instead of failing for the wrong
        // reason (PROJECT.md §4, the skip convention of `tests/live.rs`).
        println!("skipped: {stderr}");
        return;
    }
    assert!(
        output.status.success(),
        "the smoke run exits 0: {:?}\nstdout:\n{}\nstderr:\n{stderr}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("SMOKE window_painted=true"), "{stdout}");
    assert!(stdout.contains("SMOKE unlock_ms="), "{stdout}");
    assert!(stdout.contains("list_query=ok"), "{stdout}");
}
