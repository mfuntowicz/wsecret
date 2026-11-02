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

use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

/// The binary cargo built for this integration test.
const SESSION: &str = env!("CARGO_BIN_EXE_wsecret-session");

/// Run `args` with piped stdout/stderr and a closed stdin, killing the process
/// after `deadline` so a regression that hangs fails loudly instead of stalling
/// the test run for ever.
fn run_piped(args: &[&str], deadline: Duration) -> Output {
    let mut child = Command::new(SESSION)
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
                panic!("wsecret-session {args:?} did not exit within {deadline:?}");
            }
            None => std::thread::sleep(Duration::from_millis(10)),
        }
    }
    child.wait_with_output().expect("collect the output")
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
    assert!(stdout.contains("wsecret-session"), "{stdout}");
    assert!(
        stdout.contains("Usage: wsecret-session [OPTIONS]"),
        "{stdout}"
    );
    assert!(stdout.contains("--autostart-status"), "{stdout}");
    assert!(stdout.contains("--enrol-dpapi"), "{stdout}");
}

#[test]
fn autostart_status_prints_its_answer_through_a_pipe() {
    // Read-only: it queries the HKCU `Run` value and prints the answer.
    let output = run_piped(&["--autostart-status"], Duration::from_secs(10));
    assert!(
        output.status.success(),
        "--autostart-status exits 0: {:?}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("disabled") || stdout.contains("enabled:"),
        "the user must be told the autostart state: {stdout}"
    );
    assert!(!stdout.trim().is_empty(), "the answer must not be empty");
}

#[test]
fn a_usage_error_is_visible_on_stderr_through_a_pipe() {
    let output = run_piped(&["--nope"], Duration::from_secs(10));
    assert_eq!(output.status.code(), Some(2), "a usage error exits 2");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("unknown option"), "{stderr}");
    assert!(stderr.contains("--help"), "{stderr}");
}
