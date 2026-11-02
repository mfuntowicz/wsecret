//! SECURITY-R4 R4-15: a bogus DLL planted next to the executable must not be loaded.
//!
//! The attack is trivial for anything running as the user: write
//! `<exe dir>\crypt32.dll` (or `VCRUNTIME140.dll`, or `WTSAPI32.dll`) and wait for
//! the next launch. None of those is a KnownDLL, so without a fix the loader
//! resolves the static import from the application directory first and the
//! attacker's code runs inside a process that holds the store key.
//!
//! The fix is `/DEPENDENTLOADFLAG:0x800` (`LOAD_LIBRARY_SEARCH_SYSTEM32`), applied
//! to every binary from the workspace `.cargo/config.toml`. It has to be a link-flag
//! and not a `SetDefaultDllDirectories` call in `main`: static imports are resolved
//! by the loader before `main` runs.
//!
//! This is the C-style differential, done for real: copy the shipped executable to
//! a scratch directory, plant a file named exactly like an import (contents are not
//! a PE, so loading it fails loudly), and run it. With the flag the process starts
//! and prints the same answer as ever; without it the loader refuses to start the
//! image at all (measured: exit 127 on a `DEPENDENTLOADFLAG:0x0` build).
#![cfg(windows)]
// Tests may unwrap/expect freely; the libraries must not.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::process::Command;

/// The binary under test (built by cargo for this integration test).
fn exe() -> &'static str {
    env!("CARGO_BIN_EXE_wsecret-session")
}

/// A scratch directory removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let path = std::env::temp_dir().join(format!(
            "wsecret-dll-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&path).expect("create scratch dir");
        Scratch(path)
    }

    fn dir(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Copy the executable into `dir` and run it there with `--autostart-status`, which
/// touches no store, no agent and no window: it only has to *start*.
fn run_copied_from(dir: &Path) -> std::process::Output {
    let target = dir.join("wsecret-session.exe");
    std::fs::copy(exe(), &target).expect("copy the executable");
    Command::new(&target)
        .arg("--autostart-status")
        .current_dir(dir)
        .env("SECRET_NO_CONSOLE", "1")
        .output()
        .expect("the loader must be able to start the copied executable")
}

/// Plant a file that is named like a static import but is not a PE image.
fn plant(dir: &Path, name: &str) {
    std::fs::write(
        dir.join(name),
        b"this is not a DLL: if the loader picks it up the process dies",
    )
    .expect("plant the bogus DLL");
}

#[test]
fn r4_15_a_planted_crypt32_dll_is_not_loaded() {
    // `wsecret-session.exe` really does statically import CRYPT32.dll and
    // WTSAPI32.dll (checked with the PE import table), so these two plants are the
    // ones the attack documented.
    for dll in ["crypt32.dll", "WTSAPI32.dll", "VCRUNTIME140.dll"] {
        let scratch = Scratch::new(&dll.replace('.', "-"));
        plant(scratch.dir(), dll);
        let output = run_copied_from(scratch.dir());
        assert!(
            output.status.success(),
            "a bogus {dll} next to the exe broke the process (status {:?}); \
             /DEPENDENTLOADFLAG:0x800 is missing. stderr: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("disabled") || stdout.contains("enabled"),
            "the command must still answer, got {stdout:?}"
        );
    }
}

/// The negative control for the test above: a file that is *not* a dependency is
/// ignored anyway, so the check is about the loader's search order and not about
/// "any file in the directory hurts".
#[test]
fn r4_15_a_planted_unrelated_dll_is_irrelevant() {
    let scratch = Scratch::new("unrelated");
    plant(scratch.dir(), "not-a-dependency.dll");
    let output = run_copied_from(scratch.dir());
    assert!(output.status.success(), "status {:?}", output.status);
}
