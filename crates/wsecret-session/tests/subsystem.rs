//! The subsystem regression test for the black-console defect.
//!
//! `wsecret-session` is a tray/logon helper: linked with
//! `#![windows_subsystem = "windows"]`, so Windows never allocates a console
//! (a black `conhost` window) for it — the window the owner reported at logon.
//! The CLI stays a console binary because it *is* a console program. The PE
//! `Subsystem` field is read straight from the built images: it is the only
//! thing that decides console allocation, so a future regression is caught here
//! rather than by a person seeing a black window.
//!
//! Sibling binaries are checked when this workspace run built them (it does for
//! `cargo test --workspace`, the acceptance run) and skipped with a printed
//! reason for a single-package run that only built one binary.
#![cfg(windows)]
// Tests may unwrap freely; the library must not.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../../tools/pe-header.rs"]
mod pe_header;

use std::path::{Path, PathBuf};

/// The binary cargo built for this integration test.
const SELF: &str = env!("CARGO_BIN_EXE_wsecret-session");

/// The sibling binary `name` in the same target directory, if this run built it.
fn sibling(name: &str) -> Option<PathBuf> {
    let candidate = Path::new(SELF).with_file_name(name);
    candidate.exists().then_some(candidate)
}

#[test]
fn wsecret_session_is_gui_subsystem_so_windows_never_allocates_a_console() {
    let subsystem = pe_header::subsystem(Path::new(SELF)).expect("read the PE header");
    assert_eq!(
        subsystem,
        pe_header::WINDOWS_GUI,
        "wsecret-session must be IMAGE_SUBSYSTEM_WINDOWS_GUI (2), or Windows allocates a console \
         window behind the tray app again"
    );
}

#[test]
fn every_workspace_binary_has_the_documented_subsystem() {
    let expected = [
        ("wsecret-app.exe", pe_header::WINDOWS_GUI),
        ("wsecret-session.exe", pe_header::WINDOWS_GUI),
        ("wsecret.exe", pe_header::WINDOWS_CUI),
    ];
    for (name, want) in expected {
        let Some(path) = sibling(name) else {
            println!("skipped: {name} was not built in this target directory");
            continue;
        };
        let subsystem = pe_header::subsystem(&path).expect("read the PE header");
        assert_eq!(subsystem, want, "{name} has the wrong PE subsystem");
    }
}
