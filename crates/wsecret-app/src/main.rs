//! `wsecret-app` — the WinUI 3 desktop UI for `wsecret`.
//!
//! The window is WinUI 3 through `windows-reactor` (pinned `=0.100.0`), and that
//! crate is referenced **only** from [`mod@ui`]. This file, and every other module
//! here, could be compiled without it — which is what keeps the toolkit
//! replaceable (`docs/UI-STACK.md` §4.1, condition 1).
//!
//! # Safety
//!
//! The crate root denies `unsafe`. The single `allow` sits on [`mod@sys`], which
//! declares the handful of Win32 entry points the WinUI bindings do not expose:
//! `EnumWindows`/`FindWindowW` + `SetWindowDisplayAffinity` (screenshot
//! protection), the clipboard, and the console re-attach. Every `unsafe` block
//! there carries a `// SAFETY:` comment. There is **no `windows` crate** anywhere in
//! the dependency graph (`docs/UI-STACK.md` §2.2).
//!
//! # Secret hygiene
//!
//! * Decrypted secrets live in [`secret::SecretText`] (wiped on drop) or in
//!   [`wsecret_core::Zeroizing`] buffers, and are never formatted with `Debug`.
//! * Unlock, every store scan, every decrypt and every agent call runs on a
//!   thread-pool thread, never on the UI thread. Only results travel back.
//! * Nothing is written to disk except the store file itself (and only when the
//!   user asks for `Generate`/`Import`).
//!
//! # Smoke test
//!
//! `wsecret-app --smoke --store <throwaway store>` opens the window, runs the
//! list query, prints one `SMOKE …` line per measurement and exits 0 after about
//! two seconds. See `docs/APP-UX.md` §5.

#![deny(unsafe_code)]
#![warn(missing_debug_implementations)]
// The black-console defect: Rust defaults `[[bin]]` to the console subsystem,
// which makes Windows allocate a `conhost` window before `main` runs. This is a
// GUI binary; `sys::console::attach_parent` keeps the *text* working (tests, CI,
// a terminal) without ever owning a console.
#![cfg_attr(windows, windows_subsystem = "windows")]

mod cli;
mod secret;
mod sshkeys;
#[allow(unsafe_code)]
mod sys;
#[cfg_attr(windows, allow(unsafe_code))]
mod tray;
mod ui;
mod vault;

use std::process::ExitCode;

fn main() -> ExitCode {
    // Before the first `print!`/`eprintln!` (Rust caches the standard handle at
    // the first write): re-attach the text streams to the launching terminal when
    // there is one. With no console anywhere this is a silent no-op and the GUI
    // run stays exactly as clean as it was.
    sys::console::attach_parent();
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let parsed = cli::Options::parse(&args);
    // SECURITY-R4 R4-06: `--smoke --passphrase VALUE` puts the passphrase into these
    // heap `String`s, and `std::env::args()` is a plain `Vec<String>` that would
    // otherwise live for the whole process. Wipe our copies as soon as the options
    // own what they need. The OS-provided argv block itself (and the WinUI
    // PasswordBox buffer) cannot be reached from here: that is the documented R4-12
    // residual, and the reason `--passphrase` is refused without `--smoke`.
    for arg in args.iter_mut() {
        wsecret_core::Zeroize::zeroize(arg);
    }
    drop(args);
    let options = match parsed {
        Ok(cli::Parsed::Run(options)) => options,
        Ok(cli::Parsed::Help) => {
            print!("{}", cli::USAGE);
            return ExitCode::SUCCESS;
        }
        Err(message) => {
            eprintln!("wsecret-app: {message}\n\n{}", cli::USAGE);
            return ExitCode::from(2);
        }
    };
    match ui::run(options) {
        Ok(0) => ExitCode::SUCCESS,
        Ok(code) => ExitCode::from(code),
        Err(message) => {
            eprintln!("wsecret-app: {message}");
            ExitCode::FAILURE
        }
    }
}
