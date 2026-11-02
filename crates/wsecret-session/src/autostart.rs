//! Autostart via `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.
//!
//! `docs/SSH-ON-WINDOWS.md` §6 offers two logon triggers: Task Scheduler (per-user,
//! "run only when user is logged on", ~15 s delay) and the `Run` key. The `Run` key
//! is what this crate implements — it needs no elevation, no scheduled-task rights
//! and no XML, and it is the documented simpler alternative. `docs/RUNBOOK.md`
//! documents the Task Scheduler recipe for users who want the delay and the
//! restart-on-failure behaviour.
//!
//! Everything here is **per-user** (`HKEY_CURRENT_USER`): installing or removing
//! autostart must never require administrator rights, and must never affect another
//! account.
//!
//! The value name is [`VALUE_NAME`] and the data is a quoted command line:
//!
//! ```text
//! "C:\Users\me\bin\wsecret-session.exe" --store "C:\Users\me\.secret"
//! ```
//!
//! The store path is recorded explicitly so a helper started at logon unlocks the
//! same store the user enrolled, whatever `SECRET_STORE` happens to be in the logon
//! environment.

use std::path::Path;

use crate::error::{Error, Result};
use crate::sys;

/// The per-user `Run` key.
pub const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

/// The value name this helper owns inside [`RUN_KEY`].
pub const VALUE_NAME: &str = "wsecret-session";

/// The command line Windows will run at logon.
///
/// Both paths are quoted, so a space in `C:\Program Files\…` or in the user's
/// profile cannot split the command line into extra arguments.
pub fn command_line(exe: &Path, store: Option<&Path>) -> String {
    let mut line = quote(exe);
    if let Some(store) = store {
        line.push_str(" --store ");
        line.push_str(&quote(store));
    }
    line
}

fn quote(path: &Path) -> String {
    // A Win32 path cannot contain a double quote, so no escaping is needed beyond
    // wrapping the whole path.
    format!("\"{}\"", path.display())
}

/// Install the autostart value for this executable and store.
pub fn install(exe: &Path, store: &Path) -> Result<()> {
    install_as(VALUE_NAME, &command_line(exe, Some(store)))
}

/// Install an autostart value under an explicit name (tests use their own name so
/// they can never clobber the user's real entry).
pub fn install_as(value_name: &str, command: &str) -> Result<()> {
    sys::registry_set_string(RUN_KEY, value_name, command)
}

/// Remove the autostart value; `Ok(true)` when something was removed.
pub fn uninstall() -> Result<bool> {
    uninstall_value(VALUE_NAME)
}

/// Remove an explicitly named autostart value; `Ok(true)` when it existed.
pub fn uninstall_value(value_name: &str) -> Result<bool> {
    sys::registry_delete_value(RUN_KEY, value_name)
}

/// The command line currently registered, or `None`.
pub fn status() -> Result<Option<String>> {
    status_of(VALUE_NAME)
}

/// The command line registered under an explicit name, or `None`.
pub fn status_of(value_name: &str) -> Result<Option<String>> {
    sys::registry_get_string(RUN_KEY, value_name)
}

/// Whether autostart is installed, treating a registry error as "not installed".
///
/// Used by the tray menu, where an error has nowhere to go; the explicit
/// `--autostart-status` action reports the error instead.
pub fn is_installed() -> bool {
    matches!(status(), Ok(Some(_)))
}

/// Where the helper's own executable lives, for [`install`].
pub fn current_exe() -> Result<std::path::PathBuf> {
    std::env::current_exe().map_err(|error| Error::io("locating wsecret-session.exe", error))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use std::path::PathBuf;

    #[test]
    fn the_command_line_quotes_both_paths() {
        let exe = PathBuf::from(r"C:\Program Files\wsecret\wsecret-session.exe");
        let store = PathBuf::from(r"C:\Users\me\AppData\Roaming\.secret");
        assert_eq!(
            command_line(&exe, Some(&store)),
            r#""C:\Program Files\wsecret\wsecret-session.exe" --store "C:\Users\me\AppData\Roaming\.secret""#
        );
        // Without a store the command line is just the executable.
        assert_eq!(
            command_line(&exe, None),
            r#""C:\Program Files\wsecret\wsecret-session.exe""#
        );
    }

    #[test]
    fn the_key_and_value_names_are_the_documented_ones() {
        assert_eq!(RUN_KEY, r"Software\Microsoft\Windows\CurrentVersion\Run");
        assert_eq!(VALUE_NAME, "wsecret-session");
        // No elevation: the per-user hive only.
        assert!(!RUN_KEY.contains("HKEY_LOCAL_MACHINE"));
    }

    #[test]
    fn the_command_line_round_trips_through_a_naive_parser() {
        // Guards the quoting rule: splitting on spaces outside quotes must give
        // back exactly the executable and the store path.
        let exe = PathBuf::from(r"C:\Users\a b\wsecret-session.exe");
        let store = PathBuf::from(r"D:\my secrets\.secret");
        let line = command_line(&exe, Some(&store));
        let mut args = Vec::new();
        let mut current = String::new();
        let mut quoted = false;
        for ch in line.chars() {
            match ch {
                '"' => quoted = !quoted,
                ' ' if !quoted => {
                    if !current.is_empty() {
                        args.push(std::mem::take(&mut current));
                    }
                }
                other => current.push(other),
            }
        }
        if !current.is_empty() {
            args.push(current);
        }
        assert_eq!(
            args,
            vec![
                r"C:\Users\a b\wsecret-session.exe".to_string(),
                "--store".to_string(),
                r"D:\my secrets\.secret".to_string(),
            ]
        );
    }
}
