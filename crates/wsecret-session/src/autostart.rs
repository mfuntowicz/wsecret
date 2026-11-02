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
///
/// REVIEW-R3 R3-8: a value that already exists with *different* data is refused
/// instead of being overwritten. It may be another installation, a hand-written
/// entry, or a foreign program that happens to use the same name — and the old
/// code recorded nothing about it, so `--uninstall-autostart` then deleted it.
pub fn install_as(value_name: &str, command: &str) -> Result<()> {
    if let Some(existing) = sys::registry_get_string(RUN_KEY, value_name)? {
        if existing != command {
            return Err(Error::AutostartConflict {
                name: value_name.to_string(),
            });
        }
    }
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

/// Remove the value only if it is *ours* (REVIEW-R3 R3-8 / SECURITY-R3 R3-L-03).
///
/// `ours` is the command line this build would write. A value that exists with
/// different data is left alone and reported as `Ok(false)`, so uninstalling can
/// never destroy a foreign `Run` entry that happens to share the name.
pub fn uninstall_if_ours(value_name: &str, ours: &str) -> Result<bool> {
    match sys::registry_get_string(RUN_KEY, value_name)? {
        Some(existing) if existing == ours => sys::registry_delete_value(RUN_KEY, value_name),
        _ => Ok(false),
    }
}

/// Whether `command` is a command line **this executable** wrote.
///
/// The `Run` value records the store path too, so an exact comparison with
/// [`command_line`] misses a legitimate entry after the user moves the store. What
/// must never happen is deleting a value that starts some *other* program under our
/// name, so the test is the quoted executable prefix — the same rule
/// [`uninstall_if_ours`] applies, one notch more tolerant
/// (SECURITY-R4 R4-14).
pub fn is_ours(command: &str, exe: &Path) -> bool {
    command.starts_with(&quote(exe))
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

    /// REVIEW-R3 R3-8 / SECURITY-R3 R3-L-03: install must not clobber a foreign
    /// value, and uninstall must not delete one. Both are decided by comparing the
    /// stored data with the command line this build would write.
    #[test]
    fn r3_8_a_foreign_run_value_is_neither_overwritten_nor_deleted() {
        let name = format!("wsecret-session-selftest-{}", std::process::id());
        let foreign = r#""C:\somewhere\else.exe" --keep-me"#;
        let ours = command_line(Path::new(r"C:\ours\wsecret-session.exe"), None);
        // Clean slate (a previous failed run may have left the value behind).
        let _ = sys::registry_delete_value(RUN_KEY, &name);

        // A foreign value is planted under our name.
        if sys::registry_set_string(RUN_KEY, &name, foreign).is_err() {
            println!("skipping: the registry is unavailable in this session");
            return;
        }
        // Install refuses…
        assert!(matches!(
            install_as(&name, &ours),
            Err(Error::AutostartConflict { .. })
        ));
        assert_eq!(
            status_of(&name).unwrap().as_deref(),
            Some(foreign),
            "the foreign value must be untouched"
        );
        // …and uninstall leaves it alone.
        assert!(!uninstall_if_ours(&name, &ours).unwrap());
        assert_eq!(status_of(&name).unwrap().as_deref(), Some(foreign));

        // With the foreign value gone, ours installs and is removed by uninstall.
        assert!(sys::registry_delete_value(RUN_KEY, &name).unwrap());
        assert!(install_as(&name, &ours).is_ok());
        assert_eq!(status_of(&name).unwrap().as_deref(), Some(ours.as_str()));
        assert!(uninstall_if_ours(&name, &ours).unwrap());
        assert_eq!(status_of(&name).unwrap(), None);
    }

    /// SECURITY-R4 R4-14: `--uninstall-autostart` used to delete whatever sat under
    /// our value name. "Ours" is now decided by the executable prefix, so a foreign
    /// entry survives and a genuine entry with a *moved* store path is still
    /// removable.
    #[test]
    fn r4_14_ours_is_decided_by_the_executable_not_the_value_name() {
        let exe = Path::new(r"C:\Program Files\wsecret\wsecret-session.exe");
        // The exact line this build writes, with any store path.
        assert!(is_ours(
            &command_line(exe, Some(Path::new(r"C:\Users\me\.secret"))),
            exe
        ));
        assert!(is_ours(
            &command_line(exe, Some(Path::new(r"D:\moved\store"))),
            exe
        ));
        // A foreign program (including one that merely *mentions* our path) is not.
        assert!(!is_ours(
            r#""C:\evil\evil.exe" --store "C:\Program Files\wsecret\wsecret-session.exe""#,
            exe
        ));
        assert!(!is_ours(
            r#"powershell.exe -c "C:\Program Files\wsecret\wsecret-session.exe""#,
            exe
        ));
        assert!(!is_ours("", exe));
        // A different build in a different directory is not ours either.
        assert!(!is_ours(
            &command_line(
                Path::new(r"C:\other\wsecret-session.exe"),
                Some(Path::new(r"C:\Users\me\.secret"))
            ),
            exe
        ));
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
