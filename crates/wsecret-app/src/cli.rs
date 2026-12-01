//! The command line surface of the UI process.
//!
//! The interactive app opens a real store or a fictional palette demo.
//! The headless smoke path alone accepts a throwaway passphrase.
//! The SSH agent endpoint is always the machine-wide OpenSSH pipe: an
//! environment variable cannot express consent to hand a private key to a pipe.

use std::path::PathBuf;

use wsecret_core::Zeroizing;

use crate::ui::{DemoState, PrototypeOptions};

/// Printed by `--help` and on a usage error.
pub const USAGE: &str = "\
wsecret-app — WinUI 3 front end for the wsecret store

Usage:
  wsecret-app [--store <path>]
  wsecret-app --prototype [--hold-ms <ms>]

By default, the app asks for the vault passphrase and opens a read-only search
palette. Use --prototype to open the palette with fictional entries instead.

Options:
  --store <path>       Open the production store UI at this path (otherwise:
                       $SECRET_STORE, else %USERPROFILE%\\.secret)
  --prototype          Use fictional entries instead of unlocking a real store
  --hold-ms <ms>       Close the prototype automatically after this delay
  --smoke              Headless check: open the window, run the list query,
                       print SMOKE lines and exit 0 after ~2 s. Only ever point
                       this at a throwaway store.
  --passphrase <text>  Passphrase for --smoke (default: the fixed smoke
                       passphrase). Refused without --smoke, because a
                       passphrase on a command line is a secret in the
                       process list for no reason.
  -h, --help           Show this help

The smoke path is the only way a passphrase can reach this process without the
user typing it, and it never touches a real store: it refuses a store that has
secrets the smoke passphrase cannot decrypt.
";

/// The passphrase `--smoke` uses when none is given.
///
/// It exists so `--smoke --store <temp>` needs no extra flags in CI; the smoke
/// store is created with it, and the app refuses to report success when the store
/// holds anything it cannot decrypt with it.
pub const SMOKE_PASSPHRASE: &str = "wsecret smoke test passphrase";

/// Parsed command line.
#[derive(Debug)]
pub struct Options {
    /// Store to open; `None` means "resolve the default path at startup".
    pub store: Option<PathBuf>,
    /// Run the headless smoke path instead of the interactive one.
    pub smoke: bool,
    /// Passphrase for the smoke path (already resolved to the default).
    pub passphrase: Zeroizing<Vec<u8>>,
    /// Interactive Passwords palette configuration; `demo` selects fictional fixtures.
    /// `None` is reserved for legacy smoke automation of the old tray shell.
    pub prototype: Option<PrototypeOptions>,
}

/// What the command line asked for.
#[derive(Debug)]
pub enum Parsed {
    /// Run the app with these options.
    Run(Options),
    /// Print [`USAGE`] and exit successfully.
    Help,
}

impl Options {
    /// Parse `args` (the process arguments *without* the program name).
    ///
    /// Unknown flags, missing values and repeated flags are usage errors; nothing
    /// here can panic.
    pub fn parse(args: &[String]) -> Result<Parsed, String> {
        let mut store: Option<PathBuf> = None;
        let mut smoke = false;
        let mut passphrase: Option<Zeroizing<Vec<u8>>> = None;
        let mut demo = false;
        let mut hold_ms = None;

        let mut index = 0;
        while index < args.len() {
            let arg = args.get(index).map(String::as_str).unwrap_or_default();
            match arg {
                "-h" | "--help" => return Ok(Parsed::Help),
                "--smoke" => {
                    if smoke {
                        return Err("--smoke given twice".to_string());
                    }
                    smoke = true;
                }
                "--store" => {
                    let value = args
                        .get(index + 1)
                        .ok_or_else(|| "--store needs a path".to_string())?;
                    if store.is_some() {
                        return Err("--store given twice".to_string());
                    }
                    store = Some(PathBuf::from(value));
                    index += 1;
                }
                "--passphrase" => {
                    let value = args
                        .get(index + 1)
                        .ok_or_else(|| "--passphrase needs a value".to_string())?;
                    if passphrase.is_some() {
                        return Err("--passphrase given twice".to_string());
                    }
                    passphrase = Some(Zeroizing::new(value.as_bytes().to_vec()));
                    index += 1;
                }
                "--prototype" => {
                    if demo {
                        return Err("--prototype given twice".to_string());
                    }
                    demo = true;
                }
                "--hold-ms" => {
                    if hold_ms.is_some() {
                        return Err("--hold-ms given twice".to_string());
                    }
                    let value = args
                        .get(index + 1)
                        .ok_or_else(|| "--hold-ms needs milliseconds".to_string())?
                        .parse()
                        .map_err(|_| "invalid --hold-ms value")?;
                    hold_ms = Some(value);
                    index += 1;
                }
                other => return Err(format!("unknown argument {other:?}")),
            }
            index += 1;
        }

        let passphrase = match (smoke, passphrase) {
            (true, Some(value)) => value,
            (true, None) => Zeroizing::new(SMOKE_PASSPHRASE.as_bytes().to_vec()),
            (false, Some(_)) => {
                return Err("--passphrase is only accepted together with --smoke".to_string());
            }
            (false, None) => Zeroizing::new(Vec::new()),
        };

        if hold_ms.is_some() && !demo {
            return Err("--hold-ms requires --prototype".to_string());
        }
        if demo && (smoke || store.is_some()) {
            return Err("--prototype cannot be used with --store or --smoke".to_string());
        }

        let prototype = (!smoke).then(|| {
            let state = if demo {
                DemoState::Palette
            } else {
                DemoState::Passphrase
            };
            PrototypeOptions::new(state, store.clone(), hold_ms.unwrap_or_default())
        });
        Ok(Parsed::Run(Options {
            store,
            smoke,
            passphrase,
            prototype,
        }))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    fn parse(args: &[&str]) -> Result<Parsed, String> {
        let owned: Vec<String> = args.iter().map(|value| (*value).to_string()).collect();
        Options::parse(&owned)
    }

    #[test]
    fn defaults_are_the_interactive_path() {
        let Parsed::Run(options) = parse(&[]).unwrap() else {
            panic!("expected Run");
        };
        assert!(!options.smoke);
        assert!(options.store.is_none());
        assert!(options.passphrase.is_empty());
    }

    #[test]
    fn smoke_defaults_its_passphrase() {
        let Parsed::Run(options) = parse(&["--smoke"]).unwrap() else {
            panic!("expected Run");
        };
        assert!(options.smoke);
        assert_eq!(options.passphrase.as_slice(), SMOKE_PASSPHRASE.as_bytes());
    }

    #[test]
    fn store_and_passphrase_are_taken_verbatim() {
        let Parsed::Run(options) =
            parse(&["--smoke", "--store", r"C:\tmp\s", "--passphrase", "hunter2"]).unwrap()
        else {
            panic!("expected Run");
        };
        assert_eq!(
            options.store.as_deref(),
            Some(std::path::Path::new(r"C:\tmp\s"))
        );
        assert_eq!(options.passphrase.as_slice(), b"hunter2");
    }

    #[test]
    fn help_wins() {
        assert!(matches!(
            parse(&["--smoke", "--help"]).unwrap(),
            Parsed::Help
        ));
    }

    #[test]
    fn errors_are_reported_not_panicked() {
        assert!(parse(&["--store"]).is_err());
        assert!(parse(&["--nope"]).is_err());
        assert!(parse(&["--smoke", "--smoke"]).is_err());
        assert!(parse(&["--store", "a", "--store", "b"]).is_err());
        // A passphrase without the smoke flag would be a secret on a command line
        // for no reason, so it is refused instead of ignored.
        assert!(parse(&["--passphrase", "hunter2"]).is_err());
    }

    #[test]
    fn no_store_defaults_to_the_real_passwords_unlock_flow() {
        let Parsed::Run(options) = parse(&[]).unwrap() else {
            panic!("expected Run");
        };
        let passwords = options
            .prototype
            .expect("interactive Passwords is the default");
        assert!(!passwords.demo);
        assert!(passwords.store_path.is_none());
    }

    #[test]
    fn explicit_prototype_selects_the_fictional_demo() {
        let Parsed::Run(options) = parse(&["--prototype"]).unwrap() else {
            panic!("expected Run");
        };
        let prototype = options.prototype.unwrap();
        assert!(prototype.demo);
        assert!(prototype.store_path.is_none());
    }

    #[test]
    fn an_explicit_store_selects_the_real_passwords_ui() {
        let Parsed::Run(options) = parse(&["--store", "fixture"]).unwrap() else {
            panic!("expected Run");
        };
        let passwords = options
            .prototype
            .expect("real store uses the interactive Passwords palette");
        assert!(!passwords.demo);
        assert_eq!(passwords.store_path, Some(PathBuf::from("fixture")));
    }

    #[test]
    fn prototype_close_delay_is_parsed() {
        let Parsed::Run(options) = parse(&["--prototype", "--hold-ms", "2500"]).unwrap() else {
            panic!("expected Run");
        };
        let prototype = options.prototype.unwrap();
        assert_eq!(prototype.hold_ms, 2500);
        assert!(prototype.demo);
    }

    #[test]
    fn prototype_options_cannot_mix_with_a_real_store() {
        assert!(parse(&["--store", "fixture", "--prototype"]).is_err());
        assert!(parse(&["--smoke", "--prototype"]).is_err());
        assert!(parse(&["--hold-ms", "2500"]).is_err());
    }

    #[test]
    fn obsolete_workspace_launch_overrides_are_rejected() {
        assert!(parse(&["--prototype", "--state", "detail"]).is_err());
        assert!(parse(&["--prototype", "--state", "editor"]).is_err());
        assert!(parse(&["--prototype", "--size", "900x720"]).is_err());
    }
}
