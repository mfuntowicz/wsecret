//! `wsecret-session` — the binary: command line, startup and shutdown.
//!
//! The whole point of this process is the lifecycle the Windows OpenSSH agent does
//! not provide (`docs/SSH-ON-WINDOWS.md` §2): unlock at logon, push the stored SSH
//! keys, and take them away again on lock, logoff, disconnect, idle timeout or an
//! explicit lock. See [`wsecret_session`] for the module map.
//!
//! # Modes
//!
//! | flags | what it does |
//! |---|---|
//! | *(none)* | resident helper + tray icon: unlock, watch the session, evict |
//! | `--no-tray` | same, without the notification-area icon (headless, tests, CI) |
//! | `--once` | unlock, push, print the status, evict, exit (smoke test) |
//! | `--enrol-dpapi` | seal the store key with DPAPI for a silent logon unlock |
//! | `--install-autostart` / `--uninstall-autostart` / `--autostart-status` | the `HKCU\…\Run` value |
//!
//! `--passphrase` forces the prompt even when a DPAPI blob exists; without it the
//! tier is chosen by the presence of `<store>.unlock.dpapi`
//! ([`wsecret_session::unlock::select`]).
//!
//! # Exit codes
//!
//! `0` success (including "another instance is already running", which is not an
//! error), `1` a reported failure, `2` a command line that could not be understood.

// The black-console defect: Rust defaults `[[bin]]` to the console subsystem,
// which makes Windows allocate a `conhost` window before `main` runs — visible
// behind the tray app at logon. This is a GUI binary; `sys::console::attach_parent`
// keeps the *text* working (tests, CI, a terminal) without ever owning a console.
#![cfg_attr(windows, windows_subsystem = "windows")]

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use wsecret_core::Store;
use wsecret_session::autostart;
use wsecret_session::helper::{Helper, TrayApp};
use wsecret_session::machine::Policy;
use wsecret_session::sys;
use wsecret_session::unlock::{self, ConsolePrompter};
use wsecret_session::UnlockProvider;
use wsecret_session::{Error, Logger, Result, DEFAULT_IDLE_TIMEOUT, MUTEX_NAME};

/// Printed by `--help`.
const USAGE: &str = "\
wsecret-session — keep the stored SSH keys in the Windows agent while you are at the keyboard

Usage: wsecret-session [OPTIONS]

  --store PATH             the secret store (default: $SECRET_STORE or %USERPROFILE%\\.secret)
  --passphrase             ask for the passphrase even if a DPAPI unlock blob exists
  --idle-timeout SECS      evict after SECS without keyboard/mouse input (default 900, 0 disables)
  --max-opslimit N         refuse a store whose opslimit is above N (default 16777216, 0 = no ceiling)
  --enrol-dpapi            seal the store key with DPAPI so logon unlocks silently
  --install-autostart      add the HKCU\\...\\Run value (no elevation needed)
  --uninstall-autostart    remove it
  --autostart-status       print whether it is installed
  --verbose                per-key detail on stderr (never a secret)
  --no-tray                headless: session watching without the tray icon
  --once                   unlock, push, print the status, evict, exit
  --help                   this text

Unlock tiers: DPAPI when <store>.unlock.dpapi exists, passphrase otherwise.
";

fn main() -> ExitCode {
    // Before the first `print!`/`eprintln!` (Rust caches the standard handle at
    // the first write): re-attach the text streams to the launching terminal when
    // there is one. With no console anywhere this is a silent no-op, so the
    // resident/tray path stays exactly as clean as it was.
    sys::console::attach_parent();
    wsecret_core::init();
    match run(std::env::args_os().skip(1)) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            // Actionable, and never a secret (`PROJECT.md` §3.7). A command line we
            // could not understand gets its own code so a wrapper script can tell it
            // apart from a failure of the work itself.
            eprintln!("wsecret-session: {error}");
            match error {
                Error::Usage(_) => ExitCode::from(2),
                _ => ExitCode::from(1),
            }
        }
    }
}

/// The parsed command line.
#[derive(Debug)]
struct Options {
    store: PathBuf,
    force_passphrase: bool,
    idle_timeout: Option<Duration>,
    max_opslimit: Option<u64>,
    install_autostart: bool,
    uninstall_autostart: bool,
    autostart_status: bool,
    verbose: bool,
    no_tray: bool,
    once: bool,
    enrol_dpapi: bool,
}

impl Options {
    fn parse(args: impl Iterator<Item = OsString>) -> Result<Options> {
        let mut store = None;
        let mut options = Options {
            store: PathBuf::new(),
            force_passphrase: false,
            idle_timeout: Some(DEFAULT_IDLE_TIMEOUT),
            max_opslimit: Some(wsecret_core::format::DEFAULT_MAX_OPSLIMIT),
            install_autostart: false,
            uninstall_autostart: false,
            autostart_status: false,
            verbose: false,
            no_tray: false,
            once: false,
            enrol_dpapi: false,
        };
        let mut args = args.peekable();
        while let Some(arg) = args.next() {
            let text = arg.to_string_lossy().into_owned();
            match text.as_str() {
                "--store" => {
                    let Some(value) = args.next() else {
                        return Err(Error::Usage("--store needs a path".to_string()));
                    };
                    store = Some(PathBuf::from(value));
                }
                "--passphrase" => options.force_passphrase = true,
                "--idle-timeout" => {
                    let Some(value) = args.next() else {
                        return Err(Error::Usage("--idle-timeout needs a number".to_string()));
                    };
                    options.idle_timeout = parse_idle_timeout(&value.to_string_lossy())?;
                }
                "--max-opslimit" => {
                    let Some(value) = args.next() else {
                        return Err(Error::Usage("--max-opslimit needs a number".to_string()));
                    };
                    options.max_opslimit = parse_max_opslimit(&value.to_string_lossy())?;
                }
                "--install-autostart" => options.install_autostart = true,
                "--uninstall-autostart" => options.uninstall_autostart = true,
                "--autostart-status" => options.autostart_status = true,
                "--verbose" => options.verbose = true,
                "--no-tray" => options.no_tray = true,
                "--once" => options.once = true,
                "--enrol-dpapi" => options.enrol_dpapi = true,
                "--help" | "-h" => {
                    print!("{USAGE}");
                    return Err(Error::Usage(String::new()));
                }
                other => return Err(Error::Usage(format!("unknown option {other}; try --help"))),
            }
        }
        options.store = match store {
            Some(path) => path,
            None => wsecret_core::store::default_path()?,
        };
        Ok(options)
    }

    /// `--idle-timeout 0` disables the idle eviction.
    fn policy(&self) -> Policy {
        Policy {
            idle_timeout: self.idle_timeout,
            max_opslimit: self.max_opslimit,
            ..Policy::default()
        }
    }
}

/// `--max-opslimit 0` means "no ceiling".
///
/// REVIEW-R2 R2-1: the header parser has no ceiling (upstream has none either), so
/// the *policy* ceiling is what keeps an unattended helper from deriving for hours
/// on a hostile header. Default 2^24 (~3 s).
fn parse_max_opslimit(text: &str) -> Result<Option<u64>> {
    let value: u64 = text
        .parse()
        .map_err(|_| Error::Usage(format!("--max-opslimit {text}: not a number")))?;
    if value == 0 {
        return Ok(None);
    }
    if value < wsecret_core::format::MIN_OPSLIMIT {
        return Err(Error::Usage(format!(
            "--max-opslimit {text}: below the upstream minimum of {}",
            wsecret_core::format::MIN_OPSLIMIT
        )));
    }
    Ok(Some(value))
}

/// `0` means "no idle timeout"; anything else is a number of seconds.
fn parse_idle_timeout(text: &str) -> Result<Option<Duration>> {
    let seconds: u64 = text
        .parse()
        .map_err(|_| Error::Usage(format!("--idle-timeout {text}: not a number of seconds")))?;
    if seconds == 0 {
        return Ok(None);
    }
    Ok(Some(Duration::from_secs(seconds)))
}

fn run(args: impl Iterator<Item = OsString>) -> Result<u8> {
    let options = match Options::parse(args) {
        Ok(options) => options,
        Err(Error::Usage(text)) if text.is_empty() => return Ok(0),
        Err(error) => return Err(error),
    };
    let log = Logger::with_verbose(options.verbose);

    if options.install_autostart {
        return install_autostart(&options, log);
    }
    if options.uninstall_autostart {
        return uninstall_autostart(&options, log);
    }
    if options.autostart_status {
        return autostart_status();
    }
    if options.enrol_dpapi {
        return enrol_dpapi(&options, log);
    }
    if options.once {
        return once(&options, log);
    }
    resident(&options, log)
}

fn install_autostart(options: &Options, log: Logger) -> Result<u8> {
    let exe = autostart::current_exe()?;
    // `install_as` refuses to overwrite a value with different data (R3-8); the
    // error says exactly how to remove the foreign entry by hand.
    autostart::install(&exe, &options.store)?;
    log.info(&format!(
        "autostart installed: {}",
        autostart::command_line(&exe, Some(&options.store))
    ));
    Ok(0)
}

/// SECURITY-R4 R4-14: remove the `Run` value **only if this build wrote it**.
///
/// The old code called `autostart::uninstall()`, which deletes whatever sits under
/// the name `wsecret-session` — including another program's entry. The decision now
/// goes through `uninstall_if_ours` (exact command line) and, for an entry whose
/// recorded store path has moved, through [`autostart::is_ours`] (same executable).
/// A foreign value is left in place and reported loudly; exit code 1 makes a script
/// notice that nothing was removed.
fn uninstall_autostart(options: &Options, log: Logger) -> Result<u8> {
    let exe = autostart::current_exe()?;
    let ours = autostart::command_line(&exe, Some(&options.store));
    if autostart::uninstall_if_ours(autostart::VALUE_NAME, &ours)? {
        log.info("autostart removed");
        return Ok(0);
    }
    match autostart::status()? {
        None => {
            log.info("autostart was not installed");
            Ok(0)
        }
        Some(existing) if autostart::is_ours(&existing, &exe) => {
            // Our executable, different store path (the user moved the store, so the
            // recorded line no longer matches byte for byte).
            autostart::uninstall_value(autostart::VALUE_NAME)?;
            log.info(&format!("autostart removed (it ran {existing})"));
            Ok(0)
        }
        Some(existing) => {
            log.info(&format!(
                "warning: the autostart value {:?} runs {existing}, which is not this executable; \
                 leaving it alone (remove it by hand if it is yours: reg delete \
                 HKCU\\{} /v {})",
                autostart::VALUE_NAME,
                autostart::RUN_KEY,
                autostart::VALUE_NAME
            ));
            Ok(1)
        }
    }
}

fn autostart_status() -> Result<u8> {
    match autostart::status()? {
        Some(command) => out(&format!("enabled: {command}")),
        None => out("disabled"),
    }
    Ok(0)
}

/// `--enrol-dpapi`: unlock with the passphrase and seal the store key.
fn enrol_dpapi(options: &Options, log: Logger) -> Result<u8> {
    let store = Store::open(&options.store)?;
    let mut provider = unlock::PassphraseProvider::new(Box::new(ConsolePrompter::from_env()));
    let key = provider.unlock(&store)?;
    let path = unlock::DpapiProvider::enrol(&store, &key)?;
    drop(store);
    out(&format!("wrote {}", path.display()));
    // Say the residual risk out loud: this is the tier that trades protection
    // against malware for silence (`docs/SECURITY-R1.md` §4).
    log.info(
        "warning: any process running as this user can now unlock the store with DPAPI; \
         delete the file above to go back to the passphrase prompt",
    );
    Ok(0)
}

/// `--once`: unlock, push, print the status, evict, exit.
fn once(options: &Options, log: Logger) -> Result<u8> {
    // A `--once` run pushes and evicts keys, so it must not race a resident helper.
    let _instance = match sys::SingleInstance::acquire(MUTEX_NAME) {
        Ok(instance) => instance,
        Err(Error::AlreadyRunning) => {
            log.info("another wsecret-session is already running in this session; nothing to do");
            return Ok(0);
        }
        Err(error) => return Err(error),
    };
    let provider = unlock::select(
        &options.store,
        options.force_passphrase,
        Box::new(ConsolePrompter::from_env()),
    );
    let mut helper = Helper::for_process(options.store.clone(), provider, log, options.policy());
    let report = helper.unlock()?;
    out(&format!("unlocked with {}", helper.tier()));
    out(&format!(
        "loaded {} {}",
        report.pushed,
        if report.pushed == 1 { "key" } else { "keys" }
    ));
    // REVIEW-R3 R3-3: the status print must not sit between the push and the
    // eviction. An agent error here used to exit the process with the keys still
    // in the agent, and only this process knew the blobs. `Helper::drop` is the
    // second line of defence (it also covers a panic).
    let shown = print_identities(&mut helper);
    let evicted = helper.lock();
    shown?;
    let evicted = evicted?;
    out(&format!(
        "evicted {} {}",
        evicted.evicted,
        if evicted.evicted == 1 { "key" } else { "keys" }
    ));
    Ok(0)
}

/// Print one line to stdout and flush, so the status output keeps its order
/// relative to the stderr log when both are redirected to the same file.
fn out(text: &str) {
    use std::io::Write;
    let mut stdout = std::io::stdout();
    let _ = writeln!(stdout, "{text}");
    let _ = stdout.flush();
}

/// Print the agent's identities, marking the ones this helper loaded.
fn print_identities(helper: &mut Helper) -> Result<()> {
    let identities = helper.identities()?;
    let loaded: Vec<(String, Vec<u8>)> = helper.loaded_keys().to_vec();
    out(&format!("agent identities ({}):", identities.len()));
    for blob in &identities {
        let marker = loaded
            .iter()
            .find(|(_, public)| public == blob)
            .map(|(name, _)| format!("[wsecret:{name}]"))
            .unwrap_or_else(|| "[other]".to_string());
        out(&format!("  {marker} {}", public_line(blob)));
    }
    Ok(())
}

/// `ssh-ed25519 AAAA…` for a public key blob (the `authorized_keys` form).
fn public_line(blob: &[u8]) -> String {
    let ktype = wsecret_ssh::proto::Reader::new(blob)
        .read_utf8()
        .map(str::to_string)
        .unwrap_or_else(|_| "ssh-ed25519".to_string());
    let key = wsecret_ssh::SshKey {
        ktype,
        public_blob: blob.to_vec(),
        private_blob: Vec::new(),
        comment: String::new(),
    };
    key.public_openssh_line()
}

/// The resident helper: unlock, watch the session, evict, show the tray.
fn resident(options: &Options, log: Logger) -> Result<u8> {
    let instance = match sys::SingleInstance::acquire(MUTEX_NAME) {
        Ok(instance) => instance,
        Err(Error::AlreadyRunning) => {
            // SECURITY-R3 R3-L-04: any same-user process can create the mutex
            // first, and a helper that then exits 0 looks like success while no
            // keys are ever loaded. A tray window means a real helper; no window
            // means either a headless (`--no-tray`) helper or a squatter, and the
            // two cannot be told apart from here — so this stays a success (a
            // logon script must not start failing) with a diagnostic that names
            // both possibilities.
            if sys::tray_window_exists() {
                log.info(
                    "another wsecret-session is already running in this session; nothing to do",
                );
            } else {
                log.info(&format!("warning: {}", Error::MutexSquatted));
            }
            return Ok(0);
        }
        Err(error) => return Err(error),
    };
    let provider = unlock::select(
        &options.store,
        options.force_passphrase,
        Box::new(ConsolePrompter::from_env()),
    );
    log.info(&format!(
        "starting: store {}, unlock tier {}",
        options.store.display(),
        provider.tier()
    ));
    let mut helper = Helper::for_process(options.store.clone(), provider, log, options.policy());
    // SECURITY-R3 M-01: after the startup unlock, a prompt would run inside the
    // window procedure and block every queued lock/logoff notification (and the
    // eviction they trigger) for as long as nobody types. From here on an unlock
    // that would need a prompt fails with an actionable error instead.
    helper.set_interactive(false);
    let app = TrayApp::new(helper);
    // `run_window` owns the event sink until the message loop ends; the mutex is
    // held for the whole time, so a second helper exits cleanly.
    let result = sys::run_window(Box::new(app), !options.no_tray);
    drop(instance);
    result?;
    log.info("stopped");
    Ok(0)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    fn parse(args: &[&str]) -> Result<Options> {
        Options::parse(args.iter().map(OsString::from))
    }

    #[test]
    fn the_defaults_are_the_documented_ones() {
        let options = parse(&["--store", "x"]).unwrap();
        assert_eq!(options.store, PathBuf::from("x"));
        assert_eq!(options.idle_timeout, Some(DEFAULT_IDLE_TIMEOUT));
        assert!(!options.force_passphrase);
        assert!(!options.no_tray);
        assert!(!options.once);
        assert!(!options.verbose);
        assert!(!options.enrol_dpapi);
        assert_eq!(
            options.policy().idle_timeout,
            Some(Duration::from_secs(900))
        );
        assert!(options.policy().reunlock_on_session_unlock);
    }

    #[test]
    fn every_documented_flag_is_recognised() {
        let options = parse(&[
            "--store",
            "x",
            "--passphrase",
            "--idle-timeout",
            "60",
            "--verbose",
            "--no-tray",
            "--once",
            "--enrol-dpapi",
        ])
        .unwrap();
        assert!(options.force_passphrase);
        assert_eq!(options.idle_timeout, Some(Duration::from_secs(60)));
        assert!(options.verbose);
        assert!(options.no_tray);
        assert!(options.once);
        assert!(options.enrol_dpapi);

        assert!(parse(&["--install-autostart"]).unwrap().install_autostart);
        assert!(
            parse(&["--uninstall-autostart"])
                .unwrap()
                .uninstall_autostart
        );
        assert!(parse(&["--autostart-status"]).unwrap().autostart_status);
    }

    /// REVIEW-R2 R2-1: the unattended helper refuses an absurd `opslimit` by
    /// default; `--max-opslimit` moves the ceiling and `0` removes it.
    #[test]
    fn r2_1_the_max_opslimit_knob_defaults_and_parses() {
        let options = parse(&["--store", "x"]).unwrap();
        assert_eq!(
            options.policy().max_opslimit,
            Some(wsecret_core::format::DEFAULT_MAX_OPSLIMIT)
        );
        assert_eq!(options.policy().max_opslimit, Some(16_777_216));
        assert_eq!(
            parse(&["--max-opslimit", "1000"]).unwrap().max_opslimit,
            Some(1000)
        );
        // 0 means "no ceiling", which is what an interactive user may want.
        assert_eq!(parse(&["--max-opslimit", "0"]).unwrap().max_opslimit, None);
        assert!(matches!(
            parse(&["--max-opslimit", "99"]),
            Err(Error::Usage(_))
        ));
        assert!(matches!(
            parse(&["--max-opslimit", "soon"]),
            Err(Error::Usage(_))
        ));
        assert!(matches!(parse(&["--max-opslimit"]), Err(Error::Usage(_))));
    }

    #[test]
    fn an_idle_timeout_of_zero_disables_the_timer() {
        assert_eq!(parse(&["--idle-timeout", "0"]).unwrap().idle_timeout, None);
        assert_eq!(
            parse(&["--idle-timeout", "1"]).unwrap().idle_timeout,
            Some(Duration::from_secs(1))
        );
    }

    #[test]
    fn bad_command_lines_are_rejected_with_a_message() {
        assert!(matches!(parse(&["--nope"]), Err(Error::Usage(_))));
        assert!(matches!(parse(&["--store"]), Err(Error::Usage(_))));
        assert!(matches!(parse(&["--idle-timeout"]), Err(Error::Usage(_))));
        assert!(matches!(
            parse(&["--idle-timeout", "soon"]),
            Err(Error::Usage(_))
        ));
        // `--help` prints the usage and is not an error.
        match parse(&["--help"]) {
            Err(Error::Usage(text)) => assert!(text.is_empty()),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn a_public_blob_renders_as_an_authorized_keys_line() {
        let blob = wsecret_ssh::proto::encode_public_blob("ssh-ed25519", &[7u8; 32]).unwrap();
        let line = public_line(&blob);
        assert!(line.starts_with("ssh-ed25519 AAAA"), "{line}");
        // Garbage still renders instead of panicking.
        assert!(public_line(b"\x00").starts_with("ssh-ed25519 "));
    }
}
