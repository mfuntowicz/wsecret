//! The parity command surface: `init list show dump new set renew update pass
//! version`, ported from `upstream/secret.c` one handler at a time.
//!
//! Every handler returns upstream `argz`'s "unconsumed trailing arguments" count,
//! so the dispatcher in [`crate::argz`] can behave exactly like the C loop.
//!
//! Deliberate differences, all of them mandated by `PROJECT.md` §3.7: a fatal
//! message never contains a key name. Upstream prints `Secret %s not found`; here
//! it is `Fatal: Secret not found`. Everything else about the wording is upstream's,
//! typos included (`Unkown version`, `Special characaters`), because F1 asks for the
//! same output bytes (REVIEW-R2 R2-5).

use wsecret_core::{format, password, totp, Store, Zeroizing};

use crate::argz::{self, Command, U64Opt};
use crate::error::{Error, Failure, Outcome};
use crate::term::SECRET_MAX;
use crate::vault::{Vault, PROMPT_SECRET};
use crate::App;

/// The command table, in upstream order with `agent` replaced by `ssh`
/// (deviation D1). Printed by `wsecret` with no arguments and by `help`.
pub static TOP_TABLE: &[Command] = &[
    Command {
        name: "init",
        help: "Initialize secret",
        group: 1,
        run: cmd_init,
    },
    Command {
        name: "list",
        help: "List all secrets for a given passphrase",
        group: 1,
        run: cmd_list,
    },
    Command {
        name: "show",
        help: "Print a secret",
        group: 1,
        run: cmd_show,
    },
    Command {
        name: "dump",
        help: "Dump a raw secret",
        group: 1,
        run: cmd_dump,
    },
    Command {
        name: "new",
        help: "Generate a new random secret",
        group: 1,
        run: cmd_new,
    },
    Command {
        name: "set",
        help: "Set a new secret",
        group: 1,
        run: cmd_set,
    },
    Command {
        name: "renew",
        help: "Regenerate an existing secret",
        group: 1,
        run: cmd_renew,
    },
    Command {
        name: "update",
        help: "Update an existing secret",
        group: 1,
        run: cmd_update,
    },
    Command {
        name: "pass",
        help: "Print a deterministic secret",
        group: 1,
        run: cmd_pass,
    },
    Command {
        name: "ssh",
        help: "Manage SSH keys in the Windows agent",
        group: 1,
        run: crate::ssh::cmd_ssh,
    },
    Command {
        name: "import",
        help: "Import a 1Password .1pux export (dry run unless --apply)",
        group: 1,
        run: cmd_import,
    },
    Command {
        name: "version",
        help: "Show version",
        group: 1,
        run: cmd_version,
    },
];

/// The sub-table `init help` prints (upstream `s_init`'s single option).
static INIT_TABLE: &[Command] = &[Command {
    name: "opslimit",
    help: "Number of iterations to perform",
    group: 0,
    run: cmd_init_opslimit,
}];

/// What `wsecret version` prints.
///
/// Upstream prints its own `MAJOR.MINOR` (`0.19`); wsecret reports the version of
/// the build the user is running, which is what a bug report needs.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Which of the four `s_do` variants a handler is (upstream `enum s_op`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Op {
    /// `s_op_generate`: print and store a random printable secret.
    generate: bool,
    /// `s_op_create`: the key must *not* exist yet.
    create: bool,
}

/// `new`: generate, and the key must be new.
const OP_NEW: Op = Op {
    generate: true,
    create: true,
};
/// `set`: type it, and the key must be new.
const OP_SET: Op = Op {
    generate: false,
    create: true,
};
/// `renew`: generate, and the key must already exist.
const OP_RENEW: Op = Op {
    generate: true,
    create: false,
};
/// `update`: type it, and the key must already exist.
const OP_UPDATE: Op = Op {
    generate: false,
    create: false,
};

impl Op {
    /// Upstream treats `enum s_op` as a boolean in the usage test.
    fn any(self) -> bool {
        self.generate || self.create
    }
}

/// Upstream's usage test: `argc != 2 && (op || argc != 3)`.
///
/// `argc` counts the command name, so `set k` is 2 and `update k v` is 3.
fn usage_error(argc: usize, op: Op) -> bool {
    argc != 2 && (op.any() || argc != 3)
}

/// Refuse a name that starts with the tombstone prefix when a *new* entry would be
/// created under it (SECURITY-R4 R4-09).
///
/// `DELETED:` is how upstream marks a deleted entry, and `Store::insert` reuses the
/// first tombstone slot, so `set DELETED:x` stores a secret in a slot the next
/// `set` will overwrite: the user sees their secret vanish with no error. Refusing
/// the name costs nothing (upstream has no such feature) and changes no format byte.
pub(crate) fn check_creatable_name(name: &str) -> Result<(), Failure> {
    if name.as_bytes().starts_with(format::DELETED_PREFIX) {
        return Err(Failure::Fatal(Error::Arguments(
            "a key name cannot start with DELETED:, which marks a deleted entry (the next write \
             would reuse and overwrite this one)",
        )));
    }
    Ok(())
}

/// `init [opslimit]` — create the store, exactly one 512-byte header block.
fn cmd_init(app: &mut App, argv: &[String]) -> Outcome {
    // Upstream runs a nested `argz` with a single `opslimit` option, so `help`
    // prints that option's line and then the command list.
    let mut opslimit = U64Opt {
        min: Some(format::MIN_OPSLIMIT),
        max: None,
        value: format::DEFAULT_OPSLIMIT,
    };
    let argc = argv.len();
    let mut index = 1usize;
    while index < argc {
        match argv.get(index).map(String::as_str) {
            Some("help") => {
                argz::print_table(app, INIT_TABLE)?;
                return Ok(-2);
            }
            Some("opslimit") => {
                let ret = argz::ull(app, &argv[index..], "opslimit", &mut opslimit)?;
                if ret < 0 {
                    return Ok(ret);
                }
                match argc.checked_sub(ret as usize) {
                    Some(next) if next > index => index = next,
                    _ => return Ok(-1),
                }
            }
            // `init 20000`: the bare form named in the task's command list.
            // Upstream only accepts `init opslimit 20000` (a bare number is an
            // unknown option there); a lone number is unambiguous, so it is
            // accepted as a superset and documented as such.
            Some(other) if argz::parse_ull(other).is_ok() => {
                let pair = ["opslimit".to_string(), other.to_string()];
                let ret = argz::ull(app, &pair, "opslimit", &mut opslimit)?;
                if ret < 0 {
                    return Ok(ret);
                }
                index += 1;
            }
            _ => break,
        }
    }
    if index < argc {
        return Ok(i32::try_from(argc - index).unwrap_or(0));
    }

    // REVIEW-R2 R2-1: upstream's `argz_ull opslimit` has no `.max`, so any value
    // `>= 100` is a legitimate store and is created here too. Three things still
    // happen: an explicit policy ceiling (`--max-opslimit`) refuses, the KDF time
    // budget refuses a value that could never be unlocked inside it
    // (SECURITY-R4 R4-04), and any non-default value is announced on stderr
    // (SECURITY-R4 R4-05).
    app.check_opslimit(opslimit.value)?;
    app.warn_slow_opslimit(opslimit.value)?;
    Store::create(app.store_path(), opslimit.value)?;
    Ok(0)
}

/// Never called: `init`'s nested table only exists to print help.
fn cmd_init_opslimit(_app: &mut App, _argv: &[String]) -> Outcome {
    Ok(-1)
}

/// `list [NEEDLE]` — print every matching key name.
fn cmd_list(app: &mut App, argv: &[String]) -> Outcome {
    if argz::help_requested(argv) || argv.len() > 2 {
        if app.term.stdout_is_terminal() {
            let line = format!(
                "Usage: {} [NEEDLE]\n",
                argv.first().map_or("list", String::as_str)
            );
            app.out(line.as_bytes())?;
        }
        return Ok(-1);
    }
    let needle = argv.get(1).map(|needle| needle.as_bytes());
    let vault = Vault::open(app, false, true)?;
    let (names, report) = vault.store.list_with_report(&vault.key, needle)?;
    for name in &names {
        app.out(name)?;
        app.out(b"\n")?;
    }
    if report.corrupt > 0 {
        // Never silently hide user data (REVIEW-R1 R1-5). stderr, so the
        // machine-readable list on stdout is unchanged.
        let line = format!(
            "warning: {} of {} entries could not be read and are missing from this list\n",
            report.corrupt, report.entries
        );
        app.err(line.as_bytes())?;
    }
    // SECURITY-R4 R4-07 (optional hardening): a replayed or duplicated block makes
    // the same name appear twice, which is never legitimate and is the visible half
    // of a block-level tamper. stdout is unchanged (upstream parity); the note goes
    // to stderr.
    let mut sorted: Vec<&[u8]> = names.iter().map(|name| name.as_slice()).collect();
    sorted.sort_unstable();
    let duplicates = sorted.windows(2).filter(|pair| pair[0] == pair[1]).count();
    if duplicates > 0 {
        let line = format!(
            "warning: {duplicates} key name(s) appear more than once; a store written by wsecret \
             never does that, so the file may have been tampered with (a replayed or duplicated \
             block). Delete the entry and check the file\n"
        );
        app.err(line.as_bytes())?;
    }
    Ok(0)
}

/// `show KEY`.
fn cmd_show(app: &mut App, argv: &[String]) -> Outcome {
    show_impl(app, argv, false)
}

/// `dump KEY` — the raw bytes, TOTP selection disabled.
fn cmd_dump(app: &mut App, argv: &[String]) -> Outcome {
    show_impl(app, argv, true)
}

fn show_impl(app: &mut App, argv: &[String], dump: bool) -> Outcome {
    let name = argv.first().map_or("show", String::as_str);
    if argz::help_requested(argv) || argv.len() != 2 {
        if app.term.stdout_is_terminal() {
            let line = format!("Usage: {name} KEY\n");
            app.out(line.as_bytes())?;
        } else if argv.len() == 2 {
            // Upstream `s_print_keys(NULL, 0)`: the machine-readable path used by
            // the shell completion script. It never prompts (no trusted-zone key
            // exists without the `agent` command, deviation D1), so it exits 0.
            Vault::open(app, false, false)?;
        }
        return Ok(-1);
    }
    let Some(wanted) = argv.get(1) else {
        return Ok(-1);
    };
    let mut vault = Vault::open(app, false, true)?;
    let entry = vault.get(app, Some(wanted.as_bytes()), false)?;
    if let Some(entry) = entry {
        let secret = entry.secret();
        // Upstream `s_show` (REVIEW-R2 R2-2) is a three-way branch, and the middle
        // case is *not* "print the secret":
        //
        //   if (!dump && strstr(name, "totp32")) s_totp32(secret, len);
        //   else if (!dump && strstr(name, "totp")) s_totp(secret, len);
        //   else s_write(1, secret, len);
        //
        // `s_totp`/`s_totp32` return *without printing* when the secret length is
        // one upstream refuses (0, or > 64 after base32 decoding), so a TOTP name
        // with an unprintable secret produces no output at all — never the raw
        // secret. Only a name that is not a TOTP name prints the secret.
        let kind = if dump {
            None
        } else {
            totp::kind_for_name(wanted.as_bytes())
        };
        match kind {
            None => app.out(secret)?,
            Some(_) => {
                if let Some(code) = totp::code_for_key(wanted.as_bytes(), secret, totp::unix_now())?
                {
                    let digits = totp::format_code(code);
                    app.out(digits.as_bytes())?;
                }
            }
        }
        if app.term.stdout_is_terminal() {
            app.out(b"\n")?;
        }
    }
    Ok(0)
}

/// `new KEY`.
fn cmd_new(app: &mut App, argv: &[String]) -> Outcome {
    do_impl(app, argv, OP_NEW)
}

/// `set KEY`.
fn cmd_set(app: &mut App, argv: &[String]) -> Outcome {
    do_impl(app, argv, OP_SET)
}

/// `renew KEY`.
fn cmd_renew(app: &mut App, argv: &[String]) -> Outcome {
    do_impl(app, argv, OP_RENEW)
}

/// `update KEY [NEWKEY]`.
fn cmd_update(app: &mut App, argv: &[String]) -> Outcome {
    do_impl(app, argv, OP_UPDATE)
}

/// Upstream `s_do`: the shared body of `new`, `set`, `renew` and `update`.
fn do_impl(app: &mut App, argv: &[String], op: Op) -> Outcome {
    let argc = argv.len();
    if argz::help_requested(argv) || usage_error(argc, op) {
        if app.term.stdout_is_terminal() {
            let name = argv.first().map_or("", String::as_str);
            let extra = if op.any() { "" } else { "NEWKEY" };
            let line = format!("Usage: {name} KEY {extra}\n");
            app.out(line.as_bytes())?;
        } else if argc == 2 && !op.create {
            // REVIEW-R2 R2-3: upstream's `s_do` usage branch ends in
            // `s_print_keys(NULL, 0)`, which reaches `s_exit(0)` when no passphrase
            // can be obtained without a tty. So `renew help` / `update help` with a
            // piped stdout exit **0** (unlike `set help` / `new help`, which are
            // `create` and exit 255). Same pattern as `show_impl`.
            Vault::open(app, false, false)?;
        }
        return Ok(-1);
    }
    let (Some(key), Some(new_key)) = (argv.get(1), argv.get(argc - 1)) else {
        return Ok(-1);
    };
    // SECURITY-R4 R4-09: `DELETED:` marks a deleted entry, and the next write
    // reuses that slot — so a *new* entry stored under such a name is silently
    // destroyed later. `update KEY DELETED:KEY` stays allowed: that is upstream's
    // documented delete idiom (and what `store::remove` does internally).
    if op.create {
        check_creatable_name(new_key)?;
    }

    let mut vault = Vault::open(app, true, true)?;
    let old = vault.get(app, Some(key.as_bytes()), op.create)?;

    let mut secret: Zeroizing<Vec<u8>>;
    if op.generate {
        secret = password::generate();
        app.out(&secret)?;
        if app.term.stdout_is_terminal() {
            app.out(b"\n")?;
        }
    } else {
        secret = if app.term.stdin_is_terminal() {
            app.prompt(PROMPT_SECRET, SECRET_MAX)?
        } else {
            app.term.read_stdin(SECRET_MAX)?
        };
        // `update KEY NEWKEY` with empty input keeps the old secret (and length).
        if secret.is_empty() && argc == 3 {
            if let Some(old) = &old {
                secret = Zeroizing::new(old.secret().to_vec());
            }
        }
        if secret.is_empty() {
            return Err(Failure::Abort);
        }
    }

    if op.create {
        vault.insert(new_key.as_bytes(), &secret)?;
    } else {
        vault.update(key.as_bytes(), new_key.as_bytes(), &secret)?;
    }
    Ok(0)
}

/// `pass KEY [SUBKEY...]` — the deterministic password chain.
fn cmd_pass(app: &mut App, argv: &[String]) -> Outcome {
    if argz::help_requested(argv) || argv.len() < 2 {
        if app.term.stdout_is_terminal() {
            let name = argv.first().map_or("pass", String::as_str);
            let line = format!("Usage: {name} KEY [SUBKEY...]\n");
            app.out(line.as_bytes())?;
        }
        return Ok(-1);
    }
    let mut vault = Vault::open(app, false, true)?;
    // `s_get_secret(fd, NULL, 0)`: unlock (and confirm a fresh passphrase).
    vault.get(app, None, false)?;
    let opslimit = vault.store.opslimit();
    let args: Vec<&[u8]> = argv[1..].iter().map(|arg| arg.as_bytes()).collect();
    let derived = password::derive_password(&vault.key, &args, opslimit)?;
    app.out(&derived)?;
    if app.term.stdout_is_terminal() {
        app.out(b"\n")?;
    }
    Ok(0)
}

/// `import FILE [--apply] [--overwrite] [--prefix=P] [--no-notes] [--no-usernames]
/// [--no-urls] [--no-fields]` — 1Password `.1pux` import (`DEVIATIONS.md` D28).
///
/// A dry run by default: the plan is printed as names and counts, and the store
/// is only opened (and the passphrase asked for) with `--apply`. Nothing here
/// ever prints a value, and the export file is read into a buffer that is wiped
/// when the command returns.
fn cmd_import(app: &mut App, argv: &[String]) -> Outcome {
    let mut options = wsecret_import::pux::Options::default();
    let mut file: Option<&str> = None;
    let mut apply = false;
    let mut overwrite = false;
    for argument in argv.iter().skip(1) {
        match argument.as_str() {
            "help" | "--help" | "-h" => {
                app.out(IMPORT_USAGE)?;
                return Ok(-1);
            }
            "--apply" => apply = true,
            "--overwrite" => overwrite = true,
            "--no-notes" => options.notes = false,
            "--no-usernames" => options.usernames = false,
            "--no-urls" => options.urls = false,
            "--no-fields" => options.fields = false,
            other if other.starts_with("--prefix=") => {
                // Empty means "no prefix", which is the default: the first
                // segment of an imported name is the vault.
                options.prefix = other["--prefix=".len()..].to_string();
            }
            other if other.starts_with("--") => {
                return Err(Failure::Fatal(Error::Arguments(
                    "unknown option for import (see 'import help')",
                )))
            }
            path if file.is_none() => file = Some(path),
            _ => {
                return Err(Failure::Fatal(Error::Arguments(
                    "import takes exactly one .1pux file",
                )))
            }
        }
    }
    let Some(file) = file else {
        app.out(IMPORT_USAGE)?;
        return Ok(-1);
    };

    // The archive is held in one buffer and wiped when it goes out of scope: it is
    // an unencrypted export, so nothing may linger, and nothing is copied out of
    // it except the values that go into the store.
    let bytes = read_export(file)?;
    let plan = wsecret_import::pux::plan(&bytes, &options)
        .map_err(|error| Failure::Fatal(Error::Import(error)))?;
    drop(bytes);

    if !apply {
        for name in plan.names() {
            let line = format!(
                "{name}
"
            );
            app.out(line.as_bytes())?;
        }
        app.out(plan.describe().as_bytes())?;
        app.out(DRY_RUN_NOTE)?;
        return Ok(0);
    }

    // Audit R5 IP-1: prove the whole plan is storable *before* opening the store
    // for writing, so a bad plan cannot leave half an import behind.
    let total = plan.entries.len();
    for (offset, entry) in plan.entries.iter().enumerate() {
        if let Err(error) = wsecret_core::Entry::new(entry.name.as_bytes(), &entry.secret) {
            return Err(Failure::Fatal(Error::ImportPlan {
                index: offset + 1,
                total,
                reason: error.to_string(),
            }));
        }
    }

    // Audit R5 IP-1: prove the whole plan is storable *before* opening the store
    // for writing, so a bad plan cannot leave half an import behind.
    let total = plan.entries.len();
    for (offset, entry) in plan.entries.iter().enumerate() {
        if let Err(error) = wsecret_core::Entry::new(entry.name.as_bytes(), &entry.secret) {
            return Err(Failure::Fatal(Error::ImportPlan {
                index: offset + 1,
                total,
                reason: error.to_string(),
            }));
        }
    }

    let mut vault = Vault::open(app, true, true)?;
    // Upstream `s_get_secret(fd, NULL, 0)`: prove the passphrase opens *this*
    // store before writing. Without it a typo would insert entries under a key
    // nothing else in the file uses, which looks like a working import and is not
    // (the same check `pass` makes).
    vault.get(app, None, false)?;
    let mut written = 0usize;
    let mut replaced = 0usize;
    let mut existing = 0usize;
    for entry in &plan.entries {
        let name = entry.name.as_bytes();
        if vault.store.exists(&vault.key, name)? {
            if !overwrite {
                existing += 1;
                continue;
            }
            vault.replace(name, &entry.secret)?;
            replaced += 1;
        } else {
            vault.insert(name, &entry.secret)?;
            written += 1;
        }
    }
    let summary = format!(
        "Imported {written} of {} entries ({replaced} overwritten, {existing} already present).\n",
        plan.entries.len()
    );
    app.out(summary.as_bytes())?;
    app.out(plan.describe().as_bytes())?;
    app.out(APPLY_NOTE)?;
    Ok(0)
}

/// What a dry run says after the plan.
const DRY_RUN_NOTE: &[u8] = b"Dry run: nothing was written. Re-run with --apply to import, then delete the .1pux file (it is not encrypted).\n";
/// What an applied import says last.
const APPLY_NOTE: &[u8] =
    b"Delete the .1pux file now: it is a plaintext copy of every secret in it.\n";
/// The `import` usage block.
const IMPORT_USAGE: &[u8] = b"Usage: import FILE [--apply] [--overwrite] [--prefix=P] [--no-notes] [--no-usernames] [--no-urls] [--no-fields]\n\nImports a 1Password .1pux export. Without --apply it only prints what it would do.\nEntries are named PREFIX/VAULT/TITLE, plus /username, /notes, /url and one entry per custom field; a one-time password becomes totp32/PREFIX/VAULT/TITLE.\nDocuments and attachments cannot be stored and are reported as skipped.\n";

/// Read the export file, refusing anything implausibly large.
fn read_export(file: &str) -> Result<wsecret_core::Zeroizing<Vec<u8>>, Failure> {
    const MAX: u64 = 2 * 1024 * 1024 * 1024;
    let path = std::path::Path::new(file);
    let metadata = std::fs::metadata(path).map_err(|source| {
        Failure::Fatal(Error::Io {
            what: "reading the export file",
            source,
        })
    })?;
    if metadata.len() > MAX {
        return Err(Failure::Fatal(Error::Arguments(
            "that export file is larger than 2 GiB",
        )));
    }
    let bytes = std::fs::read(path).map_err(|source| {
        Failure::Fatal(Error::Io {
            what: "reading the export file",
            source,
        })
    })?;
    Ok(wsecret_core::Zeroizing::new(bytes))
}

/// `version` — upstream runs an empty `argz`, so only `help` is special.
fn cmd_version(app: &mut App, argv: &[String]) -> Outcome {
    let argc = argv.len();
    if argc > 1 {
        if argv.get(1).is_some_and(|token| token == "help") {
            // `argz_print(NULL)` prints nothing; the caller prints the table.
            return Ok(-2);
        }
        return Ok(i32::try_from(argc - 1).unwrap_or(0));
    }
    let line = format!("{VERSION}\n");
    app.out(line.as_bytes())?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn the_table_is_upstreams_order_with_ssh_in_place_of_agent() {
        let names: Vec<&str> = TOP_TABLE.iter().map(|command| command.name).collect();
        assert_eq!(
            names,
            vec![
                "init", "list", "show", "dump", "new", "set", "renew", "update", "pass", "ssh",
                "import", "version"
            ]
        );
        assert!(!names.contains(&"agent"), "deviation D1 replaces agent");
        for command in TOP_TABLE {
            assert_eq!(command.group, 1, "{} is mutually exclusive", command.name);
            assert!(!command.help.is_empty(), "{} needs help text", command.name);
        }
    }

    #[test]
    fn the_op_truthiness_matches_the_c_enum() {
        // s_new = create|generate = 3, s_set = 2, s_rnw = 1, s_rst = 0.
        let table = [
            ("new", OP_NEW, true, true, true),
            ("set", OP_SET, true, false, true),
            ("renew", OP_RENEW, true, true, false),
            ("update", OP_UPDATE, false, false, false),
        ];
        for (name, op, any, generate, create) in table {
            assert_eq!(op.any(), any, "{name}: usage-test truthiness");
            assert_eq!(op.generate, generate, "{name}: generate");
            assert_eq!(op.create, create, "{name}: create");
        }
    }

    #[test]
    fn the_usage_rule_matches_the_c_condition() {
        // `new KEY`, `set KEY`, `renew KEY`: exactly one name.
        for op in [OP_NEW, OP_SET, OP_RENEW] {
            assert!(!usage_error(2, op));
            assert!(usage_error(1, op), "no key at all");
            assert!(usage_error(3, op), "a second name is a usage error");
            assert!(usage_error(4, op));
        }
        // `update KEY` and `update KEY NEWKEY`.
        assert!(!usage_error(2, OP_UPDATE));
        assert!(!usage_error(3, OP_UPDATE));
        assert!(usage_error(1, OP_UPDATE));
        assert!(usage_error(4, OP_UPDATE));
    }

    #[test]
    fn the_version_is_the_package_version() {
        assert_eq!(VERSION, env!("CARGO_PKG_VERSION"));
        assert!(VERSION.split('.').count() >= 2);
    }
}
