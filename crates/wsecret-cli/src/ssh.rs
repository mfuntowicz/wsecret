//! `ssh …`: the v1 replacement for upstream's `agent` command (deviation D1).
//!
//! ```text
//! wsecret ssh gen NAME
//! wsecret ssh import NAME PATH [--shred]
//! wsecret ssh load [NAME...]
//! wsecret ssh status
//! wsecret ssh unload [NAME...]
//! wsecret ssh export NAME [--public-only]
//! ```
//!
//! # What is stored
//!
//! The store entry's secret is **exactly the body of `SSH2_AGENTC_ADD_IDENTITY`**
//! (`docs/SSH-ON-WINDOWS.md` §5):
//!
//! ```text
//! string  key type   ("ssh-ed25519")
//! string  public key (32 bytes for ed25519)
//! string  private key (64 bytes, seed || public key)
//! string  comment
//! ```
//!
//! i.e. [`wsecret_ssh::proto::encode_add_identity`] minus its leading message
//! type byte, so `ssh load` can replay a decrypted entry into the agent with no
//! key parsing at all. The same shape is used to recognise stored SSH keys: a
//! secret that parses as those four strings is one, anything else is skipped by
//! `ssh load`/`ssh unload` when no name is given and rejected when one is.
//!
//! Nothing here writes a private key to disk except `ssh export`, which prints to
//! stdout and warns when that stdout is a terminal.

use std::io::Write;

use wsecret_core::Zeroizing;
use wsecret_ssh::{proto, SshKey};

use crate::argz::{self, Command};
use crate::error::{Error, Failure, Outcome};
use crate::term::PASSPHRASE_MAX;
use crate::vault::Vault;
use crate::App;

/// The only key type v1 stores (`docs/DEVIATIONS.md` D7).
pub const KEY_TYPE: &str = "ssh-ed25519";

/// The `ssh` sub-table, printed by `wsecret ssh` and `wsecret ssh help`.
pub static SSH_TABLE: &[Command] = &[
    Command {
        name: "gen",
        help: "Generate an ed25519 key and store it",
        group: 1,
        run: cmd_gen,
    },
    Command {
        name: "import",
        help: "Import an OpenSSH private key from a file",
        group: 1,
        run: cmd_import,
    },
    Command {
        name: "load",
        help: "Push stored keys into the SSH agent (--agent <pipe> sends them there)",
        group: 1,
        run: cmd_load,
    },
    Command {
        name: "status",
        help: "List agent identities, marking stored keys",
        group: 1,
        run: cmd_status,
    },
    Command {
        name: "unload",
        help: "Remove keys from the SSH agent",
        group: 1,
        run: cmd_unload,
    },
    Command {
        name: "export",
        help: "Print a stored key",
        group: 1,
        run: cmd_export,
    },
];

/// A key as it travels through the store: the agent wire form, re-parsed.
#[derive(Debug)]
pub(crate) struct StoredKey {
    ktype: String,
    public_blob: Vec<u8>,
    private_blob: Vec<u8>,
    comment: String,
}

impl StoredKey {
    /// Encode a generated/imported key into the bytes the store holds.
    pub(crate) fn encode(key: &SshKey) -> Result<Zeroizing<Vec<u8>>, Failure> {
        let public_key = key.public_key()?;
        let mut body = proto::encode_add_identity(
            &key.ktype,
            public_key,
            &key.private_blob,
            &key.comment,
            None,
        )?;
        // Drop the leading message type: the entry is the body only.
        body.remove(0);
        Ok(Zeroizing::new(body))
    }

    /// Parse the stored bytes back into a key, validating the ed25519 shape.
    pub(crate) fn parse(bytes: &[u8]) -> Result<StoredKey, Failure> {
        let mut reader = proto::Reader::new(bytes);
        let ktype = reader
            .read_utf8()
            .map_err(|_| stored("the key type field is malformed"))?
            .to_string();
        if ktype != KEY_TYPE {
            return Err(stored("unsupported key type"));
        }
        let public_key = reader
            .read_string()
            .map_err(|_| stored("the public key field is malformed"))?;
        let private_blob = reader
            .read_string()
            .map_err(|_| stored("the private key field is malformed"))?;
        let comment = reader
            .read_string()
            .map_err(|_| stored("the comment field is malformed"))?;
        reader
            .finish()
            .map_err(|_| stored("trailing bytes after the key"))?;
        if public_key.len() != 32 {
            return Err(stored("an ed25519 public key must be 32 bytes"));
        }
        if private_blob.len() != 64 {
            return Err(stored("an ed25519 private key must be 64 bytes"));
        }
        if private_blob.get(32..) != Some(public_key) {
            return Err(stored("the private key does not embed its public key"));
        }
        Ok(StoredKey {
            ktype,
            public_blob: proto::encode_public_blob(KEY_TYPE, public_key)?,
            private_blob: private_blob.to_vec(),
            comment: String::from_utf8_lossy(comment).into_owned(),
        })
    }

    /// The key in the shape `Agent::add_identity` / `to_openssh_private_key_pem`
    /// want. The private blob is wiped when the `SshKey` is dropped.
    pub(crate) fn to_ssh_key(&self) -> SshKey {
        SshKey {
            ktype: self.ktype.clone(),
            public_blob: self.public_blob.clone(),
            private_blob: self.private_blob.clone(),
            comment: self.comment.clone(),
        }
    }

    /// `ssh-ed25519 AAAA… comment`, the `authorized_keys` form.
    pub(crate) fn public_line(&self) -> String {
        self.to_ssh_key().public_openssh_line()
    }
}

impl Drop for StoredKey {
    fn drop(&mut self) {
        // Best effort, same caveat as `SshKey::drop`.
        self.private_blob.fill(0);
    }
}

fn stored(reason: &'static str) -> Failure {
    Failure::Fatal(Error::StoredKey(reason))
}

/// `wsecret ssh …`: the sub-table dispatcher.
pub(crate) fn cmd_ssh(app: &mut App, argv: &[String]) -> Outcome {
    // REVIEW-R2 R2-9: upstream's `argz_help` scans **every** token, so
    // `agent x help` prints the usage too. `ssh gen help` therefore prints the
    // sub-command table on a terminal, and (piped, `argc != 2`) nothing at all —
    // it must not fall through to `Option help is unknown`.
    if argv.len() == 1 || argz::help_requested(argv) {
        // `agent help` upstream printed `CMD` when piped, which is what the
        // argz completion script turns into "complete a command name".
        if app.term.stdout_is_terminal() {
            argz::print_table(app, SSH_TABLE)?;
        } else if argv.len() <= 2 {
            // `ssh` alone, or `ssh help`: the completion script wants a command
            // name. `ssh CMD help` with a pipe prints nothing, like `agent x help`.
            app.out(b"CMD\n")?;
        }
        return Ok(-1);
    }
    argz::argz_main(app, argv, SSH_TABLE)
}

fn usage(app: &mut App, argv: &[String], tail: &str) -> Result<(), Failure> {
    if app.term.stdout_is_terminal() {
        let name = argv.first().map_or("", String::as_str);
        let line = format!("Usage: ssh {name}{tail}\n");
        app.out_line(&line)?;
    }
    Ok(())
}

/// Parse the `--agent <pipe>` flag out of a sub-command's arguments
/// (SECURITY-R4 R4-01).
///
/// Returns the remaining positional arguments and the endpoint, if one was named;
/// `None` means "a usage error was already printed".
///
/// An endpoint is only ever taken from this **per-invocation** flag: no environment
/// variable is consulted (`docs/DEVIATIONS.md` D16), because a variable is inherited
/// by every child process and can be persisted with `setx`, and therefore cannot
/// express consent to hand a private key to a pipe.
/// What [`parse_agent_flag`] found: the positional arguments and, when the user
/// named one, the `--agent` endpoint.
type ParsedAgentFlag = (Vec<String>, Option<String>);

fn parse_agent_flag(
    app: &mut App,
    argv: &[String],
    tail: &str,
) -> Result<Option<ParsedAgentFlag>, Failure> {
    let mut positional = Vec::new();
    let mut endpoint: Option<String> = None;
    let mut index = 1usize;
    while let Some(token) = argv.get(index) {
        let value = if token == "--agent" {
            match argv.get(index + 1) {
                Some(value) => Some(value.clone()),
                None => {
                    app.err(b"Option --agent requires a pipe name\n")?;
                    usage(app, argv, tail)?;
                    return Ok(None);
                }
            }
        } else {
            token.strip_prefix("--agent=").map(str::to_string)
        };
        match value {
            Some(value) => {
                if endpoint.is_some() {
                    app.err(b"Option --agent is already set\n")?;
                    return Ok(None);
                }
                endpoint = Some(value);
                index += if token == "--agent" { 2 } else { 1 };
            }
            None => {
                positional.push(token.clone());
                index += 1;
            }
        }
    }
    Ok(Some((positional, endpoint)))
}

/// Every stored entry that decodes as an SSH key, in file order.
fn collect_keys(
    vault: &mut Vault,
    wanted: &[String],
) -> Result<Vec<(Vec<u8>, StoredKey)>, Failure> {
    let mut out = Vec::new();
    if wanted.is_empty() {
        for name in vault.names()? {
            let entry = vault.store.require(&vault.key, &name)?;
            if let Ok(key) = StoredKey::parse(entry.secret()) {
                out.push((name.to_vec(), key));
            }
        }
        return Ok(out);
    }
    for name in wanted {
        let entry = vault.store.require(&vault.key, name.as_bytes())?;
        // A named entry that does not decode is a user error worth one clear
        // message, not a decoder detail.
        let key =
            StoredKey::parse(entry.secret()).map_err(|_| Failure::Fatal(Error::NotAnSshKey))?;
        out.push((name.as_bytes().to_vec(), key));
    }
    Ok(out)
}

/// Print a name for humans (entry names are usually UTF-8).
fn show(name: &[u8]) -> String {
    String::from_utf8_lossy(name).into_owned()
}

/// The key type of any agent public key blob: its first `string`.
///
/// [`proto::split_public_blob`] is strict about exactly two strings, which an
/// ECDSA blob (`keytype`, curve name, point) is not, so only the type is read
/// here — the blob itself is printed verbatim by `public_openssh_line`.
fn blob_ktype(blob: &[u8]) -> String {
    let mut reader = proto::Reader::new(blob);
    reader
        .read_utf8()
        .map(str::to_string)
        .unwrap_or_else(|_| KEY_TYPE.to_string())
}

/// `ssh gen NAME` — generate ed25519 in memory and store the agent wire form.
fn cmd_gen(app: &mut App, argv: &[String]) -> Outcome {
    if argz::help_requested(argv) || argv.len() != 2 {
        usage(app, argv, " NAME")?;
        return Ok(-1);
    }
    let Some(name) = argv.get(1) else {
        return Ok(-1);
    };
    // SECURITY-R4 R4-09: a `DELETED:` name would be reused by the next write.
    crate::commands::check_creatable_name(name)?;
    let mut vault = Vault::open(app, true, true)?;
    // `create` semantics: an existing name is fatal, a fresh store asks for the
    // passphrase twice — exactly like `set`.
    vault.get(app, Some(name.as_bytes()), true)?;
    let key = SshKey::generate_ed25519(name)?;
    let body = StoredKey::encode(&key)?;
    vault.insert(name.as_bytes(), &body)?;
    app.out_line(&format!("{}\n", key.public_openssh_line()))?;
    Ok(0)
}

/// `ssh import NAME PATH [--shred]`.
fn cmd_import(app: &mut App, argv: &[String]) -> Outcome {
    let shred = match argv.get(3) {
        None => false,
        Some(flag) if flag == "--shred" => true,
        Some(_) => {
            usage(app, argv, " PATH [--shred]")?;
            return Ok(-1);
        }
    };
    if argz::help_requested(argv) || argv.len() < 3 || argv.len() > 4 {
        usage(app, argv, " PATH [--shred]")?;
        return Ok(-1);
    }
    let (Some(name), Some(path)) = (argv.get(1), argv.get(2)) else {
        return Ok(-1);
    };
    // SECURITY-R4 R4-09: refuse a tombstone name before reading the key file, so a
    // refused import never asks for a shred confirmation it cannot honour.
    crate::commands::check_creatable_name(name)?;

    let data = Zeroizing::new(
        std::fs::read(path).map_err(|source| Error::io("reading the key file", source))?,
    );
    let key = SshKey::from_openssh_private_key(&data)?;
    drop(data);

    if shred {
        let warning = format!(
            "warning: --shred will overwrite {path} with zeros and delete it.\n\
             warning: on SSDs and copy-on-write filesystems that is best effort, not a guarantee.\n"
        );
        app.err(warning.as_bytes())?;
        let answer = app.term.prompt(
            &format!("Type 'yes' to overwrite and delete {path}: "),
            PASSPHRASE_MAX,
        )?;
        if answer.as_slice() != b"yes" {
            return Err(Failure::Fatal(Error::ShredNotConfirmed));
        }
    }

    let mut vault = Vault::open(app, true, true)?;
    vault.get(app, Some(name.as_bytes()), true)?;
    let body = StoredKey::encode(&key)?;
    vault.insert(name.as_bytes(), &body)?;
    app.out_line(&format!("{}\n", key.public_openssh_line()))?;

    if shred {
        shred_file(path)?;
        app.err(format!("shredded {path}\n").as_bytes())?;
    }
    Ok(0)
}

/// Overwrite `path` with zeros, flush, then delete it.
fn shred_file(path: &str) -> Result<(), Failure> {
    let length = std::fs::metadata(path)
        .map_err(|source| Error::io("reading the key file", source))?
        .len();
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|source| Error::io("opening the key file for shredding", source))?;
    let zeros = [0u8; 4096];
    let mut left = length;
    while left > 0 {
        let chunk = usize::try_from(left.min(zeros.len() as u64)).unwrap_or(zeros.len());
        file.write_all(&zeros[..chunk])
            .map_err(|source| Error::io("overwriting the key file", source))?;
        left -= chunk as u64;
    }
    file.sync_all()
        .map_err(|source| Error::io("flushing the key file", source))?;
    drop(file);
    std::fs::remove_file(path).map_err(|source| Error::io("deleting the key file", source))?;
    Ok(())
}

/// `ssh load [NAME...] [--agent <pipe>]` — push stored keys into the agent.
///
/// SECURITY-R4 R4-01: the endpoint is the machine-wide OpenSSH pipe unless the user
/// names another one **on this command line**. `--agent` is the only way to move it
/// (Pageant bridge, forwarded socket), and the help text says what that means,
/// because this is the one command that hands private keys to whoever owns the pipe.
fn cmd_load(app: &mut App, argv: &[String]) -> Outcome {
    let tail = " [NAME...] [--agent <pipe>]";
    // `ssh … help` is intercepted by `cmd_ssh` (upstream's `argz_help` scans every
    // token), so the usage line is printed where it can actually be reached: on a
    // malformed `--agent`.
    let Some((positional, endpoint)) = parse_agent_flag(app, argv, tail)? else {
        return Ok(-1);
    };
    // SECURITY-R4 R4-01: naming a pipe is the one way to move the endpoint, and this
    // is the one command that hands private keys to whoever owns it. Say so every
    // time, on stderr, so it also lands in a script's log.
    if let Some(path) = &endpoint {
        let line = format!(
            "warning: --agent sends the private keys to {path}; only point it at an agent you own \
             (no environment variable can move the endpoint)\n"
        );
        app.err(line.as_bytes())?;
    }
    let mut vault = Vault::open(app, false, true)?;
    let wanted: Vec<String> = positional;
    let keys = collect_keys(&mut vault, &wanted)?;
    if keys.is_empty() {
        app.err(b"the store holds no SSH keys\n")?;
        return Ok(0);
    }
    let mut agent = app.connect_agent_at(endpoint.as_deref())?;
    let mut failed = 0usize;
    for (name, key) in &keys {
        let ssh_key = key.to_ssh_key();
        match agent.add_identity(&ssh_key) {
            Ok(()) => {
                app.out_line(&format!("{}: loaded {}\n", show(name), key.public_line()))?;
            }
            Err(error) => {
                failed += 1;
                app.out_line(&format!("{}: failed: {error}\n", show(name)))?;
            }
        }
    }
    if failed > 0 {
        return Err(Failure::Fatal(Error::PartialFailure {
            failed,
            total: keys.len(),
        }));
    }
    Ok(0)
}

/// `ssh status` — list agent identities, marking the ones the store holds.
fn cmd_status(app: &mut App, argv: &[String]) -> Outcome {
    if argz::help_requested(argv) || argv.len() > 1 {
        usage(app, argv, "")?;
        return Ok(-1);
    }
    let mut vault = Vault::open(app, false, true)?;
    let keys = collect_keys(&mut vault, &[])?;
    let mut agent = app.connect_agent()?;
    let identities = agent.identities()?;
    if identities.is_empty() {
        app.err(b"the agent holds no keys\n")?;
        return Ok(0);
    }
    for identity in &identities {
        let stored = keys
            .iter()
            .find(|(_, key)| key.public_blob == identity.public_blob);
        let marker = match stored {
            Some((name, _)) => format!("[wsecret:{}]", show(name)),
            None => "[other]".to_string(),
        };
        // Rebuild the `authorized_keys` line from the public halves only.
        let synthetic = SshKey {
            ktype: blob_ktype(&identity.public_blob),
            public_blob: identity.public_blob.clone(),
            private_blob: Vec::new(),
            comment: identity.comment.clone(),
        };
        app.out_line(&format!("{marker} {}\n", synthetic.public_openssh_line()))?;
    }
    Ok(0)
}

/// `ssh unload [NAME...]` — remove keys from the agent, never anything else.
fn cmd_unload(app: &mut App, argv: &[String]) -> Outcome {
    if argz::help_requested(argv) {
        usage(app, argv, " [NAME...]")?;
        return Ok(-1);
    }
    let mut vault = Vault::open(app, false, true)?;
    let mut agent = app.connect_agent()?;
    let identities = agent.identities()?;

    let wanted: Vec<String> = argv[1..].to_vec();
    let keys = if wanted.is_empty() {
        collect_keys(&mut vault, &[])?
            .into_iter()
            .filter(|(_, key)| {
                identities
                    .iter()
                    .any(|identity| identity.public_blob == key.public_blob)
            })
            .collect::<Vec<_>>()
    } else {
        collect_keys(&mut vault, &wanted)?
    };
    if keys.is_empty() {
        app.err(b"no stored keys are loaded in the agent\n")?;
        return Ok(0);
    }

    let mut failed = 0usize;
    for (name, key) in &keys {
        let held = identities
            .iter()
            .any(|identity| identity.public_blob == key.public_blob);
        if !held {
            app.out_line(&format!("{}: not loaded\n", show(name)))?;
            continue;
        }
        match agent.remove_identity(&key.public_blob) {
            Ok(()) => {
                app.out_line(&format!("{}: unloaded\n", show(name)))?;
            }
            Err(error) => {
                failed += 1;
                app.out_line(&format!("{}: failed: {error}\n", show(name)))?;
            }
        }
    }
    if failed > 0 {
        return Err(Failure::Fatal(Error::PartialFailure {
            failed,
            total: keys.len(),
        }));
    }
    Ok(0)
}

/// `ssh export NAME [--public-only]`.
fn cmd_export(app: &mut App, argv: &[String]) -> Outcome {
    let public_only = match argv.get(2) {
        None => false,
        Some(flag) if flag == "--public-only" => true,
        Some(_) => {
            usage(app, argv, " NAME [--public-only]")?;
            return Ok(-1);
        }
    };
    if argz::help_requested(argv) || argv.len() < 2 || argv.len() > 3 {
        usage(app, argv, " NAME [--public-only]")?;
        return Ok(-1);
    }
    let Some(name) = argv.get(1) else {
        return Ok(-1);
    };
    let mut vault = Vault::open(app, false, true)?;
    let keys = collect_keys(&mut vault, std::slice::from_ref(name))?;
    let Some((_, key)) = keys.first() else {
        return Ok(-1);
    };
    if public_only {
        app.out_line(&format!("{}\n", key.public_line()))?;
        return Ok(0);
    }
    if app.term.stdout_is_terminal() {
        app.err(b"warning: printing a private key to the terminal\n")?;
    }
    let pem = Zeroizing::new(key.to_ssh_key().to_openssh_private_key_pem()?);
    app.out(pem.as_bytes())?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    /// A real ed25519 key generated in memory; the tests only need a valid shape.
    fn fixed_key() -> SshKey {
        SshKey::generate_ed25519("wsecret-test").unwrap()
    }

    #[test]
    fn the_stored_body_round_trips_and_is_the_agent_form() {
        let key = fixed_key();
        let body = StoredKey::encode(&key).unwrap();
        let parsed = StoredKey::parse(&body).unwrap();
        assert_eq!(parsed.public_blob, key.public_blob);
        assert_eq!(parsed.private_blob, key.private_blob);
        assert_eq!(parsed.comment, "wsecret-test");

        // The stored bytes are exactly ADD_IDENTITY without the type byte.
        let full = proto::encode_add_identity(
            &key.ktype,
            key.public_key().unwrap(),
            &key.private_blob,
            &key.comment,
            None,
        )
        .unwrap();
        assert_eq!(&body[..], &full[1..]);
        assert_eq!(full[0], proto::SSH2_AGENTC_ADD_IDENTITY);
    }

    #[test]
    fn anything_that_is_not_an_ssh_key_is_rejected() {
        assert!(StoredKey::parse(b"hunter2").is_err());
        assert!(StoredKey::parse(b"").is_err());
        // A truncated body.
        let key = fixed_key();
        let body = StoredKey::encode(&key).unwrap();
        assert!(StoredKey::parse(&body[..body.len() - 1]).is_err());
        // A body with a trailing byte.
        let mut longer = body.to_vec();
        longer.push(0);
        assert!(StoredKey::parse(&longer).is_err());
        // A key whose private half does not match its public half.
        let mut broken = body.to_vec();
        // Layout: string ktype (15 bytes), string public key (36), string private key.
        broken[15 + 36 + 4 + 40] ^= 0xff;
        assert!(StoredKey::parse(&broken).is_err());
    }

    #[test]
    fn any_public_key_blob_reports_its_own_type() {
        // A three-string ECDSA blob (keytype, curve, point) is not a valid
        // `split_public_blob`, but `ssh status` must still name it correctly.
        let mut blob = Vec::new();
        proto::push_str(&mut blob, "ecdsa-sha2-nistp256").unwrap();
        proto::push_str(&mut blob, "nistp256").unwrap();
        proto::push_string(&mut blob, &[4u8; 65]).unwrap();
        assert_eq!(blob_ktype(&blob), "ecdsa-sha2-nistp256");
        // Garbage still yields a printable type rather than failing.
        assert_eq!(blob_ktype(b"\x00"), KEY_TYPE);
        let ed = proto::encode_public_blob(KEY_TYPE, &[1u8; 32]).unwrap();
        assert_eq!(blob_ktype(&ed), KEY_TYPE);
    }

    #[test]
    fn the_table_lists_the_six_v1_subcommands() {
        let names: Vec<&str> = SSH_TABLE.iter().map(|command| command.name).collect();
        assert_eq!(
            names,
            vec!["gen", "import", "load", "status", "unload", "export"]
        );
        for command in SSH_TABLE {
            assert_eq!(command.group, 1);
            assert!(!command.help.is_empty());
        }
    }
}
