//! Every operation that touches the store or the SSH agent.
//!
//! **Nothing in this module runs on the UI thread.** Each function is called from
//! a `Component::spawn_background` task, takes a [`Session`] (the store path and the
//! derived key, shared through an `Arc`), and returns data the UI may hold:
//!
//! * key *names* (they are encrypted in the file, but they are what the list is),
//! * TOTP codes and their countdown,
//! * public SSH keys,
//! * one-line outcomes.
//!
//! It never returns a decrypted secret. Copy and reveal therefore do not hand a
//! secret back to the UI process at all: `copy` puts it on the clipboard itself,
//! and reveal decrypts in the reveal window's own component
//! (`docs/APP-UX.md` §4).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use wsecret_core::{totp, Entry, Store, StoreKey, Zeroizing};
use wsecret_ops::hello::{self, GateCheck};
use wsecret_ssh::{Agent, SshKey};

use crate::secret::SecretText;
use crate::sshkeys::{PublicKeyRow, StoredSshKey};
use wsecret_ops::clipboard::{self, ClearOutcome};

/// An unlocked store: where it is, and the key that opens it.
///
/// The key is wiped when the last `Arc` is dropped, which is what "Lock" does.
pub struct Session {
    path: PathBuf,
    key: StoreKey,
    /// The store was keyed by a pre-D30 build that kept the console line ending
    /// in the passphrase (`DEVIATIONS.md` D30); the UI says so once.
    legacy_passphrase: bool,
    /// The header's iteration count, so the UI can warn about a non-default (and
    /// therefore possibly tampered) store without reopening the file (R4-05).
    opslimit: u64,
}

impl Session {
    /// The store file this session belongs to.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether the store is keyed by the legacy (CRLF-suffixed) passphrase form.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn legacy_passphrase(&self) -> bool {
        self.legacy_passphrase
    }

    /// The header's `opslimit` (not secret).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn opslimit(&self) -> u64 {
        self.opslimit
    }

    /// The plain-language warning for a store whose `opslimit` is not the upstream
    /// default, or `None` (SECURITY-R4 R4-05).
    pub fn opslimit_warning(&self) -> Option<String> {
        wsecret_core::format::opslimit_warning(self.opslimit)
    }
}

impl core::fmt::Debug for Session {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("Session")
            .field("path", &self.path)
            .field("key", &"<redacted>")
            .finish()
    }
}

/// Open `path` and derive the store key from `passphrase`.
///
/// A passphrase that decrypts nothing is refused here with the same meaning as
/// upstream's "no secrets stored with this passphrase": the store is either empty
/// or the passphrase is wrong, and the UI must not present an empty vault as if it
/// were the user's (`docs/SECURITY-R1.md` §4.5).
pub fn unlock(path: &Path, passphrase: &[u8]) -> Result<Session, String> {
    let store = Store::open(path).map_err(|error| describe_open(path, &error))?;
    // SECURITY-R4 R4-04 / V1-ACCEPTANCE S4: refuse a hostile `opslimit` before the
    // KDF runs. The app has no `--max-opslimit` flag (it faces a human who just
    // double-clicked an icon), so it uses the shared time budget: 60 s, i.e. ~394
    // million iterations at the measured 152 ns — every upstream store opens, and
    // `2^64-1` is a typed message in well under a second.
    store
        .check_kdf_budget(Some(wsecret_core::format::DEFAULT_KDF_BUDGET))
        .map_err(|error| format!("refusing to unlock {}: {error}", path.display()))?;
    let opslimit = store.opslimit();
    let (key, legacy_passphrase) = store
        .unlock_legacy_aware(passphrase)
        .map_err(|error| format!("could not read the store: {error}"))?;
    let report = store
        .scan_report(&key)
        .map_err(|error| format!("could not read the store: {error}"))?;
    if report.entries == 0 {
        // Say *which* of the two problems this is: an empty store and a wrong
        // passphrase look identical to `scan_report`, but the block count does not
        // need the key (`Store::block_count`).
        let entries = store.block_count().unwrap_or(1).saturating_sub(1);
        let shown = path.display();
        return Err(if entries == 0 {
            format!("{shown} has no entries yet — add one with `wsecret set NAME`")
        } else {
            format!(
                "none of the {entries} entries in {shown} decrypt with that passphrase: the passphrase is wrong, or that store was written with a different one"
            )
        });
    }
    Ok(Session {
        path: path.to_path_buf(),
        key,
        legacy_passphrase,
        opslimit,
    })
}

/// The Hello KSP the product talks to — the Microsoft Passport KSP
/// (`DEVIATIONS.md` D40). The software KSP appears only in the tests below.
const HELLO_PROVIDER: &str = hello::MS_NGC_KEY_STORAGE_PROVIDER;

/// Read what the Windows Hello tier says about `path` — no passphrase and no
/// prompt (`hello::status` reads the sidecar and the key's metadata only).
///
/// This is the lock screen's start-up probe (`docs/WINDOWS-HELLO-PLAN.md` step
/// 3): it decides whether the "Unlock with Windows Hello" plate renders, and it
/// is **not** an unlock — the Hello gesture happens only on the plate's click
/// ([`hello_unlock`]).
pub fn hello_probe(path: &Path) -> Result<hello::Status, String> {
    let store = Store::open(path).map_err(|error| describe_open(path, &error))?;
    let blob = std::fs::read(hello::blob_path(path)).ok();
    Ok(hello::status(
        HELLO_PROVIDER,
        store.header(),
        blob.as_deref(),
    ))
}

/// Open `path` through the Windows Hello tier (`docs/WINDOWS-HELLO-PLAN.md`
/// §2.B). The caller runs this on a background thread: the unwrap blocks on the
/// Windows Security dialog (`NCryptDecrypt`), which must never run on the UI
/// thread. The returned [`Session`] holds the unwrapped key in its wiped type —
/// `StoreKey` never leaves this module's types.
pub fn hello_unlock(path: &Path, hwnd: Option<isize>) -> Result<Session, String> {
    hello_unlock_with(HELLO_PROVIDER, &GateCheck::RequirePerUse, path, hwnd)
}

/// The body of [`hello_unlock`], with the KSP and the gate readback injectable.
///
/// Production passes [`HELLO_PROVIDER`] and [`GateCheck::RequirePerUse`] — the
/// only pair that may prompt. The tests use the software KSP with an injected
/// gate, because the NGC gate can only be read on real Hello hardware
/// (`DEVIATIONS.md` D40's test seam).
pub fn hello_unlock_with(
    provider: &str,
    gate: &GateCheck,
    path: &Path,
    hwnd: Option<isize>,
) -> Result<Session, String> {
    let store = Store::open(path).map_err(|error| describe_open(path, &error))?;
    let blob = std::fs::read(hello::blob_path(path))
        .map_err(|error| format!("could not read the Hello unlock file: {error}"))?;
    let key = hello::unlock(provider, &store, &blob, gate, hwnd)
        .map_err(|error| hello_failure(&error))?;
    // A Hello unlock never carries the D30 console line-ending flag: the key
    // came out of the wrap, not out of a typed passphrase.
    Ok(Session {
        path: path.to_path_buf(),
        key,
        legacy_passphrase: false,
        opslimit: store.opslimit(),
    })
}

/// The `--smoke` stand-in for [`hello_unlock`] (`docs/WINDOWS-HELLO-PLAN.md`
/// step 3's "render-only stub", `WSECRET_SMOKE_ACTION=hello`): no Hello
/// hardware is involved — the throwaway smoke store is opened with the smoke
/// passphrase and the result goes through the exact pipeline a real Hello
/// unlock goes through (`Msg::Unlocked` → list → vault chips → groups). Never
/// called outside `--smoke`.
pub fn hello_unlock_simulated(path: &Path, passphrase: &[u8]) -> Result<Session, String> {
    let mut session = unlock(path, passphrase)?;
    // What a real Hello unlock reports (see [`hello_unlock_with`]).
    session.legacy_passphrase = false;
    Ok(session)
}

/// Enrol this already-unlocked store for persistent Windows Hello unlock.
///
/// The new key is created in the per-user Passport KSP and wrapped with the
/// store key. Before reporting success, this performs a private-key unwrap and
/// verifies that it opens the current store. Only then is the DPAPI silent tier
/// removed; no plaintext passphrase is retained anywhere.
pub fn enrol_hello(session: &Session, hwnd: Option<isize>) -> Result<hello::Enrolment, String> {
    let store = Store::open(&session.path).map_err(|error| describe_open(&session.path, &error))?;
    let enrolment = hello::enrol(
        HELLO_PROVIDER,
        &store,
        &session.key,
        &GateCheck::RequirePerUse,
    )
    .map_err(|error| hello_failure(&error))?;
    let path = hello::blob_path(&session.path);
    wsecret_ops::private_file::write_private_file(&path, &enrolment.blob)
        .map_err(|error| format!("could not protect the Hello unlock file: {error}"))?;
    if let Err(error) = hello::unlock(
        HELLO_PROVIDER,
        &store,
        &enrolment.blob,
        &GateCheck::RequirePerUse,
        hwnd,
    ) {
        let _ = hello::remove(HELLO_PROVIDER, store.header());
        let _ = std::fs::remove_file(&path);
        return Err(hello_failure(&error));
    }
    let dpapi_path = wsecret_session_unlock_blob_path(&session.path);
    if dpapi_path.is_file() {
        std::fs::remove_file(&dpapi_path)
            .map_err(|error| format!("could not remove the older silent unlock file: {error}"))?;
    }
    Ok(enrolment)
}

/// Delete only this application's Hello enrollment for the current vault.
///
/// The sidecar is removed even when the KSP key cannot be deleted. Other apps'
/// Hello credentials are never touched. If the vault header changed, the blob's
/// original header identifies the key to remove instead of leaving it behind.
pub fn remove_hello(session: &Session) -> Result<hello::Removed, String> {
    let store = Store::open(&session.path).map_err(|error| describe_open(&session.path, &error))?;
    let path = hello::blob_path(&session.path);
    let header = std::fs::read(&path)
        .ok()
        .and_then(|bytes| hello::Blob::decode(&bytes).ok())
        .map(|blob| wsecret_core::format::Header::new(blob.master, blob.opslimit))
        .unwrap_or_else(|| store.header().clone());
    let result = hello::remove(HELLO_PROVIDER, &header).map_err(|error| hello_failure(&error));
    if path.is_file() {
        std::fs::remove_file(&path)
            .map_err(|error| format!("could not delete the Hello unlock file: {error}"))?;
    }
    result
}

fn wsecret_session_unlock_blob_path(store_path: &Path) -> PathBuf {
    let mut name = store_path.as_os_str().to_os_string();
    name.push(".unlock.dpapi");
    PathBuf::from(name)
}

/// The human voice for a failed Hello unlock (`docs/WINDOWS-HELLO-PLAN.md`
/// §3.6): one sentence naming the reason, the passphrase path, and the re-enrol
/// hint where it applies. Never a dead end — the passphrase form stays usable.
pub fn hello_failure(error: &hello::Error) -> String {
    match error {
        hello::Error::Cancelled => {
            "Windows Hello did not unlock — the prompt was cancelled; type the passphrase to open \
             the vault."
                .to_string()
        }
        hello::Error::KeyGone => {
            "Windows Hello did not unlock — the key is gone (TPM clear, PIN reset or \
             --hello-remove); type the passphrase, and run wsecret-session --enrol-hello to enrol \
             again."
                .to_string()
        }
        hello::Error::Gate(reason) => format!(
            "Windows Hello did not unlock — the per-use Hello gesture could not be proven \
             ({reason}); type the passphrase to open the vault."
        ),
        hello::Error::Substituted => {
            "Windows Hello did not unlock — the enrolled key was replaced by another process; \
             type the passphrase, and run wsecret-session --enrol-hello to enrol again."
                .to_string()
        }
        hello::Error::WrongStore => {
            "Windows Hello did not unlock — the unlock file was sealed for a different store; \
             type the passphrase, and run wsecret-session --enrol-hello to enrol again."
                .to_string()
        }
        hello::Error::Blob(reason) => format!(
            "Windows Hello did not unlock — the unlock file is unusable ({reason}); type the \
             passphrase, and run wsecret-session --enrol-hello to enrol again."
        ),
        hello::Error::Unsupported(what) => {
            format!("{what} is not supported on this PC; type the passphrase to open the vault.")
        }
        hello::Error::Ncrypt { what, status } => format!(
            "Windows Hello did not unlock — {what} failed (status {status:#010x}); type the \
             passphrase to open the vault."
        ),
        hello::Error::Sid { what, status } => format!(
            "Windows Hello could not identify the current user — {what} failed (Windows error \
             {status:#010x}); type the passphrase to open the vault."
        ),
        hello::Error::Core(error) => format!(
            "Windows Hello did not unlock — secret store: {error}; type the passphrase to open \
             the vault."
        ),
        // `hello::Error` is `#[non_exhaustive]` (D40): a future failure still
        // lands on the passphrase fallback instead of missing the match.
        _ => "Windows Hello did not unlock — an unexpected failure; type the passphrase to open \
             the vault."
            .to_string(),
    }
}

/// Turn a core open error into something a person can act on, without the path
/// coming from the error (the caller knows which path it asked for).
fn describe_open(path: &Path, error: &wsecret_core::Error) -> String {
    let shown = path.display();
    match error {
        wsecret_core::Error::StoreNotFound | wsecret_core::Error::Io(_) if !path.exists() => {
            format!("no store at {shown} — create one with `wsecret-cli init`")
        }
        wsecret_core::Error::StoreLocked => format!(
            "{shown} is open for writing by another process (the CLI, or a second copy of this app)"
        ),
        wsecret_core::Error::StoreTruncated => {
            format!("{shown} is shorter than one block: not a wsecret store")
        }
        wsecret_core::Error::OpslimitTooBig(max) => format!(
            "refusing to derive a key: {shown} asks for more KDF rounds than this build allows \
             (limit {max})"
        ),
        wsecret_core::Error::DevicePath { .. } => format!(
            "{shown} is a device, not a store file — pick a real path (a store cannot live on CON \
             or NUL)"
        ),
        other => format!("could not open {shown}: {other}"),
    }
}

/// The result of one full scan.
#[derive(Debug)]
pub struct ListResult {
    /// Every decryptable key name, in file order.
    pub names: Vec<String>,
    /// Entries that decrypted but could not be read (REVIEW-R1 R1-5).
    pub corrupt: usize,
}

/// Read every key *name* without decrypting any secret.
pub fn list(session: &Session) -> Result<ListResult, String> {
    let store = open_read(session)?;
    let (names, report) = store
        .list_with_report(&session.key, None)
        .map_err(|error| format!("could not scan the store: {error}"))?;
    Ok(ListResult {
        names: names
            .into_iter()
            .map(|name| String::from_utf8_lossy(&name).into_owned())
            .collect(),
        corrupt: report.corrupt,
    })
}

fn open_read(session: &Session) -> Result<Store, String> {
    Store::open(&session.path).map_err(|error| describe_open(&session.path, &error))
}

fn require(session: &Session, name: &str) -> Result<Entry, String> {
    let store = open_read(session)?;
    store
        .require(&session.key, name.as_bytes())
        .map_err(|error| match error {
            wsecret_core::Error::SecretNotFound => {
                "that entry is no longer in the store — refresh the list".to_string()
            }
            other => format!("could not decrypt the entry: {other}"),
        })
}

/// Raw secret bytes for the Codes runtime, returned in a wiped buffer.
///
/// This deliberately reads the stored entry rather than a display string: the
/// latter may be lossy UTF-8 or an already-generated code. Call only on a
/// background thread and keep the result inside the Codes runtime while unlocked.
pub fn secret_bytes(session: &Session, name: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let entry = require(session, name)?;
    Ok(Zeroizing::new(entry.secret().to_vec()))
}

/// One TOTP reading for an entry that has one.
///
/// The derived `Debug` would print the live code; the manual one below redacts
/// it (post-audit fix 6, `docs/UI-DESIGN.md` §11 — same rule as
/// [`crate::secret::SecretText`] and friends).
#[derive(Clone, PartialEq, Eq)]
pub struct TotpSnapshot {
    /// The 6-digit code, zero padded.
    pub code: String,
    /// Whole seconds until this code expires.
    pub remaining: u64,
    /// The step length the code uses.
    pub period: u64,
}

impl std::fmt::Debug for TotpSnapshot {
    /// The code is secret while it is live: never printed, only its shape.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TotpSnapshot")
            .field("code", &"<redacted>")
            .field("remaining", &self.remaining)
            .field("period", &self.period)
            .finish()
    }
}

/// The live TOTP code for `name`, or `None` when the name selects no TOTP kind.
///
/// The seed is decrypted, used and dropped inside this call: nothing but the
/// six digits and a countdown leaves it.
pub fn totp(session: &Session, name: &str) -> Result<Option<TotpSnapshot>, String> {
    if totp::kind_for_name(name.as_bytes()).is_none() {
        return Ok(None);
    }
    let entry = require(session, name)?;
    let now = totp::unix_now();
    let code = totp::code_for_key(name.as_bytes(), entry.secret(), now)
        .map_err(|error| format!("this TOTP secret cannot be read: {error}"))?;
    Ok(code.map(|code| TotpSnapshot {
        code: totp::format_code(code),
        remaining: totp::STEP_SECS - (now % totp::STEP_SECS),
        period: totp::STEP_SECS,
    }))
}

/// What a copy put on the clipboard.
#[derive(Debug)]
pub struct Copied {
    /// Fingerprint of the exact text written, for the 30-second check.
    pub fingerprint: [u8; 20],
    /// Whether the text was a TOTP code rather than the stored secret.
    pub was_code: bool,
    /// How many characters went to the clipboard.
    pub chars: usize,
}

/// Decrypt `name` and put it on the clipboard.
///
/// A TOTP entry copies its *current code*, because that is the value the user is
/// looking at; everything else copies the secret itself.
pub fn copy(session: &Session, name: &str) -> Result<Copied, String> {
    let entry = require(session, name)?;
    let secret = SecretText::new(entry.secret().to_vec());
    drop(entry);
    let code = totp::code_for_key(name.as_bytes(), secret.as_bytes(), totp::unix_now())
        .map_err(|error| format!("this TOTP secret cannot be read: {error}"))?;
    let (text, was_code) = match code {
        Some(code) => (Zeroizing::new(totp::format_code(code)), true),
        None => (secret.to_display_string(), false),
    };
    let fingerprint = clipboard::copy(&text)?;
    Ok(Copied {
        fingerprint,
        was_code,
        chars: text.chars().count(),
    })
}

/// Run the 30-second clipboard check (called from a background task).
pub fn clear_clipboard(expected: &[u8; 20]) -> ClearOutcome {
    clipboard::clear_if_unchanged(expected)
}

/// Everything the SSH page shows.
#[derive(Debug)]
pub struct SshInventory {
    /// The endpoint the client uses: always the machine-wide OpenSSH pipe
    /// (SECURITY-R4 R4-01 — no environment variable can move it; the CLI's
    /// per-invocation `--agent` flag is the only override, and only there).
    pub agent_path: String,
    /// Whether the agent answered `SSH_AGENTC_REQUEST_IDENTITIES`.
    pub agent_ok: bool,
    /// Why it did not, when it did not.
    pub agent_error: Option<String>,
    /// How many identities the agent holds.
    pub identities: usize,
    /// How many of those are *not* keys from this store.
    pub others: usize,
    /// The store's SSH keys, with their loaded/evicted state.
    pub keys: Vec<PublicKeyRow>,
}

/// Every stored SSH key plus the agent's state. Never fails: an unreachable agent
/// is part of the answer.
pub fn ssh_inventory(session: &Session) -> SshInventory {
    let agent_path = wsecret_ssh::agent_path();
    let mut inventory = SshInventory {
        agent_path: agent_path.clone(),
        agent_ok: false,
        agent_error: None,
        identities: 0,
        others: 0,
        keys: Vec::new(),
    };

    let stored = stored_keys(session, &mut inventory);
    let identities = match connect() {
        Ok(mut agent) => match agent.identities() {
            Ok(identities) => {
                inventory.agent_ok = true;
                identities
            }
            Err(error) => {
                inventory.agent_error = Some(format!("the agent did not list its keys: {error}"));
                Vec::new()
            }
        },
        Err(error) => {
            inventory.agent_error = Some(error);
            Vec::new()
        }
    };
    inventory.identities = identities.len();

    let mut matched = 0usize;
    for (name, key) in stored {
        let loaded = identities
            .iter()
            .any(|identity| identity.public_blob == key.public_blob());
        if loaded {
            matched += 1;
        }
        inventory.keys.push(PublicKeyRow {
            name,
            public_line: key.public_line(),
            loaded,
        });
    }
    inventory.others = identities.len().saturating_sub(matched);
    inventory
}

/// Decrypt every entry and keep the ones that are SSH keys. Failures are folded
/// into the inventory rather than aborting the page.
fn stored_keys(session: &Session, inventory: &mut SshInventory) -> Vec<(String, StoredSshKey)> {
    let names = match list(session) {
        Ok(result) => result.names,
        Err(error) => {
            inventory.agent_error = Some(error);
            return Vec::new();
        }
    };
    let Ok(store) = open_read(session) else {
        inventory.agent_error = Some("could not reopen the store".to_string());
        return Vec::new();
    };
    let mut keys = Vec::new();
    for name in names {
        let Ok(entry) = store.require(&session.key, name.as_bytes()) else {
            continue;
        };
        if let Ok(key) = StoredSshKey::parse(entry.secret()) {
            keys.push((name, key));
        }
    }
    keys
}

fn connect() -> Result<Agent<wsecret_ssh::PipeTransport>, String> {
    Agent::connect_default().map_err(|error| match error {
        wsecret_ssh::Error::AgentUnavailable(detail) => detail,
        other => format!("could not reach the SSH agent: {other}"),
    })
}

/// Push one stored key into the agent.
pub fn ssh_load(session: &Session, name: &str) -> Result<String, String> {
    let entry = require(session, name)?;
    let key = StoredSshKey::parse(entry.secret())
        .map_err(|reason| format!("this entry is not a usable SSH key: {reason}"))?;
    drop(entry);
    let mut agent = connect()?;
    agent
        .add_identity(&key.to_ssh_key())
        .map_err(|error| format!("the agent refused the key: {error}"))?;
    Ok(format!("loaded {name} into the agent"))
}

/// Remove one stored key from the agent (by its public blob, so nothing else can
/// be touched).
pub fn ssh_unload(session: &Session, name: &str) -> Result<String, String> {
    let entry = require(session, name)?;
    let key = StoredSshKey::parse(entry.secret())
        .map_err(|reason| format!("this entry is not a usable SSH key: {reason}"))?;
    drop(entry);
    let mut agent = connect()?;
    agent
        .remove_identity(key.public_blob())
        .map_err(|error| format!("the agent refused the removal: {error}"))?;
    Ok(format!("evicted {name} from the agent"))
}

/// Generate an ed25519 key in memory and store it.
///
/// This is the only path that writes to the store, and it writes ciphertext: the
/// private key goes from `ed25519-dalek` into an encrypted 512-byte block.
pub fn ssh_generate(session: &Session, name: &str) -> Result<String, String> {
    validate_new_name(name)?;
    let key = SshKey::generate_ed25519(name)
        .map_err(|error| format!("could not generate a key: {error}"))?;
    let body = StoredSshKey::encode(&key)?;
    insert_entry(session, name, &body)?;
    Ok(key.public_openssh_line())
}

/// Import an OpenSSH private key from `path` and store it.
///
/// The file is read into a zeroizing buffer and never written back; `wsecret` has
/// no "shred the original" flow in the UI (the CLI has one, with a scary prompt).
pub fn ssh_import(session: &Session, name: &str, path: &Path) -> Result<String, String> {
    validate_new_name(name)?;
    let data = Zeroizing::new(
        std::fs::read(path)
            .map_err(|error| format!("could not read {}: {error}", path.display()))?,
    );
    let key = SshKey::from_openssh_private_key(&data).map_err(|error| {
        format!(
            "{} is not a usable ed25519 OpenSSH key: {error}",
            path.display()
        )
    })?;
    drop(data);
    let body = StoredSshKey::encode(&key)?;
    insert_entry(session, name, &body)?;
    Ok(key.public_openssh_line())
}

/// The `authorized_keys` line for a stored key (public data only).
pub fn ssh_export_public(session: &Session, name: &str) -> Result<String, String> {
    let entry = require(session, name)?;
    let key = StoredSshKey::parse(entry.secret())
        .map_err(|reason| format!("this entry is not a usable SSH key: {reason}"))?;
    Ok(key.public_line())
}

fn validate_new_name(name: &str) -> Result<(), String> {
    wsecret_core::name::validate_str(name)
        .map(|_| ())
        .map_err(|error| format!("that name cannot be stored: {error}"))
}

pub(crate) fn insert_password_entry(
    session: &Session,
    name: &str,
    body: &[u8],
) -> Result<(), String> {
    insert_entry(session, name, body)
}

pub(crate) fn replace_password_entry(
    session: &Session,
    old_name: &str,
    new_name: &str,
    body: &[u8],
) -> Result<(), String> {
    let mut store = Store::open_rw(&session.path).map_err(|error| {
        format!(
            "could not open {} for writing: {}",
            session.path.display(),
            describe_open(&session.path, &error)
        )
    })?;
    let entry = Entry::new(new_name.as_bytes(), body)
        .map_err(|error| format!("could not build the entry: {error}"))?;
    store
        .replace_at(&session.key, old_name.as_bytes(), &entry)
        .map_err(|error| format!("could not update the entry: {error}"))
}

fn insert_entry(session: &Session, name: &str, body: &[u8]) -> Result<(), String> {
    let mut store = Store::open_rw(&session.path).map_err(|error| {
        format!(
            "could not open {} for writing: {}",
            session.path.display(),
            describe_open(&session.path, &error)
        )
    })?;
    let entry = Entry::new(name.as_bytes(), body)
        .map_err(|error| format!("could not build the entry: {error}"))?;
    store
        .insert(&session.key, &entry)
        .map_err(|error| match error {
            wsecret_core::Error::SecretExists => {
                format!("{name} already exists in the store — pick another name")
            }
            other => format!("could not write the entry: {other}"),
        })
}

/// How many keys a lock evicted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Evicted {
    /// Keys removed from the agent.
    pub removed: usize,
    /// Keys the agent never had.
    pub not_loaded: usize,
    /// Why eviction could not run at all, if it could not.
    pub error: Option<String>,
}

/// Remove every key of this store from the agent — the "lock vault" half that the
/// platform will not do for us (`docs/SSH-ON-WINDOWS.md` §2).
pub fn evict_all(session: &Session) -> Evicted {
    let mut report = Evicted::default();
    let mut agent = match connect() {
        Ok(agent) => agent,
        Err(error) => {
            report.error = Some(error);
            return report;
        }
    };
    let identities = match agent.identities() {
        Ok(identities) => identities,
        Err(error) => {
            report.error = Some(format!("the agent did not list its keys: {error}"));
            return report;
        }
    };
    let mut scratch = SshInventory {
        agent_path: String::new(),
        agent_ok: true,
        agent_error: None,
        identities: identities.len(),
        others: 0,
        keys: Vec::new(),
    };
    for (name, key) in stored_keys(session, &mut scratch) {
        let held = identities
            .iter()
            .any(|identity| identity.public_blob == key.public_blob());
        if !held {
            report.not_loaded += 1;
            continue;
        }
        match agent.remove_identity(key.public_blob()) {
            Ok(()) => report.removed += 1,
            Err(error) => {
                report.error = Some(format!("{name} could not be evicted: {error}"));
            }
        }
    }
    report
}

/// The public blob of a stored key, for tests and diagnostics.
#[cfg(test)]
pub fn public_blob_of(session: &Session, name: &str) -> Option<Vec<u8>> {
    let entry = require(session, name).ok()?;
    StoredSshKey::parse(entry.secret())
        .ok()
        .map(|key| key.public_blob().to_vec())
}

/// The TOTP kind selector, so the UI can label an entry without decrypting it.
pub fn is_totp_name(name: &str) -> bool {
    totp::kind_for_name(name.as_bytes()).is_some()
}

/// Decrypt one entry for the reveal window.
///
/// The secret crosses back to the UI thread only as a [`SecretText`] that the
/// reveal window takes ownership of, and it is wiped when that window closes.
pub fn secret_for(session: &Session, name: &str) -> Result<SecretText, String> {
    let entry = require(session, name)?;
    Ok(SecretText::new(entry.secret().to_vec()))
}

/// Shared session handle: what the UI component stores and what every task clones.
pub type SharedSession = Arc<Session>;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use wsecret_core::{format, Entry, Store};

    fn scratch(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("wsecret-app-vault-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("store")
    }

    fn store_with(path: &Path) -> (Store, StoreKey) {
        let mut store = Store::create(path, format::MIN_OPSLIMIT).unwrap();
        let key = store.unlock(b"passphrase");
        store
            .insert(&key, &Entry::new(b"gmail", b"hunter2").unwrap())
            .unwrap();
        store
            .insert(&key, &Entry::new(b"vpn-totp", b"JBSWY3DPEHPK3PXP").unwrap())
            .unwrap();
        store
            .insert(&key, &Entry::new(b"ssh-work", b"not a key").unwrap())
            .unwrap();
        (store, key)
    }

    fn session_for(path: &Path) -> Session {
        let (store, key) = store_with(path);
        let opslimit = store.opslimit();
        drop(store);
        Session {
            path: path.to_path_buf(),
            key,
            legacy_passphrase: false,
            opslimit,
        }
    }

    #[test]
    fn unlock_reports_a_wrong_passphrase_instead_of_an_empty_vault() {
        let path = scratch("wrong-pass");
        let (store, _) = store_with(&path);
        drop(store);
        let error = unlock(&path, b"nope").unwrap_err();
        assert!(error.contains("decrypt"), "{error}");
        let session = unlock(&path, b"passphrase").unwrap();
        assert_eq!(session.path(), path.as_path());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn unlock_names_a_missing_store() {
        let path = scratch("missing").with_file_name("absent");
        let error = unlock(&path, b"x").unwrap_err();
        assert!(error.contains("no store at"), "{error}");
    }

    /// Post-audit fix 6 (`docs/UI-DESIGN.md` §11): the TOTP snapshot is a
    /// secret-bearing type — its `Debug` must never print the live code either.
    #[test]
    fn fix6_the_totp_snapshot_debug_never_shows_the_live_code() {
        let snapshot = TotpSnapshot {
            code: "654321".to_string(),
            remaining: 3,
            period: 30,
        };
        let text = format!("{snapshot:?}");
        assert!(!text.contains("654321"), "leaked the code: {text}");
        assert!(text.contains("redacted"), "{text}");
        assert_eq!(snapshot, snapshot.clone(), "PartialEq is kept");
    }

    /// SECURITY-R4 R4-03: a device path used to hang the app (and its smoke run)
    /// forever; it is a typed refusal now.
    #[test]
    fn r4_03_a_device_store_path_is_refused() {
        let started = std::time::Instant::now();
        let error = unlock(Path::new("CON"), b"x").unwrap_err();
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        assert!(error.contains("is a device"), "{error}");
        assert!(error.contains("CON"), "{error}");
    }

    /// SECURITY-R4 R4-04 (V1-ACCEPTANCE S4, the app half): a `2^64-1` header is
    /// refused before the KDF runs — well under a second, with a message that names
    /// the problem.
    #[test]
    fn r4_04_a_hostile_opslimit_is_refused_before_deriving() {
        let path = scratch("hostile-opslimit");
        let (store, _) = store_with(&path);
        drop(store);
        let mut raw = std::fs::read(&path).unwrap();
        raw[wsecret_core::format::HEADER_OPSLIMIT_OFFSET..wsecret_core::format::HEADER_USED]
            .copy_from_slice(&u64::MAX.to_le_bytes());
        std::fs::write(&path, &raw).unwrap();

        let started = std::time::Instant::now();
        let error = unlock(&path, b"passphrase").unwrap_err();
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "the refusal must not derive anything: {:?}",
            started.elapsed()
        );
        assert!(error.contains("opslimit"), "{error}");
        assert!(error.contains("budget"), "{error}");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// SECURITY-R4 R4-05: the app carries the header's `opslimit` so the shell can
    /// warn about a non-default store. (`store_with` writes `MIN_OPSLIMIT`, so the
    /// test session is already the "not the default" case.)
    #[test]
    fn r4_05_a_non_default_opslimit_is_visible_to_the_ui() {
        let path = scratch("opslimit-warning");
        let session = session_for(&path);
        assert_eq!(session.opslimit(), wsecret_core::format::MIN_OPSLIMIT);
        let warning = session
            .opslimit_warning()
            .expect("10000 is not the default");
        assert!(warning.starts_with("warning: "), "{warning}");
        assert!(warning.contains("10000"), "{warning}");
        // A real unlock of a store written with the default value reports nothing.
        let default_path = scratch("opslimit-default");
        let mut store =
            Store::create(&default_path, wsecret_core::format::DEFAULT_OPSLIMIT).unwrap();
        let key = store.unlock(b"passphrase");
        store
            .insert(&key, &Entry::new(b"gmail", b"hunter2").unwrap())
            .unwrap();
        drop(store);
        let session = unlock(&default_path, b"passphrase").unwrap();
        assert_eq!(session.opslimit(), wsecret_core::format::DEFAULT_OPSLIMIT);
        assert!(session.opslimit_warning().is_none());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
        let _ = std::fs::remove_dir_all(default_path.parent().unwrap());
    }

    #[test]
    fn list_reads_names_and_never_secrets() {
        let path = scratch("list");
        let session = session_for(&path);
        let result = list(&session).unwrap();
        assert_eq!(result.names, vec!["gmail", "vpn-totp", "ssh-work"]);
        assert_eq!(result.corrupt, 0);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn totp_only_applies_to_totp_names() {
        let path = scratch("totp");
        let session = session_for(&path);
        assert!(totp(&session, "gmail").unwrap().is_none());
        assert!(is_totp_name("vpn-totp"));
        assert!(!is_totp_name("gmail"));
        let snapshot = totp(&session, "vpn-totp").unwrap().unwrap();
        assert_eq!(snapshot.code.len(), 6);
        assert!(snapshot.code.chars().all(|c| c.is_ascii_digit()));
        assert!((1..=30).contains(&snapshot.remaining));
        assert_eq!(snapshot.period, 30);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn copy_puts_the_secret_on_the_clipboard_and_returns_a_fingerprint() {
        let _guard = wsecret_ops::clipboard::TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let path = scratch("copy");
        let session = session_for(&path);
        let Ok(copied) = copy(&session, "gmail") else {
            println!("skipping: clipboard unavailable in this session");
            return;
        };
        assert!(!copied.was_code);
        assert_eq!(copied.chars, 7);
        assert_eq!(
            copied.fingerprint,
            wsecret_ops::clipboard::fingerprint(b"hunter2")
        );
        let _ = clipboard::clear_if_unchanged(&copied.fingerprint);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn ssh_generate_writes_an_entry_that_parses_back() {
        let path = scratch("ssh-gen");
        let session = session_for(&path);
        let line = ssh_generate(&session, "ssh-new").unwrap();
        assert!(line.starts_with("ssh-ed25519 AAAA"));
        assert!(public_blob_of(&session, "ssh-new").is_some());
        // A second generate with the same name must not overwrite.
        assert!(ssh_generate(&session, "ssh-new").is_err());
        // And an empty name is refused by the core's name rules.
        assert!(ssh_generate(&session, "").is_err());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn ssh_export_public_refuses_a_non_key_entry() {
        let path = scratch("ssh-export");
        let session = session_for(&path);
        assert!(ssh_export_public(&session, "gmail").is_err());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn ssh_import_reads_a_key_file_without_writing_it_back() {
        let path = scratch("ssh-import");
        let session = session_for(&path);
        let key = SshKey::generate_ed25519("imported").unwrap();
        let pem = key.to_openssh_private_key_pem().unwrap();
        let key_path = path.with_file_name("id_ed25519");
        std::fs::write(&key_path, pem.as_bytes()).unwrap();
        let line = ssh_import(&session, "ssh-imported", &key_path).unwrap();
        assert!(line.starts_with("ssh-ed25519 AAAA"));
        // The original file is untouched (the UI has no shred flow).
        assert_eq!(std::fs::read_to_string(&key_path).unwrap().len(), pem.len());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn inventory_reports_the_agent_even_when_it_is_unreachable() {
        let path = scratch("inventory");
        let session = session_for(&path);
        let inventory = ssh_inventory(&session);
        assert!(!inventory.agent_path.is_empty());
        // The agent may be up or down on the machine running the tests; either way
        // the page must describe it rather than panic.
        assert!(inventory.agent_ok || inventory.agent_error.is_some());
        assert!(inventory.keys.is_empty() || inventory.agent_ok);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// D41: a failed Hello unlock speaks human and never dead-ends — every
    /// mapping names the passphrase fallback, and the three states the app must
    /// tell apart (cancelled / missing key / gate refused) say three different
    /// things.
    #[test]
    fn the_error_voice_maps_cancel_missing_key_and_gate_refusal() {
        let cancelled = hello_failure(&hello::Error::Cancelled);
        let missing = hello_failure(&hello::Error::KeyGone);
        let refused = hello_failure(&hello::Error::Gate(
            "NgcCacheType did not read back as 1 — the key may open without a gesture",
        ));
        for line in [&cancelled, &missing, &refused] {
            assert!(line.contains("type the passphrase"), "no fallback: {line}");
            assert!(line.starts_with("Windows Hello did not unlock"), "{line}");
        }
        assert!(cancelled.contains("cancelled"), "{cancelled}");
        assert!(missing.contains("key is gone"), "{missing}");
        assert!(
            missing.contains("wsecret-session --enrol-hello"),
            "{missing}"
        );
        assert!(refused.contains("gesture could not be proven"), "{refused}");
        // Three states, three sentences — not one catch-all.
        assert_ne!(cancelled, missing);
        assert_ne!(missing, refused);
    }

    /// D41: the `StoreKey` from a Hello unlock reaches `Session` with
    /// `legacy_passphrase == false` and passes the SA-5 rule
    /// (`wsecret_ops::store::key_opens_the_store`). No Hello hardware: the
    /// software KSP plus an injected gate is D40's test seam — the app code
    /// under test is exactly the production path except for the provider name
    /// and the gate readback.
    #[test]
    fn the_store_key_from_a_hello_unlock_reaches_the_session() {
        use wsecret_ops::hello::{GateState, MS_KEY_STORAGE_PROVIDER};

        let path = scratch("hello-session");
        let (store, key) = store_with(&path);
        let gate = GateCheck::Injected(GateState {
            ngc_cache_type: Some(1),
            pin_cache_is_gesture_required: Some(1),
            key_usage: Some(hello::NCRYPT_ALLOW_DECRYPT_FLAG),
        });
        // Enrolment is `wsecret-session`'s job in production (owner decision 4);
        // the test plays its part through the same shared crate, then writes the
        // sidecar the app will read.
        let enrolment = hello::enrol(MS_KEY_STORAGE_PROVIDER, &store, &key, &gate).unwrap();
        std::fs::write(hello::blob_path(&path), &enrolment.blob).unwrap();
        drop(store);

        let session = hello_unlock_with(MS_KEY_STORAGE_PROVIDER, &gate, &path, None).unwrap();
        assert!(
            !session.legacy_passphrase(),
            "a Hello unlock never carries the D30 legacy flag"
        );
        let store = Store::open(&path).unwrap();
        assert!(
            wsecret_ops::store::key_opens_the_store(&store, &session.key).unwrap(),
            "the unwrapped key must pass the one SA-5 rule"
        );
        // And it really opens the store: the names the pipeline lists come from it.
        let names = wsecret_ops::store::list_names(&store, &session.key).unwrap();
        assert_eq!(names.names.len(), 3);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}
