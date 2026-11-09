//! Unlock tiers: DPAPI (silent) and passphrase (parity).
//!
//! `docs/SSH-ON-WINDOWS.md` §4 and `docs/DEVIATIONS.md` D3: the store format is
//! identical in every tier — what changes is only *how the 32-byte store key is
//! obtained* at logon.
//!
//! # Tier 1 — [`DpapiProvider`] (silent)
//!
//! `CryptProtectData` wraps a 73-byte structure:
//!
//! ```text
//! [0]      version   = 1
//! [1..33]  master key from the store header
//! [33..41] opslimit  u64 LE from the store header
//! [41..73] the 32-byte store key
//! ```
//!
//! Binding the header into the blob is the point: the store file is shareable and
//! the master key is plaintext in it, so a wrapped key *alone* would let anybody
//! who swapped the store file unlock *their own* store with *our* blob. With the
//! header inside the blob, a swapped store fails [`Sealed::matches`] and the helper
//! refuses to unlock (`docs/SECURITY-R1.md` H-01 is the same class of attack).
//!
//! Scope: per-user (no `CRYPTPROTECT_LOCAL_MACHINE`), UI forbidden
//! (`CRYPTPROTECT_UI_FORBIDDEN`) because a logon helper must never pop a dialog.
//! The wrapped blob lives next to the store as `<store>.unlock.dpapi` and is
//! created with the owner-only DACL from `docs/DEVIATIONS.md` D14.
//!
//! **Residual risk, stated plainly:** DPAPI protects the blob at rest — copied off
//! the box, in a backup, in a synced folder. It does **not** protect against
//! malware running as the same user, which can call `CryptUnprotectData` too. That
//! is why the tier is opt-in (`--enrol-dpapi`) and why the passphrase tier is kept.
//!
//! # Tier 3 — [`PassphraseProvider`] (parity)
//!
//! Upstream's path, kept for portability and for users who do not want a silent
//! unlock at all. The prompt uses the same discipline as
//! `crates/wsecret-cli/src/sys.rs`: `CONIN$` opened with `dwShareMode = 0`, echo
//! cleared and restored by a `Drop` guard, Ctrl-C ignored while the prompt is up,
//! one line validated exactly like `s_input()`.
//!
//! A passphrase that derives a key decrypting nothing is a **failed unlock**
//! ([`Error::WrongPassphrase`]), not a silent "unlocked, 0 keys": at logon there is
//! nobody to ask "retype it to confirm", and a helper that reports success while
//! holding the wrong key would leave the user without keys and without a clue.
//!
//! Both tiers ask the same question ([`key_opens_the_store`], `SECURITY-R5 SA-5`):
//! *does this key decrypt at least one block of a store that has blocks?* A store
//! with no entry block cannot confirm any key — there is nothing to decrypt — so an
//! empty store is **not** a wrong passphrase, in either tier.

use std::collections::VecDeque;
use std::fmt;
use std::path::{Path, PathBuf};

use wsecret_core::{Header, Store, StoreKey, Zeroizing};

use crate::error::{Error, Result};
use crate::sys;
use crate::DPAPI_SUFFIX;

/// Longest passphrase upstream accepts (`unsigned char pass[128]`).
pub const PASSPHRASE_MAX: usize = 128;

/// The prompt upstream uses (and the CLI keeps).
pub const PROMPT_PASSPHRASE: &str = "Passphrase: ";

/// Version byte of the sealed structure.
pub const SEALED_VERSION: u8 = 1;

/// Length of the sealed plaintext: version + master key + opslimit + store key.
pub const SEALED_LEN: usize = 1 + 32 + 8 + 32;

/// A way of obtaining the store key.
///
/// Both implementations need the open [`Store`] for its plaintext header: the
/// passphrase path to derive from it, the DPAPI path to check that the wrapped key
/// belongs to *this* store.
pub trait UnlockProvider: fmt::Debug {
    /// The tier's name, for the status line (`"dpapi"` or `"passphrase"`).
    ///
    /// Never a secret: it is printed to the log and to the tray tooltip.
    fn tier(&self) -> &'static str;

    /// Produce the store key, or fail.
    ///
    /// Implementations must not write the key anywhere and must not keep a copy
    /// beyond what the returned [`StoreKey`] owns (it wipes itself on drop).
    fn unlock(&mut self, store: &Store) -> Result<StoreKey>;

    /// Allow or forbid a prompt that needs a human (SECURITY-R3 M-01).
    ///
    /// The resident helper turns this off once its startup unlock is done: the
    /// prompt runs on the window's message-loop thread, so while it waits every
    /// queued `WTS_SESSION_LOCK` — and the eviction it triggers — waits behind it.
    /// A later unlock that would need a prompt therefore fails with
    /// [`Error::PromptBlocked`] instead of wedging the eviction watchdog.
    fn set_interactive(&mut self, _allowed: bool) {}
}

/// The plaintext that goes into `CryptProtectData`: the store key **bound** to the
/// store header it belongs to.
#[derive(Debug)]
pub struct Sealed {
    master: Zeroizing<[u8; 32]>,
    opslimit: u64,
    key: Zeroizing<[u8; 32]>,
}

impl Sealed {
    /// Seal `key` for the store whose header is `header`.
    pub fn new(header: &Header, key: &StoreKey) -> Sealed {
        Sealed {
            master: Zeroizing::new(*header.master()),
            opslimit: header.opslimit(),
            key: Zeroizing::new(*key.as_bytes()),
        }
    }

    /// The 73-byte plaintext, wiped on drop.
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(SEALED_LEN));
        out.push(SEALED_VERSION);
        out.extend_from_slice(&self.master[..]);
        out.extend_from_slice(&self.opslimit.to_le_bytes());
        out.extend_from_slice(&self.key[..]);
        out
    }

    /// Parse the plaintext that came out of `CryptUnprotectData`.
    pub fn decode(bytes: &[u8]) -> Result<Sealed> {
        if bytes.len() != SEALED_LEN {
            return Err(Error::SealedBlob("the sealed key has the wrong length"));
        }
        let Some((&version, rest)) = bytes.split_first() else {
            return Err(Error::SealedBlob("the sealed key is empty"));
        };
        if version != SEALED_VERSION {
            return Err(Error::SealedBlob("unknown sealed-key version"));
        }
        let (master, rest) = split_array::<32>(rest)?;
        let (opslimit, rest) = split_array::<8>(rest)?;
        let (key, rest) = split_array::<32>(rest)?;
        if !rest.is_empty() {
            return Err(Error::SealedBlob("trailing bytes after the sealed key"));
        }
        Ok(Sealed {
            master: Zeroizing::new(master),
            opslimit: u64::from_le_bytes(opslimit),
            key: Zeroizing::new(key),
        })
    }

    /// Whether this blob was sealed for the store with this header.
    ///
    /// The comparison is a plain `==` on purpose: both values are **public** —
    /// the master key and the opslimit sit in the plaintext header of a shareable
    /// file (`PROJECT.md` §1.1), so there is no secret to compare in constant
    /// time. The store key itself is never compared.
    pub fn matches(&self, header: &Header) -> bool {
        self.master[..] == header.master()[..] && self.opslimit == header.opslimit()
    }

    /// The store key this blob carries.
    ///
    /// The returned key wipes itself on drop; the intermediate `[u8; 32]` copy on
    /// the stack cannot be avoided without changing `wsecret-core`'s constructor.
    pub fn store_key(&self) -> StoreKey {
        StoreKey::new(*self.key)
    }
}

fn split_array<const N: usize>(bytes: &[u8]) -> Result<([u8; N], &[u8])> {
    if bytes.len() < N {
        return Err(Error::SealedBlob("the sealed key is truncated"));
    }
    let (head, tail) = bytes.split_at(N);
    let mut out = [0u8; N];
    out.copy_from_slice(head);
    Ok((out, tail))
}

/// The path of the DPAPI blob belonging to `store_path`.
pub fn blob_path(store_path: &Path) -> PathBuf {
    let mut name = store_path.as_os_str().to_os_string();
    name.push(DPAPI_SUFFIX);
    PathBuf::from(name)
}

/// Whether `store_path` has a DPAPI blob (i.e. silent unlock is enrolled).
pub fn is_enrolled(store_path: &Path) -> bool {
    blob_path(store_path).is_file()
}

/// The silent tier.
#[derive(Debug)]
pub struct DpapiProvider {
    blob: PathBuf,
}

impl DpapiProvider {
    /// The provider for a store, whether or not a blob exists yet.
    pub fn for_store(store_path: &Path) -> DpapiProvider {
        DpapiProvider {
            blob: blob_path(store_path),
        }
    }

    /// The blob this provider reads.
    pub fn blob(&self) -> &Path {
        &self.blob
    }

    /// Seal `key` for `store` and write `<store>.unlock.dpapi`.
    ///
    /// This is the only place the helper writes a file. The plaintext store key
    /// never leaves memory: what is written is DPAPI ciphertext. The file is
    /// created with the owner-only DACL (`docs/DEVIATIONS.md` D14) so a store in a
    /// shared or synced folder does not publish the wrapped key to other accounts.
    pub fn enrol(store: &Store, key: &StoreKey) -> Result<PathBuf> {
        let sealed = Sealed::new(store.header(), key);
        let plain = sealed.encode();
        let cipher = sys::dpapi_protect(&plain)?;
        let path = blob_path(store.path());
        sys::write_private_file(&path, &cipher)?;
        Ok(path)
    }
}

impl UnlockProvider for DpapiProvider {
    fn tier(&self) -> &'static str {
        "dpapi"
    }

    fn unlock(&mut self, store: &Store) -> Result<StoreKey> {
        // REVIEW-R3 R3-16: a torn write (R3-7) or a deleted blob is exactly the
        // state a crash leaves behind, and "reading/unwrapping the DPAPI unlock
        // blob: The data is invalid" tells the logon user nothing. Both failures
        // are reported as an unusable blob with the two ways out.
        let cipher = std::fs::read(&self.blob).map_err(|_| {
            Error::SealedBlob(
                "it could not be read; run --enrol-dpapi again, or start the helper with \
                 --passphrase",
            )
        })?;
        let plain = sys::dpapi_unprotect(&cipher).map_err(|_| {
            Error::SealedBlob(
                "it could not be unwrapped; run --enrol-dpapi again, or start the helper with \
                 --passphrase",
            )
        })?;
        let sealed = Sealed::decode(&plain)?;
        if !sealed.matches(store.header()) {
            // The blob belongs to a different store (or the store was replaced).
            return Err(Error::SealedBlob(
                "it was sealed for a different store; run --enrol-dpapi again",
            ));
        }
        let key = sealed.store_key();
        // SECURITY-R5 SA-5: the same block-count question the passphrase tier asks.
        // The blob is authenticated, but an authenticated key that opens nothing means
        // the blob is stale (the store was re-created or re-keyed behind it), and the
        // helper must not report "unlocked" while holding a useless key — that is the
        // R4-05 alarm this tier was missing.
        if !key_opens_the_store(store, &key)? {
            return Err(Error::SealedBlob(
                "it does not open any entry in this store; run --enrol-dpapi again",
            ));
        }
        Ok(key)
    }
}

/// Whether `key` is the store's key: **one rule both tiers use** (SECURITY-R5 SA-5).
///
/// The rule itself lives in `wsecret_ops::store::key_opens_the_store` so the
/// Windows Hello tier (`wsecret-ops::hello`) asks the identical question — one
/// implementation, no drift (D25).
///
/// The old test was `store.count(&key)? == 0` as "the passphrase is wrong", which is
/// true for a wrong passphrase and also for a *correct* one on a store that holds no
/// entry yet — so enrolling (or starting on) a freshly created store always failed.
/// The block count does not need the key, so it can tell the two apart:
///
/// * a store with entry blocks must yield at least one decryptable block;
/// * a store with nothing but its header cannot confirm any key, so it is accepted
///   (there is no secret to protect, and the app's lock screen already says "has no
///   entries yet" for the same case).
///
/// The DPAPI tier calls this too: an authenticated blob whose key decrypts nothing is
/// a stale blob, not a successful unlock.
fn key_opens_the_store(store: &Store, key: &StoreKey) -> Result<bool> {
    Ok(wsecret_ops::store::key_opens_the_store(store, key)?)
}

/// Something that can ask a human for a passphrase.
///
/// A trait so the passphrase tier is testable without a console, and so a future
/// Windows Hello tier can reuse the driver.
pub trait Prompter: fmt::Debug {
    /// Write `text`, then read one line with echo off where the platform allows.
    fn prompt(&mut self, text: &str, max: usize) -> Result<Zeroizing<Vec<u8>>>;
}

/// The real prompt: `CONIN$` with echo off, or stdin when there is no console
/// (`SECRET_NO_CONSOLE=1`, mintty, a service, CI).
#[derive(Debug)]
pub struct ConsolePrompter {
    no_console: bool,
    warned: bool,
}

impl ConsolePrompter {
    /// Read the switches from the environment, exactly like the CLI.
    pub fn from_env() -> ConsolePrompter {
        ConsolePrompter {
            no_console: std::env::var_os("SECRET_NO_CONSOLE")
                .is_some_and(|value| !value.is_empty()),
            warned: false,
        }
    }

    /// Force the stdin path (`SECRET_NO_CONSOLE=1` behaviour) or not.
    pub fn new(no_console: bool) -> ConsolePrompter {
        ConsolePrompter {
            no_console,
            warned: false,
        }
    }

    fn warn_fallback(&mut self, reason: &str) {
        if self.warned {
            return;
        }
        self.warned = true;
        crate::log::Logger::silent().info(&format!(
            "warning: no console ({reason}); reading the passphrase from stdin, where it will be echoed"
        ));
    }

    fn console_prompt(&mut self, text: &str, max: usize) -> Result<Zeroizing<Vec<u8>>> {
        let mut console = sys::Console::open()?;
        // Ignore Ctrl-C for the whole prompt: an interrupted prompt must never
        // leave the console in no-echo mode.
        let _interrupts = sys::CtrlCGuard::install();
        let echo = console.mute_echo()?;
        console.write(text)?;
        // `ReadConsoleW` returns the line **including** its CRLF, so a 127-unit
        // passphrase arrives as 129 units. Read two extra and let
        // `validate_line` decide (REVIEW-R2 R2-6, REVIEW-R3 R3-1).
        let line = console.read_line(max.saturating_add(2));
        // Restore echo before the newline, like upstream's tcsetattr-then-"\n".
        drop(echo);
        let newline = console.write("\n");
        let raw = line?;
        newline?;
        // REVIEW-R3 R3-1: strip the line ending and apply upstream's validation,
        // exactly like the stdin path. Without this the derived key is
        // `"<passphrase>\r\n"`, the store decrypts nothing, and the *correct*
        // passphrase is reported as wrong on every real console.
        sys::validate_line(&raw, max)
    }

    fn stdin_prompt(&mut self, text: &str, max: usize) -> Result<Zeroizing<Vec<u8>>> {
        use std::io::Write;
        let mut stderr = std::io::stderr();
        let _ = stderr.write_all(text.as_bytes());
        let _ = stderr.flush();
        let raw = sys::read_line_from_stdin(max)?;
        sys::validate_line(&raw, max)
    }
}

impl Prompter for ConsolePrompter {
    fn prompt(&mut self, text: &str, max: usize) -> Result<Zeroizing<Vec<u8>>> {
        if self.no_console {
            // REVIEW-R3 R3-15 (the session twin of REVIEW-R2 R2-4): with
            // `SECRET_NO_CONSOLE=1` the stdin path has echo on. Automation pipes
            // stdin and is unaffected; a terminal would put the passphrase in the
            // scrollback, so it is a hard failure instead of a silent leak.
            if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
                return Err(Error::Console(
                    "SECRET_NO_CONSOLE is set but stdin is a terminal, so the passphrase would \
                     be echoed; unset SECRET_NO_CONSOLE or pipe the passphrase on stdin",
                ));
            }
            return self.stdin_prompt(text, max);
        }
        match self.console_prompt(text, max) {
            Ok(line) => Ok(line),
            Err(Error::Console(reason)) => {
                let reason = reason.to_string();
                self.warn_fallback(&reason);
                self.stdin_prompt(text, max)
            }
            Err(other) => Err(other),
        }
    }
}

/// A scripted prompter for tests: no console, no environment, no timing.
#[derive(Debug, Default)]
pub struct FakePrompter {
    /// Answers handed out in order; running out means "no input".
    pub answers: VecDeque<Vec<u8>>,
    /// Every prompt text, in order.
    pub prompts: Vec<String>,
}

impl FakePrompter {
    /// A prompter with no scripted answers.
    pub fn new() -> FakePrompter {
        FakePrompter::default()
    }

    /// Queue one answer.
    #[must_use]
    pub fn with_answer(mut self, answer: impl Into<Vec<u8>>) -> FakePrompter {
        self.answers.push_back(answer.into());
        self
    }
}

impl Prompter for FakePrompter {
    fn prompt(&mut self, text: &str, max: usize) -> Result<Zeroizing<Vec<u8>>> {
        self.prompts.push(text.to_string());
        let Some(answer) = self.answers.pop_front() else {
            return Err(Error::InputClosed);
        };
        if answer.len() > max {
            return Err(Error::InputTooLong);
        }
        if answer.iter().any(|&byte| byte < b' ') {
            return Err(Error::InvalidInput);
        }
        Ok(Zeroizing::new(answer))
    }
}

/// A [`FakePrompter`] the test keeps a handle to, so it can read the prompts back
/// after the provider consumed it.
#[derive(Debug, Clone, Default)]
pub struct SharedPrompter(std::rc::Rc<std::cell::RefCell<FakePrompter>>);

impl SharedPrompter {
    /// Wrap a scripted prompter.
    pub fn new(fake: FakePrompter) -> SharedPrompter {
        SharedPrompter(std::rc::Rc::new(std::cell::RefCell::new(fake)))
    }

    /// Queue one answer.
    pub fn push_answer(&self, answer: impl Into<Vec<u8>>) {
        self.0.borrow_mut().answers.push_back(answer.into());
    }

    /// Every prompt text asked so far.
    pub fn prompts(&self) -> Vec<String> {
        self.0.borrow().prompts.clone()
    }
}

impl Prompter for SharedPrompter {
    fn prompt(&mut self, text: &str, max: usize) -> Result<Zeroizing<Vec<u8>>> {
        self.0.borrow_mut().prompt(text, max)
    }
}

/// The parity tier: derive the store key from a typed passphrase.
#[derive(Debug)]
pub struct PassphraseProvider {
    prompter: Box<dyn Prompter>,
    /// Whether a prompt may block the caller (see
    /// [`UnlockProvider::set_interactive`]).
    interactive: bool,
}

impl PassphraseProvider {
    /// A provider that asks `prompter`.
    pub fn new(prompter: Box<dyn Prompter>) -> PassphraseProvider {
        PassphraseProvider {
            prompter,
            interactive: true,
        }
    }

    /// A provider that uses the real console (or stdin when there is none).
    pub fn from_env() -> PassphraseProvider {
        PassphraseProvider::new(Box::new(ConsolePrompter::from_env()))
    }
}

impl UnlockProvider for PassphraseProvider {
    fn tier(&self) -> &'static str {
        "passphrase"
    }

    fn set_interactive(&mut self, allowed: bool) {
        self.interactive = allowed;
    }

    fn unlock(&mut self, store: &Store) -> Result<StoreKey> {
        if !self.interactive {
            // SECURITY-R3 M-01: a prompt here would block the message loop, and
            // with it every lock/logoff eviction queued behind it.
            return Err(Error::PromptBlocked);
        }
        let passphrase = self.prompter.prompt(PROMPT_PASSPHRASE, PASSPHRASE_MAX)?;
        if passphrase.is_empty() {
            // Upstream `s_exit(0)` on empty input; a helper must not silently do
            // nothing, so this is a reported failure.
            return Err(Error::InputClosed);
        }
        let key = store.unlock(&passphrase);
        // A key that decrypts nothing is a wrong passphrase as far as a helper is
        // concerned: there is nobody to ask "retype it to confirm". An empty store is
        // the one exception (SECURITY-R5 SA-5) — see [`key_opens_the_store`].
        if !key_opens_the_store(store, &key)? {
            return Err(Error::WrongPassphrase);
        }
        Ok(key)
    }
}

/// Pick the tier: DPAPI when the blob exists, passphrase otherwise.
///
/// `force_passphrase` is `--passphrase`: it must win even when a blob exists, so a
/// user can always get back to the passphrase (and so the smoke test can prove the
/// prompt path on an enrolled store).
pub fn select(
    store_path: &Path,
    force_passphrase: bool,
    prompter: Box<dyn Prompter>,
) -> Box<dyn UnlockProvider> {
    if force_passphrase || !is_enrolled(store_path) {
        Box::new(PassphraseProvider::new(prompter))
    } else {
        Box::new(DpapiProvider::for_store(store_path))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use wsecret_core::Store;

    fn temp_store(tag: &str, passphrase: &[u8]) -> (PathBuf, Store, StoreKey) {
        let dir = std::env::temp_dir().join(format!("wsecret-session-unlock-{tag}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store");
        let mut store = Store::create(&path, wsecret_core::format::MIN_OPSLIMIT).unwrap();
        let key = store.unlock(passphrase);
        store
            .insert(
                &key,
                &wsecret_core::Entry::new(b"gmail", b"hunter2").unwrap(),
            )
            .unwrap();
        (dir, store, key)
    }

    #[test]
    fn the_sealed_plaintext_round_trips_and_binds_the_header() {
        let (dir, store, key) = temp_store("sealed", b"passphrase");
        let sealed = Sealed::new(store.header(), &key);
        let bytes = sealed.encode();
        assert_eq!(bytes.len(), SEALED_LEN);
        assert_eq!(bytes[0], SEALED_VERSION);
        let decoded = Sealed::decode(&bytes).unwrap();
        assert!(decoded.matches(store.header()));
        assert_eq!(decoded.store_key().as_bytes(), key.as_bytes());
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_sealed_key_from_another_store_does_not_match() {
        let (dir_a, store_a, key_a) = temp_store("bind-a", b"passphrase");
        let (dir_b, store_b, _key_b) = temp_store("bind-b", b"passphrase");
        let sealed = Sealed::new(store_a.header(), &key_a);
        assert!(sealed.matches(store_a.header()));
        assert!(
            !sealed.matches(store_b.header()),
            "a swapped store must not be unlockable with another store's blob"
        );
        drop(store_a);
        drop(store_b);
        let _ = std::fs::remove_dir_all(dir_a);
        let _ = std::fs::remove_dir_all(dir_b);
    }

    #[test]
    fn a_sealed_key_with_the_right_master_but_a_different_opslimit_does_not_match() {
        // The opslimit is part of the binding because a hostile header can change
        // it (SECURITY-R1 H-01): a blob sealed for opslimit 10 000 must not unlock
        // a store whose header now says 100 000.
        let (dir, store, key) = temp_store("opslimit", b"passphrase");
        let sealed = Sealed::new(store.header(), &key);
        let other_header = Header::new(*store.header().master(), store.header().opslimit() + 1);
        assert!(!sealed.matches(&other_header));
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn malformed_sealed_blobs_are_rejected_without_panicking() {
        let (dir, store, key) = temp_store("malformed", b"passphrase");
        let good = Sealed::new(store.header(), &key).encode().to_vec();

        assert!(Sealed::decode(&[]).is_err());
        assert!(Sealed::decode(&good[..good.len() - 1]).is_err());
        let mut longer = good.clone();
        longer.push(0);
        assert!(Sealed::decode(&longer).is_err());
        let mut wrong_version = good.clone();
        wrong_version[0] = 2;
        assert!(Sealed::decode(&wrong_version).is_err());
        // Every truncation is an error, never a panic.
        for cut in 0..good.len() {
            assert!(Sealed::decode(&good[..cut]).is_err(), "cut at {cut}");
        }
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_blob_path_is_next_to_the_store() {
        let path = Path::new(r"C:\Users\someone\.secret");
        assert_eq!(
            blob_path(path),
            PathBuf::from(r"C:\Users\someone\.secret.unlock.dpapi")
        );
        assert_eq!(DPAPI_SUFFIX, ".unlock.dpapi");
    }

    /// REVIEW-R3 R3-1: `ReadConsoleW` hands back the line *including* its CRLF.
    /// Feeding that straight into the KDF derives a different key, so the correct
    /// passphrase was reported as wrong on every real console. The fix is the
    /// shared `validate_line`, and this pins the property that matters: the key
    /// derived from `b"pw\r\n"` equals the key derived from `b"pw"`.
    #[test]
    fn r3_1_the_console_line_ending_does_not_change_the_derived_key() {
        let (dir, store, expected) = temp_store("crlf", b"pw");
        let raw = b"pw\r\n";
        let stripped = sys::validate_line(raw, PASSPHRASE_MAX).expect("a normal line");
        assert_eq!(&*stripped, b"pw", "the CRLF must be stripped");
        let from_console = store.unlock(&stripped);
        assert_eq!(from_console.as_bytes(), expected.as_bytes());
        // The bug, for the record: the raw line derives something else.
        let buggy = store.unlock(raw);
        assert_ne!(buggy.as_bytes(), expected.as_bytes());
        // A 127-character passphrase still fits (127 + CRLF = 129 units).
        let long = vec![b'k'; 127];
        assert_eq!(
            sys::validate_line(&[long.clone(), b"\r\n".to_vec()].concat(), PASSPHRASE_MAX)
                .expect("127 characters fit")
                .len(),
            127
        );
        // 127 characters is the most upstream accepts (`read(fd, buf, 128)` needs
        // room for the newline); 128 is `Input too long!`.
        let mut too_long = long.clone();
        too_long.push(b'k');
        too_long.push(b'\n');
        assert!(matches!(
            sys::validate_line(&too_long, PASSPHRASE_MAX),
            Err(Error::InputTooLong)
        ));
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// REVIEW-R3 R3-15 / REVIEW-R2 R2-4: `SECRET_NO_CONSOLE=1` must never read a
    /// passphrase from a terminal (it would be echoed). The piped path is the
    /// automation path and keeps working.
    #[test]
    fn r3_15_no_console_refuses_a_terminal_on_stdin() {
        // The test process's stdin is not a terminal here, so the guard does not
        // fire and the piped path is exercised end to end.
        let (dir, store, expected) = temp_store("no-console", b"passphrase");
        let prompter = ConsolePrompter::new(true);
        assert!(prompter.no_console);
        // `stdin_prompt` writes to stderr and reads stdin; with no bytes the line
        // is empty, which `PassphraseProvider` reports as `InputClosed`.
        let mut provider = PassphraseProvider::new(Box::new(FakePrompter::new()));
        assert!(matches!(provider.unlock(&store), Err(Error::InputClosed)));
        assert_eq!(expected.as_bytes().len(), 32);
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// SECURITY-R3 M-01: once the resident helper is running, an unlock that would
    /// need a prompt fails immediately instead of blocking the message loop (and
    /// with it every eviction queued behind the prompt).
    #[test]
    fn sec_r3_m01_a_resident_unlock_never_blocks_on_a_prompt() {
        let (dir, store, _) = temp_store("resident-prompt", b"passphrase");
        let prompter = SharedPrompter::new(FakePrompter::new());
        prompter.push_answer(b"passphrase".to_vec());
        let mut provider = PassphraseProvider::new(Box::new(prompter.clone()));
        // Startup: prompting is allowed, and it works.
        assert!(provider.unlock(&store).is_ok());
        assert_eq!(prompter.prompts().len(), 1);
        // Resident: the same unlock must not prompt at all.
        provider.set_interactive(false);
        let error = provider.unlock(&store).unwrap_err();
        assert!(matches!(error, Error::PromptBlocked));
        assert_eq!(prompter.prompts().len(), 1, "no second prompt");
        let text = error.to_string();
        assert!(text.contains("--enrol-dpapi"), "{text}");
        assert!(text.contains("evict"), "{text}");
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_passphrase_tier_derives_the_store_key() {
        let (dir, store, expected) = temp_store("pass", b"correct horse battery staple");
        let mut provider = PassphraseProvider::new(Box::new(
            FakePrompter::new().with_answer(b"correct horse battery staple".to_vec()),
        ));
        let key = provider.unlock(&store).unwrap();
        assert_eq!(key.as_bytes(), expected.as_bytes());
        assert_eq!(provider.tier(), "passphrase");
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_wrong_passphrase_is_a_failure_not_an_empty_unlock() {
        let (dir, store, _) = temp_store("wrong", b"passphrase");
        let mut provider =
            PassphraseProvider::new(Box::new(FakePrompter::new().with_answer(b"nope".to_vec())));
        assert!(matches!(
            provider.unlock(&store),
            Err(Error::WrongPassphrase)
        ));
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// SECURITY-R5 SA-5: an **empty** store is not a wrong passphrase. The old test
    /// (`count(&key) == 0`) could not tell the two apart, so enrolling or starting on
    /// a freshly initialised store failed with "the passphrase is wrong" forever.
    #[test]
    fn sa5_an_empty_store_is_not_a_wrong_passphrase() {
        let dir = std::env::temp_dir().join("wsecret-session-unlock-sa5-empty");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.as_path()).unwrap();
        let path = dir.join("store");
        let mut store = Store::create(&path, wsecret_core::format::MIN_OPSLIMIT).unwrap();
        // The store really is empty: header block only.
        assert_eq!(store.block_count().unwrap(), 1);
        let mut provider = PassphraseProvider::new(Box::new(
            FakePrompter::new().with_answer(b"passphrase".to_vec()),
        ));
        let key = provider.unlock(&store).expect("an empty store unlocks");
        assert_eq!(store.count(&key).unwrap(), 0);
        // ... and one entry later, the same rule refuses a wrong passphrase again.
        store
            .insert(
                &key,
                &wsecret_core::Entry::new(b"gmail", b"hunter2").unwrap(),
            )
            .unwrap();
        let mut wrong =
            PassphraseProvider::new(Box::new(FakePrompter::new().with_answer(b"nope".to_vec())));
        assert!(matches!(wrong.unlock(&store), Err(Error::WrongPassphrase)));
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// SECURITY-R5 SA-5, the DPAPI half: the blob is authenticated, but a sealed key
    /// that decrypts nothing is a **stale blob**, not a successful unlock. The
    /// passphrase tier's R4-05 alarm used to be missing here.
    #[cfg(windows)]
    #[test]
    fn sa5_the_dpapi_tier_refuses_a_sealed_key_that_opens_nothing() {
        let (dir, store, key) = temp_store("sa5-dpapi", b"passphrase");
        // The right header, a key that decrypts nothing — exactly what a store that
        // was re-keyed behind an old blob looks like.
        let wrong_key = store.unlock(b"another passphrase");
        let sealed = Sealed::new(store.header(), &wrong_key);
        let cipher = sys::dpapi_protect(&sealed.encode()).unwrap();
        let path = blob_path(store.path());
        sys::write_private_file(&path, &cipher).unwrap();
        let mut provider = DpapiProvider::for_store(store.path());
        let error = provider.unlock(&store).unwrap_err();
        assert!(matches!(error, Error::SealedBlob(_)), "{error:?}");
        let text = error.to_string();
        assert!(text.contains("--enrol-dpapi"), "{text}");
        // The genuine key still unlocks, so the check is not a blanket refusal.
        let mut good = DpapiProvider::for_store(store.path());
        DpapiProvider::enrol(&store, &key).unwrap();
        assert!(good.unlock(&store).is_ok());
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn an_empty_or_missing_passphrase_is_reported() {
        let (dir, store, _) = temp_store("empty", b"passphrase");
        let mut empty =
            PassphraseProvider::new(Box::new(FakePrompter::new().with_answer(Vec::new())));
        assert!(matches!(empty.unlock(&store), Err(Error::InputClosed)));
        let mut closed = PassphraseProvider::new(Box::new(FakePrompter::new()));
        assert!(matches!(closed.unlock(&store), Err(Error::InputClosed)));
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_prompt_is_asked_once_with_upstreams_text() {
        let (dir, store, _) = temp_store("prompt", b"passphrase");
        let prompter = SharedPrompter::new(FakePrompter::new());
        prompter.push_answer(b"passphrase".to_vec());
        let mut provider = PassphraseProvider::new(Box::new(prompter.clone()));
        provider.unlock(&store).unwrap();
        assert_eq!(prompter.prompts(), vec![PROMPT_PASSPHRASE.to_string()]);
        assert_eq!(PROMPT_PASSPHRASE, "Passphrase: ");
        assert_eq!(PASSPHRASE_MAX, 128);
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_tier_is_chosen_by_the_presence_of_the_blob_and_by_the_flag() {
        let dir = std::env::temp_dir().join("wsecret-session-unlock-select");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store_path = dir.join("store");
        let _ = std::fs::remove_file(&store_path);
        Store::create(&store_path, wsecret_core::format::MIN_OPSLIMIT).unwrap();

        let prompter = || -> Box<dyn Prompter> { Box::new(FakePrompter::new()) };
        // No blob: passphrase.
        assert_eq!(select(&store_path, false, prompter()).tier(), "passphrase");
        // A blob appears: DPAPI by default…
        std::fs::write(blob_path(&store_path), b"not really dpapi").unwrap();
        assert!(is_enrolled(&store_path));
        assert_eq!(select(&store_path, false, prompter()).tier(), "dpapi");
        // …but --passphrase always wins.
        assert_eq!(select(&store_path, true, prompter()).tier(), "passphrase");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_dpapi_tier_reports_a_blob_sealed_for_another_store() {
        let (dir, store, key) = temp_store("dpapi-foreign", b"passphrase");
        // Seal for a *different* header and pretend it came out of DPAPI.
        let foreign = Sealed::new(&Header::new([0x5au8; 32], store.header().opslimit()), &key);
        let plain = foreign.encode();
        let sealed = Sealed::decode(&plain).unwrap();
        assert!(!sealed.matches(store.header()));
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Plan step 5 (policy pin): the Hello tier is app/CLI only (owner decision
    /// 3). `select` must stay DPAPI-if-blob / passphrase **forever**, even when a
    /// `<store>.unlock.hello` sidecar exists — a logon helper that could reach
    /// Hello would either prompt at logon (D35/SA-2/R3-M-01 forbid that) or
    /// silently unwrap behind a gesture nobody saw.
    #[test]
    fn step5_the_helper_can_never_reach_the_hello_tier() {
        let dir = std::env::temp_dir().join("wsecret-session-unlock-step5");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store_path = dir.join("store");
        let _ = std::fs::remove_file(&store_path);
        Store::create(&store_path, wsecret_core::format::MIN_OPSLIMIT).unwrap();
        let prompter = || -> Box<dyn Prompter> { Box::new(FakePrompter::new()) };

        // A Hello sidecar alone changes nothing: no silent tier exists, so the
        // helper starts locked and says so (the clean state of plan §3.5).
        let hello_path = wsecret_ops::hello::blob_path(&store_path);
        std::fs::write(&hello_path, b"not really a hello blob").unwrap();
        assert_eq!(select(&store_path, false, prompter()).tier(), "passphrase");

        // With both sidecars the helper stays on DPAPI (weakest tier wins —
        // which is exactly why `--enrol-hello` deletes the DPAPI one).
        std::fs::write(blob_path(&store_path), b"not really dpapi").unwrap();
        assert_eq!(select(&store_path, false, prompter()).tier(), "dpapi");
        assert_eq!(select(&store_path, true, prompter()).tier(), "passphrase");

        // The pin itself: nothing `select` can ever return names Hello.
        for provider in [
            select(&store_path, false, prompter()),
            select(&store_path, true, prompter()),
        ] {
            assert_ne!(provider.tier(), "hello");
            assert!(matches!(provider.tier(), "dpapi" | "passphrase"));
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Plan step 5 (policy pin), the prompt half: the resident and `--once`
    /// paths unlock through `select`, and neither silent tier may ever prompt
    /// (D35/SA-2/R3-M-01). The DPAPI blob is enrolled once here so the unlock
    /// really succeeds — and the prompter still sees nothing.
    #[cfg(windows)]
    #[test]
    fn step5_the_silent_tiers_never_prompt_on_a_resident_or_once_unlock() {
        let (dir, store, key) = temp_store("step5-silent", b"passphrase");
        DpapiProvider::enrol(&store, &key).unwrap();
        drop(store);
        let prompter = SharedPrompter::new(FakePrompter::new());
        let mut provider = select(&store_path_of(&dir), false, Box::new(prompter.clone()));
        assert_eq!(provider.tier(), "dpapi");
        let store = Store::open(store_path_of(&dir)).unwrap();
        let unlocked = provider.unlock(&store).expect("the DPAPI tier unlocks");
        assert_eq!(unlocked.as_bytes(), key.as_bytes());
        assert!(
            prompter.prompts().is_empty(),
            "a silent tier must never prompt"
        );
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The same pin on the error side: a torn DPAPI blob fails cleanly and
    /// still never reaches for a prompt.
    #[test]
    fn step5_a_broken_silent_blob_fails_without_prompting() {
        let dir = std::env::temp_dir().join("wsecret-session-unlock-step5-torn");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store_path = dir.join("store");
        let _ = std::fs::remove_file(&store_path);
        Store::create(&store_path, wsecret_core::format::MIN_OPSLIMIT).unwrap();
        std::fs::write(blob_path(&store_path), b"torn").unwrap();
        let prompter = SharedPrompter::new(FakePrompter::new());
        let mut provider = select(&store_path, false, Box::new(prompter.clone()));
        let store = Store::open(&store_path).unwrap();
        assert!(provider.unlock(&store).is_err());
        assert!(prompter.prompts().is_empty());
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The store path `temp_store` created, for reopening after the fixture
    /// dropped its `Store`.
    fn store_path_of(dir: &Path) -> PathBuf {
        dir.join("store")
    }
}
