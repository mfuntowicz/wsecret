//! An unlocked store session: upstream's `s_open_secret` + `s_get_secret`.
//!
//! Two behaviours of `upstream/secret.c` live here because they are easy to get
//! subtly wrong and impossible to recover afterwards:
//!
//! 1. **The passphrase is asked for after the file is opened** (so a missing
//!    store is reported without a prompt), and only when a prompt is allowed.
//!    Upstream's `s_open_secret(use_tty = 0)` — used by `show help` when stdout
//!    is not a terminal — never prompts: it exits 0. Without the trusted-zone
//!    agent (deviation D1) there is no other unlock tier, so that is exactly what
//!    [`Vault::open`] does when `allow_prompt` is false.
//! 2. **A passphrase that decrypts nothing is confirmed by retyping it**
//!    (`s_get_secret`): "No secrets stored with this passphrase." The confirmation
//!    happens on the first lookup that finds nothing, not on open, so a wrong
//!    passphrase on a *non-empty* store reports `secret not found` instead — just
//!    like upstream.
//!
//! `pass_ok` mirrors the C flag of the same name.

use wsecret_core::key;
use wsecret_core::{Entry, Store, StoreKey, Zeroizing};

use crate::error::{Error, Failure};
use crate::App;

/// The prompt upstream uses for the passphrase.
pub const PROMPT_PASSPHRASE: &str = "Passphrase: ";

/// The prompt upstream uses when a passphrase decrypted nothing.
pub const PROMPT_CONFIRM: &str =
    "No secrets stored with this passphrase.\nPlease, retype it to confirm: ";

/// Printed on stderr when a store is keyed by the pre-D30 (line-ending) form.
pub(crate) const LEGACY_STORE_WARNING: &[u8] = b"warning: this store was keyed by an older build that kept the console line ending in the passphrase (fixed in D30). The same passphrase still opens it; re-import into a fresh store to get a clean one.
";

/// The prompt upstream uses for a typed secret.
pub const PROMPT_SECRET: &str = "Secret: ";

/// An open store plus the derived key.
pub(crate) struct Vault {
    /// The open file handle (read-only or read-write).
    pub(crate) store: Store,
    /// The derived store key; wiped when the vault is dropped.
    pub(crate) key: StoreKey,
    /// Upstream `s.pass_ok`: has any entry decrypted with this key yet?
    pass_ok: bool,
}

impl Vault {
    /// Open the store and derive the key, prompting for the passphrase.
    ///
    /// `writable` picks `Store::open_rw` (no sharing, like upstream's `O_RDWR`)
    /// over `Store::open`. `allow_prompt` is upstream's `use_tty`.
    pub(crate) fn open(
        app: &mut App,
        writable: bool,
        allow_prompt: bool,
    ) -> Result<Vault, Failure> {
        let path = app.store_path().to_path_buf();
        // The parser itself has no ceiling (upstream has none either, REVIEW-R2
        // R2-1); the *policy* checks are made below, on the header value, before
        // any key is derived.
        let opened = if writable {
            Store::open_rw(&path)
        } else {
            Store::open(&path)
        };
        let store = match opened {
            Ok(store) => store,
            // REVIEW-R2 R2-5: upstream prints the path it could not find, and that
            // is the only part of the message that says *which* store was meant.
            Err(wsecret_core::Error::StoreNotFound) => {
                return Err(Failure::Fatal(Error::StoreNotFound {
                    path: path.display().to_string(),
                }))
            }
            Err(error) => return Err(Failure::Fatal(Error::Core(error))),
        };
        // SECURITY-R4 R4-04 / V1-ACCEPTANCE S4: a `2^64-1` header is refused here,
        // in microseconds, before the prompt and before the KDF runs.
        app.check_opslimit(store.opslimit())?;
        // SECURITY-R4 R4-05: any deviation from the default `opslimit` is announced
        // on stderr, before the prompt — a silent empty vault is the tamper signal a
        // user must not miss.
        app.warn_slow_opslimit(store.opslimit())?;
        if !allow_prompt {
            // Upstream `s_exit(0)`: a caller that may not prompt and has no
            // trusted-zone key simply stops, successfully and silently.
            return Err(Failure::Abort);
        }
        let passphrase = app.ask_passphrase(PROMPT_PASSPHRASE)?;
        // `DEVIATIONS.md` D30: builds before the console line-ending fix keyed
        // stores with the passphrase plus the console line ending. Those stores
        // must stay openable, so the clean form is tried first and the legacy one
        // only if nothing decrypts — with a warning, because it is a defect.
        let (key, legacy) = store.unlock_legacy_aware(&passphrase)?;
        if legacy {
            app.err(LEGACY_STORE_WARNING)?;
        }
        Ok(Vault {
            store,
            key,
            pass_ok: false,
        })
    }

    /// Upstream `s_get_secret`: find an entry, or fail the way upstream does.
    ///
    /// * `name == None` — just unlock (used by `pass`).
    /// * `create` — the caller is about to *add* this key, so finding it is fatal.
    ///
    /// The confirmation prompt fires only when nothing in the store decrypts and
    /// the lookup was not already fatal.
    pub(crate) fn get(
        &mut self,
        app: &mut App,
        name: Option<&[u8]>,
        create: bool,
    ) -> Result<Option<Entry>, Failure> {
        let found = match name {
            Some(name) => self.store.find(&self.key, name)?,
            None => None,
        };
        if let Some(entry) = found {
            if create {
                // Upstream `s_fatal("Secret %s exists!")` — without the name.
                return Err(Failure::Fatal(Error::Core(
                    wsecret_core::Error::SecretExists,
                )));
            }
            self.pass_ok = true;
            return Ok(Some(entry));
        }

        if self.store.count(&self.key)? > 0 {
            self.pass_ok = true;
        }
        if name.is_some() && !create {
            return Err(Failure::Fatal(Error::Core(
                wsecret_core::Error::SecretNotFound,
            )));
        }
        if !self.pass_ok {
            self.confirm(app)?;
            self.pass_ok = true;
        }
        Ok(None)
    }

    /// Retype the passphrase and compare the derived keys in constant time.
    fn confirm(&mut self, app: &mut App) -> Result<(), Failure> {
        let retyped = app.ask_passphrase(PROMPT_CONFIRM)?;
        let check: StoreKey = self.store.unlock(&retyped);
        key::confirm(&self.key, &check)?;
        Ok(())
    }

    /// Store a new entry (`set`, `new`).
    pub(crate) fn insert(&mut self, name: &[u8], secret: &[u8]) -> Result<(), Failure> {
        let entry = Entry::new(name, secret)?;
        self.store.insert(&self.key, &entry)?;
        Ok(())
    }

    /// Overwrite an existing entry in place (`renew`).
    pub(crate) fn replace(&mut self, name: &[u8], secret: &[u8]) -> Result<(), Failure> {
        let entry = Entry::new(name, secret)?;
        self.store.replace(&self.key, &entry)?;
        Ok(())
    }

    /// `update KEY NEWKEY`: write `secret` under `new_name`, in `old_name`'s slot.
    ///
    /// This is upstream's in-place rename: `s_do` seeks to the entry it found and
    /// writes a new 512-byte block there, so the file does not grow and the old name
    /// disappears without a `DELETED:` tombstone. [`Store::replace_at`] does exactly
    /// that (REVIEW-R1 R1-1); composing `remove` + `insert` would leave a visible
    /// tombstone and could reuse a different slot.
    ///
    /// If `new_name` already exists the rename is refused *before* anything is
    /// written (deviation D11): upstream would silently write a second entry with
    /// that name and lose the old one.
    pub(crate) fn update(
        &mut self,
        old_name: &[u8],
        new_name: &[u8],
        secret: &[u8],
    ) -> Result<(), Failure> {
        if old_name == new_name {
            return self.replace(new_name, secret);
        }
        if self.store.exists(&self.key, new_name)? {
            return Err(Failure::Fatal(Error::Core(
                wsecret_core::Error::SecretExists,
            )));
        }
        let entry = Entry::new(new_name, secret)?;
        self.store.replace_at(&self.key, old_name, &entry)?;
        Ok(())
    }

    /// Read every key name in file order (already decrypted).
    pub(crate) fn names(&self) -> Result<Vec<Zeroizing<Vec<u8>>>, Failure> {
        Ok(self.store.list(&self.key, None)?)
    }
}

/// The name `Store::remove` gives a tombstone: `DELETED:` + name, truncated so the
/// result still satisfies the 255-byte key limit.
///
/// Kept for the test that pins the rule; the store owns the real implementation.
#[cfg(test)]
fn tombstone_for(name: &[u8]) -> Vec<u8> {
    let prefix = wsecret_core::format::DELETED_PREFIX;
    let room = wsecret_core::format::KEY_MAX.saturating_sub(prefix.len());
    let mut tombstone = Vec::with_capacity(prefix.len() + name.len().min(room));
    tombstone.extend_from_slice(prefix);
    tombstone.extend_from_slice(&name[..name.len().min(room)]);
    tombstone
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn tombstones_match_the_store_rule() {
        assert_eq!(tombstone_for(b"gmail"), b"DELETED:gmail");
        let long = vec![b'k'; 255];
        let tombstone = tombstone_for(&long);
        assert_eq!(tombstone.len(), wsecret_core::format::KEY_MAX);
        assert!(tombstone.starts_with(wsecret_core::format::DELETED_PREFIX));
    }

    #[test]
    fn the_prompts_are_upstreams_exact_text() {
        assert_eq!(PROMPT_PASSPHRASE, "Passphrase: ");
        assert_eq!(PROMPT_SECRET, "Secret: ");
        assert_eq!(
            PROMPT_CONFIRM,
            "No secrets stored with this passphrase.\nPlease, retype it to confirm: "
        );
    }
}
