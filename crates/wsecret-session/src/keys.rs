//! The stored SSH-key shape and the selection rule `ssh load` uses.
//!
//! **This is a deliberate copy of `crates/wsecret-cli/src/ssh.rs`** (`StoredKey`
//! and `collect_keys`). The helper must not depend on the CLI crate — the CLI is a
//! command surface, the helper is a resident process that holds key material, and
//! linking the two would drag the whole argument/terminal layer into the logon
//! path. The rule being duplicated is tiny and is pinned by tests in both crates:
//!
//! > A store entry is an SSH key iff its secret parses as exactly the four
//! > `SSH2_AGENTC_ADD_IDENTITY` body strings — `key type`, `public key`,
//! > `private key`, `comment` — with an ed25519 key whose private half embeds its
//! > public half (`crates/wsecret-cli/src/ssh.rs`, `collect_keys`).
//!
//! Everything else in the store (passwords, TOTP seeds, notes) is skipped
//! silently, which is what makes "load every stored SSH key" safe on a store that
//! mixes secrets.

use wsecret_core::{Store, StoreKey, Zeroizing};
use wsecret_ssh::{proto, SshKey};

use crate::error::{Error, Result};

/// The only key type v1 stores (`docs/DEVIATIONS.md` D7).
pub const KEY_TYPE: &str = "ssh-ed25519";

/// One SSH key in the shape the store holds it: the agent wire form, re-parsed.
///
/// The private half is a [`Zeroizing`] buffer, so it is wiped with
/// `hydro_memzero` when the key is dropped instead of being left in the heap
/// (SECURITY-R1 M-01/M-02).
#[derive(Debug)]
pub struct StoredKey {
    /// The entry name this key was found under (not a secret, but only logged at
    /// `--verbose`).
    name: String,
    ktype: String,
    public_blob: Vec<u8>,
    private_blob: Zeroizing<Vec<u8>>,
    comment: String,
}

impl StoredKey {
    /// Parse stored entry bytes back into a key, validating the ed25519 shape.
    ///
    /// Fails for anything that is not an SSH key, which is exactly the test the
    /// selection rule uses.
    pub fn parse(name: &[u8], bytes: &[u8]) -> Result<StoredKey> {
        let mut reader = proto::Reader::new(bytes);
        let ktype = reader
            .read_utf8()
            .map_err(|_| not_a_key("the key type field is malformed"))?
            .to_string();
        if ktype != KEY_TYPE {
            return Err(not_a_key("unsupported key type"));
        }
        let public_key = reader
            .read_string()
            .map_err(|_| not_a_key("the public key field is malformed"))?;
        let private_blob = reader
            .read_string()
            .map_err(|_| not_a_key("the private key field is malformed"))?;
        let comment = reader
            .read_string()
            .map_err(|_| not_a_key("the comment field is malformed"))?;
        reader
            .finish()
            .map_err(|_| not_a_key("trailing bytes after the key"))?;
        if public_key.len() != 32 {
            return Err(not_a_key("an ed25519 public key must be 32 bytes"));
        }
        if private_blob.len() != 64 {
            return Err(not_a_key("an ed25519 private key must be 64 bytes"));
        }
        if private_blob.get(32..) != Some(public_key) {
            return Err(not_a_key("the private key does not embed its public key"));
        }
        Ok(StoredKey {
            name: String::from_utf8_lossy(name).into_owned(),
            ktype,
            public_blob: proto::encode_public_blob(KEY_TYPE, public_key)?,
            private_blob: Zeroizing::new(private_blob.to_vec()),
            comment: String::from_utf8_lossy(comment).into_owned(),
        })
    }

    /// The entry name this key was found under.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The public key blob (`string keytype || string key`), the identity of the
    /// key inside the agent and what eviction removes.
    pub fn public_blob(&self) -> &[u8] {
        &self.public_blob
    }

    /// The key in the shape [`wsecret_ssh::Agent::add_identity`] wants.
    ///
    /// The returned `SshKey` owns its own copy of the private blob and wipes it on
    /// drop; this `StoredKey` keeps (and wipes) the original.
    pub fn to_ssh_key(&self) -> SshKey {
        SshKey {
            ktype: self.ktype.clone(),
            public_blob: self.public_blob.clone(),
            private_blob: self.private_blob.to_vec(),
            comment: self.comment.clone(),
        }
    }

    /// `ssh-ed25519 AAAA… comment`, the `authorized_keys` form.
    pub fn public_line(&self) -> String {
        self.to_ssh_key().public_openssh_line()
    }
}

fn not_a_key(reason: &'static str) -> Error {
    // Not an error the user ever sees: the selection rule *uses* this failure to
    // decide "this entry is not an SSH key". Kept typed so a caller that asks for
    // a named key can report it.
    Error::Usage(format!("entry is not an SSH key: {reason}"))
}

/// Every stored entry that decodes as an SSH key, in file order.
///
/// This is the `ssh load` rule (`crates/wsecret-cli/src/ssh.rs::collect_keys`
/// with no names given): scan every entry, keep the ones that parse, skip the
/// rest silently. Undecryptable entries are skipped by the store itself.
pub fn collect(store: &Store, key: &StoreKey) -> Result<Vec<StoredKey>> {
    let names = store.list(key, None)?;
    let mut keys = Vec::new();
    for name in &names {
        let entry = store.require(key, name)?;
        if let Ok(stored) = StoredKey::parse(name, entry.secret()) {
            keys.push(stored);
        }
    }
    Ok(keys)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use wsecret_core::{Entry, Store};

    /// The agent wire form of a real (freshly generated) ed25519 key.
    fn stored_bytes(key: &SshKey) -> Vec<u8> {
        let public_key = key.public_key().unwrap();
        let mut body = proto::encode_add_identity(
            &key.ktype,
            public_key,
            &key.private_blob,
            &key.comment,
            None,
        )
        .unwrap();
        body.remove(0);
        body
    }

    fn temp_store(tag: &str) -> (std::path::PathBuf, Store) {
        let dir = std::env::temp_dir().join(format!("wsecret-session-keys-{tag}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store");
        let store = Store::create(&path, wsecret_core::format::MIN_OPSLIMIT).unwrap();
        (dir, store)
    }

    #[test]
    fn the_stored_body_round_trips() {
        let key = SshKey::generate_ed25519("wsecret-session-test").unwrap();
        let body = stored_bytes(&key);
        let parsed = StoredKey::parse(b"mykey", &body).unwrap();
        assert_eq!(parsed.name(), "mykey");
        assert_eq!(parsed.public_blob(), &key.public_blob[..]);
        assert_eq!(parsed.comment, "wsecret-session-test");
        assert_eq!(parsed.public_line(), key.public_openssh_line());
        // The reconstructed key is byte-identical and still validates.
        let round = parsed.to_ssh_key();
        assert_eq!(round.private_blob, key.private_blob);
        round.validate().unwrap();
    }

    #[test]
    fn anything_that_is_not_an_ssh_key_is_rejected() {
        assert!(StoredKey::parse(b"x", b"hunter2").is_err());
        assert!(StoredKey::parse(b"x", b"").is_err());
        let key = SshKey::generate_ed25519("c").unwrap();
        let body = stored_bytes(&key);
        assert!(StoredKey::parse(b"x", &body[..body.len() - 1]).is_err());
        let mut longer = body.clone();
        longer.push(0);
        assert!(StoredKey::parse(b"x", &longer).is_err());
        // A key whose private half does not match its public half.
        let mut broken = body;
        broken[15 + 36 + 4 + 40] ^= 0xff;
        assert!(StoredKey::parse(b"x", &broken).is_err());
    }

    #[test]
    fn the_selection_rule_skips_everything_that_is_not_a_key() {
        let (dir, mut store) = temp_store("select");
        let key = SshKey::generate_ed25519("wsecret-session-selftest").unwrap();
        let store_key = store.unlock(b"passphrase");
        store
            .insert(
                &store_key,
                &Entry::new(b"ssh/id_test", &stored_bytes(&key)).unwrap(),
            )
            .unwrap();
        store
            .insert(&store_key, &Entry::new(b"gmail", b"hunter2").unwrap())
            .unwrap();
        store
            .insert(
                &store_key,
                &Entry::new(b"totp", b"JBSWY3DPEHPK3PXP").unwrap(),
            )
            .unwrap();

        let keys = collect(&store, &store_key).unwrap();
        assert_eq!(keys.len(), 1, "only the SSH key is selected");
        assert_eq!(keys[0].name(), "ssh/id_test");
        assert_eq!(keys[0].public_blob(), &key.public_blob[..]);

        // A wrong passphrase selects nothing at all.
        let wrong = store.unlock(b"not the passphrase");
        assert!(collect(&store, &wrong).unwrap().is_empty());

        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn two_entries_holding_the_same_key_are_both_selected() {
        // The store allows it (different names); the push engine deduplicates.
        let (dir, mut store) = temp_store("dupes");
        let key = SshKey::generate_ed25519("dup").unwrap();
        let store_key = store.unlock(b"passphrase");
        let body = stored_bytes(&key);
        store
            .insert(&store_key, &Entry::new(b"one", &body).unwrap())
            .unwrap();
        store
            .insert(&store_key, &Entry::new(b"two", &body).unwrap())
            .unwrap();
        let keys = collect(&store, &store_key).unwrap();
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0].public_blob(), keys[1].public_blob());
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }
}
