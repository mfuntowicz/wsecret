//! The two store reads both UI layers do, expressed once.
//!
//! `wsecret-app` (window) and `wsecret-session` (tray flyout) both need exactly
//! these two operations, and both had their own copy of the mapping from
//! `wsecret-core`'s byte-oriented API to display strings:
//!
//! * list the **entry names** (plus how many entries decrypted but could not be
//!   read, which both surfaces report);
//! * read **one entry's secret**, zeroized.
//!
//! Everything below is read-only over an already-unlocked [`Store`]; unlocking is
//! the caller's business because the two binaries have different unlock tiers.

use wsecret_core::{Store, StoreKey, Zeroizing};

/// The entry names and the scan's damage report.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Names {
    /// Display names, in store order.
    pub names: Vec<String>,
    /// Entries that decrypted but could not be parsed as an entry.
    pub corrupt: usize,
}

impl Names {
    /// How many names are listed.
    pub fn len(&self) -> usize {
        self.names.len()
    }

    /// Whether the store holds no readable entry.
    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }
}

/// List every entry name, with the count of unreadable entries.
///
/// Names are not secrets, but they are lossy-decoded exactly like the CLI's `list`
/// (a foreign store may hold non-UTF-8 names; upstream prints them the same way).
pub fn list_names(store: &Store, key: &StoreKey) -> Result<Names, wsecret_core::Error> {
    let (names, report) = store.list_with_report(key, None)?;
    Ok(Names {
        names: names
            .into_iter()
            .map(|name| String::from_utf8_lossy(&name).into_owned())
            .collect(),
        corrupt: report.corrupt,
    })
}

/// Read one entry's secret bytes, zeroized on drop.
///
/// The caller decides how to render them (the window masks them, the flyout copies
/// them as text); this function never formats a secret.
pub fn read_secret(
    store: &Store,
    key: &StoreKey,
    name: &str,
) -> Result<Zeroizing<Vec<u8>>, wsecret_core::Error> {
    let entry = store.require(key, name.as_bytes())?;
    Ok(Zeroizing::new(entry.secret().to_vec()))
}

/// Whether `key` is the store's key: **one rule, every silent tier**
/// (SECURITY-R5 SA-5).
///
/// A key that decrypts nothing is a *failed unlock*, not a silent "unlocked, 0
/// keys" — with one exception: a store that holds no entry block cannot confirm
/// any key (there is nothing to decrypt), so an empty store is not a wrong
/// passphrase.
///
/// This lives here so every wrapped-key tier asks the identical question: the
/// DPAPI and passphrase tiers in `wsecret-session::unlock` and the Windows Hello
/// tier in [`crate::hello`] all delegate to this one function (D25's "written
/// once" rule — a drifting copy would let one tier report success on a stale
/// key).
pub fn key_opens_the_store(store: &Store, key: &StoreKey) -> Result<bool, wsecret_core::Error> {
    if store.count(key)? > 0 {
        return Ok(true);
    }
    // `block_count` counts the header, so "no entry block at all" is 1 (or 0 for
    // a file shorter than one block, which `Store::open` already refused).
    Ok(store.block_count()?.saturating_sub(1) == 0)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use wsecret_core::{Entry, Zeroizing};

    use super::*;

    /// A throwaway store in the temp directory, with two entries.
    struct Fixture {
        path: std::path::PathBuf,
        store: Store,
        key: StoreKey,
    }

    impl Fixture {
        fn new(tag: &str) -> Fixture {
            let path = std::env::temp_dir()
                .join(format!("wsecret-ops-{tag}-{}.secret", std::process::id()));
            let mut store = Store::create(&path, wsecret_core::format::MIN_OPSLIMIT).unwrap();
            let key = store.unlock(b"ops test passphrase");
            store
                .insert(&key, &Entry::new(b"gmail", b"hunter2").unwrap())
                .unwrap();
            store
                .insert(&key, &Entry::new(b"totp32/github", b"seed").unwrap())
                .unwrap();
            Fixture { path, store, key }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    #[test]
    fn names_are_listed_in_store_order_without_secrets() {
        let fixture = Fixture::new("names");
        let names = list_names(&fixture.store, &fixture.key).unwrap();
        assert_eq!(names.names, vec!["gmail", "totp32/github"]);
        assert_eq!(names.len(), 2);
        assert!(!names.is_empty());
        assert_eq!(names.corrupt, 0);
        assert!(
            !names.names.iter().any(|name| name.contains("hunter2")),
            "a name list must never carry a secret"
        );
    }

    #[test]
    fn one_secret_is_read_zeroized_and_exact() {
        let fixture = Fixture::new("secret");
        let secret = read_secret(&fixture.store, &fixture.key, "gmail").unwrap();
        assert_eq!(secret.as_slice(), b"hunter2");
        // It is a zeroizing buffer, not a plain Vec leaked to the caller.
        let _: Zeroizing<Vec<u8>> = secret;
    }

    #[test]
    fn a_missing_entry_is_the_core_error_not_a_panic() {
        let fixture = Fixture::new("missing");
        let error = read_secret(&fixture.store, &fixture.key, "nope").unwrap_err();
        assert!(matches!(error, wsecret_core::Error::SecretNotFound));
    }
}
