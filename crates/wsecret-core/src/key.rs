//! Store-key derivation and the `pass` chain.
//!
//! Upstream derives the 32-byte store key from the passphrase:
//!
//! ```c
//! hydro_pwhash_deterministic(key, 32, pass, len, "MASTER",
//!                            hdr.master, load64_le(hdr.opslimit), 0, 1);
//! ```
//!
//! and chains `pass KEY [SUBKEY…]` through `"PASSWD"`, feeding each output in as
//! the next master key, starting from the store key.
//!
//! The confirmation prompt ("No secrets stored with this passphrase. Please,
//! retype it to confirm") is a UI concern: this module exposes [`verify`] /
//! [`confirm`] and lets the caller decide when to ask again.

use std::fmt;

use crate::error::{Error, Result};
use crate::format::{self, Header, PWHASH_KEYBYTES};
use crate::name;
use crate::zeroize::Zeroizing;

/// A 32-byte derived key (the store key, or one link of the `pass` chain).
///
/// Wiped on drop; [`fmt::Debug`] is a redaction.
pub struct StoreKey(Zeroizing<[u8; PWHASH_KEYBYTES]>);

impl StoreKey {
    /// Wrap raw key bytes.
    pub fn new(bytes: [u8; PWHASH_KEYBYTES]) -> Self {
        StoreKey(Zeroizing::new(bytes))
    }

    /// Wrap an already-zeroizing buffer without an extra stack copy.
    fn wrap(buf: Zeroizing<[u8; PWHASH_KEYBYTES]>) -> Self {
        StoreKey(buf)
    }

    /// The raw 32 bytes, for libhydrogen.
    pub fn as_bytes(&self) -> &[u8; PWHASH_KEYBYTES] {
        &self.0
    }

    /// Derive the store key from a passphrase and the store header.
    ///
    /// Deterministic: the same passphrase and header always yield the same key.
    /// libhydrogen cannot fail for these parameters (it ignores `memlimit` and
    /// accepts any `opslimit`/length), so this is infallible.
    pub fn derive(header: &Header, passphrase: &[u8]) -> Self {
        crate::init();
        let header = header.to_block();
        // Upstream s_unlock() takes a mutable passphrase and wipes it. Keep the
        // caller's bytes immutable by giving it its own zeroizing copy.
        let mut passphrase = Zeroizing::new(passphrase.to_vec());
        let mut out = Zeroizing::new([0u8; PWHASH_KEYBYTES]);
        let rc = hydrogen_sys::secret_unlock(&header[..], &mut passphrase[..], &mut out);
        assert_eq!(rc, 0, "upstream secret_unlock failed");
        StoreKey::wrap(out)
    }
}

impl fmt::Debug for StoreKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StoreKey(<redacted>)")
    }
}

/// Constant-time comparison of two derived keys (`hydrogen_sys::equal`).
///
/// This is the "retype the passphrase to confirm" check: the caller derives a
/// second key from the retyped passphrase and compares it here.
pub fn verify(derived: &StoreKey, retyped: &StoreKey) -> bool {
    hydrogen_sys::equal(derived.as_bytes(), retyped.as_bytes())
}

/// [`verify`] with a typed error, for call sites that want to propagate.
pub fn confirm(derived: &StoreKey, retyped: &StoreKey) -> Result<()> {
    if verify(derived, retyped) {
        Ok(())
    } else {
        Err(Error::PassphraseMismatch)
    }
}

/// Derive the final 32-byte value of `pass KEY [SUBKEY…]`.
///
/// Each argument must satisfy the key rules (upstream runs `s_keylen` on every
/// argument), and at least one argument is required (upstream's `pass` needs a
/// KEY).
pub fn derive_pass(store_key: &StoreKey, args: &[&[u8]], opslimit: u64) -> Result<StoreKey> {
    if args.is_empty() {
        return Err(Error::NoPassArgs);
    }
    crate::init();
    // Clone through `Zeroizing` so no un-wiped stack copy of the key exists.
    let mut key = StoreKey(store_key.0.clone());
    for arg in args {
        name::validate(arg)?;
        let mut out = Zeroizing::new([0u8; PWHASH_KEYBYTES]);
        let derived = Zeroizing::new(hydrogen_sys::pwhash_deterministic(
            PWHASH_KEYBYTES,
            arg,
            &format::CTX_PASSWD,
            key.as_bytes(),
            opslimit,
        ));
        out.copy_from_slice(&derived);
        key = StoreKey::wrap(out);
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    fn header_00_1f() -> Header {
        let mut master = [0u8; 32];
        for (i, b) in master.iter_mut().enumerate() {
            *b = i as u8;
        }
        Header::new(master, 10_000)
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// PROJECT.md §1.3: the parity golden value.
    #[test]
    fn store_key_golden_value() {
        let key = StoreKey::derive(&header_00_1f(), b"correct horse battery staple");
        assert_eq!(
            hex(key.as_bytes()),
            "8bf57b3e8a755a10ac458f932aaacbfd0d5dc2c5c18ac973cbe6bf3f5722af96"
        );
    }

    #[test]
    fn store_key_is_deterministic_and_passphrase_dependent() {
        let h = header_00_1f();
        let a = StoreKey::derive(&h, b"one");
        let b = StoreKey::derive(&h, b"one");
        let c = StoreKey::derive(&h, b"two");
        assert!(verify(&a, &b));
        assert!(!verify(&a, &c));
    }

    #[test]
    fn different_headers_give_different_keys() {
        let a = StoreKey::derive(&header_00_1f(), b"same");
        let b = StoreKey::derive(&Header::new([9u8; 32], 10_000), b"same");
        assert!(!verify(&a, &b));
        let c = StoreKey::derive(&Header::new([0u8; 32], 10_001), b"same");
        assert!(!verify(&a, &c));
    }

    #[test]
    fn verify_and_confirm() {
        let h = header_00_1f();
        let a = StoreKey::derive(&h, b"pass");
        let b = StoreKey::derive(&h, b"pass");
        let c = StoreKey::derive(&h, b"pas5");
        assert!(verify(&a, &b));
        assert!(confirm(&a, &b).is_ok());
        assert!(matches!(confirm(&a, &c), Err(Error::PassphraseMismatch)));
    }

    #[test]
    fn derive_pass_matches_manual_chaining() {
        let h = header_00_1f();
        let store = StoreKey::derive(&h, b"pass");
        let ops = h.opslimit();

        let first = Zeroizing::new(hydrogen_sys::pwhash_deterministic(
            32,
            b"user@example.com",
            &format::CTX_PASSWD,
            store.as_bytes(),
            ops,
        ));
        let second = Zeroizing::new(hydrogen_sys::pwhash_deterministic(
            32,
            b"2020",
            &format::CTX_PASSWD,
            first.as_slice().try_into().unwrap(),
            ops,
        ));

        let chained = derive_pass(&store, &[b"user@example.com", b"2020"], ops).unwrap();
        assert_eq!(chained.as_bytes(), second.as_slice());
    }

    #[test]
    fn derive_pass_is_deterministic_and_order_sensitive() {
        let store = StoreKey::derive(&header_00_1f(), b"pass");
        let ops = 10_000;
        let a = derive_pass(&store, &[b"a", b"b"], ops).unwrap();
        let b = derive_pass(&store, &[b"a", b"b"], ops).unwrap();
        let c = derive_pass(&store, &[b"b", b"a"], ops).unwrap();
        let d = derive_pass(&store, &[b"a"], ops).unwrap();
        assert!(verify(&a, &b));
        assert!(!verify(&a, &c));
        assert!(!verify(&a, &d));
    }

    #[test]
    fn derive_pass_requires_valid_arguments() {
        let store = StoreKey::derive(&header_00_1f(), b"pass");
        assert!(matches!(
            derive_pass(&store, &[], 10_000),
            Err(Error::NoPassArgs)
        ));
        assert!(matches!(
            derive_pass(&store, &[b"two words"], 10_000),
            Err(Error::KeySpecialChars)
        ));
        assert!(matches!(
            derive_pass(&store, &[b""], 10_000),
            Err(Error::EmptyKey)
        ));
        assert!(matches!(
            derive_pass(&store, &[&[b'k'; 256]], 10_000),
            Err(Error::KeyTooLong)
        ));
    }

    #[test]
    fn debug_redacts() {
        let key = StoreKey::derive(&header_00_1f(), b"pass");
        let text = format!("{key:?}");
        assert_eq!(text, "StoreKey(<redacted>)");
        assert!(!text.contains(&hex(key.as_bytes())[..8]));
    }
}
