//! Deterministic SSH seed operations and their protected resident identity.
//!
//! The portable crate owns derivation and SSH encoding. This module owns the
//! 32-byte vault value, admitted key operations, locked export buffers, and
//! the same DPAPI-at-rest/watchdog custody used by session keys. Native and
//! Rust provider scratch space is not claimed to be page-locked.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use getrandom::SysRng;
use wsecret_seed::Zeroizing;

use crate::error::Error;
use crate::session::{SecretBytes, SessionKey, protect_in_place};
use crate::windows::security::{self, ResidencyLease};

pub use wsecret_seed::Algorithm;

fn seed_array(seed: &SecretBytes) -> Result<&[u8; 32], Error> {
    seed.as_slice().try_into().map_err(|_| Error::Crypto)
}

fn wipe_zeroizing_vec(buf: &mut Zeroizing<Vec<u8>>) {
    libhydrogen_sys::memzero(buf.as_mut_slice());
    buf.clear();
}

/// Generates exactly 32 raw seed bytes directly in locked, wipe-on-drop
/// storage. No text encoding or vault-record normalization is applied.
pub fn generate_seed() -> Result<SecretBytes, Error> {
    let mut seed = SecretBytes::new(32)?;
    libhydrogen_sys::random_buf(seed.as_mut_slice());
    Ok(seed)
}

/// Derives the selected public line: `type base64(blob)[ comment]\n`.
pub fn public_key(
    seed: &SecretBytes,
    algorithm: Algorithm,
    names: &[&[u8]],
    comment: &[u8],
) -> Result<Vec<u8>, Error> {
    let seed = seed_array(seed)?;
    let _operation = security::begin_key_operation()?;
    let mut out = Vec::new();
    wsecret_seed::public_line_into(seed, algorithm, names, comment, &mut out)
        .map_err(|_| Error::Crypto)?;
    Ok(out)
}

/// Derives an unencrypted OpenSSH private key and exposes it only to `write`.
///
/// The portable encoder's wipe-on-drop temporary is erased before the closure
/// runs. The closure receives the complete bytes backed by a locked
/// [`SecretBytes`]; that buffer is wiped on every return path, including a
/// closure error or panic. The receiver can retain whatever it writes.
pub fn with_private_key<R>(
    seed: &SecretBytes,
    algorithm: Algorithm,
    names: &[&[u8]],
    comment: &[u8],
    write: impl FnOnce(&[u8]) -> Result<R, Error>,
) -> Result<R, Error> {
    let seed = seed_array(seed)?;
    let _operation = security::begin_key_operation()?;
    let mut exported = Zeroizing::new(Vec::new());
    wsecret_seed::private_openssh_into(seed, algorithm, names, comment, &mut SysRng, &mut exported)
        .map_err(|_| Error::Crypto)?;
    let mut locked = SecretBytes::from_slice(&exported)?;
    wipe_zeroizing_vec(&mut exported);
    let result = write(locked.as_slice());
    locked.clear();
    result
}

/// One activated identity. Only its canonical public blob and compact signing
/// components are retained; the master seed is neither copied nor stored.
///
/// Compact components are pointer-free (`xi || Ed25519 seed`, `xi || P-384
/// scalar`, a P-384 scalar, or ordered RSA `p || q`) and live only as
/// `CryptProtectMemory(SAME_PROCESS)` ciphertext in the shared watchdog slot.
/// Each sign decrypts a transient locked copy, rebuilds only the transient
/// provider key inside `sign_ssh_blob_into`, and wipes that copy before return.
pub struct SeedIdentity {
    algorithm: Algorithm,
    public_blob: Vec<u8>,
    components: Arc<SessionKey>,
    residency: Mutex<Option<ResidencyLease>>,
    revoked: AtomicBool,
}

impl SeedIdentity {
    /// Derives and activates exactly one identity. RSA prime search occurs in
    /// this call, never in [`SeedIdentity::sign`].
    pub fn activate(
        seed: &SecretBytes,
        algorithm: Algorithm,
        names: &[&[u8]],
    ) -> Result<Self, Error> {
        let seed = seed_array(seed)?;
        let acquisition = security::begin_secret_acquisition()?;
        let mut compact = Zeroizing::new(Vec::new());
        let activation = wsecret_seed::activate_into(seed, algorithm, names, &mut compact)
            .map_err(|_| Error::Crypto)?;

        // Every released component encoding is a nonempty multiple of DPAPI's
        // 16-byte block size: 64, 80, 48, or 512 bytes respectively.
        let mut at_rest = SecretBytes::from_slice(&compact)?;
        wipe_zeroizing_vec(&mut compact);
        protect_in_place(at_rest.as_mut_slice())?;
        let components = SessionKey::new(at_rest);
        let residency = security::publish_session(&components)?;
        let identity = Self {
            algorithm,
            public_blob: activation.public_blob().to_vec(),
            components,
            residency: Mutex::new(Some(residency)),
            revoked: AtomicBool::new(false),
        };
        drop(acquisition);
        if security::process_is_poisoned() {
            return Err(Error::MemoryProtection);
        }
        Ok(identity)
    }

    pub const fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// Canonical SSH wire public blob, without Base64 or a comment.
    pub fn public_blob(&self) -> &[u8] {
        &self.public_blob
    }

    fn residency(&self) -> MutexGuard<'_, Option<ResidencyLease>> {
        self.residency
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Signs SSH request data, returning `string(signature type) ||
    /// string(body)`. RSA accepts only flags 2 (SHA-256) and 4 (SHA-512).
    pub fn sign(&self, data: &[u8], flags: u32) -> Result<Vec<u8>, Error> {
        if security::process_is_poisoned() {
            return Err(Error::MemoryProtection);
        }
        if self.revoked.load(Ordering::Acquire) {
            return Err(Error::Locked);
        }
        let mut transient = self.components.open_transient()?;
        if self.revoked.load(Ordering::Acquire) {
            return Err(Error::Locked);
        }
        let mut out = Vec::new();
        let result = wsecret_seed::sign_ssh_blob_into(
            self.algorithm,
            transient.as_slice(),
            data,
            flags,
            &mut SysRng,
            &mut out,
        )
        .map_err(|_| Error::Crypto);
        transient.clear();
        result?;
        if security::process_is_poisoned() {
            out.clear();
            return Err(Error::MemoryProtection);
        }
        // A revocation racing the provider operation wins before a signature
        // can be returned. A sign that reaches this check first linearizes
        // before the subsequent revoke.
        if self.revoked.load(Ordering::Acquire) {
            out.clear();
            return Err(Error::Locked);
        }
        Ok(out)
    }

    /// Erases the resident components and refuses every later sign. Idempotent.
    pub fn revoke(&self) {
        self.revoked.store(true, Ordering::Release);
        self.components.clear_for_watchdog();
        self.residency().take();
    }

    pub fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::Acquire)
    }
}

impl crate::windows::seed_agent::SeedAgentSigner for SeedIdentity {
    fn public_blob(&self) -> &[u8] {
        SeedIdentity::public_blob(self)
    }

    fn sign(&self, data: &[u8], flags: u32) -> std::io::Result<Vec<u8>> {
        SeedIdentity::sign(self, data, flags)
            .map_err(|_| std::io::Error::other("seed signing failed"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::unprotect_in_place;

    #[test]
    fn seed_identity_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<SeedIdentity>();
    }

    #[test]
    fn protected_slot_contains_only_compact_ciphertext() {
        let seed_bytes = [0x42u8; 32];
        let seed = SecretBytes::from_slice(&seed_bytes).unwrap();
        let identity =
            SeedIdentity::activate(&seed, Algorithm::P384, &[b"slot"]).expect("activate");
        let mut expected = Zeroizing::new(Vec::new());
        wsecret_seed::activate_into(&seed_bytes, Algorithm::P384, &[b"slot"], &mut expected)
            .unwrap();

        let at_rest = identity.components.lock().as_slice().to_vec();
        assert_eq!(at_rest.len(), expected.len());
        assert_ne!(at_rest, expected.as_slice());
        assert!(!at_rest.windows(32).any(|window| window == seed_bytes));
        let mut decrypted = at_rest.clone();
        unprotect_in_place(&mut decrypted).unwrap();
        assert_eq!(decrypted, expected.as_slice());

        identity.sign(b"ciphertext remains at rest", 0).unwrap();
        assert_eq!(identity.components.lock().as_slice(), at_rest);
        identity.revoke();
        assert!(identity.components.lock().is_empty());
        assert!(matches!(
            identity.sign(b"after revoke", 0),
            Err(Error::Locked)
        ));
    }
}
