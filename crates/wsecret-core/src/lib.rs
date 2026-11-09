//! `wsecret-core` — the portable heart of the `wsecret` secret store.
//!
//! It is byte-compatible with [`angt/secret`](https://github.com/angt/secret)
//! 0.21: one 512-byte-block file, an encrypted key name inside each block, a
//! deterministic store key from a passphrase, deterministic derived passwords and
//! native TOTP. It knows nothing about Windows UI, SSH agents or terminals, and
//! depends on nothing but [`hydrogen_sys`] (vendored libhydrogen and upstream
//! shared primitives) and `std`.
//!
//! ```
//! # fn main() -> wsecret_core::Result<()> {
//! use wsecret_core::{Entry, Store};
//!
//! let dir = std::env::temp_dir().join("wsecret-core-doc-example");
//! let _ = std::fs::create_dir_all(&dir);
//! let path = dir.join("store");
//! let _ = std::fs::remove_file(&path);
//!
//! let mut store = Store::create(&path, wsecret_core::format::MIN_OPSLIMIT)?;
//! let key = store.unlock(b"correct horse battery staple");
//! store.insert(&key, &Entry::new(b"gmail", b"hunter2")?)?;
//! assert_eq!(store.require(&key, b"gmail")?.secret(), b"hunter2");
//! # drop(store);
//! # let _ = std::fs::remove_dir_all(&dir);
//! # Ok(())
//! # }
//! ```
//!
//! # Module map
//!
//! | module | responsibility |
//! |---|---|
//! | [`mod@format`] | block layout constants, the header block, the three contexts |
//! | [`entry`] | the 476-byte plaintext codec (key, `NUL`, secret, filler) |
//! | [`name`] | upstream `s_keylen` rules |
//! | [`key`] | store-key derivation, passphrase confirmation, the `pass` chain |
//! | [`password`] | the printable mapping (including the `< 25` quirk) |
//! | [`store`] | the file: header, scan, append, slot reuse, byte-range locking |
//! | [`totp`] | upstream raw/base32 six-digit TOTP |
//! | [`sha1`] | general SHA-1 for clipboard change fingerprints |
//! | [`zeroize`] | `Zeroizing<T>`, wiped with `hydro_memzero` on drop |
//! | [`error`] | one typed error that never leaks key material |
//!
//! # Safety
//!
//! The crate root is `#![forbid(unsafe_code)]` on every target that has no
//! Win32 calls. On Windows the root only `deny`s it, and the single `allow` sits
//! inside the private `sys` module — the one that declares `CreateFileW`, `LockFileEx` and
//! `UnlockFileEx` — so any `unsafe` anywhere else is a hard build error. Every
//! `unsafe` block there carries a `// SAFETY:` comment.
//!
//! # Secret hygiene
//!
//! * Key material lives in [`Zeroizing`] buffers only.
//! * `Debug` on [`Entry`], [`StoreKey`], [`format::Header`] and [`Zeroizing`] is
//!   always a redaction.
//! * Key names are compared with `hydrogen_sys::equal` (constant time).
//! * Errors never carry a key name, a secret or a ciphertext.
//!
//! # Two upstream behaviours the CLI must reproduce (REVIEW-R1 R1-11)
//!
//! They are not API calls because they are one line of caller logic each, but they
//! are easy to get subtly wrong, so they are written down here:
//!
//! 1. **`update KEY` with empty input.** Upstream `s_do` exits **0** without
//!    writing anything when no new name is given; with a new name
//!    (`update KEY NEWKEY`) it copies the *old* secret under `NEWKEY`. Upstream
//!    takes that length from the stored `slen` without checking it and can overrun
//!    a 512-byte stack buffer on a corrupt store — do **not** copy that: clamp to
//!    the decoded secret (`Entry::secret().len()`). The write itself is
//!    [`Store::replace_at`] (see R1-1).
//! 2. **"No secrets stored with this passphrase. Please, retype it to confirm"**
//!    fires exactly when zero entries decrypt, i.e. when
//!    `Store::scan_report(&key)?.entries == 0`; compare the retyped key with
//!    [`key::confirm`]. It is asked *after* the first lookup fails, not on open.

// `forbid` cannot be relaxed by an inner `allow`, so it is only used on targets
// where `sys` contains no `unsafe` at all; elsewhere `deny` + a module-scoped
// `allow` in `sys` gives the same guarantee (any other `unsafe` is an error).
#![cfg_attr(not(windows), forbid(unsafe_code))]
#![deny(unsafe_code)]
#![warn(missing_docs)]
#![warn(missing_debug_implementations)]

use std::sync::Once;

pub mod entry;
pub mod error;
pub mod format;
pub mod key;
pub mod name;
pub mod password;
pub mod sha1;
pub mod store;
mod sys;
pub mod totp;
pub mod zeroize;

#[cfg(test)]
mod testutil;

pub use entry::{Entry, EntryRef};
pub use error::{Error, Result};
pub use format::Header;
pub use key::StoreKey;
pub use store::{ScanReport, Store};
pub use zeroize::{Zeroize, Zeroizing};

static INIT: Once = Once::new();

/// Initialise libhydrogen exactly once per process.
///
/// Upstream calls `hydro_init()` at the top of `main`; every public entry point
/// here calls this instead, so a caller cannot forget it and get an unseeded
/// CSPRNG. The call is idempotent and cheap.
pub fn init() {
    INIT.call_once(hydrogen_sys::init);
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    #[test]
    fn init_is_idempotent() {
        super::init();
        super::init();
        let mut a = [0u8; 16];
        let mut b = [0u8; 16];
        hydrogen_sys::random_buf(&mut a);
        hydrogen_sys::random_buf(&mut b);
        assert_ne!(a, b, "the CSPRNG must be seeded and progressing");
    }

    #[test]
    fn public_api_is_reachable_from_the_root() {
        // Compile-time smoke test that the re-exports stay in place.
        fn takes_entry(_: &crate::Entry) {}
        fn takes_key(_: &crate::StoreKey) {}
        let _: fn(&crate::Header) -> u64 = |h| h.opslimit();
        let _: crate::Result<()> = Ok(());
        let _ = (takes_entry, takes_key);
    }
}
