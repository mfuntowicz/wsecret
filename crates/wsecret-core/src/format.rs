//! The store file format: 512-byte blocks, exactly as `angt/secret` writes them.
//!
//! ```text
//! block 0 (plaintext header, 512 B):
//!   [0]       version          = 0
//!   [1..33]   master key       32 B random, PLAINTEXT (this is what makes the file shareable)
//!   [33..41]  opslimit         u64 LE, default 10000 (init argument)
//!   [41..512] zero
//! block N (encrypted entry, 512 B):
//!   [0..36]   secretbox header: 20 B SIV + 16 B MAC
//!   [36..512] ciphertext       = 476 B plaintext
//! plaintext (476 B):
//!   [0..2]    secret length    u16 LE
//!   [2..]     key (UTF-8, no NUL) + NUL + secret bytes + random filler to 476
//! ```
//!
//! Nothing else is in the file: no counts, no metadata, no footer. A trailing
//! partial block (a torn write) is ignored by every reader, including upstream.

use std::fmt;

use crate::error::{Error, Result};
use crate::zeroize::Zeroizing;

/// Size of one store block, in bytes.
pub const BLOCK: usize = 512;

/// The only store version this build understands.
pub const VERSION: u8 = 0;

/// Size of the plaintext master key in the header.
pub const MASTER_KEYBYTES: usize = 32;

/// Size of the little-endian `u64` iteration count in the header.
pub const OPSLIMIT_BYTES: usize = 8;

/// Size of a derived key (`hydro_pwhash_MASTERKEYBYTES`, also the secretbox key size).
pub const PWHASH_KEYBYTES: usize = hydrogen_sys::PWHASH_MASTERKEYBYTES;

/// Offset of the version byte inside block 0.
pub const HEADER_VERSION_OFFSET: usize = 0;

/// Offset of the plaintext master key inside block 0.
pub const HEADER_MASTER_OFFSET: usize = 1;

/// Offset of the little-endian opslimit inside block 0.
pub const HEADER_OPSLIMIT_OFFSET: usize = HEADER_MASTER_OFFSET + MASTER_KEYBYTES;

/// Number of header bytes that are meaningful; `[41..512]` is zero.
pub const HEADER_USED: usize = HEADER_OPSLIMIT_OFFSET + OPSLIMIT_BYTES;

/// Secretbox overhead per message: 20-byte SIV + 16-byte MAC.
pub const SECRETBOX_HEADERBYTES: usize = hydrogen_sys::SECRETBOX_HEADERBYTES;

/// Size of the secretbox plaintext of one entry (512 - 36 = 476).
pub const ENTRY_PLAINTEXT: usize = BLOCK - SECRETBOX_HEADERBYTES;

/// Size of the `u16` little-endian secret length inside the entry plaintext.
pub const SECRET_LEN_BYTES: usize = 2;

/// Size of the key/NUL/secret/filler area (476 - 2 = 474).
pub const ENTRY_MSG: usize = ENTRY_PLAINTEXT - SECRET_LEN_BYTES;

/// Maximum key-name length in bytes (upstream `S_KEYLENMAX`).
pub const KEY_MAX: usize = 255;

/// Number of characters a generated/derived password has at most
/// (upstream `S_PWDGENLEN`).
pub const PWD_LEN: usize = 25;

/// Default iteration count for `init` (upstream default argument).
pub const DEFAULT_OPSLIMIT: u64 = 10_000;

/// Minimum iteration count accepted by `init` (upstream `argz_ull.min`).
pub const MIN_OPSLIMIT: u64 = 100;

/// Largest iteration count this build will derive with.
///
/// `opslimit` lives in the **plaintext** header of a shareable file, so an
/// attacker who can write the file chooses it. libhydrogen runs `opslimit`
/// Gimli permutations (~0.17 µs each here), so `2^64-1` hangs every unlock
/// forever, and `0`/`1` silently downgrades the KDF to microseconds per
/// passphrase guess (SECURITY-R1 H-01). 2^24 is ~3 s on this machine — far above
/// any legitimate `init` value (default 10 000) and low enough that a hostile
/// header is rejected instead of freezing the process.
pub const MAX_OPSLIMIT: u64 = 1 << 24;

/// Secretbox message id; upstream always passes 0.
pub const SECRETBOX_MSG_ID: u64 = 0;

/// Key-derivation context for the store key: the 8-byte NUL-padded `"MASTER"`.
pub const CTX_MASTER: [u8; 8] = *b"MASTER\0\0";

/// Secretbox context for entries: the 8-byte NUL-padded `"SECRET"`.
pub const CTX_SECRET: [u8; 8] = *b"SECRET\0\0";

/// Key-derivation context for `pass`: the 8-byte NUL-padded `"PASSWD"`.
pub const CTX_PASSWD: [u8; 8] = *b"PASSWD\0\0";

/// Prefix that marks a deleted entry (whose slot the next write reuses).
pub const DELETED_PREFIX: &[u8] = b"DELETED:";

/// The plaintext header of block 0.
///
/// The master key is public by design (it is what makes a store shareable), but
/// it is still held in a [`Zeroizing`] buffer so that copies of the header do not
/// linger in freed memory, and its [`fmt::Debug`] is redacted.
pub struct Header {
    version: u8,
    master: Zeroizing<[u8; MASTER_KEYBYTES]>,
    opslimit: u64,
}

impl Header {
    /// Build a header around an existing master key (used by tests and fixtures).
    pub fn new(master: [u8; MASTER_KEYBYTES], opslimit: u64) -> Self {
        Header {
            version: VERSION,
            master: Zeroizing::new(master),
            opslimit,
        }
    }

    /// Build a header with a fresh random master key.
    pub fn generate(opslimit: u64) -> Self {
        crate::init();
        let mut master = Zeroizing::new([0u8; MASTER_KEYBYTES]);
        hydrogen_sys::random_buf(&mut master[..]);
        Header {
            version: VERSION,
            master,
            opslimit,
        }
    }

    /// Parse block 0. `block` may be longer than [`BLOCK`]; only the first block
    /// is read. `[HEADER_USED..BLOCK]` is not required to be zero (upstream never
    /// checks it, and being liberal here keeps foreign stores readable).
    pub fn parse(block: &[u8]) -> Result<Self> {
        if block.len() < BLOCK {
            return Err(Error::StoreTruncated);
        }
        let version = block[HEADER_VERSION_OFFSET];
        if version != VERSION {
            return Err(Error::UnknownVersion(version));
        }
        let mut master = Zeroizing::new([0u8; MASTER_KEYBYTES]);
        master.copy_from_slice(&block[HEADER_MASTER_OFFSET..HEADER_OPSLIMIT_OFFSET]);
        let opslimit_bytes: [u8; OPSLIMIT_BYTES] = block[HEADER_OPSLIMIT_OFFSET..HEADER_USED]
            .try_into()
            .map_err(|_| Error::StoreTruncated)?;
        let opslimit = u64::from_le_bytes(opslimit_bytes);
        // The header is attacker-writable (SECURITY-R1 H-01): an unbounded
        // `opslimit` is a permanent hang and a tiny one is a KDF downgrade.
        // Upstream has the same hole; rejecting it breaks no legitimate store,
        // because every store was created with `opslimit >= MIN_OPSLIMIT`.
        if opslimit < MIN_OPSLIMIT {
            return Err(Error::OpslimitTooSmall(MIN_OPSLIMIT));
        }
        if opslimit > MAX_OPSLIMIT {
            return Err(Error::OpslimitTooBig(MAX_OPSLIMIT));
        }
        Ok(Header {
            version,
            master,
            opslimit,
        })
    }

    /// Serialise to the 512-byte block 0, with `[HEADER_USED..]` zeroed.
    pub fn to_block(&self) -> Zeroizing<[u8; BLOCK]> {
        let mut block = Zeroizing::new([0u8; BLOCK]);
        block[HEADER_VERSION_OFFSET] = self.version;
        block[HEADER_MASTER_OFFSET..HEADER_OPSLIMIT_OFFSET].copy_from_slice(&self.master[..]);
        block[HEADER_OPSLIMIT_OFFSET..HEADER_USED].copy_from_slice(&self.opslimit.to_le_bytes());
        block
    }

    /// The format version byte (always [`VERSION`] for a header we produced).
    pub fn version(&self) -> u8 {
        self.version
    }

    /// The plaintext master key.
    pub fn master(&self) -> &[u8; MASTER_KEYBYTES] {
        &self.master
    }

    /// The iteration count used for key derivation.
    pub fn opslimit(&self) -> u64 {
        self.opslimit
    }
}

impl Clone for Header {
    fn clone(&self) -> Self {
        Header {
            version: self.version,
            master: self.master.clone(),
            opslimit: self.opslimit,
        }
    }
}

impl fmt::Debug for Header {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Header")
            .field("version", &self.version)
            .field("master", &"<redacted>")
            .field("opslimit", &self.opslimit)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    fn master_00_1f() -> [u8; 32] {
        let mut m = [0u8; 32];
        for (i, b) in m.iter_mut().enumerate() {
            *b = i as u8;
        }
        m
    }

    #[test]
    fn layout_constants_match_project_contract() {
        assert_eq!(BLOCK, 512);
        assert_eq!(ENTRY_PLAINTEXT, 476);
        assert_eq!(ENTRY_MSG, 474);
        assert_eq!(SECRETBOX_HEADERBYTES, 36);
        assert_eq!(KEY_MAX, 255);
        assert_eq!(PWD_LEN, 25);
        assert_eq!(HEADER_MASTER_OFFSET, 1);
        assert_eq!(HEADER_OPSLIMIT_OFFSET, 33);
        assert_eq!(HEADER_USED, 41);
        assert_eq!(PWHASH_KEYBYTES, MASTER_KEYBYTES);
        assert_eq!(PWHASH_KEYBYTES, hydrogen_sys::SECRETBOX_KEYBYTES);
        assert_eq!(DEFAULT_OPSLIMIT, 10_000);
        assert_eq!(MIN_OPSLIMIT, 100);
        assert_eq!(MAX_OPSLIMIT, 16_777_216);
        const { assert!(MAX_OPSLIMIT > DEFAULT_OPSLIMIT) };
        assert_eq!(SECRETBOX_MSG_ID, 0);
    }

    #[test]
    fn contexts_are_nul_padded_eight_byte_strings() {
        assert_eq!(&CTX_MASTER, b"MASTER\0\0");
        assert_eq!(&CTX_SECRET, b"SECRET\0\0");
        assert_eq!(&CTX_PASSWD, b"PASSWD\0\0");
        assert_eq!(CTX_MASTER.len(), hydrogen_sys::PWHASH_CONTEXTBYTES);
        assert_eq!(CTX_SECRET.len(), hydrogen_sys::SECRETBOX_CONTEXTBYTES);
    }

    #[test]
    fn header_offsets_are_exact() {
        let h = Header::new(master_00_1f(), 10_000);
        let block = h.to_block();
        assert_eq!(block.len(), BLOCK);
        assert_eq!(block[0], 0, "version at offset 0");
        assert_eq!(&block[1..33], &master_00_1f(), "master at [1..33]");
        assert_eq!(
            &block[33..41],
            &10_000u64.to_le_bytes(),
            "opslimit u64 LE at [33..41]"
        );
        assert!(
            block[41..].iter().all(|&b| b == 0),
            "rest of the header block is zero"
        );
    }

    #[test]
    fn header_round_trips() {
        let h = Header::new(master_00_1f(), 12_345);
        let parsed = Header::parse(&h.to_block()[..]).unwrap();
        assert_eq!(parsed.version(), 0);
        assert_eq!(parsed.master(), &master_00_1f());
        assert_eq!(parsed.opslimit(), 12_345);
    }

    #[test]
    fn generated_header_has_a_random_master_and_the_right_opslimit() {
        let a = Header::generate(100);
        let b = Header::generate(100);
        assert_ne!(a.master(), b.master());
        assert_eq!(a.opslimit(), 100);
        assert!(a.master().iter().any(|&x| x != 0));
    }

    #[test]
    fn header_rejects_short_input_and_unknown_version() {
        assert!(matches!(
            Header::parse(&[0u8; 511]),
            Err(Error::StoreTruncated)
        ));
        let mut block = [0u8; BLOCK];
        block[0] = 1;
        assert!(matches!(
            Header::parse(&block),
            Err(Error::UnknownVersion(1))
        ));
    }

    /// SECURITY-R1 H-01: the `opslimit` in a swapped store file must not be able
    /// to hang the unlock (2^64-1) or downgrade the KDF to microseconds (0/1).
    #[test]
    fn sec_r1_h01_rejects_a_hostile_opslimit() {
        let mut block = [0u8; BLOCK];
        block[HEADER_MASTER_OFFSET..HEADER_OPSLIMIT_OFFSET].copy_from_slice(&master_00_1f());

        block[HEADER_OPSLIMIT_OFFSET..HEADER_USED].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(matches!(
            Header::parse(&block),
            Err(Error::OpslimitTooBig(MAX_OPSLIMIT))
        ));
        block[HEADER_OPSLIMIT_OFFSET..HEADER_USED]
            .copy_from_slice(&(MAX_OPSLIMIT + 1).to_le_bytes());
        assert!(matches!(
            Header::parse(&block),
            Err(Error::OpslimitTooBig(MAX_OPSLIMIT))
        ));

        for tiny in [0u64, 1, 2, MIN_OPSLIMIT - 1] {
            block[HEADER_OPSLIMIT_OFFSET..HEADER_USED].copy_from_slice(&tiny.to_le_bytes());
            assert!(
                matches!(Header::parse(&block), Err(Error::OpslimitTooSmall(100))),
                "opslimit {tiny} must be refused"
            );
        }

        // Every legitimate value still parses, including both bounds.
        for ok in [MIN_OPSLIMIT, DEFAULT_OPSLIMIT, MAX_OPSLIMIT] {
            block[HEADER_OPSLIMIT_OFFSET..HEADER_USED].copy_from_slice(&ok.to_le_bytes());
            assert_eq!(Header::parse(&block).unwrap().opslimit(), ok);
        }
    }

    #[test]
    fn header_debug_redacts_the_master_key() {
        let h = Header::new(master_00_1f(), 10_000);
        let text = format!("{h:?}");
        assert!(text.contains("redacted"));
        assert!(text.contains("10000"));
        assert!(!text.contains("0, 1, 2"));
    }
}
