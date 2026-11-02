//! The 476-byte entry plaintext: `u16 LE length`, key, `NUL`, secret, filler.
//!
//! Upstream builds it in `s_set_secret`:
//!
//! ```c
//! store16_le(s.entry.slen, slen);
//! memcpy(s.entry.msg, key, len);            t += len;
//! s.entry.msg[t] = 0;                       t += 1;
//! memcpy(s.entry.msg + t, secret, slen);    t += slen;
//! hydro_random_buf(s.entry.msg + t, sizeof(s.entry.msg) - t);
//! ```
//!
//! with `sizeof(s.entry.msg) == 474` and the size check
//! `if (len + slen + 1 > sizeof(s.entry.msg)) s_fatal("Entry too big!")`.
//!
//! Decoding is deliberately strict: the block must be exactly 476 bytes, the key
//! must be NUL-terminated inside the 474-byte area, the key must satisfy the
//! name rules, and `2 + keylen + 1 + slen` must not exceed the block. The filler
//! is *not* inspected (upstream writes random bytes, but a store written by
//! anything else may have any filler).

use std::fmt;

use crate::error::{Error, Result};
use crate::format::{self, ENTRY_MSG, ENTRY_PLAINTEXT, SECRET_LEN_BYTES};
use crate::name;
use crate::zeroize::Zeroizing;

/// One decrypted store entry.
///
/// Both halves are [`Zeroizing`] and the [`fmt::Debug`] output is redacted: a
/// `{:?}` in a log line must never print a secret or an (encrypted-in-file) key.
pub struct Entry {
    key: Zeroizing<Vec<u8>>,
    secret: Zeroizing<Vec<u8>>,
}

impl Entry {
    /// Build an entry, validating the key rules and the 474-byte size limit.
    ///
    /// A zero-length secret is accepted: upstream's CLI can never create one
    /// (`s_do` exits 0 on empty input) but it round-trips such an entry fine, so
    /// rejecting it would make a foreign store unreadable (REVIEW-R1 N3).
    pub fn new(key: &[u8], secret: &[u8]) -> Result<Self> {
        name::validate(key)?;
        let needed = key.len() + secret.len() + 1;
        if needed > ENTRY_MSG || u16::try_from(secret.len()).is_err() {
            return Err(Error::EntryTooBig);
        }
        Ok(Entry {
            key: Zeroizing::new(key.to_vec()),
            secret: Zeroizing::new(secret.to_vec()),
        })
    }

    /// The key name (not secret in the user's mind, but encrypted in the file).
    pub fn key(&self) -> &[u8] {
        self.key.as_slice()
    }

    /// The secret bytes, exactly as stored.
    pub fn secret(&self) -> &[u8] {
        self.secret.as_slice()
    }

    /// `true` if this entry occupies a reusable `DELETED:` slot.
    pub fn is_deleted(&self) -> bool {
        // Constant-time compare against a public constant, like upstream's
        // `hydro_equal(msg, "DELETED:", 8)`.
        let prefix = format::DELETED_PREFIX;
        self.key.len() >= prefix.len() && hydrogen_sys::equal(&self.key[..prefix.len()], prefix)
    }

    /// Encode to the 476-byte secretbox plaintext, filling the tail with random
    /// bytes exactly like upstream.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        crate::init();
        name::validate(&self.key)?;
        let slen = u16::try_from(self.secret.len()).map_err(|_| Error::EntryTooBig)?;
        let needed = self.key.len() + self.secret.len() + 1;
        if needed > ENTRY_MSG {
            return Err(Error::EntryTooBig);
        }

        let mut out = Zeroizing::new(vec![0u8; ENTRY_PLAINTEXT]);
        let buf: &mut [u8] = &mut out;
        buf[..SECRET_LEN_BYTES].copy_from_slice(&slen.to_le_bytes());

        let mut pos = SECRET_LEN_BYTES;
        buf[pos..pos + self.key.len()].copy_from_slice(&self.key);
        pos += self.key.len();
        buf[pos] = 0;
        pos += 1;
        buf[pos..pos + self.secret.len()].copy_from_slice(&self.secret);
        pos += self.secret.len();

        if pos < ENTRY_PLAINTEXT {
            hydrogen_sys::random_buf(&mut buf[pos..]);
        }
        Ok(out)
    }

    /// Decode the 476-byte secretbox plaintext. Strict; see the module docs.
    pub fn decode(plain: &[u8]) -> Result<Self> {
        Ok(EntryRef::decode(plain)?.to_entry())
    }
}

impl Clone for Entry {
    fn clone(&self) -> Self {
        Entry {
            key: self.key.clone(),
            secret: self.secret.clone(),
        }
    }
}

/// A decoded entry that borrows the decrypted 476-byte block instead of copying
/// its key and secret into their own `Vec`s.
///
/// This is what a store scan uses: `PROJECT.md` §4 forbids per-entry allocation
/// while scanning, and a scanned entry is usually just compared against a name or
/// printed. Materialise one with [`EntryRef::to_entry`] only when it must outlive
/// the block.
#[derive(Clone, Copy)]
pub struct EntryRef<'a> {
    key: &'a [u8],
    secret: &'a [u8],
}

impl<'a> EntryRef<'a> {
    /// The key name (borrowed from the plaintext block).
    pub fn key(&self) -> &'a [u8] {
        self.key
    }

    /// The secret bytes (borrowed from the plaintext block).
    pub fn secret(&self) -> &'a [u8] {
        self.secret
    }

    /// `true` if this entry occupies a reusable `DELETED:` slot.
    pub fn is_deleted(&self) -> bool {
        let prefix = format::DELETED_PREFIX;
        self.key.len() >= prefix.len() && hydrogen_sys::equal(&self.key[..prefix.len()], prefix)
    }

    /// Copy the borrowed halves into an owning [`Entry`].
    pub fn to_entry(self) -> Entry {
        Entry {
            key: Zeroizing::new(self.key.to_vec()),
            secret: Zeroizing::new(self.secret.to_vec()),
        }
    }

    /// Decode the 476-byte secretbox plaintext without copying it. Strict; the
    /// same rules as [`Entry::decode`].
    pub fn decode(plain: &'a [u8]) -> Result<Self> {
        if plain.len() != ENTRY_PLAINTEXT {
            return Err(Error::EntryMalformed);
        }
        let slen = u16::from_le_bytes([plain[0], plain[1]]) as usize;
        let msg = &plain[SECRET_LEN_BYTES..];

        let keylen = msg
            .iter()
            .position(|&b| b == 0)
            .ok_or(Error::EntryMalformed)?;
        let key = &msg[..keylen];
        name::validate(key)?;

        let start = keylen + 1;
        let end = start.checked_add(slen).ok_or(Error::EntryMalformed)?;
        if end > msg.len() {
            return Err(Error::EntryMalformed);
        }
        Ok(EntryRef {
            key,
            secret: &msg[start..end],
        })
    }
}

impl fmt::Debug for EntryRef<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EntryRef")
            .field("key", &"<redacted>")
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Entry")
            .field("key", &"<redacted>")
            .field("secret", &"<redacted>")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn round_trip() {
        let e = Entry::new(b"github", b"hunter2").unwrap();
        let plain = e.encode().unwrap();
        assert_eq!(plain.len(), ENTRY_PLAINTEXT);
        let back = Entry::decode(&plain).unwrap();
        assert_eq!(back.key(), b"github");
        assert_eq!(back.secret(), b"hunter2");
        assert!(!back.is_deleted());
    }

    #[test]
    fn round_trip_binary_secret_and_empty_secret() {
        let secret: Vec<u8> = (0..=255u8).cycle().take(200).collect();
        let e = Entry::new(b"binary", &secret).unwrap();
        let back = Entry::decode(&e.encode().unwrap()).unwrap();
        assert_eq!(back.secret(), &secret[..]);

        let empty = Entry::new(b"empty", b"").unwrap();
        let back = Entry::decode(&empty.encode().unwrap()).unwrap();
        assert_eq!(back.secret(), b"");
        assert_eq!(back.key(), b"empty");
    }

    #[test]
    fn encoding_offsets_are_exact() {
        let e = Entry::new(b"key", b"secret!").unwrap();
        let plain = e.encode().unwrap();
        assert_eq!(&plain[0..2], &7u16.to_le_bytes(), "u16 LE secret length");
        assert_eq!(&plain[2..5], b"key");
        assert_eq!(plain[5], 0, "NUL separator");
        assert_eq!(&plain[6..13], b"secret!");
        // Filler is random; with 463 bytes of it, all-zero is not plausible.
        assert!(
            plain[13..].iter().any(|&b| b != 0),
            "filler must be random, not zero"
        );
    }

    #[test]
    fn decode_accepts_any_filler() {
        let mut plain = vec![0u8; ENTRY_PLAINTEXT];
        plain[0..2].copy_from_slice(&3u16.to_le_bytes());
        plain[2..5].copy_from_slice(b"abc");
        plain[5] = 0;
        plain[6..9].copy_from_slice(b"xyz");
        // [9..] stays zero: an entry whose filler is zero must still decode.
        let e = Entry::decode(&plain).unwrap();
        assert_eq!(e.key(), b"abc");
        assert_eq!(e.secret(), b"xyz");
    }

    #[test]
    fn rejects_wrong_sizes() {
        let e = Entry::new(b"k", b"v").unwrap();
        let plain = e.encode().unwrap();
        assert!(matches!(
            Entry::decode(&plain[..ENTRY_PLAINTEXT - 1]),
            Err(Error::EntryMalformed)
        ));
        let mut bigger = plain.to_vec();
        bigger.push(0);
        assert!(matches!(Entry::decode(&bigger), Err(Error::EntryMalformed)));
        assert!(matches!(Entry::decode(&[]), Err(Error::EntryMalformed)));
    }

    #[test]
    fn rejects_unterminated_key() {
        let mut plain = vec![b'A'; ENTRY_PLAINTEXT];
        plain[0] = 0;
        plain[1] = 0;
        assert!(matches!(Entry::decode(&plain), Err(Error::EntryMalformed)));
    }

    #[test]
    fn rejects_empty_and_special_keys() {
        let mut plain = vec![0u8; ENTRY_PLAINTEXT];
        // empty key: NUL right at offset 2
        assert!(matches!(Entry::decode(&plain), Err(Error::EmptyKey)));

        plain[2] = b'a';
        plain[3] = b' ';
        plain[4] = 0;
        assert!(matches!(Entry::decode(&plain), Err(Error::KeySpecialChars)));
    }

    #[test]
    fn rejects_negative_or_impossible_lengths() {
        // `slen` is unsigned, so "negative" can only mean a length that cannot be
        // satisfied by the block: 0xFFFF must be refused, not wrapped.
        let mut plain = vec![0u8; ENTRY_PLAINTEXT];
        plain[0..2].copy_from_slice(&u16::MAX.to_le_bytes());
        plain[2..4].copy_from_slice(b"k\0");
        assert!(matches!(Entry::decode(&plain), Err(Error::EntryMalformed)));

        // A length that exactly fits, and one byte more.
        let keylen = 1usize;
        let max_secret = ENTRY_MSG - keylen - 1;
        let mut fits = vec![0u8; ENTRY_PLAINTEXT];
        fits[0..2].copy_from_slice(&(max_secret as u16).to_le_bytes());
        fits[2] = b'k';
        fits[3] = 0;
        assert_eq!(Entry::decode(&fits).unwrap().secret().len(), max_secret);

        let mut overflows = vec![0u8; ENTRY_PLAINTEXT];
        overflows[0..2].copy_from_slice(&((max_secret + 1) as u16).to_le_bytes());
        overflows[2] = b'k';
        overflows[3] = 0;
        assert!(matches!(
            Entry::decode(&overflows),
            Err(Error::EntryMalformed)
        ));
    }

    #[test]
    fn size_limit_boundaries() {
        let key = vec![b'k'; 255];
        let secret = vec![b's'; ENTRY_MSG - 255 - 1];
        assert!(Entry::new(&key, &secret).is_ok());
        let mut too_big = secret.clone();
        too_big.push(b'x');
        assert!(matches!(
            Entry::new(&key, &too_big),
            Err(Error::EntryTooBig)
        ));
        assert!(matches!(
            Entry::new(b"k", &vec![b's'; ENTRY_MSG]),
            Err(Error::EntryTooBig)
        ));
    }

    #[test]
    fn deleted_prefix_is_recognised() {
        let e = Entry::new(b"DELETED:github", b"").unwrap();
        assert!(e.is_deleted());
        let back = Entry::decode(&e.encode().unwrap()).unwrap();
        assert!(back.is_deleted());
        assert_eq!(back.key(), b"DELETED:github");
    }

    #[test]
    fn entry_ref_borrows_and_matches_the_owning_decode() {
        let e = Entry::new(b"github", b"hunter2").unwrap();
        let plain = e.encode().unwrap();
        let borrowed = EntryRef::decode(&plain).unwrap();
        assert_eq!(borrowed.key(), b"github");
        assert_eq!(borrowed.secret(), b"hunter2");
        assert!(!borrowed.is_deleted());
        // The borrowed key points *into* the block, so nothing was copied.
        let key_at = plain[2..].as_ptr() as usize;
        assert_eq!(borrowed.key().as_ptr() as usize, key_at);
        let owned = borrowed.to_entry();
        assert_eq!(owned.key(), borrowed.key());
        assert_eq!(owned.secret(), borrowed.secret());

        // Same strictness as `Entry::decode`.
        assert!(matches!(
            EntryRef::decode(&plain[..ENTRY_PLAINTEXT - 1]),
            Err(Error::EntryMalformed)
        ));
        let mut unterminated = vec![b'A'; ENTRY_PLAINTEXT];
        unterminated[0] = 0;
        unterminated[1] = 0;
        assert!(matches!(
            EntryRef::decode(&unterminated),
            Err(Error::EntryMalformed)
        ));
        let tombstone = Entry::new(b"DELETED:x", b"").unwrap().encode().unwrap();
        let deleted = EntryRef::decode(&tombstone).unwrap();
        assert!(deleted.is_deleted());
        let text = format!("{borrowed:?}");
        assert!(text.contains("redacted") && !text.contains("hunter2"));
    }

    #[test]
    fn debug_redacts_both_halves() {
        let e = Entry::new(b"topsecret-key", b"hunter2").unwrap();
        let text = format!("{e:?}");
        assert!(!text.contains("hunter2"));
        assert!(!text.contains("topsecret"));
        assert!(text.contains("redacted"));
    }
}
