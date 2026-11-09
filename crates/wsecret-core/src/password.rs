//! The printable password mapping, byte-for-byte as upstream
//! `s_normalize_and_show`.
//!
//! ```c
//! const unsigned n = 1U + '~' - '!';          /* 94 */
//! for (size_t i = 0; i < size && k < want; i++) {
//!     if (buf[i] < 2 * n)                      /* < 188 */
//!         buf[k++] = '!' + buf[i] % n;
//! }
//! ```
//!
//! # The `< 25` quirk (preserved on purpose)
//!
//! `pass` normalises exactly 32 derived bytes. Each byte is kept with
//! probability 188/256 ≈ 73 %, so the expected output is ~23.5 characters and it
//! is *frequent* for a derived password to be shorter than 25 — verified upstream
//! example: `me5@domain.com` → 20 characters. `new`/`renew` normalise 512 random
//! bytes instead and therefore always produce 25.
//!
//! "Fixing" this (by drawing more bytes until 25 are produced) would silently
//! change every derived password users already rely on, so the loop stops at
//! `want` characters *and* at the end of the input.

use crate::error::Result;
use crate::format::PWD_LEN;
use crate::key::{self, StoreKey};
use crate::zeroize::Zeroizing;

/// Number of characters a generated/derived password has at most.
pub use crate::format::PWD_LEN as MAX_LEN;

/// Size of the printable alphabet: `'!'` through `'~'` (94 characters).
pub const ALPHABET_LEN: u8 = 94;

/// Bytes below this value are printable-mapped; the rest are skipped.
pub const KEEP_BELOW: u8 = 2 * ALPHABET_LEN;

/// Map `buf` in place to printable characters, keeping at most `want` of them.
///
/// Returns the number of characters produced (always `<= want`, and `<=
/// buf.len()`). The bytes after the returned count are left untouched; callers
/// that keep the buffer around must wipe them.
pub fn normalize(buf: &mut [u8], want: usize) -> usize {
    let mut k = 0usize;
    for i in 0..buf.len() {
        if k >= want {
            break;
        }
        let b = buf[i];
        if b < KEEP_BELOW {
            buf[k] = b'!' + b % ALPHABET_LEN;
            k += 1;
        }
    }
    k
}

/// Map a slice to a fresh zeroizing buffer (the input is not modified).
pub fn normalize_to_vec(buf: &[u8], want: usize) -> Zeroizing<Vec<u8>> {
    let mut work = Zeroizing::new(buf.to_vec());
    let n = normalize(&mut work, want);
    hydrogen_sys::memzero(&mut work[n..]);
    work.truncate(n);
    work
}

/// `new`/`renew`: 512 random bytes mapped to printable characters.
///
/// Unlike [`derive_password`] this always produces exactly [`PWD_LEN`]
/// characters, because 512 bytes are far more than the 25 the mapping needs.
pub fn generate() -> Zeroizing<Vec<u8>> {
    crate::init();
    let mut buf = Zeroizing::new(vec![0u8; 512]);
    hydrogen_sys::random_buf(&mut buf);
    let n = normalize(&mut buf, PWD_LEN);
    hydrogen_sys::memzero(&mut buf[n..]);
    buf.truncate(n);
    buf
}

/// `pass KEY [SUBKEY…]`: derive the 32-byte value, then print it printable.
///
/// This is the whole `pass` command minus the terminal I/O, and it reproduces
/// the upstream quirk documented above (the result may be shorter than
/// [`PWD_LEN`]).
pub fn derive_password(
    store_key: &StoreKey,
    args: &[&[u8]],
    opslimit: u64,
) -> Result<Zeroizing<Vec<u8>>> {
    let derived = key::derive_pass(store_key, args, opslimit)?;
    let mut buf = Zeroizing::new(derived.as_bytes().to_vec());
    let n = normalize(&mut buf, PWD_LEN);
    hydrogen_sys::memzero(&mut buf[n..]);
    buf.truncate(n);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use crate::format::Header;

    fn store_key(opslimit: u64) -> StoreKey {
        let mut master = [0u8; 32];
        for (i, b) in master.iter_mut().enumerate() {
            *b = i as u8;
        }
        StoreKey::derive(
            &Header::new(master, opslimit),
            b"correct horse battery staple",
        )
    }

    #[test]
    fn mapping_is_exactly_upstream() {
        assert_eq!(ALPHABET_LEN, 94);
        assert_eq!(KEEP_BELOW, 188);
        // 0 -> '!', 93 -> '~', 94 -> '!', 187 -> '~'
        let mut buf = [0u8, 93, 94, 187];
        let n = normalize(&mut buf, 25);
        assert_eq!(n, 4);
        assert_eq!(&buf[..4], b"!~!~");
        // 188 is dropped.
        let mut buf = [188u8, 0];
        assert_eq!(normalize(&mut buf, 25), 1);
        assert_eq!(buf[0], b'!');
        // every produced byte is printable ASCII
        let mut all: Vec<u8> = (0..188u8).collect();
        let n = normalize(&mut all, 188);
        assert_eq!(n, 188);
        assert!(all[..n].iter().all(|&b| (b'!'..=b'~').contains(&b)));
    }

    #[test]
    fn stops_at_want() {
        let mut buf = [0u8; 512];
        assert_eq!(normalize(&mut buf, PWD_LEN), 25);
        assert_eq!(&buf[..25], &[b'!'; 25]);
        let mut buf = [0u8; 3];
        assert_eq!(normalize(&mut buf, PWD_LEN), 3);
    }

    #[test]
    fn can_produce_nothing() {
        let mut buf = [200u8; 32];
        assert_eq!(normalize(&mut buf, PWD_LEN), 0);
    }

    #[test]
    fn normalize_to_vec_wipes_the_tail() {
        let out = normalize_to_vec(&[0u8; 512], PWD_LEN);
        assert_eq!(out.len(), PWD_LEN);
        assert!(out.iter().all(|&b| b == b'!'));
    }

    #[test]
    fn derived_password_is_deterministic() {
        let sk = store_key(10_000);
        let a = derive_password(&sk, &[b"me5@domain.com"], 10_000).unwrap();
        let b = derive_password(&sk, &[b"me5@domain.com"], 10_000).unwrap();
        let c = derive_password(&sk, &[b"me5@domain.com", b"2020"], 10_000).unwrap();
        assert_eq!(&*a, &*b);
        assert_ne!(&*a, &*c);
        assert!(!a.is_empty() && a.len() <= PWD_LEN);
        assert!(a.iter().all(|&b| (b'!'..=b'~').contains(&b)));
    }

    /// The documented upstream quirk: 32 input bytes often give < 25 characters.
    ///
    /// The parameters are pinned (master `00..1f`, opslimit 10 000, the golden
    /// passphrase) so the exact outputs below are a regression lock: if the
    /// derivation or the mapping ever changes, these strings change and every
    /// user's derived password silently breaks.
    #[test]
    fn pass_can_be_shorter_than_25_characters() {
        let sk = store_key(10_000);

        // Upstream's example (20 characters) came from a store whose random
        // master key is unknown, so it cannot be reproduced here; what must hold
        // is the *shape*: 32 derived bytes map to at most 25 characters and
        // frequently fewer.
        let pwd = derive_password(&sk, &[b"me5@domain.com"], 10_000).unwrap();
        assert!(pwd.len() <= PWD_LEN);
        assert!(pwd.iter().all(|&b| (b'!'..=b'~').contains(&b)));

        // Pinned examples of the short output (opslimit 10 000).
        assert_eq!(derive_password(&sk, &[b"bank"], 10_000).unwrap().len(), 21);
        assert_eq!(
            &*derive_password(&sk, &[b"bank"], 10_000).unwrap(),
            br#"j:Ux)XH:iO0?z"=o6<_bb"#
        );
        assert_eq!(derive_password(&sk, &[b"2021"], 10_000).unwrap().len(), 21);
        assert_eq!(
            &*derive_password(&sk, &[b"2021"], 10_000).unwrap(),
            br#"aC||>jNC65O#H=d5J_2_3"#
        );

        // And over a handful of subkeys the quirk shows up repeatedly; it is a
        // property of the mapping, not of one lucky input.
        let mut shorter = 0;
        let mut total = 0;
        for sub in [
            "me5@domain.com",
            "gmail",
            "github",
            "bank",
            "wifi",
            "router",
            "2020",
            "2021",
            "example.org",
            "user",
        ] {
            let pwd = derive_password(&sk, &[sub.as_bytes()], 10_000).unwrap();
            assert!(pwd.len() <= PWD_LEN);
            total += 1;
            if pwd.len() < PWD_LEN {
                shorter += 1;
            }
        }
        assert!(
            shorter * 3 >= total,
            "expected most 32-byte derivations to fall short of 25 chars ({shorter}/{total})"
        );
    }

    #[test]
    fn generate_always_yields_25_printable_characters() {
        let a = generate();
        let b = generate();
        assert_eq!(a.len(), PWD_LEN);
        assert_eq!(b.len(), PWD_LEN);
        assert!(a.iter().all(|&c| (b'!'..=b'~').contains(&c)));
        assert_ne!(&*a, &*b, "two generations must differ");
        assert!(!a.iter().all(|&c| c == a[0]), "not a constant string");
    }

    #[test]
    fn derive_password_rejects_bad_arguments() {
        let sk = store_key(10_000);
        assert!(derive_password(&sk, &[], 10_000).is_err());
        assert!(derive_password(&sk, &[b"has space"], 10_000).is_err());
    }
}
