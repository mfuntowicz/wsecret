//! Native TOTP: hand-rolled SHA-1, HMAC-SHA1, RFC 6238 codes and base32.
//!
//! Upstream carries its own SHA-1 (`s_sha1`, `s_sha1_process`) and builds HMAC by
//! hand, because it links nothing but libhydrogen. This is a direct port: same
//! round constants, same pad handling, same dynamic truncation
//! (`(be32(h[h[19] & 15..]) & 0x7fffffff) % 10^digits`).
//!
//! Selection follows upstream `s_show`: the *key name* decides.
//! `totp32` (case-sensitive substring) means the secret is base32 and is decoded
//! first; otherwise a name containing `totp` means the secret is the raw HMAC
//! key. `dump` never applies TOTP — that is a CLI decision, not a core one.
//!
//! Limits are upstream's: a raw secret must be 1..=64 bytes (longer is silently
//! not shown), and a base32 secret may decode to at most 64 bytes — 63 from the
//! byte loop plus the unchecked tail byte of `s_totp32` (REVIEW-R1 R1-2).

use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::{Error, Result};
use crate::zeroize::Zeroizing;

/// TOTP time step in seconds.
pub const STEP_SECS: u64 = 30;

/// Number of digits printed by `show` (upstream `%06u`).
pub const DIGITS: u32 = 6;

/// Maximum raw HMAC key length upstream accepts (`if (!len || len > 64) return;`).
pub const SECRET_MAX: usize = 64;

/// Maximum number of bytes the base32 **loop** may emit.
///
/// This is upstream's `if (outlen == sizeof(out) - 1) s_fatal("TOTP too big")`,
/// i.e. `sizeof(out) - 1 == 63` for its `char out[64]`.
pub const BASE32_OUT_MAX: usize = 63;

/// Maximum number of bytes a base32 secret may decode to in total.
///
/// Upstream's tail write has no bound check at all (`if (bits) out[outlen++] = …`),
/// so 63 loop bytes plus one tail byte reach 64 — and `s_totp` still accepts 64
/// (`len > 64` is what it refuses). Refusing the tail byte here would show a
/// `Fatal` error for a 101–102-character base32 secret that upstream prints a code
/// for (REVIEW-R1 R1-2).
pub const BASE32_TOTAL_MAX: usize = 64;

/// Which kind of TOTP secret a key name selects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Name contains `totp`: the stored secret is the raw HMAC key.
    Raw,
    /// Name contains `totp32`: the stored secret is base32 and is decoded first.
    Base32,
}

/// Pick the TOTP kind from a key name, exactly like upstream's two `strstr`
/// calls (the `totp32` test comes first, and both are case-sensitive).
pub fn kind_for_name(name: &[u8]) -> Option<Kind> {
    if contains(name, b"totp32") {
        Some(Kind::Base32)
    } else if contains(name, b"totp") {
        Some(Kind::Raw)
    } else {
        None
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// Seconds since the Unix epoch (0 if the clock is before it).
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// RFC 4226 HOTP with `digits` decimal digits.
///
/// Returns `None` for a secret length upstream would refuse (empty or > 64) or
/// for a nonsensical digit count, so callers can mirror "print nothing".
pub fn hotp(secret: &[u8], counter: u64, digits: u32) -> Option<u32> {
    if secret.is_empty() || secret.len() > SECRET_MAX {
        return None;
    }
    let modulus = 10u64.checked_pow(digits)?;
    let mac = hmac_sha1(secret, &counter.to_be_bytes());
    let offset = (mac[19] & 0x0f) as usize;
    let value = u32::from_be_bytes([
        mac[offset],
        mac[offset + 1],
        mac[offset + 2],
        mac[offset + 3],
    ]) & 0x7fff_ffff;
    Some(((value as u64) % modulus) as u32)
}

/// RFC 6238 TOTP for an explicit Unix time.
pub fn totp_at(secret: &[u8], unix_secs: u64, digits: u32) -> Option<u32> {
    hotp(secret, unix_secs / STEP_SECS, digits)
}

/// TOTP for the current time, 6 digits (what `show` prints).
pub fn totp_now(secret: &[u8]) -> Option<u32> {
    totp_at(secret, unix_now(), DIGITS)
}

/// Decode an RFC 4648 base32 secret with upstream's rules:
///
/// * uppercase `A-Z` and `2-7` only — anything else is an error;
/// * `=`, `\n` or a NUL byte terminates the input;
/// * a trailing partial group is padded with zero bits into one final byte;
/// * the byte loop may emit at most [`BASE32_OUT_MAX`] bytes, and the tail byte may
///   take the total to [`BASE32_TOTAL_MAX`].
pub fn base32_decode(input: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    // Exactly the maximum size up front: a growing `Zeroizing<Vec<u8>>` would free
    // the previous (already decoded) buffer un-wiped on every reallocation, leaving
    // TOTP-seed prefixes in the heap (SECURITY-R1 L-02).
    let mut out = Zeroizing::new(Vec::with_capacity(BASE32_TOTAL_MAX));
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;

    for &c in input {
        if c == 0 || c == b'=' || c == b'\n' {
            break;
        }
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            _ => return Err(Error::InvalidBase32),
        };
        buf = (buf << 5) | u32::from(value);
        bits += 5;
        if bits < 8 {
            continue;
        }
        if out.len() >= BASE32_OUT_MAX {
            return Err(Error::TotpTooBig);
        }
        bits -= 8;
        out.push(((buf >> bits) & 0xff) as u8);
    }
    if bits > 0 {
        // Upstream has no check here; `s_totp` is what refuses > 64 bytes.
        if out.len() >= BASE32_TOTAL_MAX {
            return Err(Error::TotpTooBig);
        }
        out.push(((buf << (8 - bits)) & 0xff) as u8);
    }
    Ok(out)
}

/// The 6-digit code for a stored entry, honouring the key-name selection.
///
/// `Ok(None)` means "upstream would print nothing" (not a TOTP key, or a raw
/// secret of a length upstream refuses).
pub fn code_for_key(name: &[u8], secret: &[u8], unix_secs: u64) -> Result<Option<u32>> {
    match kind_for_name(name) {
        None => Ok(None),
        Some(Kind::Raw) => Ok(totp_at(secret, unix_secs, DIGITS)),
        Some(Kind::Base32) => {
            let decoded = base32_decode(secret)?;
            Ok(totp_at(&decoded, unix_secs, DIGITS))
        }
    }
}

/// Format a code the way `show` prints it (`%06u`).
pub fn format_code(code: u32) -> String {
    format!("{code:06}")
}

/// HMAC-SHA1. The key must be at most 64 bytes (callers enforce it, as upstream
/// does); longer keys are truncated, which upstream never does because it refuses
/// them before this point.
fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    // SECURITY-R5 CS-3: the two padded keys are two verbatim copies of the TOTP
    // seed, and the inner hash is key-derived. All three live in `Zeroizing`
    // buffers so the wipe happens on every return path (the R1 L-03 fix wiped the
    // keys by hand but nothing else).
    let mut inner_key = Zeroizing::new([0u8; 64]);
    let mut outer_key = Zeroizing::new([0u8; 64]);
    let n = key.len().min(64);
    inner_key[..n].copy_from_slice(&key[..n]);
    outer_key[..n].copy_from_slice(&key[..n]);
    for i in 0..64 {
        inner_key[i] ^= 0x36;
        outer_key[i] ^= 0x5c;
    }

    let mut inner = Zeroizing::new(Vec::with_capacity(64 + msg.len()));
    inner.extend_from_slice(&inner_key[..]);
    inner.extend_from_slice(msg);
    let inner_hash = Zeroizing::new(sha1(&inner));

    let mut outer = Zeroizing::new(Vec::with_capacity(84));
    outer.extend_from_slice(&outer_key[..]);
    outer.extend_from_slice(&inner_hash[..]);
    sha1(&outer)
}

/// SHA-1 (FIPS 180-1), ported from upstream `s_sha1`.
///
/// SECURITY-R5 CS-3: the working state, the padded tail block and the digest are
/// copies of (or derived from) the padded key, so they are `Zeroizing` and are
/// wiped when this returns. Only the returned digest survives, and its caller
/// (`hmac_sha1`) keeps it in a `Zeroizing` buffer too.
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut state: Zeroizing<[u32; 5]> = Zeroizing::new([
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ]);

    let (blocks, rest) = data.as_chunks::<64>();
    for block in blocks {
        compress(block, &mut state);
    }

    let mut tail = Zeroizing::new([0u8; 64]);
    tail[..rest.len()].copy_from_slice(rest);
    tail[rest.len()] = 0x80;
    if rest.len() + 1 > 56 {
        compress(&tail[..], &mut state);
        tail = Zeroizing::new([0u8; 64]);
    }
    let bits = (data.len() as u64).wrapping_mul(8);
    tail[56..64].copy_from_slice(&bits.to_be_bytes());
    compress(&tail[..], &mut state);

    let mut digest = Zeroizing::new([0u8; 20]);
    for (i, word) in state.iter().enumerate() {
        digest[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    *digest
}

fn compress(block: &[u8], state: &mut [u32; 5]) {
    // SECURITY-R5 CS-3: `w[0..16]` is the padded block itself (i.e. the TOTP seed
    // for the inner hash) and the rest of the schedule is derived from it, so the
    // schedule is wiped on the way out instead of being left on the stack.
    let mut w = Zeroizing::new([0u32; 80]);
    for i in 0..16 {
        w[i] = u32::from_be_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    for i in 16..80 {
        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
    }

    let (mut a, mut b, mut c, mut d, mut e) = (state[0], state[1], state[2], state[3], state[4]);

    for (i, word) in w.iter().enumerate() {
        let (f, k) = match i {
            0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
            20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
            40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
            _ => (b ^ c ^ d, 0xCA62_C1D6),
        };
        let t = a
            .rotate_left(5)
            .wrapping_add(e)
            .wrapping_add(*word)
            .wrapping_add(f)
            .wrapping_add(k);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = t;
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// RFC 2202 secret, as ASCII: the key used by the RFC 6238 vectors.
    const RFC_SECRET: &[u8] = b"12345678901234567890";
    const RFC_SECRET_B32: &[u8] = b"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn sha1_matches_fips_vectors() {
        assert_eq!(hex(&sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(
            hex(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex(&sha1(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
        // Two blocks plus a padding spill (length > 56 mod 64).
        let long = vec![b'a'; 1_000_000];
        assert_eq!(
            hex(&sha1(&long)),
            "34aa973cd4c4daa4f61eeb2bdbad27316534016f"
        );
        // Exactly 55, 56 and 64 bytes exercise both padding paths.
        assert_eq!(sha1(&[0u8; 55]).len(), 20);
        assert_ne!(sha1(&[0u8; 55]), sha1(&[0u8; 56]));
        assert_eq!(sha1(&[0u8; 64]).len(), 20);
    }

    #[test]
    fn hmac_sha1_matches_rfc2202() {
        assert_eq!(
            hex(&hmac_sha1(&[0x0b; 20], b"Hi There")),
            "b617318655057264e28bc0b6fb378c8ef146be00"
        );
        assert_eq!(
            hex(&hmac_sha1(b"Jefe", b"what do ya want for nothing?")),
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
        );
        assert_eq!(
            hex(&hmac_sha1(&[0xaa; 20], &[0xdd; 50])),
            "125d7342b9ac11cd91a39af48aa17b4f63f175d3"
        );
    }

    /// RFC 4226 appendix D.
    #[test]
    fn hotp_matches_rfc4226() {
        let expected = [
            755_224, 287_082, 359_152, 969_429, 338_314, 254_676, 287_922, 162_583, 399_871,
            520_489,
        ];
        for (counter, want) in expected.iter().enumerate() {
            let got = hotp(RFC_SECRET, counter as u64, 6).unwrap();
            assert_eq!(got, *want, "counter {counter}");
            assert_eq!(format_code(got), format!("{want:06}"));
        }
    }

    /// RFC 6238 appendix B, SHA-1 rows (8 digits).
    #[test]
    fn totp_matches_rfc6238() {
        let vectors: [(u64, u32); 6] = [
            (59, 94_287_082),
            (1_111_111_109, 7_081_804),
            (1_111_111_111, 14_050_471),
            (1_234_567_890, 89_005_924),
            (2_000_000_000, 69_279_037),
            (20_000_000_000, 65_353_130),
        ];
        for (time, want) in vectors {
            assert_eq!(totp_at(RFC_SECRET, time, 8), Some(want), "t={time}");
            // 6 digits is the last six of the same truncation.
            assert_eq!(
                totp_at(RFC_SECRET, time, 6),
                Some(want % 1_000_000),
                "t={time}"
            );
        }
    }

    #[test]
    fn step_is_thirty_seconds() {
        assert_eq!(STEP_SECS, 30);
        // 58 s and 59 s share counter 1; 60 s starts counter 2.
        assert_eq!(
            totp_at(RFC_SECRET, 58, 6),
            totp_at(RFC_SECRET, 59, 6),
            "58s and 59s are the same step"
        );
        assert_ne!(
            totp_at(RFC_SECRET, 59, 6),
            totp_at(RFC_SECRET, 60, 6),
            "60s starts the next step"
        );
        assert_eq!(
            totp_at(RFC_SECRET, 60, 6),
            hotp(RFC_SECRET, 2, 6),
            "60s is counter 2"
        );
    }

    #[test]
    fn raw_secret_length_limits() {
        assert_eq!(hotp(b"", 0, 6), None);
        assert!(hotp(&[7u8; 64], 0, 6).is_some());
        assert_eq!(hotp(&[7u8; 65], 0, 6), None);
        assert_eq!(hotp(RFC_SECRET, 0, 0), Some(0));
    }

    #[test]
    fn base32_decodes_the_rfc_secret() {
        assert_eq!(
            base32_decode(RFC_SECRET_B32).unwrap().as_slice(),
            RFC_SECRET
        );
        // Padding and newlines terminate the input, as upstream does.
        let padded = b"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ====";
        assert_eq!(base32_decode(padded).unwrap().as_slice(), RFC_SECRET);
        assert_eq!(
            base32_decode(b"GEZDGNBV\nGEZDGNBV").unwrap().as_slice(),
            &RFC_SECRET[..5],
            "8 base32 characters are 5 bytes"
        );
        assert_eq!(
            base32_decode(b"GEZDGNBV\0junk").unwrap().as_slice(),
            &RFC_SECRET[..5]
        );
        // A trailing partial group is zero-padded into one final byte, exactly
        // like upstream (`if (bits) out[outlen++] = (buf << (8 - bits)) & 0xFF`).
        assert_eq!(base32_decode(b"MZXW6").unwrap().as_slice(), b"foo\0");
    }

    /// SECURITY-R1 L-02: the output buffer is sized for the maximum up front, so a
    /// growing `Zeroizing<Vec<u8>>` never frees a half-decoded seed prefix un-wiped.
    #[test]
    fn sec_r1_l02_the_output_buffer_is_preallocated() {
        let decoded = base32_decode(&[b'A'; 102]).unwrap();
        assert_eq!(decoded.len(), BASE32_TOTAL_MAX);
        assert_eq!(
            decoded.capacity(),
            BASE32_TOTAL_MAX,
            "no reallocation may happen while decoding"
        );
        // The smallest input also gets the same single allocation.
        let small = base32_decode(b"MZXW6").unwrap();
        assert_eq!(small.capacity(), BASE32_TOTAL_MAX);
    }

    #[test]
    fn base32_terminators_are_not_errors() {
        assert!(base32_decode(b"MZXW6===").is_ok());
        assert_eq!(base32_decode(b"MZXW6===").unwrap().as_slice(), b"foo\0");
    }

    #[test]
    fn base32_rejects_lowercase_and_foreign_characters() {
        for bad in [
            &b"gezdgnbv"[..],
            &b"MZXW1"[..],
            &b"MZXW-"[..],
            &b"mzxw"[..],
            &b"MZ XW6"[..],
            &b"MZXW6\r"[..],
        ] {
            assert!(
                matches!(base32_decode(bad), Err(Error::InvalidBase32)),
                "input {bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn base32_size_limit() {
        // 100 base32 chars = 62 whole bytes + 1 partial = 63 bytes: allowed.
        let ok = vec![b'A'; 100];
        assert_eq!(base32_decode(&ok).unwrap().len(), BASE32_OUT_MAX);
        let too_big = vec![b'A'; 103];
        assert!(matches!(base32_decode(&too_big), Err(Error::TotpTooBig)));
    }

    /// REVIEW-R1 R1-2 + R1-10: upstream's tail write is unchecked, so 101 and 102
    /// base32 characters decode to 64 bytes and `s_totp` still prints a code. This
    /// used to be a `TotpTooBig` error here — a silent parity break on a
    /// Linux-written store.
    #[test]
    fn r1_2_base32_tail_byte_reaches_the_upstream_limit_of_64() {
        // 5 bits per character: 101 chars = 505 bits = 63 bytes + 1 tail byte.
        for chars in [101usize, 102] {
            let decoded = base32_decode(&vec![b'A'; chars]).unwrap();
            assert_eq!(
                decoded.len(),
                BASE32_TOTAL_MAX,
                "{chars} base32 chars must decode to 64 bytes"
            );
            // …and `s_totp` accepts exactly 64 bytes, so a code is printed.
            assert_eq!(decoded.len(), SECRET_MAX);
            assert!(hotp(&decoded, 0, 6).is_some());
            assert!(code_for_key(b"x/totp32", &vec![b'A'; chars], 59)
                .unwrap()
                .is_some());
        }
        // 103 chars need a 64th loop byte, which upstream fatals on.
        assert!(matches!(
            base32_decode(&[b'A'; 103]),
            Err(Error::TotpTooBig)
        ));
        // A raw 65-byte secret is still "print nothing", not an error.
        assert_eq!(hotp(&[7u8; 65], 0, 6), None);
    }

    #[test]
    fn key_name_selects_the_kind() {
        assert_eq!(kind_for_name(b"github/totp32"), Some(Kind::Base32));
        assert_eq!(kind_for_name(b"github/totp"), Some(Kind::Raw));
        assert_eq!(kind_for_name(b"totp"), Some(Kind::Raw));
        assert_eq!(kind_for_name(b"github"), None);
        // Case-sensitive, like upstream's strstr.
        assert_eq!(kind_for_name(b"TOTP"), None);
        // totp32 must win over totp, in this order.
        assert_eq!(kind_for_name(b"a-totp32-b"), Some(Kind::Base32));
    }

    #[test]
    fn code_for_key_end_to_end() {
        let t = 59;
        assert_eq!(
            code_for_key(b"x/totp", RFC_SECRET, t).unwrap(),
            Some(287_082)
        );
        assert_eq!(
            code_for_key(b"x/totp32", RFC_SECRET_B32, t).unwrap(),
            Some(287_082)
        );
        assert_eq!(code_for_key(b"github", RFC_SECRET, t).unwrap(), None);
        assert!(code_for_key(b"x/totp32", b"not-base32!", t).is_err());
        // A raw secret longer than 64 bytes is "print nothing", not an error.
        assert_eq!(code_for_key(b"x/totp", &[1u8; 65], t).unwrap(), None);
    }

    /// SECURITY-R5 CS-3: the padded key, the SHA-1 working state, the padded tail
    /// block and the schedule all hold copies of the TOTP seed. They are stack
    /// copies, so a test cannot address them — the behavioural half is the RFC
    /// vectors above (a wipe that changed the arithmetic would fail them), and the
    /// structural half is this pin on the source: those four buffers must be
    /// `Zeroizing`, and a bare `[u32; 80]`/`[u8; 64]` must not come back.
    #[test]
    fn cs3_the_seed_lives_only_in_zeroizing_working_buffers() {
        const SOURCE: &str = include_str!("totp.rs");
        // The fragments are assembled at run time so this test's own text cannot
        // satisfy (or trip) the scan.
        let wrapped = ["let mut ", "Zeroizing::new(["];
        for needed in [
            ["inner_key = ", "Zeroizing::new([0u8; 64]);"],
            ["outer_key = ", "Zeroizing::new([0u8; 64]);"],
            ["state: Zeroizing<[u32; 5]> = ", "Zeroizing::new(["],
            ["tail = ", "Zeroizing::new([0u8; 64]);"],
            ["digest = ", "Zeroizing::new([0u8; 20]);"],
            ["w = ", "Zeroizing::new([0u32; 80]);"],
        ] {
            let needle = format!("{}{}{}", wrapped[0], needed[0], needed[1]);
            assert!(
                SOURCE.contains(&needle),
                "the SHA-1/HMAC working buffer must stay wiped: {needle}"
            );
        }
        // The three R1 L-03-era shapes: none of them may come back.
        for forbidden in [
            ["let mut w", " = [0u32;"],
            ["let mut state", ": [u32; 5] = ["],
            ["let mut inner_key", " = [0u8; 64];"],
        ] {
            let needle = format!("{}{}", forbidden[0], forbidden[1]);
            assert!(
                !SOURCE.contains(&needle),
                "a bare stack buffer would survive the call: {needle}"
            );
        }

        // …and the zeroization changes no arithmetic: RFC 6238's t = 59 row, the
        // RFC 2202 "Hi There" HMAC and the FIPS vector for "abc" stay byte-exact.
        assert_eq!(totp_at(RFC_SECRET, 59, 6), Some(287_082));
        assert_eq!(
            hex(&hmac_sha1(&[0x0b; 20], b"Hi There")),
            "b617318655057264e28bc0b6fb378c8ef146be00"
        );
        assert_eq!(
            hex(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
    }

    #[test]
    fn format_code_is_zero_padded() {
        assert_eq!(format_code(287_082), "287082");
        assert_eq!(format_code(81), "000081");
        assert_eq!(format_code(999_999), "999999");
    }

    #[test]
    fn unix_now_is_plausible() {
        // Sanity only: the clock must be after 2020 and before 2100.
        let now = unix_now();
        assert!(now > 1_577_836_800, "now={now}");
        assert!(now < 4_102_444_800, "now={now}");
    }
}
