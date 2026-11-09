//! TOTP generation with the legacy upstream entry point and a validated,
//! configurable implementation for the Passwords Codes view.
//!
//! [`code_for_key`] deliberately retains the upstream six-digit SHA-1 behavior,
//! including its name-selection and base32 decoding quirks. [`snapshot`] is the
//! strict interface used by the UI: it supports SHA-1/SHA-256/SHA-512,
//! configurable digits, period and origin, and reports timing overflow instead
//! of wrapping it.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::{Error, Result};
use crate::zeroize::Zeroizing;

/// Legacy TOTP time step in seconds and the configurable implementation's default.
pub const STEP_SECS: u64 = 30;

/// Legacy and default number of digits.
pub const DIGITS: u32 = 6;

/// Maximum decoded HMAC key length, retained from upstream.
pub const SECRET_MAX: usize = 64;

/// Hash algorithm used by TOTP's HMAC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    /// HMAC-SHA-1 (the upstream/default algorithm).
    Sha1,
    /// HMAC-SHA-256.
    Sha256,
    /// HMAC-SHA-512.
    Sha512,
}

impl Algorithm {
    const fn block_len(self) -> usize {
        match self {
            Self::Sha1 | Self::Sha256 => 64,
            Self::Sha512 => 128,
        }
    }

    const fn digest_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha512 => 64,
        }
    }
}

/// Validated TOTP parameters. The default is SHA-1, six digits, 30 seconds,
/// origin zero, exactly like the legacy implementation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TokenParameters {
    /// HMAC hash algorithm.
    pub algorithm: Algorithm,
    /// Number of decimal digits (6 through 10).
    pub digits: u32,
    /// Time-step duration in seconds; must be nonzero.
    pub period: u64,
    /// Unix time at which counter zero begins.
    pub origin: u64,
}

impl Default for TokenParameters {
    fn default() -> Self {
        Self {
            algorithm: Algorithm::Sha1,
            digits: DIGITS,
            period: STEP_SECS,
            origin: 0,
        }
    }
}

/// One atomically computed TOTP value and its timing information.
#[derive(Clone, PartialEq, Eq)]
pub struct CodeSnapshot {
    /// Moving counter used for this code.
    pub counter: u64,
    /// Ungrouped, zero-padded decimal code.
    pub code: String,
    /// Seconds until `next_boundary`; a fresh code has a full period.
    pub remaining_seconds: u64,
    /// First Unix second at which this code stops being current.
    pub next_boundary: u64,
}

impl std::fmt::Debug for CodeSnapshot {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CodeSnapshot")
            .field("counter", &self.counter)
            .field("code", &"<redacted>")
            .field("remaining_seconds", &self.remaining_seconds)
            .field("next_boundary", &self.next_boundary)
            .finish()
    }
}

/// Which upstream TOTP primitive a key name selects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Name contains `totp`: the stored secret is the raw HMAC key.
    Raw,
    /// Name contains `totp32`: the stored secret is base32.
    Base32,
}

/// Pick the legacy TOTP kind exactly like upstream's two case-sensitive
/// `strstr` calls. New structured discovery also recognizes complete segments
/// and the explicit `topt` alias; this function remains byte-compatible.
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

/// The legacy six-digit SHA-1 code for a stored entry at an explicit Unix time.
///
/// `Ok(None)` means the name selects no TOTP operation. A selected operation
/// with an invalid secret returns [`Error::InvalidSecret`], matching upstream
/// `s_show()`. Base32 decoding stays in upstream's fixed wiped C buffer. New UI
/// code uses [`snapshot`], leaving this compatibility path unchanged.
pub fn code_for_key(name: &[u8], secret: &[u8], unix_secs: u64) -> Result<Option<u32>> {
    let kind = match kind_for_name(name) {
        Some(kind) => kind,
        None => return Ok(None),
    };
    let counter = unix_secs / STEP_SECS;
    let code = match kind {
        Kind::Raw => hydrogen_sys::secret_totp(secret, counter),
        Kind::Base32 => hydrogen_sys::secret_totp32(secret, counter),
    };
    code.map(Some).ok_or(Error::InvalidSecret)
}

/// Format a legacy code the way `show` prints it (`%06u`).
pub fn format_code(code: u32) -> String {
    format!("{code:06}")
}

/// Decode strict RFC 4648 base32 secret material.
///
/// ASCII case and whitespace are accepted, padding is optional but must be
/// canonical when present, unused trailing bits must be zero, and the decoded
/// key must contain 1 through 64 bytes. The returned allocation, including its
/// spare capacity, is wiped on drop.
pub fn decode_base32(material: &[u8]) -> std::result::Result<Zeroizing<Vec<u8>>, String> {
    let mut symbols = 0usize;
    let mut padding = 0usize;
    let mut padded = false;

    for byte in material {
        if byte.is_ascii_whitespace() {
            continue;
        }
        if *byte == b'=' {
            padded = true;
            padding = padding
                .checked_add(1)
                .ok_or_else(|| "base32 secret is too long".to_string())?;
            continue;
        }
        if padded {
            return Err("base32 secret has data after padding".to_string());
        }
        if base32_value(*byte).is_none() {
            return Err("base32 secret contains an invalid character".to_string());
        }
        symbols = symbols
            .checked_add(1)
            .ok_or_else(|| "base32 secret is too long".to_string())?;
        if symbols > 103 {
            return Err("base32 secret is too long".to_string());
        }
    }

    let remainder = symbols % 8;
    if matches!(remainder, 1 | 3 | 6) {
        return Err("base32 secret has an incomplete final group".to_string());
    }
    let expected_padding = if remainder == 0 { 0 } else { 8 - remainder };
    if padding != 0 && padding != expected_padding {
        return Err("base32 secret has invalid padding".to_string());
    }

    let decoded_len = symbols
        .checked_mul(5)
        .ok_or_else(|| "base32 secret is too long".to_string())?
        / 8;
    if decoded_len == 0 {
        return Err("TOTP secret is empty".to_string());
    }
    if decoded_len > SECRET_MAX {
        return Err("TOTP secret is longer than 64 bytes".to_string());
    }

    let mut decoded = Zeroizing::new(Vec::with_capacity(decoded_len));
    let mut accumulator = 0u32;
    let mut bits = 0u32;
    for byte in material {
        if byte.is_ascii_whitespace() || *byte == b'=' {
            continue;
        }
        let value = base32_value(*byte)
            .ok_or_else(|| "base32 secret contains an invalid character".to_string())?;
        accumulator = (accumulator << 5) | u32::from(value);
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            decoded.push((accumulator >> bits) as u8);
        }
        if bits == 0 {
            accumulator = 0;
        } else {
            accumulator &= (1u32 << bits) - 1;
        }
    }
    if accumulator != 0 {
        return Err("base32 secret has nonzero unused bits".to_string());
    }
    if decoded.len() != decoded_len {
        return Err("base32 secret has an invalid length".to_string());
    }
    Ok(decoded)
}

fn base32_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a'),
        b'2'..=b'7' => Some(byte - b'2' + 26),
        _ => None,
    }
}

/// Compute a code, counter and countdown at one explicit Unix second.
///
/// All timing arithmetic is checked. In particular, a clock before `origin`,
/// a zero period, unsupported digit counts, and an unrepresentable next
/// boundary are errors rather than wrapped or fabricated snapshots.
pub fn snapshot(
    secret: &[u8],
    parameters: TokenParameters,
    now: u64,
) -> std::result::Result<CodeSnapshot, String> {
    if !(6..=10).contains(&parameters.digits) {
        return Err("TOTP digits must be between 6 and 10".to_string());
    }
    if parameters.period == 0 {
        return Err("TOTP period must be greater than zero".to_string());
    }
    if secret.is_empty() {
        return Err("TOTP secret is empty".to_string());
    }
    if secret.len() > SECRET_MAX {
        return Err("TOTP secret is longer than 64 bytes".to_string());
    }
    let elapsed = now
        .checked_sub(parameters.origin)
        .ok_or_else(|| "the clock is before the TOTP origin".to_string())?;
    let counter = elapsed / parameters.period;
    let next_boundary = counter
        .checked_add(1)
        .and_then(|next| next.checked_mul(parameters.period))
        .and_then(|offset| offset.checked_add(parameters.origin))
        .ok_or_else(|| "the next TOTP boundary overflows Unix time".to_string())?;
    let remaining_seconds = next_boundary
        .checked_sub(now)
        .ok_or_else(|| "the TOTP countdown is invalid".to_string())?;
    let code = code_for_counter(secret, parameters, counter)?;
    Ok(CodeSnapshot {
        counter,
        code,
        remaining_seconds,
        next_boundary,
    })
}

fn code_for_counter(
    secret: &[u8],
    parameters: TokenParameters,
    counter: u64,
) -> std::result::Result<String, String> {
    let message = counter.to_be_bytes();
    let digest = hmac(parameters.algorithm, secret, &message);
    let (bytes, len) = (&*digest, parameters.algorithm.digest_len());
    let offset = usize::from(bytes[len - 1] & 0x0f);
    if offset + 4 > len {
        return Err("TOTP dynamic truncation offset is invalid".to_string());
    }
    let binary = (u32::from(bytes[offset]) & 0x7f) << 24
        | u32::from(bytes[offset + 1]) << 16
        | u32::from(bytes[offset + 2]) << 8
        | u32::from(bytes[offset + 3]);
    let modulus = 10u64
        .checked_pow(parameters.digits)
        .ok_or_else(|| "TOTP digits are too large".to_string())?;
    let value = u64::from(binary) % modulus;
    let width = parameters.digits as usize;
    Ok(format!("{value:0width$}"))
}

/// HMAC over the one eight-byte counter used by TOTP. All intermediate buffers
/// are fixed-size and wiped; no secret-derived heap copies are made.
fn hmac(algorithm: Algorithm, secret: &[u8], message: &[u8; 8]) -> Zeroizing<[u8; 64]> {
    let block_len = algorithm.block_len();
    let mut inner = Zeroizing::new([0u8; 136]);
    let mut outer = Zeroizing::new([0u8; 192]);
    for index in 0..block_len {
        let key = secret.get(index).copied().unwrap_or(0);
        inner[index] = key ^ 0x36;
        outer[index] = key ^ 0x5c;
    }
    inner[block_len..block_len + 8].copy_from_slice(message);
    let inner_digest = digest(algorithm, &inner[..block_len + 8]);
    let digest_len = algorithm.digest_len();
    outer[block_len..block_len + digest_len].copy_from_slice(&inner_digest[..digest_len]);
    digest(algorithm, &outer[..block_len + digest_len])
}

fn digest(algorithm: Algorithm, data: &[u8]) -> Zeroizing<[u8; 64]> {
    let mut output = Zeroizing::new([0u8; 64]);
    match algorithm {
        Algorithm::Sha1 => output[..20].copy_from_slice(&crate::sha1::digest(data)),
        Algorithm::Sha256 => output[..32].copy_from_slice(&sha256(data)),
        Algorithm::Sha512 => output.copy_from_slice(&sha512(data)),
    }
    output
}

fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut state = Zeroizing::new([
        0x6a09e667u32,
        0xbb67ae85,
        0x3c6ef372,
        0xa54ff53a,
        0x510e527f,
        0x9b05688c,
        0x1f83d9ab,
        0x5be0cd19,
    ]);
    let (blocks, rest) = data.as_chunks::<64>();
    for block in blocks {
        sha256_compress(block, &mut state, &K);
    }
    let mut tail = Zeroizing::new([0u8; 64]);
    tail[..rest.len()].copy_from_slice(rest);
    tail[rest.len()] = 0x80;
    if rest.len() + 1 > 56 {
        sha256_compress(&tail[..], &mut state, &K);
        tail = Zeroizing::new([0u8; 64]);
    }
    tail[56..64].copy_from_slice(&(data.len() as u64).wrapping_mul(8).to_be_bytes());
    sha256_compress(&tail[..], &mut state, &K);

    let mut output = Zeroizing::new([0u8; 32]);
    for (index, word) in state.iter().enumerate() {
        output[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    *output
}

fn sha256_compress(block: &[u8], state: &mut [u32; 8], constants: &[u32; 64]) {
    let mut schedule = Zeroizing::new([0u32; 64]);
    for index in 0..16 {
        schedule[index] = u32::from_be_bytes([
            block[index * 4],
            block[index * 4 + 1],
            block[index * 4 + 2],
            block[index * 4 + 3],
        ]);
    }
    for index in 16..64 {
        let s0 = schedule[index - 15].rotate_right(7)
            ^ schedule[index - 15].rotate_right(18)
            ^ (schedule[index - 15] >> 3);
        let s1 = schedule[index - 2].rotate_right(17)
            ^ schedule[index - 2].rotate_right(19)
            ^ (schedule[index - 2] >> 10);
        schedule[index] = schedule[index - 16]
            .wrapping_add(s0)
            .wrapping_add(schedule[index - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for index in 0..64 {
        let big1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let choose = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(big1)
            .wrapping_add(choose)
            .wrapping_add(constants[index])
            .wrapping_add(schedule[index]);
        let big0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let majority = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = big0.wrapping_add(majority);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

fn sha512(data: &[u8]) -> [u8; 64] {
    const K: [u64; 80] = [
        0x428a2f98d728ae22,
        0x7137449123ef65cd,
        0xb5c0fbcfec4d3b2f,
        0xe9b5dba58189dbbc,
        0x3956c25bf348b538,
        0x59f111f1b605d019,
        0x923f82a4af194f9b,
        0xab1c5ed5da6d8118,
        0xd807aa98a3030242,
        0x12835b0145706fbe,
        0x243185be4ee4b28c,
        0x550c7dc3d5ffb4e2,
        0x72be5d74f27b896f,
        0x80deb1fe3b1696b1,
        0x9bdc06a725c71235,
        0xc19bf174cf692694,
        0xe49b69c19ef14ad2,
        0xefbe4786384f25e3,
        0x0fc19dc68b8cd5b5,
        0x240ca1cc77ac9c65,
        0x2de92c6f592b0275,
        0x4a7484aa6ea6e483,
        0x5cb0a9dcbd41fbd4,
        0x76f988da831153b5,
        0x983e5152ee66dfab,
        0xa831c66d2db43210,
        0xb00327c898fb213f,
        0xbf597fc7beef0ee4,
        0xc6e00bf33da88fc2,
        0xd5a79147930aa725,
        0x06ca6351e003826f,
        0x142929670a0e6e70,
        0x27b70a8546d22ffc,
        0x2e1b21385c26c926,
        0x4d2c6dfc5ac42aed,
        0x53380d139d95b3df,
        0x650a73548baf63de,
        0x766a0abb3c77b2a8,
        0x81c2c92e47edaee6,
        0x92722c851482353b,
        0xa2bfe8a14cf10364,
        0xa81a664bbc423001,
        0xc24b8b70d0f89791,
        0xc76c51a30654be30,
        0xd192e819d6ef5218,
        0xd69906245565a910,
        0xf40e35855771202a,
        0x106aa07032bbd1b8,
        0x19a4c116b8d2d0c8,
        0x1e376c085141ab53,
        0x2748774cdf8eeb99,
        0x34b0bcb5e19b48a8,
        0x391c0cb3c5c95a63,
        0x4ed8aa4ae3418acb,
        0x5b9cca4f7763e373,
        0x682e6ff3d6b2b8a3,
        0x748f82ee5defb2fc,
        0x78a5636f43172f60,
        0x84c87814a1f0ab72,
        0x8cc702081a6439ec,
        0x90befffa23631e28,
        0xa4506cebde82bde9,
        0xbef9a3f7b2c67915,
        0xc67178f2e372532b,
        0xca273eceea26619c,
        0xd186b8c721c0c207,
        0xeada7dd6cde0eb1e,
        0xf57d4f7fee6ed178,
        0x06f067aa72176fba,
        0x0a637dc5a2c898a6,
        0x113f9804bef90dae,
        0x1b710b35131c471b,
        0x28db77f523047d84,
        0x32caab7b40c72493,
        0x3c9ebe0a15c9bebc,
        0x431d67c49c100d4c,
        0x4cc5d4becb3e42b6,
        0x597f299cfc657e2a,
        0x5fcb6fab3ad6faec,
        0x6c44198c4a475817,
    ];
    let mut state = Zeroizing::new([
        0x6a09e667, 0xf3bcc908, 0xbb67ae85, 0x84caa73b, 0x3c6ef372, 0xfe94f82b, 0xa54ff53a,
        0x5f1d36f1, 0x510e527f, 0xade682d1, 0x9b05688c, 0x2b3e6c1f, 0x1f83d9ab, 0xfb41bd6b,
        0x5be0cd19, 0x137e2179,
    ]);
    let (blocks, rest) = data.as_chunks::<128>();
    for block in blocks {
        sha512_compress(block, &mut state, &K);
    }
    let mut tail = Zeroizing::new([0u8; 128]);
    tail[..rest.len()].copy_from_slice(rest);
    tail[rest.len()] = 0x80;
    if rest.len() + 1 > 112 {
        sha512_compress(&tail[..], &mut state, &K);
        tail = Zeroizing::new([0u8; 128]);
    }
    tail[112..128].copy_from_slice(&(data.len() as u128).wrapping_mul(8).to_be_bytes());
    sha512_compress(&tail[..], &mut state, &K);

    let mut output = Zeroizing::new([0u8; 64]);
    for index in 0..8 {
        output[index * 8..index * 8 + 8].copy_from_slice(&word64(&state[..], index).to_be_bytes());
    }
    *output
}

fn word64(words: &[u32], index: usize) -> u64 {
    (u64::from(words[index * 2]) << 32) | u64::from(words[index * 2 + 1])
}

fn set_word64(words: &mut [u32], index: usize, value: u64) {
    words[index * 2] = (value >> 32) as u32;
    words[index * 2 + 1] = value as u32;
}

fn sha512_compress(block: &[u8], state: &mut [u32; 16], constants: &[u64; 80]) {
    // Store 64-bit working words as big-endian u32 pairs so the existing
    // volatile u32 wiping primitive covers the complete schedule and state.
    let mut schedule = Zeroizing::new([0u32; 160]);
    for index in 0..16 {
        let word = u64::from_be_bytes([
            block[index * 8],
            block[index * 8 + 1],
            block[index * 8 + 2],
            block[index * 8 + 3],
            block[index * 8 + 4],
            block[index * 8 + 5],
            block[index * 8 + 6],
            block[index * 8 + 7],
        ]);
        set_word64(&mut schedule[..], index, word);
    }
    for index in 16..80 {
        let x = word64(&schedule[..], index - 15);
        let y = word64(&schedule[..], index - 2);
        let s0 = x.rotate_right(1) ^ x.rotate_right(8) ^ (x >> 7);
        let s1 = y.rotate_right(19) ^ y.rotate_right(61) ^ (y >> 6);
        let next = word64(&schedule[..], index - 16)
            .wrapping_add(s0)
            .wrapping_add(word64(&schedule[..], index - 7))
            .wrapping_add(s1);
        set_word64(&mut schedule[..], index, next);
    }
    let (mut a, mut b, mut c, mut d) = (
        word64(state, 0),
        word64(state, 1),
        word64(state, 2),
        word64(state, 3),
    );
    let (mut e, mut f, mut g, mut h) = (
        word64(state, 4),
        word64(state, 5),
        word64(state, 6),
        word64(state, 7),
    );
    for (index, constant) in constants.iter().enumerate() {
        let big1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
        let choose = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(big1)
            .wrapping_add(choose)
            .wrapping_add(*constant)
            .wrapping_add(word64(&schedule[..], index));
        let big0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
        let majority = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = big0.wrapping_add(majority);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }
    for (index, value) in [a, b, c, d, e, f, g, h].into_iter().enumerate() {
        let accumulated = word64(state, index).wrapping_add(value);
        set_word64(state, index, accumulated);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use crate::zeroize::Zeroize;

    const RFC_SECRET: &[u8] = b"12345678901234567890";
    const RFC_SECRET_B32: &[u8] = b"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    const RFC_TIMES: [u64; 6] = [
        59,
        1_111_111_109,
        1_111_111_111,
        1_234_567_890,
        2_000_000_000,
        20_000_000_000,
    ];

    /// RFC 4226 appendix D, through the unchanged upstream C primitive.
    #[test]
    fn hotp_matches_rfc4226() {
        let expected = [
            755_224, 287_082, 359_152, 969_429, 338_314, 254_676, 287_922, 162_583, 399_871,
            520_489,
        ];
        for (counter, want) in expected.iter().enumerate() {
            let got = code_for_key(b"totp", RFC_SECRET, counter as u64 * STEP_SECS).unwrap();
            assert_eq!(got, Some(*want), "counter {counter}");
        }
    }

    #[test]
    fn configurable_totp_matches_all_rfc6238_algorithms() {
        let cases = [
            (
                Algorithm::Sha1,
                &b"12345678901234567890"[..],
                [
                    "94287082", "07081804", "14050471", "89005924", "69279037", "65353130",
                ],
            ),
            (
                Algorithm::Sha256,
                &b"12345678901234567890123456789012"[..],
                [
                    "46119246", "68084774", "67062674", "91819424", "90698825", "77737706",
                ],
            ),
            (
                Algorithm::Sha512,
                &b"1234567890123456789012345678901234567890123456789012345678901234"[..],
                [
                    "90693936", "25091201", "99943326", "93441116", "38618901", "47863826",
                ],
            ),
        ];
        for (algorithm, secret, expected) in cases {
            let parameters = TokenParameters {
                algorithm,
                digits: 8,
                ..TokenParameters::default()
            };
            for (time, expected) in RFC_TIMES.into_iter().zip(expected) {
                let actual = snapshot(secret, parameters, time).unwrap();
                assert_eq!(actual.code, expected, "{algorithm:?} at {time}");
                assert_eq!(actual.counter, time / 30);
                assert_eq!(actual.next_boundary, (time / 30 + 1) * 30);
            }
        }
    }

    #[test]
    fn raw_and_base32_material_produce_the_same_code() {
        let parameters = TokenParameters::default();
        let raw = snapshot(RFC_SECRET, parameters, 59).unwrap();
        let decoded = decode_base32(RFC_SECRET_B32).unwrap();
        let base32 = snapshot(decoded.as_slice(), parameters, 59).unwrap();
        assert_eq!(raw, base32);
        assert_eq!(raw.code, "287082");
        assert_eq!(
            decode_base32(b"gezdgnbv gy3tqojq gezdgnbv gy3tqojq")
                .unwrap()
                .as_slice(),
            RFC_SECRET
        );
        assert_eq!(decode_base32(b"MZXW6===").unwrap().as_slice(), b"foo");
    }

    #[test]
    fn nondefault_period_origin_and_digits_are_exact() {
        let parameters = TokenParameters {
            algorithm: Algorithm::Sha1,
            digits: 8,
            period: 60,
            origin: 30,
        };
        let initial = snapshot(RFC_SECRET, parameters, 30).unwrap();
        assert_eq!(initial.counter, 0);
        assert_eq!(initial.code, "84755224");
        assert_eq!(initial.remaining_seconds, 60);
        assert_eq!(initial.next_boundary, 90);
        let next = snapshot(RFC_SECRET, parameters, 90).unwrap();
        assert_eq!(next.counter, 1);
        assert_eq!(next.code, "94287082");
        assert_eq!(next.remaining_seconds, 60);
        assert_eq!(next.next_boundary, 150);
    }

    #[test]
    fn live_code_debug_redacts_digits() {
        let snapshot = snapshot(RFC_SECRET, TokenParameters::default(), 59).unwrap();
        let output = format!("{snapshot:?}");
        assert!(!output.contains("287082"));
        assert!(output.contains("<redacted>"));
    }

    #[test]
    fn invalid_parameters_material_and_time_overflow_are_rejected() {
        let valid = TokenParameters::default();
        for digits in [0, 1, 5, 11, u32::MAX] {
            assert!(snapshot(RFC_SECRET, TokenParameters { digits, ..valid }, 59).is_err());
        }
        assert!(snapshot(RFC_SECRET, TokenParameters { period: 0, ..valid }, 59).is_err());
        assert!(snapshot(
            RFC_SECRET,
            TokenParameters {
                origin: 60,
                ..valid
            },
            59
        )
        .is_err());
        assert!(snapshot(RFC_SECRET, TokenParameters { period: 1, ..valid }, u64::MAX).is_err());
        assert!(snapshot(
            RFC_SECRET,
            TokenParameters {
                origin: u64::MAX - 1,
                ..valid
            },
            u64::MAX
        )
        .is_err());
        assert!(snapshot(b"", valid, 59).is_err());
        assert!(snapshot(&[1u8; SECRET_MAX + 1], valid, 59).is_err());
        for invalid in [
            &b""[..],
            &b"A"[..],
            &b"MZXW1"[..],
            &b"MZXW-"[..],
            &b"MZXW6=AA"[..],
            &b"MZXW7==="[..],
            &b"MZ======="[..],
            &b"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ="[..],
        ] {
            assert!(decode_base32(invalid).is_err(), "{invalid:?}");
        }
    }

    #[test]
    fn strict_default_matches_the_legacy_primitive() {
        for time in RFC_TIMES {
            let legacy = code_for_key(b"totp", RFC_SECRET, time).unwrap().unwrap();
            let current = snapshot(RFC_SECRET, TokenParameters::default(), time).unwrap();
            assert_eq!(current.code, format_code(legacy));
        }
    }

    #[test]
    fn legacy_totp_matches_rfc6238_sha1_reduced_to_six_digits() {
        let vectors = [287_082, 81_804, 50_471, 5_924, 279_037, 353_130];
        for (time, want) in RFC_TIMES.into_iter().zip(vectors) {
            assert_eq!(code_for_key(b"totp", RFC_SECRET, time).unwrap(), Some(want));
            assert_eq!(
                code_for_key(b"totp32", RFC_SECRET_B32, time).unwrap(),
                Some(want)
            );
        }
    }

    #[test]
    fn step_is_thirty_seconds() {
        assert_eq!(
            code_for_key(b"totp", RFC_SECRET, 58).unwrap(),
            code_for_key(b"totp", RFC_SECRET, 59).unwrap()
        );
        assert_ne!(
            code_for_key(b"totp", RFC_SECRET, 59).unwrap(),
            code_for_key(b"totp", RFC_SECRET, 60).unwrap()
        );
    }

    #[test]
    fn legacy_base32_terminators_and_partial_groups_are_unchanged() {
        let at = 59;
        let expected = code_for_key(b"totp", RFC_SECRET, at).unwrap();
        let padded = b"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ====";
        assert_eq!(code_for_key(b"totp32", padded, at).unwrap(), expected);

        for encoded in [&b"GEZDGNBV\nGEZDGNBV"[..], &b"GEZDGNBV\0junk"[..]] {
            let expected = code_for_key(b"totp", b"12345", at).unwrap();
            assert_eq!(code_for_key(b"totp32", encoded, at).unwrap(), expected);
        }
        let expected = code_for_key(b"totp", b"foo\0", at).unwrap();
        assert_eq!(code_for_key(b"totp32", b"MZXW6", at).unwrap(), expected);
    }

    #[test]
    fn legacy_limits_and_name_selection_are_unchanged() {
        for chars in [100usize, 101, 102] {
            assert!(code_for_key(b"totp32", &vec![b'A'; chars], 59)
                .unwrap()
                .is_some());
        }
        for invalid in [
            &b"gezdgnbv"[..],
            &b"MZXW1"[..],
            &b"MZXW-"[..],
            &b"MZ XW6"[..],
            &b"MZXW6\r"[..],
            &b""[..],
        ] {
            assert!(matches!(
                code_for_key(b"totp32", invalid, 59),
                Err(Error::InvalidSecret)
            ));
        }
        assert!(matches!(
            code_for_key(b"totp32", &[b'A'; 103], 59),
            Err(Error::InvalidSecret)
        ));
        assert!(code_for_key(b"totp", &[7u8; SECRET_MAX], 59)
            .unwrap()
            .is_some());
        assert!(matches!(
            code_for_key(b"totp", &[7u8; SECRET_MAX + 1], 59),
            Err(Error::InvalidSecret)
        ));
        assert_eq!(kind_for_name(b"github/totp32"), Some(Kind::Base32));
        assert_eq!(kind_for_name(b"github/totp"), Some(Kind::Raw));
        assert_eq!(kind_for_name(b"totp"), Some(Kind::Raw));
        assert_eq!(kind_for_name(b"github"), None);
        assert_eq!(kind_for_name(b"TOTP"), None);
        assert_eq!(kind_for_name(b"a-totp32-b"), Some(Kind::Base32));
        assert_eq!(code_for_key(b"github", RFC_SECRET, 59).unwrap(), None);
    }

    #[test]
    fn format_code_is_zero_padded() {
        assert_eq!(format_code(287_082), "287082");
        assert_eq!(format_code(81), "000081");
        assert_eq!(format_code(999_999), "999999");
    }

    #[test]
    fn unix_now_is_plausible() {
        let now = unix_now();
        assert!(now > 1_577_836_800, "now={now}");
        assert!(now < 4_102_444_800, "now={now}");
    }

    #[test]
    fn base32_capacity_is_wiped_with_the_secret() {
        let mut decoded = decode_base32(RFC_SECRET_B32).unwrap();
        assert_eq!(decoded.as_slice(), RFC_SECRET);
        decoded.zeroize();
        assert!(decoded.iter().all(|byte| *byte == 0));
    }
}
