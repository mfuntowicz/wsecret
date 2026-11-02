//! Minimal base64 (RFC 4648, standard alphabet, padded).
//!
//! Hand-written to keep the crate dependency-free: it is needed for the PEM
//! armor of OpenSSH private keys and for `authorized_keys` lines, nothing else.

use crate::error::{Error, Result};

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encode `input` as padded base64 with no line breaks.
pub(crate) fn encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk.first().copied().unwrap_or(0));
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        let symbols = [
            ((triple >> 18) & 0x3f) as usize,
            ((triple >> 12) & 0x3f) as usize,
            ((triple >> 6) & 0x3f) as usize,
            (triple & 0x3f) as usize,
        ];
        let len = chunk.len();
        for (index, symbol) in symbols.iter().enumerate() {
            if index <= len {
                // `symbols` only ever holds 0..=63, so indexing cannot fail.
                out.push(char::from(ALPHABET.get(*symbol).copied().unwrap_or(b'A')));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Decode padded base64, ignoring ASCII whitespace.
///
/// Rejects: characters outside the alphabet, impossible lengths, and padding
/// that does not match the encoded length.
pub(crate) fn decode(input: &[u8]) -> Result<Vec<u8>> {
    let mut clean: Vec<u8> = input
        .iter()
        .copied()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();

    let mut padding = 0usize;
    while clean.last() == Some(&b'=') {
        if padding == 2 {
            return Err(Error::Malformed {
                what: "base64",
                reason: "more than two padding characters",
            });
        }
        clean.pop();
        padding += 1;
    }

    let remainder = clean.len() % 4;
    let expected_padding = match remainder {
        0 => 0,
        2 => 2,
        3 => 1,
        _ => {
            return Err(Error::Malformed {
                what: "base64",
                reason: "truncated final group",
            })
        }
    };
    if padding != expected_padding {
        return Err(Error::Malformed {
            what: "base64",
            reason: "padding does not match the encoded length",
        });
    }

    let mut out = Vec::with_capacity(clean.len() / 4 * 3 + 2);
    let mut accumulator: u32 = 0;
    let mut bits: u32 = 0;
    for byte in clean {
        let value = sextet(byte)?;
        accumulator = (accumulator << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            // `bits < 8` here, so the shift is in range.
            out.push(((accumulator >> bits) & 0xff) as u8);
            // Drop the bits already emitted so the accumulator cannot grow
            // without bound on long inputs.
            accumulator &= (1u32 << bits) - 1;
        }
    }
    // Left-over low bits must be zero; anything else is non-canonical input.
    if bits > 0 && (accumulator & ((1u32 << bits) - 1)) != 0 {
        return Err(Error::Malformed {
            what: "base64",
            reason: "non-zero trailing bits",
        });
    }
    Ok(out)
}

fn sextet(byte: u8) -> Result<u32> {
    let value = match byte {
        b'A'..=b'Z' => u32::from(byte - b'A'),
        b'a'..=b'z' => u32::from(byte - b'a') + 26,
        b'0'..=b'9' => u32::from(byte - b'0') + 52,
        b'+' => 62,
        b'/' => 63,
        _ => {
            return Err(Error::Malformed {
                what: "base64",
                reason: "character outside the base64 alphabet",
            })
        }
    };
    Ok(value)
}

#[cfg(test)]
mod tests {
    // Tests may unwrap freely; the library must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::{decode, encode};

    #[test]
    fn rfc4648_vectors() {
        let vectors: [(&[u8], &str); 7] = [
            (b"", ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
        ];
        for (plain, encoded) in vectors {
            assert_eq!(encode(plain), encoded, "encoding {plain:?}");
            assert_eq!(decode(encoded.as_bytes()).unwrap(), plain);
        }
    }

    #[test]
    fn all_byte_values_roundtrip() {
        let input: Vec<u8> = (0..=255u8).collect();
        assert_eq!(decode(encode(&input).as_bytes()).unwrap(), input);
        // Every length modulo 3.
        for length in 0..32usize {
            let input: Vec<u8> = (0..length).map(|index| index as u8).collect();
            assert_eq!(decode(encode(&input).as_bytes()).unwrap(), input);
        }
    }

    #[test]
    fn whitespace_is_ignored() {
        assert_eq!(decode(b"Zm9v\nYmFy\r\n").unwrap(), b"foobar");
    }

    #[test]
    fn malformed_input_is_rejected() {
        let cases: [&[u8]; 6] = [
            b"Zg=",   // wrong padding
            b"Zg",    // missing padding
            b"Z",     // truncated group
            b"Zm9v!", // outside alphabet
            b"Zg===", // triple padding
            b"Zh==",  // non-zero trailing bits
        ];
        for case in cases {
            assert!(decode(case).is_err(), "accepted {case:?}");
        }
    }
}
