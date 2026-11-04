//! DEFLATE (RFC 1951) decompression, written by hand.
//!
//! Only what a ZIP member needs: one complete stream, decoded in memory, no
//! preset dictionary (ZIP never uses one), no compressor. The three block types
//! are all supported — stored, fixed Huffman and dynamic Huffman — because real
//! archives use all three (measured: a 1PUX `export.data` is dynamic Huffman,
//! small members are often stored or fixed).
//!
//! # Why hand-written
//!
//! `PROJECT.md` §3.5 keeps this workspace free of third-party crates except the
//! UI toolkit and `ed25519-dalek`. A DEFLATE decoder is a well-specified,
//! side-effect-free function, so it is a fair thing to own: ~350 lines, no I/O,
//! exhaustively testable against the reference implementation
//! (`src/inflate_fixtures.rs`, produced by .NET's `DeflateStream`).
//!
//! # Robustness
//!
//! Every input is hostile: an archive is data from elsewhere. Decoding therefore
//! never panics, never indexes out of bounds and never allocates without a
//! ceiling — malformed streams return [`Error`], and the caller sets the output
//! limit ([`inflate_with_limit`]). The specific cases that make hand-written
//! decoders exploitable are all explicit here: an over-subscribed Huffman code,
//! a distance larger than the output so far, a length/distance symbol past the
//! tables, and a truncated bit stream.
//!
//! # Not checked
//!
//! Trailing bytes after the final block are ignored: the ZIP layer checks the
//! compressed size and the CRC-32 instead, and some encoders pad the last byte.

use std::fmt;

/// Default ceiling for one decoded member (512 MiB).
pub const MAX_OUTPUT: usize = 512 * 1024 * 1024;

/// A malformed or oversized DEFLATE stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The stream ended in the middle of a block.
    Truncated,
    /// Block type 3 is reserved.
    BadBlockType(u8),
    /// A stored block's `NLEN` is not the complement of its `LEN`.
    BadStoredLength,
    /// A Huffman code that is not in the table (or an over-subscribed table).
    BadCode,
    /// A length/distance symbol outside the defined range.
    BadSymbol(u16),
    /// A match that points before the start of the output.
    BadDistance(usize),
    /// A literal/length table without the end-of-block symbol (256).
    NoEndOfBlock,
    /// The output would exceed the caller's limit.
    TooLarge,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Truncated => f.write_str("deflate: stream truncated"),
            Error::BadBlockType(kind) => write!(f, "deflate: reserved block type {kind}"),
            Error::BadStoredLength => f.write_str("deflate: stored block length mismatch"),
            Error::BadCode => f.write_str("deflate: invalid Huffman code"),
            Error::BadSymbol(symbol) => {
                write!(f, "deflate: invalid length/distance symbol {symbol}")
            }
            Error::BadDistance(distance) => {
                write!(f, "deflate: distance {distance} before start of output")
            }
            Error::NoEndOfBlock => f.write_str("deflate: no end-of-block symbol"),
            Error::TooLarge => f.write_str("deflate: output limit exceeded"),
        }
    }
}

impl std::error::Error for Error {}

/// Decode a raw DEFLATE stream, with [`MAX_OUTPUT`] as the ceiling.
pub fn inflate(input: &[u8]) -> Result<Vec<u8>, Error> {
    inflate_with_limit(input, MAX_OUTPUT)
}

/// Decode a raw DEFLATE stream, refusing to produce more than `limit` bytes.
pub fn inflate_with_limit(input: &[u8], limit: usize) -> Result<Vec<u8>, Error> {
    // An empty input is an empty stream: .NET's encoder emits nothing at all for
    // empty data (measured, `inflate_fixtures` case `empty`), and ZIP stores the
    // member with a compressed size of zero.
    if input.is_empty() {
        return Ok(Vec::new());
    }
    let mut bits = Bits {
        data: input,
        pos: 0,
        buf: 0,
        have: 0,
    };
    let mut out = Vec::new();
    loop {
        let last = bits.take(1)? == 1;
        match bits.take(2)? {
            0 => stored_block(&mut bits, &mut out, limit)?,
            1 => huffman_block(&mut bits, &mut out, limit, &fixed_tables()?)?,
            2 => {
                let tables = dynamic_tables(&mut bits)?;
                huffman_block(&mut bits, &mut out, limit, &tables)?;
            }
            other => return Err(Error::BadBlockType(u8::try_from(other).unwrap_or(3))),
        }
        if last {
            return Ok(out);
        }
    }
}

// ---------------------------------------------------------------------------
// Bit reader
// ---------------------------------------------------------------------------

/// LSB-first bit reader (DEFLATE packs bits from the least significant end).
struct Bits<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u64,
    have: u32,
}

impl Bits<'_> {
    /// Pull whole bytes into the buffer while there is room for one more.
    fn refill(&mut self) {
        while self.have <= 56 {
            let Some(&byte) = self.data.get(self.pos) else {
                return;
            };
            self.buf |= u64::from(byte) << self.have;
            self.pos += 1;
            self.have += 8;
        }
    }

    /// Read `n` bits (n <= 24), least significant bit first.
    fn take(&mut self, n: u32) -> Result<u32, Error> {
        if n == 0 {
            return Ok(0);
        }
        if self.have < n {
            self.refill();
            if self.have < n {
                return Err(Error::Truncated);
            }
        }
        let mask = (1u64 << n) - 1;
        let value = (self.buf & mask) as u32;
        self.buf >>= n;
        self.have -= n;
        Ok(value)
    }

    /// Drop the bits up to the next byte boundary.
    fn align(&mut self) {
        let drop = self.have % 8;
        self.buf >>= drop;
        self.have -= drop;
    }

    /// One whole byte; only valid when byte-aligned.
    fn byte(&mut self) -> Result<u8, Error> {
        if self.have >= 8 {
            let byte = self.buf as u8;
            self.buf >>= 8;
            self.have -= 8;
            return Ok(byte);
        }
        let Some(&byte) = self.data.get(self.pos) else {
            return Err(Error::Truncated);
        };
        self.pos += 1;
        Ok(byte)
    }
}

// ---------------------------------------------------------------------------
// Huffman tables
// ---------------------------------------------------------------------------

/// A canonical Huffman table: code counts per length, symbols in code order.
struct Huffman {
    /// `counts[len]` = number of codes of that length (index 0 unused).
    counts: [u16; 16],
    /// Symbols ordered by (length, code).
    symbols: Vec<u16>,
}

impl Huffman {
    /// Build a table from per-symbol code lengths (0 = symbol unused).
    ///
    /// An incomplete code (fewer codes than the length allows) is accepted, as
    /// zlib does: a stream that uses only one symbol legitimately encodes it
    /// with a single one-bit code. An over-subscribed code is not.
    fn new(lengths: &[u8]) -> Result<Self, Error> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            if len > 15 {
                return Err(Error::BadCode);
            }
            counts[len as usize] += 1;
        }
        let mut left = 1i32;
        for &count in counts.iter().skip(1) {
            left <<= 1;
            left -= i32::from(count);
            if left < 0 {
                return Err(Error::BadCode);
            }
        }
        let mut offsets = [0u16; 16];
        for len in 1..15 {
            offsets[len + 1] = offsets[len] + counts[len];
        }
        let mut symbols = vec![0u16; lengths.len()];
        for (symbol, &len) in lengths.iter().enumerate() {
            if len != 0 {
                let slot = &mut offsets[len as usize];
                let index = *slot as usize;
                *slot += 1;
                if let Some(entry) = symbols.get_mut(index) {
                    *entry = u16::try_from(symbol).map_err(|_| Error::BadCode)?;
                }
            }
        }
        Ok(Huffman { counts, symbols })
    }

    /// Decode one symbol, one bit at a time (`puff`'s algorithm).
    fn decode(&self, bits: &mut Bits) -> Result<u16, Error> {
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0i32;
        for len in 1..=15 {
            code |= i32::try_from(bits.take(1)?).map_err(|_| Error::BadCode)?;
            let count = i32::from(self.counts[len]);
            if code - first < count {
                let at = index + (code - first);
                return usize::try_from(at)
                    .ok()
                    .and_then(|at| self.symbols.get(at).copied())
                    .ok_or(Error::BadCode);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(Error::BadCode)
    }
}

/// The literal/length and distance tables of a fixed-Huffman block.
fn fixed_tables() -> Result<(Huffman, Huffman), Error> {
    let mut literals = [0u8; 288];
    for (symbol, len) in literals.iter_mut().enumerate() {
        *len = match symbol {
            0..=143 => 8,
            144..=255 => 9,
            256..=279 => 7,
            _ => 8,
        };
    }
    let distances = [5u8; 30];
    Ok((Huffman::new(&literals)?, Huffman::new(&distances)?))
}

/// Read a dynamic block's header and build its two tables.
fn dynamic_tables(bits: &mut Bits) -> Result<(Huffman, Huffman), Error> {
    // 257..=286 literal/length codes, 1..=30 distance codes, 4..=19 code-length
    // codes (RFC 1951 §3.2.7).
    let literal_count = bits.take(5)? as usize + 257;
    let distance_count = bits.take(5)? as usize + 1;
    let code_count = bits.take(4)? as usize + 4;
    if literal_count > 286 || distance_count > 30 {
        return Err(Error::BadCode);
    }
    const ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let mut code_lengths = [0u8; 19];
    for &slot in ORDER.iter().take(code_count) {
        if let Some(entry) = code_lengths.get_mut(slot) {
            *entry = bits.take(3)? as u8;
        }
    }
    let code_table = Huffman::new(&code_lengths)?;

    let total = literal_count + distance_count;
    let mut lengths = vec![0u8; total];
    let mut index = 0usize;
    while index < total {
        let symbol = code_table.decode(bits)?;
        let (value, repeat) = match symbol {
            0..=15 => (symbol as u8, 1),
            16 => {
                // Copy the previous length 3..=6 times.
                let Some(&previous) = index.checked_sub(1).and_then(|at| lengths.get(at)) else {
                    return Err(Error::BadCode);
                };
                (previous, 3 + bits.take(2)? as usize)
            }
            17 => (0, 3 + bits.take(3)? as usize),
            18 => (0, 11 + bits.take(7)? as usize),
            other => return Err(Error::BadSymbol(other)),
        };
        let end = index.saturating_add(repeat);
        if end > total {
            return Err(Error::BadCode);
        }
        if let Some(slice) = lengths.get_mut(index..end) {
            slice.fill(value);
        }
        index = end;
    }
    let (literal_lengths, distance_lengths) = lengths.split_at(literal_count);
    if literal_lengths.get(256) == Some(&0) {
        return Err(Error::NoEndOfBlock);
    }
    Ok((
        Huffman::new(literal_lengths)?,
        Huffman::new(distance_lengths)?,
    ))
}

// ---------------------------------------------------------------------------
// Blocks
// ---------------------------------------------------------------------------

/// A stored (uncompressed) block: align, `LEN`, `NLEN`, then `LEN` raw bytes.
fn stored_block(bits: &mut Bits, out: &mut Vec<u8>, limit: usize) -> Result<(), Error> {
    bits.align();
    let len = u32::from(bits.byte()?) | (u32::from(bits.byte()?) << 8);
    let nlen = u32::from(bits.byte()?) | (u32::from(bits.byte()?) << 8);
    if len != (!nlen & 0xffff) {
        return Err(Error::BadStoredLength);
    }
    let len = len as usize;
    if out.len().saturating_add(len) > limit {
        return Err(Error::TooLarge);
    }
    for _ in 0..len {
        let byte = bits.byte()?;
        out.push(byte);
    }
    Ok(())
}

/// Base lengths for symbols 257..=285 and the extra bits each takes.
const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
/// Base distances for symbols 0..=29 and the extra bits each takes.
const DISTANCE_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DISTANCE_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

/// A Huffman-coded block: literals, and back-references into the output.
fn huffman_block(
    bits: &mut Bits,
    out: &mut Vec<u8>,
    limit: usize,
    tables: &(Huffman, Huffman),
) -> Result<(), Error> {
    let (literals, distances) = tables;
    loop {
        let symbol = literals.decode(bits)?;
        match symbol {
            0..=255 => {
                if out.len() >= limit {
                    return Err(Error::TooLarge);
                }
                out.push(symbol as u8);
            }
            256 => return Ok(()),
            257..=285 => {
                let at = usize::from(symbol - 257);
                let (Some(&base), Some(&extra)) = (LENGTH_BASE.get(at), LENGTH_EXTRA.get(at))
                else {
                    return Err(Error::BadSymbol(symbol));
                };
                let length = usize::from(base) + bits.take(u32::from(extra))? as usize;

                let distance_symbol = distances.decode(bits)?;
                let at = usize::from(distance_symbol);
                let (Some(&base), Some(&extra)) = (DISTANCE_BASE.get(at), DISTANCE_EXTRA.get(at))
                else {
                    return Err(Error::BadSymbol(distance_symbol));
                };
                let distance = usize::from(base) + bits.take(u32::from(extra))? as usize;
                if distance == 0 || distance > out.len() {
                    return Err(Error::BadDistance(distance));
                }
                if out.len().saturating_add(length) > limit {
                    return Err(Error::TooLarge);
                }
                // Overlapping copies are legal and common (run-length encoding):
                // byte `i` may read a byte this very loop just wrote.
                let start = out.len() - distance;
                for offset in 0..length {
                    let Some(&byte) = out.get(start + offset) else {
                        return Err(Error::BadDistance(distance));
                    };
                    out.push(byte);
                }
            }
            other => return Err(Error::BadSymbol(other)),
        }
    }
}

// ---------------------------------------------------------------------------
// CRC-32 (used by the ZIP layer, kept next to the decoder that produces the bytes)
// ---------------------------------------------------------------------------

/// CRC-32/ISO-HDLC (the ZIP polynomial), bit-by-bit per call on a small table
/// built once.
pub fn crc32(data: &[u8]) -> u32 {
    static TABLE: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();
    let table = TABLE.get_or_init(|| {
        let mut table = [0u32; 256];
        for (index, slot) in table.iter_mut().enumerate() {
            let mut value = index as u32;
            for _ in 0..8 {
                value = if value & 1 == 1 {
                    0xedb8_8320 ^ (value >> 1)
                } else {
                    value >> 1
                };
            }
            *slot = value;
        }
        table
    });
    let mut crc = !0u32;
    for &byte in data {
        let slot = table[((crc ^ u32::from(byte)) & 0xff) as usize];
        crc = slot ^ (crc >> 8);
    }
    !crc
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use crate::inflate_fixtures::VECTORS;

    /// Decode a hex string from the fixture file.
    fn hex(text: &str) -> Vec<u8> {
        assert!(text.len().is_multiple_of(2), "odd hex length");
        let mut out = Vec::with_capacity(text.len() / 2);
        let bytes = text.as_bytes();
        for pair in bytes.chunks(2) {
            let digit = |c: u8| match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                _ => panic!("bad hex digit {c}"),
            };
            out.push((digit(pair[0]) << 4) | digit(pair[1]));
        }
        out
    }

    #[test]
    fn every_reference_vector_round_trips() {
        for vector in VECTORS {
            let plain = hex(vector.plain_hex);
            let deflate = hex(vector.deflate_hex);
            let decoded = inflate(&deflate).unwrap_or_else(|error| {
                panic!("{}: {error}", vector.name);
            });
            assert_eq!(decoded.len(), plain.len(), "{}: length", vector.name);
            assert_eq!(decoded, plain, "{}: bytes", vector.name);
        }
    }

    #[test]
    fn the_vectors_cover_all_three_block_types() {
        // Stored blocks: incompressible data grows by five bytes per 65 535.
        let random = VECTORS
            .iter()
            .find(|vector| vector.name == "random")
            .unwrap();
        assert!(random.deflate_hex.len() > random.plain_hex.len());
        // Dynamic Huffman: the text case compresses to a small fraction.
        let text = VECTORS.iter().find(|vector| vector.name == "text").unwrap();
        assert!(text.deflate_hex.len() * 20 < text.plain_hex.len());
        // A single byte still decodes.
        let one = VECTORS
            .iter()
            .find(|vector| vector.name == "one_byte")
            .unwrap();
        assert_eq!(inflate(&hex(one.deflate_hex)).unwrap(), b"a");
    }

    #[test]
    fn every_truncation_of_a_stream_is_an_error_or_a_prefix() {
        // Never a panic: cutting a stream anywhere either fails or yields a
        // prefix of the original (a block boundary can land exactly).
        let vector = VECTORS.iter().find(|vector| vector.name == "text").unwrap();
        let plain = hex(vector.plain_hex);
        let deflate = hex(vector.deflate_hex);
        for cut in 0..deflate.len() {
            let result = inflate(&deflate[..cut]);
            if let Ok(decoded) = result {
                assert!(plain.starts_with(&decoded), "cut {cut}: not a prefix");
            }
        }
    }

    #[test]
    fn corrupt_streams_are_refused_not_panicked() {
        let vector = VECTORS.iter().find(|vector| vector.name == "text").unwrap();
        let deflate = hex(vector.deflate_hex);
        // Flip one bit at a time in the first 64 bytes: the decoder must return
        // Ok (a bit flip that happens to stay valid) or Err, never panic.
        for at in 0..deflate.len().min(64) {
            for bit in 0..8 {
                let mut damaged = deflate.clone();
                damaged[at] ^= 1 << bit;
                let _ = inflate(&damaged);
            }
        }
        // A reserved block type is reported, not guessed.
        assert_eq!(inflate(&[0b0000_0111]), Err(Error::BadBlockType(3)));
    }

    #[test]
    fn the_output_limit_is_enforced() {
        let vector = VECTORS.iter().find(|vector| vector.name == "text").unwrap();
        let deflate = hex(vector.deflate_hex);
        let plain = hex(vector.plain_hex);
        assert_eq!(
            inflate_with_limit(&deflate, plain.len() - 1),
            Err(Error::TooLarge)
        );
        assert_eq!(inflate_with_limit(&deflate, plain.len()).unwrap(), plain);
    }

    #[test]
    fn crc32_matches_the_reference_values() {
        assert_eq!(crc32(b""), 0x0000_0000);
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(
            crc32(b"The quick brown fox jumps over the lazy dog"),
            0x414f_a339
        );
    }
}
