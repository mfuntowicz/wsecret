//! A read-only ZIP reader: enough to pull named members out of a `.1pux`.
//!
//! Supported: stored (0) and deflate (8) members, the classic end-of-central-
//! directory record, and the ZIP64 sizes/offset fields that a large export needs.
//! Not supported, and refused with a clear error rather than misread: encrypted
//! members, multi-disk archives, and any compression method other than 0 or 8.
//!
//! Integrity: every member is checked against the CRC-32 in the central
//! directory, and the decoded length against the declared uncompressed size. A
//! mismatch is [`Error::Checksum`] / [`Error::SizeMismatch`], never a silent
//! partial read — an import that quietly loses half of a vault would be worse
//! than one that stops.
//!
//! Memory: the archive is borrowed, and each member is decompressed into a
//! [`wsecret_core::Zeroizing`] `Vec<u8>` bounded by the caller's limit. **The limit
//! bounds the memory, not just the declared size** (`SECURITY-AUDIT-R5` IP-2/IP-3):
//! both the declared uncompressed size *and* the compressed size of a member are
//! checked against it before a byte is allocated or copied, and the number of
//! members the directory may declare is capped at [`MAX_MEMBERS`].
//!
//! Arithmetic: every offset and size in an archive is attacker-controlled, so sums
//! are combined with checked arithmetic (`SECURITY-AUDIT-R5` IP-5). A hostile
//! `u64::MAX` offset is an [`Error::BadDirectory`] in a debug build exactly as in a
//! release build — never a panic, never a saturating value that hides it.

use std::fmt;

use wsecret_core::Zeroizing;

use crate::inflate;

/// The most central-directory records this reader will consider.
///
/// A real `.1pux` has a handful (`export.attributes`, `export.data` and one entry
/// per document); the cap keeps a hostile directory from filling memory with
/// member records, of which this importer reads exactly two.
pub const MAX_MEMBERS: usize = 16_384;

/// A ZIP that could not be read.
#[derive(Debug)]
pub enum Error {
    /// No end-of-central-directory record in the last 64 KiB.
    NotAZip,
    /// The central directory is malformed (bad signature, truncated, ...).
    BadDirectory(&'static str),
    /// No member with that name.
    NotFound(String),
    /// An encrypted member: the password would have to be asked for elsewhere.
    Encrypted(String),
    /// A compression method other than stored or deflate.
    UnsupportedMethod {
        /// The member's name.
        name: String,
        /// The compression method from the central directory.
        method: u16,
    },
    /// The CRC-32 of the decoded bytes does not match the directory.
    Checksum {
        /// The member's name.
        name: String,
        /// The CRC-32 the directory declares.
        expected: u32,
        /// The CRC-32 of the bytes actually decoded.
        actual: u32,
    },
    /// The decoded length does not match the declared length.
    SizeMismatch {
        /// The member's name.
        name: String,
        /// The length the directory declares.
        expected: usize,
        /// The length actually decoded.
        actual: usize,
    },
    /// A member's declared or compressed size is over the caller's limit, or the
    /// member would decode to more than it.
    TooLarge {
        /// The member's name.
        name: String,
        /// The limit that was exceeded, in bytes (the caller's ceiling).
        limit: usize,
    },
    /// The directory holds more than [`MAX_MEMBERS`] records.
    TooManyMembers {
        /// The cap that was exceeded.
        limit: usize,
    },
    /// The DEFLATE stream inside the member is malformed.
    Inflate {
        /// The member's name.
        name: String,
        /// What the DEFLATE decoder reported.
        error: inflate::Error,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NotAZip => f.write_str("not a ZIP archive"),
            Error::BadDirectory(why) => write!(f, "malformed ZIP central directory: {why}"),
            Error::NotFound(name) => write!(f, "no member named {name}"),
            Error::Encrypted(name) => write!(f, "member {name} is encrypted"),
            Error::UnsupportedMethod { name, method } => {
                write!(f, "member {name} uses compression method {method}")
            }
            Error::Checksum {
                name,
                expected,
                actual,
            } => write!(
                f,
                "member {name}: CRC-32 mismatch (directory {expected:08x}, data {actual:08x})"
            ),
            Error::SizeMismatch {
                name,
                expected,
                actual,
            } => write!(
                f,
                "member {name}: declared {expected} bytes, decoded {actual}"
            ),
            Error::TooLarge { name, limit } => write!(
                f,
                "member {name} is over this importer's {limit}-byte limit"
            ),
            Error::TooManyMembers { limit } => {
                write!(f, "the ZIP directory holds more than {limit} members")
            }
            Error::Inflate { name, error } => write!(f, "member {name}: {error}"),
        }
    }
}

impl std::error::Error for Error {}

const EOCD: u32 = 0x0605_4b50;
const EOCD64: u32 = 0x0606_4b50;
const EOCD64_LOCATOR: u32 = 0x0706_4b50;
const CENTRAL: u32 = 0x0201_4b50;
const LOCAL: u32 = 0x0403_4b50;

/// One central-directory record.
#[derive(Debug, Clone)]
struct Member {
    name: String,
    method: u16,
    flags: u16,
    crc: u32,
    compressed: u64,
    uncompressed: u64,
    local_offset: u64,
}

/// A borrowed archive. Cheap to construct; members are read on demand.
#[derive(Debug)]
pub struct Archive<'a> {
    data: &'a [u8],
    members: Vec<Member>,
}

impl<'a> Archive<'a> {
    /// Parse the central directory.
    pub fn open(data: &'a [u8]) -> Result<Self, Error> {
        let eocd = find_eocd(data).ok_or(Error::NotAZip)?;
        let (mut count, mut directory_offset, mut directory_size) = read_eocd(data, eocd)?;

        // ZIP64: the classic record saturates; the real numbers live in the
        // ZIP64 record, which the locator just before the EOCD points at.
        if count == 0xffff || directory_offset == 0xffff_ffff || directory_size == 0xffff_ffff {
            if let Some((count64, offset64, size64)) = read_eocd64(data, eocd)? {
                count = count64;
                directory_offset = offset64;
                directory_size = size64;
            }
        }

        let directory_start =
            usize::try_from(directory_offset).map_err(|_| Error::BadDirectory("offset"))?;
        let directory_len =
            usize::try_from(directory_size).map_err(|_| Error::BadDirectory("size"))?;
        let directory = data
            .get(directory_start..directory_start.saturating_add(directory_len))
            .ok_or(Error::BadDirectory("directory outside the file"))?;

        let mut members = Vec::new();
        let mut at = 0usize;
        while at + 46 <= directory.len() {
            let header = directory
                .get(at..at + 46)
                .ok_or(Error::BadDirectory("truncated entry"))?;
            if u32::from_le_bytes([header[0], header[1], header[2], header[3]]) != CENTRAL {
                break;
            }
            let flags = u16::from_le_bytes([header[8], header[9]]);
            let method = u16::from_le_bytes([header[10], header[11]]);
            let crc = u32::from_le_bytes([header[16], header[17], header[18], header[19]]);
            let compressed = u32::from_le_bytes([header[20], header[21], header[22], header[23]]);
            let uncompressed = u32::from_le_bytes([header[24], header[25], header[26], header[27]]);
            let name_len = u16::from_le_bytes([header[28], header[29]]) as usize;
            let extra_len = u16::from_le_bytes([header[30], header[31]]) as usize;
            let comment_len = u16::from_le_bytes([header[32], header[33]]) as usize;
            let local_offset = u32::from_le_bytes([header[42], header[43], header[44], header[45]]);

            let name_bytes = directory
                .get(at + 46..at + 46 + name_len)
                .ok_or(Error::BadDirectory("truncated name"))?;
            let name = String::from_utf8_lossy(name_bytes).into_owned();
            let extra = directory
                .get(at + 46 + name_len..at + 46 + name_len + extra_len)
                .ok_or(Error::BadDirectory("truncated extra field"))?;
            let (compressed, uncompressed, local_offset) = zip64_fields(
                extra,
                u64::from(compressed),
                u64::from(uncompressed),
                u64::from(local_offset),
            )?;

            members.push(Member {
                name,
                method,
                flags,
                crc,
                compressed,
                uncompressed,
                local_offset,
            });
            at = at
                .saturating_add(46 + name_len + extra_len + comment_len)
                .min(directory.len());
            if members.len() > MAX_MEMBERS {
                // Audit R5 IP-2: the record count is attacker-controlled too, so the
                // cap is a refusal, not a silent truncation.
                return Err(Error::TooManyMembers { limit: MAX_MEMBERS });
            }
            if members.len() as u64 > count.max(1).saturating_mul(2).saturating_add(1) {
                // A directory that claims fewer entries than it holds is odd but
                // harmless; a loop that never advances is not. The bound keeps
                // the parse linear in the directory size.
                break;
            }
        }
        if members.is_empty() && count != 0 {
            return Err(Error::BadDirectory("no entries"));
        }
        Ok(Archive { data, members })
    }

    /// Every member name, in directory order.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.members.iter().map(|member| member.name.as_str())
    }

    /// The declared uncompressed size of a member.
    pub fn size(&self, name: &str) -> Option<u64> {
        self.members
            .iter()
            .find(|member| member.name == name)
            .map(|member| member.uncompressed)
    }

    /// Decode one member, with [`inflate::MAX_OUTPUT`] as the ceiling.
    ///
    /// That ceiling is the container's own default, and 512 MiB is far too generous to
    /// protect anything: a caller that knows what the member is (as `pux` does with
    /// `export.data`) must pass its own, tighter limit to [`Self::read_with_limit`]
    /// (`SECURITY-AUDIT-R5` IP-2).
    pub fn read(&self, name: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.read_with_limit(name, inflate::MAX_OUTPUT)
    }

    /// The number of central-directory records the archive declares.
    pub fn member_count(&self) -> usize {
        self.members.len()
    }

    /// Decode one member, refusing to produce more than `limit` bytes.
    ///
    /// The returned buffer is zeroizing: for a `.1pux` it is unencrypted secret
    /// material (`SECURITY-AUDIT-R5` IP-4).
    pub fn read_with_limit(&self, name: &str, limit: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
        let member = self
            .members
            .iter()
            .find(|member| member.name == name)
            .ok_or_else(|| Error::NotFound(name.to_string()))?;
        if member.flags & 0x1 != 0 {
            return Err(Error::Encrypted(member.name.clone()));
        }
        // Audit R5 IP-2/IP-3: both sizes come from the directory and both must be
        // refused *before* anything is allocated or copied. The declared size alone
        // is not enough — a stored member used to copy `compressed` bytes here, and
        // a 522 KB archive could still ask for half a gigabyte of JSON.
        if member.uncompressed > limit as u64 {
            return Err(Error::TooLarge {
                name: member.name.clone(),
                limit,
            });
        }
        if member.compressed > limit as u64 {
            return Err(Error::TooLarge {
                name: member.name.clone(),
                limit,
            });
        }
        let start = usize::try_from(member.local_offset)
            .map_err(|_| Error::BadDirectory("local offset"))?;
        // Audit R5 IP-5: `start` is attacker-controlled, so the header window is
        // built with checked arithmetic — `u64::MAX` is an error, not a panic.
        let header_end = end_of(start, 30)?;
        let header = self
            .data
            .get(start..header_end)
            .ok_or(Error::BadDirectory("local header outside the file"))?;
        if u32::from_le_bytes([header[0], header[1], header[2], header[3]]) != LOCAL {
            return Err(Error::BadDirectory("bad local header signature"));
        }
        let name_len = u16::from_le_bytes([header[26], header[27]]) as usize;
        let extra_len = u16::from_le_bytes([header[28], header[29]]) as usize;
        let data_start = end_of(end_of(header_end, name_len)?, extra_len)?;
        let compressed_len = usize::try_from(member.compressed)
            .map_err(|_| Error::BadDirectory("compressed size"))?;
        let raw = self
            .data
            .get(data_start..data_start.saturating_add(compressed_len))
            .ok_or(Error::BadDirectory("member data outside the file"))?;

        let decoded = match member.method {
            0 => Zeroizing::new(raw.to_vec()),
            8 => Zeroizing::new(inflate::inflate_with_limit(raw, limit).map_err(|error| {
                Error::Inflate {
                    name: member.name.clone(),
                    error,
                }
            })?),
            method => {
                return Err(Error::UnsupportedMethod {
                    name: member.name.clone(),
                    method,
                })
            }
        };
        let expected = usize::try_from(member.uncompressed).unwrap_or(usize::MAX);
        if decoded.len() != expected {
            return Err(Error::SizeMismatch {
                name: member.name.clone(),
                expected,
                actual: decoded.len(),
            });
        }
        let actual = inflate::crc32(&decoded);
        if actual != member.crc {
            return Err(Error::Checksum {
                name: member.name.clone(),
                expected: member.crc,
                actual,
            });
        }
        Ok(decoded)
    }
}

/// `at + len`, or a directory error when the addition would overflow `usize`
/// (`SECURITY-AUDIT-R5` **IP-5**).
///
/// Every offset this module adds to comes straight out of the archive, so `u64::MAX`
/// is a value a hostile file can ask for. A debug build (`cargo run`, `cargo test`, a
/// future fuzz harness) must refuse it with an `Error` like a release build does —
/// wrapping or saturating would either panic or hide the fact that the offset is
/// impossible.
fn end_of(at: usize, len: usize) -> Result<usize, Error> {
    at.checked_add(len)
        .ok_or(Error::BadDirectory("offset overflow"))
}

/// Locate the end-of-central-directory record, scanning backwards over the
/// comment it may carry (at most 65 535 bytes).
fn find_eocd(data: &[u8]) -> Option<usize> {
    let lowest = data.len().saturating_sub(65_535 + 22);
    (lowest..data.len().saturating_sub(21))
        .rev()
        .find(|&at| data.get(at..at + 4) == Some(&EOCD.to_le_bytes()))
}

/// Read the classic record: `(entries, directory offset, directory size)`.
fn read_eocd(data: &[u8], at: usize) -> Result<(u64, u64, u64), Error> {
    let record = data
        .get(at..at + 22)
        .ok_or(Error::BadDirectory("truncated EOCD"))?;
    let count = u64::from(u16::from_le_bytes([record[10], record[11]]));
    let size = u64::from(u32::from_le_bytes([
        record[12], record[13], record[14], record[15],
    ]));
    let offset = u64::from(u32::from_le_bytes([
        record[16], record[17], record[18], record[19],
    ]));
    Ok((count, offset, size))
}

/// Read the ZIP64 record via its locator: `(entries, offset, size)`.
fn read_eocd64(data: &[u8], eocd: usize) -> Result<Option<(u64, u64, u64)>, Error> {
    let Some(locator_at) = eocd.checked_sub(20) else {
        return Ok(None);
    };
    let Some(locator) = data.get(locator_at..locator_at + 20) else {
        return Ok(None);
    };
    if u32::from_le_bytes([locator[0], locator[1], locator[2], locator[3]]) != EOCD64_LOCATOR {
        return Ok(None);
    }
    let record_at = u64::from_le_bytes([
        locator[8],
        locator[9],
        locator[10],
        locator[11],
        locator[12],
        locator[13],
        locator[14],
        locator[15],
    ]);
    let record_at = usize::try_from(record_at).map_err(|_| Error::BadDirectory("ZIP64 offset"))?;
    let record = data
        .get(record_at..end_of(record_at, 56)?)
        .ok_or(Error::BadDirectory("truncated ZIP64 EOCD"))?;
    if u32::from_le_bytes([record[0], record[1], record[2], record[3]]) != EOCD64 {
        return Err(Error::BadDirectory("bad ZIP64 signature"));
    }
    let count = u64::from_le_bytes([
        record[32], record[33], record[34], record[35], record[36], record[37], record[38],
        record[39],
    ]);
    let size = u64::from_le_bytes([
        record[40], record[41], record[42], record[43], record[44], record[45], record[46],
        record[47],
    ]);
    let offset = u64::from_le_bytes([
        record[48], record[49], record[50], record[51], record[52], record[53], record[54],
        record[55],
    ]);
    Ok(Some((count, offset, size)))
}

/// Apply the ZIP64 extra field to the 32-bit placeholders it replaces.
///
/// The field carries only the values that were saturated in the fixed record, in
/// a fixed order (uncompressed, compressed, local offset, disk).
fn zip64_fields(
    extra: &[u8],
    compressed: u64,
    uncompressed: u64,
    local_offset: u64,
) -> Result<(u64, u64, u64), Error> {
    if compressed != 0xffff_ffff && uncompressed != 0xffff_ffff && local_offset != 0xffff_ffff {
        return Ok((compressed, uncompressed, local_offset));
    }
    let mut at = 0usize;
    while at + 4 <= extra.len() {
        let id = u16::from_le_bytes([extra[at], extra[at + 1]]);
        let len = u16::from_le_bytes([extra[at + 2], extra[at + 3]]) as usize;
        let body = extra
            .get(at + 4..at + 4 + len)
            .ok_or(Error::BadDirectory("truncated extra field"))?;
        if id == 0x0001 {
            let mut cursor = 0usize;
            let mut next = |width: usize| -> Result<u64, Error> {
                let slice = body
                    .get(cursor..cursor + width)
                    .ok_or(Error::BadDirectory("truncated ZIP64 extra"))?;
                cursor += width;
                let mut bytes = [0u8; 8];
                bytes[..width].copy_from_slice(slice);
                Ok(u64::from_le_bytes(bytes))
            };
            let uncompressed = if uncompressed == 0xffff_ffff {
                next(8)?
            } else {
                uncompressed
            };
            let compressed = if compressed == 0xffff_ffff {
                next(8)?
            } else {
                compressed
            };
            let local_offset = if local_offset == 0xffff_ffff {
                next(8)?
            } else {
                local_offset
            };
            return Ok((compressed, uncompressed, local_offset));
        }
        at = at.saturating_add(4 + len);
    }
    Err(Error::BadDirectory("missing ZIP64 extra field"))
}

/// Archive builders for this crate's tests (and for `pux`'s).
///
/// The directory is real — signatures, offsets, EOCD — but the declared sizes are the
/// caller's, so a test can build a file that lies the way a hostile `.1pux` does.
#[cfg(test)]
pub(crate) mod testkit {
    use super::*;

    /// Build a minimal archive by hand from `(name, body, declared compressed,
    /// declared uncompressed)` records, so the container parser is tested without
    /// depending on a compressor and the directory can *lie* about the sizes the way
    /// a hostile archive does.
    pub(crate) fn zip_with(members: &[(&str, &[u8], u32, u32)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut offsets = Vec::new();
        for (name, body, _compressed, _uncompressed) in members {
            let name = name.as_bytes();
            let crc = inflate::crc32(body);
            offsets.push(out.len() as u32);
            // Local header: the sizes here are never trusted, the directory's are.
            out.extend_from_slice(&LOCAL.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&0u16.to_le_bytes()); // stored
            out.extend_from_slice(&0u16.to_le_bytes()); // time
            out.extend_from_slice(&0u16.to_le_bytes()); // date
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&(body.len() as u32).to_le_bytes());
            out.extend_from_slice(&(body.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name);
            out.extend_from_slice(body);
        }
        let directory_offset = out.len() as u32;
        for ((name, body, compressed, uncompressed), offset) in members.iter().zip(&offsets) {
            let name = name.as_bytes();
            let crc = inflate::crc32(body);
            out.extend_from_slice(&CENTRAL.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes()); // version made by
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&0u16.to_le_bytes()); // stored
            out.extend_from_slice(&0u16.to_le_bytes()); // time
            out.extend_from_slice(&0u16.to_le_bytes()); // date
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&compressed.to_le_bytes());
            out.extend_from_slice(&uncompressed.to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra
            out.extend_from_slice(&0u16.to_le_bytes()); // comment
            out.extend_from_slice(&0u16.to_le_bytes()); // disk
            out.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            out.extend_from_slice(&0u32.to_le_bytes()); // external attrs
            out.extend_from_slice(&offset.to_le_bytes());
            out.extend_from_slice(name);
        }
        let directory_size = out.len() as u32 - directory_offset;
        // End of central directory.
        out.extend_from_slice(&EOCD.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // disk
        out.extend_from_slice(&0u16.to_le_bytes()); // directory disk
        out.extend_from_slice(&(members.len() as u16).to_le_bytes());
        out.extend_from_slice(&(members.len() as u16).to_le_bytes());
        out.extend_from_slice(&directory_size.to_le_bytes());
        out.extend_from_slice(&directory_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // comment length
        out
    }

    /// One stored member whose sizes are the truth.
    pub(crate) fn stored_zip(name: &str, body: &[u8]) -> Vec<u8> {
        let len = u32::try_from(body.len()).unwrap_or(u32::MAX);
        zip_with(&[(name, body, len, len)])
    }

    /// A directory-only archive: `records` central records and nothing else. The
    /// member bodies are never read, so none are written.
    pub(crate) fn directory_only(records: usize, declared_count: u16) -> Vec<u8> {
        let mut out = Vec::new();
        for index in 0..records {
            let name = format!("member{index}");
            out.extend_from_slice(&CENTRAL.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes()); // version made by
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&0u16.to_le_bytes()); // stored
            out.extend_from_slice(&0u16.to_le_bytes()); // time
            out.extend_from_slice(&0u16.to_le_bytes()); // date
            out.extend_from_slice(&0u32.to_le_bytes()); // crc
            out.extend_from_slice(&0u32.to_le_bytes()); // compressed
            out.extend_from_slice(&0u32.to_le_bytes()); // uncompressed
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra
            out.extend_from_slice(&0u16.to_le_bytes()); // comment
            out.extend_from_slice(&0u16.to_le_bytes()); // disk
            out.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            out.extend_from_slice(&0u32.to_le_bytes()); // external attrs
            out.extend_from_slice(&0u32.to_le_bytes()); // local offset
            out.extend_from_slice(name.as_bytes());
        }
        let size = out.len() as u32;
        out.extend_from_slice(&EOCD.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // disk
        out.extend_from_slice(&0u16.to_le_bytes()); // directory disk
        out.extend_from_slice(&declared_count.to_le_bytes());
        out.extend_from_slice(&declared_count.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // directory offset
        out.extend_from_slice(&0u16.to_le_bytes()); // comment length
        out
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::testkit::{directory_only, stored_zip, zip_with};
    use super::*;

    #[test]
    fn a_stored_member_round_trips_with_its_crc() {
        let archive = stored_zip("export.data", b"{\"a\":1}");
        let zip = Archive::open(&archive).unwrap();
        assert_eq!(zip.names().collect::<Vec<_>>(), vec!["export.data"]);
        assert_eq!(zip.read("export.data").unwrap().as_slice(), b"{\"a\":1}");
        assert_eq!(zip.size("export.data"), Some(7));
    }

    #[test]
    fn ip2_a_member_that_claims_a_megabyte_in_ten_bytes_is_refused() {
        // A 10-byte body (a stored member) declaring 1 MiB: the declared size is
        // checked before anything is copied, so the refusal names the limit rather
        // than failing later on a length mismatch — and no megabyte is allocated.
        let archive = zip_with(&[("export.data", b"0123456789", 10, 1024 * 1024)]);
        let zip = Archive::open(&archive).unwrap();
        assert!(archive.len() < 200, "the file is tiny: {}", archive.len());
        match zip.read_with_limit("export.data", 64 * 1024) {
            Err(Error::TooLarge {
                name,
                limit: refused,
            }) => {
                assert_eq!(name, "export.data");
                assert_eq!(refused, 64 * 1024);
            }
            other => panic!("expected TooLarge, got {other:?}"),
        }
        // The same member decodes or fails on its bytes when the limit is larger —
        // i.e. the refusal above is the limit, not the parse.
        assert!(matches!(
            zip.read_with_limit("export.data", 2 * 1024 * 1024),
            Err(Error::SizeMismatch { .. })
        ));
    }

    #[test]
    fn ip3_a_stored_member_cannot_copy_past_the_limit() {
        // Audit R5 IP-3: `compressed` is attacker-controlled too. A member that
        // declares a small uncompressed size but a 64 MiB compressed body used to be
        // copied in full before the length check; now the compressed size is bounded
        // by the same limit, before the slice is even taken.
        let archive = zip_with(&[("export.data", b"0123456789", 64 * 1024 * 1024, 16)]);
        let zip = Archive::open(&archive).unwrap();
        match zip.read_with_limit("export.data", 64 * 1024) {
            Err(Error::TooLarge {
                name,
                limit: refused,
            }) => {
                assert_eq!(name, "export.data");
                assert_eq!(refused, 64 * 1024);
            }
            other => panic!("expected TooLarge, got {other:?}"),
        }
    }

    #[test]
    fn ip2_the_member_count_is_capped() {
        // A directory that never ends is refused by count, not by luck.
        let archive = directory_only(MAX_MEMBERS + 1, u16::MAX);
        match Archive::open(&archive) {
            Err(Error::TooManyMembers { limit }) => assert_eq!(limit, MAX_MEMBERS),
            other => panic!("expected TooManyMembers, got {other:?}"),
        }
        // One record fewer is fine.
        let archive = directory_only(MAX_MEMBERS, u16::MAX);
        assert_eq!(Archive::open(&archive).unwrap().member_count(), MAX_MEMBERS);
    }

    #[test]
    fn a_flipped_byte_fails_the_crc() {
        let mut archive = stored_zip("export.data", b"{\"a\":1}");
        // The body starts right after the 30-byte header and the name.
        let at = 30 + "export.data".len() + 2;
        archive[at] ^= 0xff;
        let zip = Archive::open(&archive).unwrap();
        assert!(matches!(
            zip.read("export.data"),
            Err(Error::Checksum { .. })
        ));
    }

    #[test]
    fn garbage_and_truncation_are_refused() {
        assert!(matches!(Archive::open(b""), Err(Error::NotAZip)));
        assert!(matches!(
            Archive::open(b"not a zip at all"),
            Err(Error::NotAZip)
        ));
        let archive = stored_zip("a", b"x");
        for cut in 0..archive.len() {
            // Either refused, or a directory that no longer covers the member.
            if let Ok(zip) = Archive::open(&archive[..cut]) {
                assert!(zip.read("a").is_err(), "cut {cut} decoded");
            }
        }
    }

    #[test]
    fn a_missing_member_is_reported_by_name() {
        let archive = stored_zip("export.data", b"{}");
        let zip = Archive::open(&archive).unwrap();
        match zip.read("nope") {
            Err(Error::NotFound(name)) => assert_eq!(name, "nope"),
            other => panic!("{other:?}"),
        }
    }

    /// `SECURITY-AUDIT-R5` IP-5: one member whose local offset is the ZIP64
    /// placeholder, overridden by an extra field the caller controls. The member is a
    /// real (empty) stored entry at offset 0, so `offset = 0` is a member that reads
    /// and `offset = u64::MAX` is the hostile case.
    fn zip64_local_offset(offset: u64) -> Vec<u8> {
        let name = b"export.data";
        let mut out = Vec::new();
        out.extend_from_slice(&LOCAL.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // method: stored
        out.extend_from_slice(&0u16.to_le_bytes()); // time
        out.extend_from_slice(&0u16.to_le_bytes()); // date
        out.extend_from_slice(&0u32.to_le_bytes()); // crc of the empty body
        out.extend_from_slice(&0u32.to_le_bytes()); // compressed
        out.extend_from_slice(&0u32.to_le_bytes()); // uncompressed
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra
        out.extend_from_slice(name);
        let directory_offset = out.len() as u32;
        out.extend_from_slice(&CENTRAL.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version made by
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // method: stored
        out.extend_from_slice(&0u16.to_le_bytes()); // time
        out.extend_from_slice(&0u16.to_le_bytes()); // date
        out.extend_from_slice(&0u32.to_le_bytes()); // crc
        out.extend_from_slice(&0u32.to_le_bytes()); // compressed
        out.extend_from_slice(&0u32.to_le_bytes()); // uncompressed
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&12u16.to_le_bytes()); // extra: ZIP64 field only
        out.extend_from_slice(&0u16.to_le_bytes()); // comment
        out.extend_from_slice(&0u16.to_le_bytes()); // disk
        out.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        out.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        out.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // local offset: saturated
        out.extend_from_slice(name);
        out.extend_from_slice(&0x0001u16.to_le_bytes()); // ZIP64 extra id
        out.extend_from_slice(&8u16.to_le_bytes()); // length: one u64
        out.extend_from_slice(&offset.to_le_bytes());
        let directory_size = out.len() as u32 - directory_offset;
        out.extend_from_slice(&EOCD.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // disk
        out.extend_from_slice(&0u16.to_le_bytes()); // directory disk
        out.extend_from_slice(&1u16.to_le_bytes()); // entries on this disk
        out.extend_from_slice(&1u16.to_le_bytes()); // entries
        out.extend_from_slice(&directory_size.to_le_bytes());
        out.extend_from_slice(&directory_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // comment length
        out
    }

    /// The other half of IP-5: a classic EOCD with every field saturated, so the
    /// archive declares that its real numbers live in a ZIP64 record at
    /// `record_at` — which the caller controls and may point anywhere, `u64::MAX`
    /// included.
    fn zip64_eocd(record_at: u64) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&EOCD64_LOCATOR.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // disk holding the ZIP64 EOCD
        out.extend_from_slice(&record_at.to_le_bytes()); // where it claims to be
        out.extend_from_slice(&1u32.to_le_bytes()); // total disks
        out.extend_from_slice(&EOCD.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // disk
        out.extend_from_slice(&0u16.to_le_bytes()); // directory disk
        out.extend_from_slice(&0xffffu16.to_le_bytes()); // entries: saturated
        out.extend_from_slice(&0xffffu16.to_le_bytes()); // entries: saturated
        out.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // size: saturated
        out.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // offset: saturated
        out.extend_from_slice(&0u16.to_le_bytes()); // comment length
        out
    }

    /// SECURITY-AUDIT-R5 IP-5: the two offsets a hostile ZIP64 file controls used to
    /// overflow in a debug build (`attempt to add with overflow`) — a panic where the
    /// release build returns a clean error. Both are now typed refusals in every
    /// build, and the refusals name the field.
    #[test]
    fn ip5_a_hostile_zip64_offset_is_an_error_not_a_panic() {
        // (a) ZIP64 local offset = 2^64-1: `start + 30` used to overflow.
        let archive = zip64_local_offset(u64::MAX);
        assert!(archive.len() < 200, "the file is tiny: {}", archive.len());
        let zip = Archive::open(&archive).unwrap();
        match zip.read_with_limit("export.data", 64 * 1024) {
            Err(Error::BadDirectory(why)) => assert_eq!(why, "offset overflow"),
            other => panic!("expected a refused offset, got {other:?}"),
        }

        // The very same archive with a readable offset is a normal member, so the
        // refusal above is the arithmetic and not some unrelated malformed field.
        let archive = zip64_local_offset(0);
        let zip = Archive::open(&archive).unwrap();
        assert_eq!(zip.read_with_limit("export.data", 64).unwrap().len(), 0);

        // (b) ZIP64 EOCD record offset = 2^64-1: `record_at + 56` used to overflow.
        let archive = zip64_eocd(u64::MAX);
        assert!(archive.len() < 100, "the file is tiny: {}", archive.len());
        match Archive::open(&archive) {
            Err(Error::BadDirectory(why)) => assert_eq!(why, "offset overflow"),
            other => panic!("expected a refused ZIP64 offset, got {other:?}"),
        }

        // …and an offset that is merely wrong is still the old, narrow refusal
        // (64 bytes of padding first, so the record window does exist and the
        // signature check — not the length — is what refuses it).
        let mut archive = vec![0u8; 64];
        archive.extend_from_slice(&zip64_eocd(0));
        match Archive::open(&archive) {
            Err(Error::BadDirectory(why)) => assert_eq!(why, "bad ZIP64 signature"),
            other => panic!("expected a bad ZIP64 signature, got {other:?}"),
        }
    }
}
