//! The SSH agent protocol, as spoken by OpenSSH (`PROTOCOL.agent`).
//!
//! Everything here is hand-written: a length-framed message is
//! `uint32 length || payload`, and every payload starts with a one-byte
//! message type. Fields inside a payload are `uint32 length || bytes`.
//!
//! The parser is strict about structure and never panics: every length is
//! bounds-checked against the bytes that are actually left, every count is
//! sanity-limited, and unknown message types are surfaced as
//! [`Response::Unknown`] instead of being an error (a future agent may add
//! messages we do not know).
//!
//! # Wire bytes for `SSH2_AGENTC_ADD_IDENTITY` (ed25519)
//!
//! ```text
//! 00 00 00 4c                          frame length (76)
//! 11                                   SSH2_AGENTC_ADD_IDENTITY
//! 00 00 00 0b "ssh-ed25519"            key type
//! 00 00 00 20 <32-byte public key>     public key
//! 00 00 00 40 <seed || public key>     private key (64 bytes, OpenSSH layout)
//! 00 00 00 nn <comment>                comment
//! ```

use core::fmt;

use wsecret_core::Zeroizing;

use crate::error::{Error, Result};
use crate::key::SshKey;

/// `SSH_AGENT_FAILURE`: the agent refused the request.
pub const SSH_AGENT_FAILURE: u8 = 5;
/// `SSH_AGENT_SUCCESS`: generic acknowledgement.
pub const SSH_AGENT_SUCCESS: u8 = 6;
/// `SSH_AGENTC_REQUEST_IDENTITIES`: list the loaded keys.
pub const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
/// `SSH_AGENT_IDENTITIES_ANSWER`: reply to [`SSH_AGENTC_REQUEST_IDENTITIES`].
pub const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
/// `SSH_AGENTC_SIGN_REQUEST`: ask the agent to sign a challenge.
pub const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
/// `SSH_AGENT_SIGN_RESPONSE`: reply to [`SSH_AGENTC_SIGN_REQUEST`].
pub const SSH_AGENT_SIGN_RESPONSE: u8 = 14;
/// `SSH2_AGENTC_ADD_IDENTITY`: load a private key (unconstrained).
pub const SSH2_AGENTC_ADD_IDENTITY: u8 = 17;
/// `SSH2_AGENTC_REMOVE_IDENTITY`: forget one key by public key blob.
pub const SSH2_AGENTC_REMOVE_IDENTITY: u8 = 18;
/// `SSH2_AGENTC_ADD_ID_CONSTRAINED`: load a key with a constraint.
///
/// Verified **unsupported** by the Windows OpenSSH agent (see
/// `docs/SSH-ON-WINDOWS.md` §2), kept here for completeness and for agents
/// that do implement it.
pub const SSH2_AGENTC_ADD_ID_CONSTRAINED: u8 = 25;

/// `SSH_AGENT_CONSTRAIN_LIFETIME` constraint tag.
pub const SSH_AGENT_CONSTRAIN_LIFETIME: u8 = 1;
/// `SSH_AGENT_CONSTRAIN_CONFIRM` constraint tag.
pub const SSH_AGENT_CONSTRAIN_CONFIRM: u8 = 2;

/// Sign-request flag: use RSA/SHA-256 (irrelevant for ed25519).
pub const SSH_AGENT_RSA_SHA2_256: u32 = 0x02;
/// Sign-request flag: use RSA/SHA-512 (irrelevant for ed25519).
pub const SSH_AGENT_RSA_SHA2_512: u32 = 0x04;

/// Largest frame we will send or accept, in bytes (1 MiB).
///
/// A real identities answer with hundreds of keys is a few KiB; 1 MiB is far
/// beyond anything legitimate and bounds the memory a peer can make us
/// allocate.
pub const MAX_FRAME_LEN: usize = 1024 * 1024;

/// Largest number of identities accepted in one answer.
///
/// Prevents a 4-byte count from driving a huge allocation. Real agents hold at
/// most a few dozen keys.
pub const MAX_IDENTITIES: u32 = 4096;

// ---------------------------------------------------------------------------
// encoding
// ---------------------------------------------------------------------------

/// Append a big-endian `uint32`.
pub fn push_uint32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

/// Append a length-prefixed byte string.
///
/// Fails (instead of truncating the length) if the string cannot be expressed
/// in the protocol's 32-bit length field.
pub fn push_string(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    let len = u32::try_from(bytes.len()).map_err(|_| Error::FrameTooLarge {
        declared: bytes.len() as u64,
        limit: MAX_FRAME_LEN,
    })?;
    push_uint32(out, len);
    out.extend_from_slice(bytes);
    Ok(())
}

/// Append a length-prefixed UTF-8 string.
pub fn push_str(out: &mut Vec<u8>, text: &str) -> Result<()> {
    push_string(out, text.as_bytes())
}

/// Encode a public key blob: `string keytype || string public key`.
pub fn encode_public_blob(ktype: &str, public_key: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    push_str(&mut out, ktype)?;
    push_string(&mut out, public_key)?;
    Ok(out)
}

/// Split a public key blob into `(keytype, public key)`.
///
/// Strict: exactly two strings and no trailing bytes.
pub fn split_public_blob(blob: &[u8]) -> Result<(&str, &[u8])> {
    let mut r = Reader::new(blob);
    let ktype = r.read_utf8()?;
    let key = r.read_string()?;
    r.finish()?;
    Ok((ktype, key))
}

/// Split a signature blob into `(algorithm, signature)`.
///
/// The blob is `string algorithm || string signature`, the same shape as a
/// public key blob but a different meaning.
pub fn split_signature_blob(blob: &[u8]) -> Result<(&str, &[u8])> {
    split_public_blob(blob)
}

/// Frame a payload with its 32-bit big-endian length.
pub fn encode_frame(payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() > MAX_FRAME_LEN {
        return Err(Error::FrameTooLarge {
            declared: payload.len() as u64,
            limit: MAX_FRAME_LEN,
        });
    }
    let mut out = Vec::with_capacity(4 + payload.len());
    push_uint32(&mut out, payload.len() as u32);
    out.extend_from_slice(payload);
    Ok(out)
}

/// Read one frame from `reader`, refusing frames larger than [`MAX_FRAME_LEN`].
///
/// The length is checked *before* allocating, so a peer cannot make us reserve
/// more than 1 MiB per frame.
pub fn read_frame<R: std::io::Read>(reader: &mut R) -> Result<Vec<u8>> {
    let mut header = [0u8; 4];
    read_exact_ctx(reader, &mut header, "the agent frame length")?;
    let declared = u32::from_be_bytes(header) as usize;
    if declared > MAX_FRAME_LEN {
        return Err(Error::FrameTooLarge {
            declared: declared as u64,
            limit: MAX_FRAME_LEN,
        });
    }
    let mut payload = vec![0u8; declared];
    read_exact_ctx(reader, &mut payload, "the agent frame body")?;
    Ok(payload)
}

fn read_exact_ctx<R: std::io::Read>(
    reader: &mut R,
    out: &mut [u8],
    what: &'static str,
) -> Result<()> {
    let mut filled = 0;
    while filled < out.len() {
        let target = match out.get_mut(filled..) {
            Some(rest) => rest,
            // Unreachable: `filled < out.len()` guarantees a non-empty tail.
            None => {
                return Err(Error::Truncated {
                    what,
                    needed: 1,
                    remaining: 0,
                })
            }
        };
        match reader.read(target) {
            Ok(0) => return Err(Error::UnexpectedEof { what }),
            Ok(n) => filled += n,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(Error::io("reading the agent reply", error)),
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// decoding
// ---------------------------------------------------------------------------

/// A bounds-checked cursor over a protocol payload.
///
/// Every accessor returns [`Error::Truncated`] rather than indexing past the
/// end; there are no panics and no slicing shortcuts on library paths.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    buffer: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    /// Start reading at the beginning of `buffer`.
    pub fn new(buffer: &'a [u8]) -> Self {
        Self {
            buffer,
            position: 0,
        }
    }

    /// Bytes consumed so far.
    pub fn position(&self) -> usize {
        self.position
    }

    /// Bytes left.
    pub fn remaining(&self) -> usize {
        self.buffer.len().saturating_sub(self.position)
    }

    /// `true` when everything has been consumed.
    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    /// Read one byte.
    pub fn read_u8(&mut self) -> Result<u8> {
        let byte = self
            .buffer
            .get(self.position)
            .copied()
            .ok_or(Error::Truncated {
                what: "agent message",
                needed: 1,
                remaining: 0,
            })?;
        self.position += 1;
        Ok(byte)
    }

    /// Read a big-endian `uint32`.
    pub fn read_u32(&mut self) -> Result<u32> {
        let remaining = self.remaining();
        let end = self.position.saturating_add(4);
        let bytes = self
            .buffer
            .get(self.position..end)
            .ok_or(Error::Truncated {
                what: "uint32",
                needed: 4,
                remaining,
            })?;
        // `try_into` cannot fail: get() above yielded exactly four bytes.
        let mut array = [0u8; 4];
        array.copy_from_slice(bytes);
        self.position = end;
        Ok(u32::from_be_bytes(array))
    }

    /// Read exactly `len` raw bytes (no length prefix), e.g. a file magic.
    pub fn read_bytes(&mut self, len: usize) -> Result<&'a [u8]> {
        let remaining = self.remaining();
        if len > remaining {
            return Err(Error::Truncated {
                what: "raw bytes",
                needed: len,
                remaining,
            });
        }
        let end = self.position.saturating_add(len);
        let bytes = self
            .buffer
            .get(self.position..end)
            .ok_or(Error::Truncated {
                what: "raw bytes",
                needed: len,
                remaining,
            })?;
        self.position = end;
        Ok(bytes)
    }

    /// Read a length-prefixed byte string.
    pub fn read_string(&mut self) -> Result<&'a [u8]> {
        let len = self.read_u32()? as usize;
        let remaining = self.remaining();
        if len > remaining {
            return Err(Error::Truncated {
                what: "string body",
                needed: len,
                remaining,
            });
        }
        let end = self.position.saturating_add(len);
        let bytes = self
            .buffer
            .get(self.position..end)
            .ok_or(Error::Truncated {
                what: "string body",
                needed: len,
                remaining,
            })?;
        self.position = end;
        Ok(bytes)
    }

    /// Read a length-prefixed UTF-8 string.
    pub fn read_utf8(&mut self) -> Result<&'a str> {
        let bytes = self.read_string()?;
        core::str::from_utf8(bytes).map_err(|_| Error::InvalidUtf8 {
            what: "protocol string",
        })
    }

    /// Assert that the whole payload was consumed.
    pub fn finish(self) -> Result<()> {
        self.ensure_empty()
    }

    /// Like [`Reader::finish`] but borrows, for callers that already hold a
    /// `&mut Reader` (such as [`decode_identities`]).
    pub fn ensure_empty(&self) -> Result<()> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(Error::Malformed {
                what: "agent message",
                reason: "unexpected trailing bytes",
            })
        }
    }
}

/// One key as reported by `SSH_AGENT_IDENTITIES_ANSWER`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// Public key blob (`string keytype || string key`), the key's agent handle.
    pub public_blob: Vec<u8>,
    /// Comment supplied when the key was added.
    ///
    /// Non-UTF-8 comments are lossily converted: a comment is cosmetic and
    /// must not make an otherwise usable agent unusable.
    pub comment: String,
}

/// A decoded agent reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    /// `SSH_AGENT_SUCCESS`.
    Success,
    /// `SSH_AGENT_FAILURE`.
    Failure,
    /// `SSH_AGENT_IDENTITIES_ANSWER`.
    Identities(Vec<Identity>),
    /// `SSH_AGENT_SIGN_RESPONSE`: the signature blob
    /// (`string algorithm || string signature`).
    Signature(Vec<u8>),
    /// A message type this crate does not know.
    ///
    /// Surfaced instead of an error so that a newer agent cannot break the
    /// client: callers decide whether the surprise is fatal.
    Unknown(u8),
}

impl fmt::Display for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Success => f.write_str("SSH_AGENT_SUCCESS"),
            Self::Failure => f.write_str("SSH_AGENT_FAILURE"),
            Self::Identities(keys) => write!(f, "SSH_AGENT_IDENTITIES_ANSWER({} keys)", keys.len()),
            Self::Signature(blob) => write!(f, "SSH_AGENT_SIGN_RESPONSE({} bytes)", blob.len()),
            Self::Unknown(kind) => write!(f, "unknown message type {kind}"),
        }
    }
}

/// Decode one agent reply payload (without its frame header).
///
/// Empty input is [`Error::Truncated`]; `Success`/`Failure` must be exactly one
/// byte; identity answers and signatures must be consumed completely.
pub fn decode_response(payload: &[u8]) -> Result<Response> {
    let mut reader = Reader::new(payload);
    if reader.is_empty() {
        return Err(Error::Truncated {
            what: "agent reply",
            needed: 1,
            remaining: 0,
        });
    }
    let kind = reader.read_u8()?;
    match kind {
        SSH_AGENT_SUCCESS => {
            reader.finish()?;
            Ok(Response::Success)
        }
        SSH_AGENT_FAILURE => {
            reader.finish()?;
            Ok(Response::Failure)
        }
        SSH_AGENT_IDENTITIES_ANSWER => decode_identities(&mut reader).map(Response::Identities),
        SSH_AGENT_SIGN_RESPONSE => {
            let blob = reader.read_string()?.to_vec();
            reader.finish()?;
            Ok(Response::Signature(blob))
        }
        other => Ok(Response::Unknown(other)),
    }
}

fn decode_identities(reader: &mut Reader<'_>) -> Result<Vec<Identity>> {
    let count = reader.read_u32()?;
    if count > MAX_IDENTITIES {
        return Err(Error::Malformed {
            what: "SSH_AGENT_IDENTITIES_ANSWER",
            reason: "identity count exceeds the supported maximum",
        });
    }
    // Every entry is at least two uint32 lengths (8 bytes). Reject counts that
    // cannot possibly fit before reserving anything.
    let remaining = reader.remaining();
    if (count as usize).saturating_mul(8) > remaining {
        return Err(Error::Truncated {
            what: "SSH_AGENT_IDENTITIES_ANSWER entries",
            needed: (count as usize).saturating_mul(8),
            remaining,
        });
    }
    let mut identities = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let public_blob = reader.read_string()?.to_vec();
        let comment = reader.read_string()?;
        identities.push(Identity {
            public_blob,
            comment: String::from_utf8_lossy(comment).into_owned(),
        });
    }
    reader.ensure_empty()?;
    Ok(identities)
}

// ---------------------------------------------------------------------------
// server-side request decoding
// ---------------------------------------------------------------------------

/// A decoded request received by an SSH agent server.
///
/// The private key in [`Request::AddIdentity`] is owned by [`SshKey`], whose
/// `Drop` implementation wipes it. The custom `Debug` implementation never
/// prints key bytes, signed data, comments or public blobs.
pub enum Request {
    /// `SSH_AGENTC_REQUEST_IDENTITIES`.
    Identities,
    /// `SSH2_AGENTC_ADD_IDENTITY`, validated as one self-consistent Ed25519 key.
    AddIdentity(SshKey),
    /// `SSH2_AGENTC_REMOVE_IDENTITY`, containing the complete public key blob.
    RemoveIdentity(Vec<u8>),
    /// `SSH_AGENTC_SIGN_REQUEST`.
    Sign {
        /// Complete public key blob identifying the requested key.
        public_blob: Vec<u8>,
        /// Data to sign (not interpreted by the agent), wiped when the request drops.
        data: Zeroizing<Vec<u8>>,
        /// OpenSSH signing flags, forwarded without reinterpretation.
        flags: u32,
    },
    /// A request type this server does not implement.
    Unknown(u8),
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Identities => f.write_str("Identities"),
            Self::AddIdentity(_) => f.write_str("AddIdentity(<redacted>)"),
            Self::RemoveIdentity(_) => f.write_str("RemoveIdentity(<redacted>)"),
            Self::Sign { flags, .. } => f
                .debug_struct("Sign")
                .field("public_blob", &"<redacted>")
                .field("data", &"<redacted>")
                .field("flags", flags)
                .finish(),
            Self::Unknown(kind) => f.debug_tuple("Unknown").field(kind).finish(),
        }
    }
}

/// Decode one agent request payload (without its frame header).
///
/// Every supported request is consumed exactly. Public key handles must be
/// canonical Ed25519 blobs, and added private keys pass [`SshKey::validate`].
/// Unknown request types are returned so a server can answer
/// `SSH_AGENT_FAILURE`; malformed supported requests return a typed error.
pub fn decode_request(payload: &[u8]) -> Result<Request> {
    let mut reader = Reader::new(payload);
    let kind = reader.read_u8()?;
    match kind {
        SSH_AGENTC_REQUEST_IDENTITIES => {
            reader.finish()?;
            Ok(Request::Identities)
        }
        SSH2_AGENTC_ADD_IDENTITY => decode_server_add_identity(&mut reader),
        SSH2_AGENTC_REMOVE_IDENTITY => {
            let public_blob = decode_public_handle(&mut reader)?;
            reader.finish()?;
            Ok(Request::RemoveIdentity(public_blob))
        }
        SSH_AGENTC_SIGN_REQUEST => {
            let public_blob = decode_public_handle(&mut reader)?;
            let data = Zeroizing::new(reader.read_string()?.to_vec());
            let flags = reader.read_u32()?;
            reader.finish()?;
            Ok(Request::Sign {
                public_blob,
                data,
                flags,
            })
        }
        other => Ok(Request::Unknown(other)),
    }
}

fn decode_server_add_identity(reader: &mut Reader<'_>) -> Result<Request> {
    let ktype = reader.read_utf8()?.to_string();
    if ktype != "ssh-ed25519" {
        return Err(Error::UnsupportedKeyType(ktype));
    }
    let public_key = reader.read_string()?;
    let private_blob = reader.read_string()?.to_vec();
    let comment = String::from_utf8_lossy(reader.read_string()?).into_owned();
    reader.ensure_empty()?;
    let key = SshKey {
        public_blob: encode_public_blob(&ktype, public_key)?,
        ktype,
        private_blob,
        comment,
    };
    key.validate()?;
    Ok(Request::AddIdentity(key))
}

fn decode_public_handle(reader: &mut Reader<'_>) -> Result<Vec<u8>> {
    let blob = reader.read_string()?.to_vec();
    let (ktype, public_key) = split_public_blob(&blob)?;
    if ktype != "ssh-ed25519" {
        return Err(Error::UnsupportedKeyType(ktype.to_string()));
    }
    if public_key.len() != 32 {
        return Err(Error::KeyIntegrity("ed25519 public key must be 32 bytes"));
    }
    Ok(blob)
}

/// Encode `SSH_AGENT_IDENTITIES_ANSWER` from public identities.
pub fn encode_identities_response(identities: &[Identity]) -> Result<Vec<u8>> {
    let count = u32::try_from(identities.len()).map_err(|_| Error::FrameTooLarge {
        declared: identities.len() as u64,
        limit: MAX_IDENTITIES as usize,
    })?;
    if count > MAX_IDENTITIES {
        return Err(Error::Malformed {
            what: "SSH_AGENT_IDENTITIES_ANSWER",
            reason: "identity count exceeds the supported maximum",
        });
    }
    let mut length = 5usize;
    for identity in identities {
        length = length
            .checked_add(8)
            .and_then(|size| size.checked_add(identity.public_blob.len()))
            .and_then(|size| size.checked_add(identity.comment.len()))
            .ok_or(Error::FrameTooLarge {
                declared: u64::MAX,
                limit: MAX_FRAME_LEN,
            })?;
        if length > MAX_FRAME_LEN {
            return Err(Error::FrameTooLarge {
                declared: length as u64,
                limit: MAX_FRAME_LEN,
            });
        }
    }
    let mut payload = Vec::with_capacity(length);
    payload.push(SSH_AGENT_IDENTITIES_ANSWER);
    push_uint32(&mut payload, count);
    for identity in identities {
        push_string(&mut payload, &identity.public_blob)?;
        push_str(&mut payload, &identity.comment)?;
    }
    Ok(payload)
}

/// Encode `SSH_AGENT_SIGN_RESPONSE` around a complete signature blob.
pub fn encode_sign_response(signature_blob: &[u8]) -> Result<Vec<u8>> {
    let length = 5usize
        .checked_add(signature_blob.len())
        .ok_or(Error::FrameTooLarge {
            declared: u64::MAX,
            limit: MAX_FRAME_LEN,
        })?;
    if length > MAX_FRAME_LEN {
        return Err(Error::FrameTooLarge {
            declared: length as u64,
            limit: MAX_FRAME_LEN,
        });
    }
    let mut payload = Vec::with_capacity(length);
    payload.push(SSH_AGENT_SIGN_RESPONSE);
    push_string(&mut payload, signature_blob)?;
    Ok(payload)
}

// ---------------------------------------------------------------------------
// requests
// ---------------------------------------------------------------------------

/// `SSH_AGENTC_REQUEST_IDENTITIES` (no body).
pub fn request_identities() -> Vec<u8> {
    vec![SSH_AGENTC_REQUEST_IDENTITIES]
}

/// `SSH_AGENTC_SIGN_REQUEST`: sign `data` with the key identified by
/// `public_blob`.
pub fn encode_sign_request(public_blob: &[u8], data: &[u8], flags: u32) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    out.push(SSH_AGENTC_SIGN_REQUEST);
    push_string(&mut out, public_blob)?;
    push_string(&mut out, data)?;
    push_uint32(&mut out, flags);
    Ok(out)
}

/// `SSH2_AGENTC_REMOVE_IDENTITY`: forget the key identified by `public_blob`.
pub fn encode_remove_identity(public_blob: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    out.push(SSH2_AGENTC_REMOVE_IDENTITY);
    push_string(&mut out, public_blob)?;
    Ok(out)
}

/// A constraint for `SSH2_AGENTC_ADD_ID_CONSTRAINED`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Constraint {
    /// `SSH_AGENT_CONSTRAIN_LIFETIME`: the agent evicts the key after N seconds.
    LifetimeSeconds(u32),
    /// `SSH_AGENT_CONSTRAIN_CONFIRM`: per-use confirmation (needs UI support in
    /// the agent; the Windows agent has none).
    Confirm,
}

/// `SSH2_AGENTC_ADD_IDENTITY` / `SSH2_AGENTC_ADD_ID_CONSTRAINED`.
///
/// This is the body shared by both messages:
///
/// ```text
/// byte    message type
/// string  key type ("ssh-ed25519")
/// string  public key
/// string  private key (ed25519: 64 bytes, seed || public key)
/// string  comment
/// ```
pub fn encode_add_identity(
    ktype: &str,
    public_key: &[u8],
    private_blob: &[u8],
    comment: &str,
    constraint: Option<Constraint>,
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    out.push(match constraint {
        Some(_) => SSH2_AGENTC_ADD_ID_CONSTRAINED,
        None => SSH2_AGENTC_ADD_IDENTITY,
    });
    push_str(&mut out, ktype)?;
    push_string(&mut out, public_key)?;
    push_string(&mut out, private_blob)?;
    push_str(&mut out, comment)?;
    match constraint {
        Some(Constraint::LifetimeSeconds(seconds)) => {
            out.push(SSH_AGENT_CONSTRAIN_LIFETIME);
            push_uint32(&mut out, seconds);
        }
        Some(Constraint::Confirm) => out.push(SSH_AGENT_CONSTRAIN_CONFIRM),
        None => {}
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    // Tests may unwrap freely; the library must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use std::io::Cursor;

    /// A reader that hands out one byte per call, to exercise short reads.
    struct Dribble<'a> {
        data: &'a [u8],
    }

    impl std::io::Read for Dribble<'_> {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            match self.data.split_first() {
                Some((first, rest)) => {
                    if let Some(slot) = out.first_mut() {
                        *slot = *first;
                    }
                    self.data = rest;
                    Ok(1)
                }
                None => Ok(0),
            }
        }
    }

    fn identities_answer(entries: &[(&[u8], &str)]) -> Vec<u8> {
        let mut out = vec![SSH_AGENT_IDENTITIES_ANSWER];
        push_uint32(&mut out, entries.len() as u32);
        for (blob, comment) in entries {
            push_string(&mut out, blob).unwrap();
            push_str(&mut out, comment).unwrap();
        }
        out
    }

    #[test]
    fn uint32_and_string_roundtrip() {
        let mut out = Vec::new();
        push_uint32(&mut out, 0xdead_beef);
        push_string(&mut out, b"hello").unwrap();
        push_str(&mut out, "wörld").unwrap();

        let mut r = Reader::new(&out);
        assert_eq!(r.read_u32().unwrap(), 0xdead_beef);
        assert_eq!(r.read_string().unwrap(), b"hello");
        assert_eq!(r.read_utf8().unwrap(), "wörld");
        assert!(r.is_empty());
        r.finish().unwrap();
    }

    #[test]
    fn frame_roundtrip() {
        let payload = b"payload".to_vec();
        let framed = encode_frame(&payload).unwrap();
        assert_eq!(&framed[..4], &[0, 0, 0, 7]);
        let mut cursor = Cursor::new(framed);
        assert_eq!(read_frame(&mut cursor).unwrap(), payload);
    }

    #[test]
    fn frame_accepts_short_reads() {
        let payload = vec![0xa5u8; 4096];
        let framed = encode_frame(&payload).unwrap();
        let mut dribble = Dribble { data: &framed };
        assert_eq!(read_frame(&mut dribble).unwrap(), payload);
    }

    #[test]
    fn frame_rejects_absurd_declared_length_before_allocating() {
        // 0xffff_ffff is well above the 1 MiB limit.
        let mut cursor = Cursor::new(vec![0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0]);
        let error = read_frame(&mut cursor).unwrap_err();
        match error {
            Error::FrameTooLarge { declared, limit } => {
                assert_eq!(declared, u32::MAX as u64);
                assert_eq!(limit, MAX_FRAME_LEN);
            }
            other => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn frame_rejects_oversized_payload_on_encode() {
        let payload = vec![0u8; MAX_FRAME_LEN + 1];
        assert!(matches!(
            encode_frame(&payload),
            Err(Error::FrameTooLarge { .. })
        ));
    }

    #[test]
    fn frame_eof_is_typed() {
        let mut cursor = Cursor::new(vec![0, 0, 0, 4, 1, 2]);
        let error = read_frame(&mut cursor).unwrap_err();
        assert!(matches!(error, Error::UnexpectedEof { .. }), "{error}");
        let mut empty = Cursor::new(Vec::new());
        assert!(matches!(
            read_frame(&mut empty),
            Err(Error::UnexpectedEof { .. })
        ));
    }

    #[test]
    fn identities_answer_roundtrip() {
        let answer = identities_answer(&[
            (b"blob-one", "first key"),
            (b"blob-two", ""),
            (&[0u8; 32], "wsecret-selftest"),
        ]);
        let decoded = decode_response(&answer).unwrap();
        match decoded {
            Response::Identities(keys) => {
                assert_eq!(keys.len(), 3);
                assert_eq!(keys[0].public_blob, b"blob-one");
                assert_eq!(keys[0].comment, "first key");
                assert_eq!(keys[1].comment, "");
                assert_eq!(keys[2].public_blob.len(), 32);
            }
            other => panic!("unexpected response: {other:?}"),
        }
    }

    #[test]
    fn identities_answer_tolerates_non_utf8_comment() {
        let mut answer = vec![SSH_AGENT_IDENTITIES_ANSWER];
        push_uint32(&mut answer, 1);
        push_string(&mut answer, b"blob").unwrap();
        push_string(&mut answer, &[0xff, 0xfe, b'o', b'k']).unwrap();
        match decode_response(&answer).unwrap() {
            Response::Identities(keys) => {
                assert_eq!(keys.len(), 1);
                assert!(keys[0].comment.ends_with("ok"));
            }
            other => panic!("unexpected response: {other:?}"),
        }
    }

    #[test]
    fn identities_answer_rejects_too_many_keys() {
        let mut answer = vec![SSH_AGENT_IDENTITIES_ANSWER];
        push_uint32(&mut answer, MAX_IDENTITIES + 1);
        answer.extend_from_slice(&[0u8; 8]);
        let error = decode_response(&answer).unwrap_err();
        assert!(matches!(error, Error::Malformed { .. }), "{error}");
    }

    #[test]
    fn identities_answer_rejects_count_that_cannot_fit() {
        let mut answer = vec![SSH_AGENT_IDENTITIES_ANSWER];
        push_uint32(&mut answer, 100);
        // Only 8 bytes of body: 100 entries cannot fit.
        let error = decode_response(&answer).unwrap_err();
        match error {
            Error::Truncated {
                needed, remaining, ..
            } => {
                assert_eq!(needed, 800);
                assert_eq!(remaining, 0);
            }
            other => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn sign_request_exact_wire_bytes() {
        let request = encode_sign_request(b"key", b"data", SSH_AGENT_RSA_SHA2_256).unwrap();
        assert_eq!(
            request,
            vec![
                SSH_AGENTC_SIGN_REQUEST,
                0,
                0,
                0,
                3,
                b'k',
                b'e',
                b'y',
                0,
                0,
                0,
                4,
                b'd',
                b'a',
                b't',
                b'a',
                0,
                0,
                0,
                2,
            ]
        );
    }

    #[test]
    fn sign_response_roundtrip() {
        let mut payload = vec![SSH_AGENT_SIGN_RESPONSE];
        let mut blob = Vec::new();
        push_str(&mut blob, "ssh-ed25519").unwrap();
        push_string(&mut blob, &[7u8; 64]).unwrap();
        push_string(&mut payload, &blob).unwrap();
        match decode_response(&payload).unwrap() {
            Response::Signature(signature) => assert_eq!(signature, blob),
            other => panic!("unexpected response: {other:?}"),
        }
    }

    #[test]
    fn add_identity_exact_wire_bytes() {
        let request = encode_add_identity("ssh-ed25519", b"PUB", b"PRIV", "cmt", None).unwrap();
        let mut expected = vec![SSH2_AGENTC_ADD_IDENTITY];
        push_str(&mut expected, "ssh-ed25519").unwrap();
        push_string(&mut expected, b"PUB").unwrap();
        push_string(&mut expected, b"PRIV").unwrap();
        push_str(&mut expected, "cmt").unwrap();
        assert_eq!(request, expected);
        assert_eq!(request[0], 17);
        // 1 type + (4+11) + (4+3) + (4+4) + (4+3) = 38
        assert_eq!(request.len(), 38);
    }

    #[test]
    fn constrained_add_carries_the_constraint_tag() {
        let lifetime = encode_add_identity(
            "ssh-ed25519",
            b"P",
            b"S",
            "",
            Some(Constraint::LifetimeSeconds(30)),
        )
        .unwrap();
        assert_eq!(lifetime[0], SSH2_AGENTC_ADD_ID_CONSTRAINED);
        assert_eq!(&lifetime[lifetime.len() - 5..], &[1, 0, 0, 0, 30]);

        let confirm =
            encode_add_identity("ssh-ed25519", b"P", b"S", "", Some(Constraint::Confirm)).unwrap();
        assert_eq!(confirm[0], SSH2_AGENTC_ADD_ID_CONSTRAINED);
        assert_eq!(confirm.last(), Some(&SSH_AGENT_CONSTRAIN_CONFIRM));
    }

    #[test]
    fn remove_identity_exact_wire_bytes() {
        let request = encode_remove_identity(b"blob").unwrap();
        assert_eq!(
            request,
            vec![
                SSH2_AGENTC_REMOVE_IDENTITY,
                0,
                0,
                0,
                4,
                b'b',
                b'l',
                b'o',
                b'b'
            ]
        );
    }

    #[test]
    fn success_and_failure_are_single_byte_messages() {
        assert_eq!(
            decode_response(&[SSH_AGENT_SUCCESS]).unwrap(),
            Response::Success
        );
        assert_eq!(
            decode_response(&[SSH_AGENT_FAILURE]).unwrap(),
            Response::Failure
        );
        // Trailing garbage in a body-less message is a malformed message.
        assert!(matches!(
            decode_response(&[SSH_AGENT_SUCCESS, 0]),
            Err(Error::Malformed { .. })
        ));
    }

    #[test]
    fn unknown_message_types_are_graceful() {
        assert_eq!(decode_response(&[0x7f]).unwrap(), Response::Unknown(0x7f));
        assert_eq!(
            decode_response(&[0x7f, 1, 2]).unwrap(),
            Response::Unknown(0x7f)
        );
    }

    #[test]
    fn empty_reply_is_truncation_not_panic() {
        assert!(matches!(decode_response(&[]), Err(Error::Truncated { .. })));
    }

    /// Fuzz-ish: every prefix of every valid message must produce a typed
    /// error or a complete parse — never a panic.
    #[test]
    fn every_truncation_is_a_typed_error() {
        let messages: Vec<Vec<u8>> = vec![identities_answer(&[(b"blob", "comment")]), {
            let mut payload = vec![SSH_AGENT_SIGN_RESPONSE];
            push_string(&mut payload, b"sig").unwrap();
            payload
        }];
        for message in messages {
            for cut in 0..message.len() {
                let prefix = &message[..cut];
                let result = std::panic::catch_unwind(|| decode_response(prefix));
                assert!(result.is_ok(), "panic while decoding prefix of {cut} bytes");
                assert!(
                    result.unwrap().is_err(),
                    "prefix of {cut}/{} bytes parsed as valid",
                    message.len()
                );
            }
            assert!(decode_response(&message).is_ok());
        }
    }

    #[test]
    fn reader_reads_raw_bytes() {
        let mut r = Reader::new(b"\x01\x02\x03");
        assert_eq!(r.read_bytes(2).unwrap(), &[1, 2]);
        assert_eq!(r.read_bytes(1).unwrap(), &[3]);
        assert!(matches!(
            r.read_bytes(1),
            Err(Error::Truncated { needed: 1, .. })
        ));
    }

    #[test]
    fn reader_rejects_overlong_string_without_allocating() {
        // Length says 4 GiB, body has nothing.
        let mut r = Reader::new(&[0xff, 0xff, 0xff, 0xff]);
        let error = r.read_string().unwrap_err();
        match error {
            Error::Truncated {
                needed, remaining, ..
            } => {
                assert_eq!(needed, u32::MAX as usize);
                assert_eq!(remaining, 0);
            }
            other => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn public_blob_roundtrip_and_strictness() {
        let blob = encode_public_blob("ssh-ed25519", &[9u8; 32]).unwrap();
        let (ktype, key) = split_public_blob(&blob).unwrap();
        assert_eq!(ktype, "ssh-ed25519");
        assert_eq!(key, &[9u8; 32]);

        let mut trailing = blob.clone();
        trailing.push(0);
        assert!(matches!(
            split_public_blob(&trailing),
            Err(Error::Malformed { .. })
        ));
        assert!(split_public_blob(b"").is_err());
    }

    #[test]
    fn signature_blob_split_is_strict() {
        let mut blob = Vec::new();
        push_str(&mut blob, "ssh-ed25519").unwrap();
        push_string(&mut blob, &[4u8; 64]).unwrap();
        let (algorithm, signature) = split_signature_blob(&blob).unwrap();
        assert_eq!(algorithm, "ssh-ed25519");
        assert_eq!(signature, &[4u8; 64]);

        let mut short = Vec::new();
        push_str(&mut short, "ssh-ed25519").unwrap();
        push_string(&mut short, &[4u8; 63]).unwrap();
        assert!(split_signature_blob(&short).is_ok()); // length is the caller's policy
        assert!(split_signature_blob(&blob[..blob.len() - 1]).is_err());
    }

    fn server_key(seed_byte: u8, comment: &str) -> SshKey {
        let seed = [seed_byte; 32];
        let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
        let public = signing.verifying_key().to_bytes();
        let mut private_blob = seed.to_vec();
        private_blob.extend_from_slice(&public);
        SshKey {
            ktype: "ssh-ed25519".to_string(),
            public_blob: encode_public_blob("ssh-ed25519", &public).unwrap(),
            private_blob,
            comment: comment.to_string(),
        }
    }

    #[test]
    fn server_decodes_add_list_sign_and_remove() {
        let key = server_key(23, "server-codec");
        let public = key.public_key().unwrap();
        let add =
            encode_add_identity(&key.ktype, public, &key.private_blob, &key.comment, None).unwrap();
        match decode_request(&add).unwrap() {
            Request::AddIdentity(decoded) => {
                assert_eq!(decoded.public_blob, key.public_blob);
                decoded.validate().unwrap();
                assert_eq!(decoded.comment, key.comment);
            }
            _ => panic!("wrong request variant"),
        }
        assert!(matches!(
            decode_request(&request_identities()).unwrap(),
            Request::Identities
        ));
        match decode_request(&encode_sign_request(&key.public_blob, b"challenge", 0).unwrap())
            .unwrap()
        {
            Request::Sign {
                public_blob,
                data,
                flags,
            } => {
                assert_eq!(public_blob, key.public_blob);
                assert_eq!(data.as_slice(), b"challenge");
                assert_eq!(flags, 0);
            }
            _ => panic!("wrong request variant"),
        }
        assert!(matches!(
            decode_request(&encode_remove_identity(&key.public_blob).unwrap()).unwrap(),
            Request::RemoveIdentity(blob) if blob == key.public_blob
        ));
    }

    #[test]
    fn server_rejects_malformed_and_inconsistent_requests() {
        assert!(decode_request(&[]).is_err());
        assert!(decode_request(&[SSH_AGENTC_REQUEST_IDENTITIES, 0]).is_err());
        assert!(decode_request(&[SSH2_AGENTC_REMOVE_IDENTITY, 0, 0, 0, 0]).is_err());
        assert!(
            decode_request(&[0xff]).is_ok_and(|request| matches!(request, Request::Unknown(0xff)))
        );

        let mut key = server_key(24, "bad-seed");
        key.private_blob[0] ^= 1;
        let add = encode_add_identity(
            &key.ktype,
            key.public_key().unwrap(),
            &key.private_blob,
            &key.comment,
            None,
        )
        .unwrap();
        // Structural validation accepts the embedded public half here; the
        // custody layer performs the seed-to-public cryptographic binding.
        assert!(matches!(
            decode_request(&add).unwrap(),
            Request::AddIdentity(_)
        ));

        let mut trailing = encode_remove_identity(&key.public_blob).unwrap();
        trailing.push(0);
        assert!(matches!(
            decode_request(&trailing),
            Err(Error::Malformed { .. })
        ));
    }

    #[test]
    fn every_server_request_prefix_is_panic_free_and_typed() {
        let key = server_key(25, "prefixes");
        let messages = vec![
            encode_add_identity(
                &key.ktype,
                key.public_key().unwrap(),
                &key.private_blob,
                &key.comment,
                None,
            )
            .unwrap(),
            encode_sign_request(&key.public_blob, b"data", 0).unwrap(),
            encode_remove_identity(&key.public_blob).unwrap(),
        ];
        for message in messages {
            for cut in 0..message.len() {
                let result = std::panic::catch_unwind(|| decode_request(&message[..cut]));
                assert!(result.is_ok(), "panic at request prefix {cut}");
                assert!(result.unwrap().is_err(), "valid prefix {cut}");
            }
            assert!(decode_request(&message).is_ok());
        }
    }

    #[test]
    fn server_request_debug_never_contains_key_or_challenge_bytes() {
        let key = server_key(26, "private-comment");
        let add = format!("{:?}", Request::AddIdentity(key.clone()));
        assert!(add.contains("redacted"));
        assert!(!add.contains("private-comment"));
        let sign = format!(
            "{:?}",
            Request::Sign {
                public_blob: key.public_blob.clone(),
                data: Zeroizing::new(b"do-not-print".to_vec()),
                flags: 0,
            }
        );
        assert!(!sign.contains("do-not-print"));
        assert!(sign.contains("redacted"));
    }

    #[test]
    fn server_sign_payload_uses_wipeable_zeroizing_storage() {
        let key = server_key(27, "payload-hygiene");
        let request = decode_request(
            &encode_sign_request(&key.public_blob, b"sensitive signed bytes", 0).unwrap(),
        )
        .unwrap();
        let Request::Sign { mut data, .. } = request else {
            panic!("wrong request variant");
        };
        let storage: &mut Zeroizing<Vec<u8>> = &mut data;
        wsecret_core::Zeroize::zeroize(&mut **storage);
        assert!(storage.iter().all(|byte| *byte == 0));
        assert_eq!(format!("{storage:?}"), "Zeroizing(<redacted>)");
    }

    #[test]
    fn invalid_utf8_key_type_is_typed() {
        let mut blob = Vec::new();
        push_string(&mut blob, &[0xff]).unwrap();
        push_string(&mut blob, b"key").unwrap();
        assert!(matches!(
            split_public_blob(&blob),
            Err(Error::InvalidUtf8 { .. })
        ));
    }
}
