//! OpenSSH key material: the `openssh-key-v1` container and the shape the
//! agent protocol needs.
//!
//! The container is parsed and written by hand (no crate): the format is small
//! and stable, and `docs/SSH-ON-WINDOWS.md` §5 requires that we store exactly
//! the bytes `SSH2_AGENTC_ADD_IDENTITY` consumes so the unlock path does no key
//! parsing at all.
//!
//! ```
//! # #[cfg(feature = "keygen")] {
//! use wsecret_ssh::SshKey;
//!
//! let key = SshKey::generate_ed25519("example").unwrap();
//! assert_eq!(key.ktype, "ssh-ed25519");
//! let pem = key.to_openssh_private_key_pem().unwrap();
//! let parsed = SshKey::from_openssh_private_key(pem.as_bytes()).unwrap();
//! assert_eq!(parsed.public_blob, key.public_blob);
//! # }
//! ```
//!
//! # Container layout (unencrypted)
//!
//! ```text
//! "openssh-key-v1\0"
//! string  ciphername   = "none"
//! string  kdfname      = "none"
//! string  kdfoptions   = ""
//! uint32  nkeys        = 1
//! string  public key blob
//! string  private section:
//!           uint32 checkint1
//!           uint32 checkint2      (must equal checkint1)
//!           string key type
//!           string public key
//!           string private key (ed25519: 64 bytes, seed || public key)
//!           string comment
//!           bytes  padding 1,2,3,… to the 8-byte block size
//! ```

use core::fmt;

use crate::b64::{decode as b64_decode, encode as b64_encode};
use crate::error::{Error, Result};
use crate::proto::{self, Reader};

/// Magic prefix of every `openssh-key-v1` container.
const MAGIC: &[u8] = b"openssh-key-v1\0";
/// First line of the PEM armor OpenSSH writes.
const PEM_BEGIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
/// Last line of the PEM armor OpenSSH writes.
const PEM_END: &str = "-----END OPENSSH PRIVATE KEY-----";
/// The only key type supported in v1.
const ED25519: &str = "ssh-ed25519";
/// Cipher name for an unencrypted container.
const CIPHER_NONE: &str = "none";
/// KDF name for an unencrypted container.
const KDF_NONE: &str = "none";
/// OpenSSH pads the private section to this block size when unencrypted.
const BLOCK_SIZE: usize = 8;
/// OpenSSH wraps PEM bodies at 70 characters.
const PEM_LINE_WIDTH: usize = 70;

/// One SSH key: exactly what the agent protocol needs, nothing derived.
///
/// `private_blob` is the *agent wire form* of the private key, i.e. what goes
/// into the `string private key` field of `SSH2_AGENTC_ADD_IDENTITY`. For
/// ed25519 that is the 64-byte `seed || public key` layout.
///
/// Public fields are intentional: the unlock path replays `private_blob` into
/// the pipe without re-parsing (see `docs/SSH-ON-WINDOWS.md` §5).
pub struct SshKey {
    /// Algorithm name, e.g. `"ssh-ed25519"`.
    pub ktype: String,
    /// Public key blob (`string keytype || string public key`).
    pub public_blob: Vec<u8>,
    /// Private key in agent wire form (ed25519: 64 bytes, `seed || pubkey`).
    pub private_blob: Vec<u8>,
    /// Comment, e.g. `"wsecret-selftest-<uuid>"` or the user's email.
    pub comment: String,
}

impl SshKey {
    /// Parse a private key: either an `openssh-key-v1` binary container or the
    /// armored PEM form OpenSSH writes.
    ///
    /// Encrypted containers are rejected with [`Error::EncryptedKey`]; key
    /// types other than ed25519 are rejected with [`Error::UnsupportedKeyType`].
    pub fn from_openssh_private_key(data: &[u8]) -> Result<Self> {
        let mut decoded = if data.starts_with(MAGIC) {
            None
        } else if looks_armored(data) {
            Some(decode_armor(data)?)
        } else {
            return Err(Error::Malformed {
                what: "OpenSSH private key",
                reason: "expected an openssh-key-v1 container or PEM armor",
            });
        };

        let raw: &[u8] = match decoded.as_deref() {
            Some(bytes) => bytes,
            None => data,
        };
        let parsed = Self::parse_container(raw);

        // Best-effort wipe of our decoded copy: it holds the private key.
        if let Some(buffer) = decoded.as_mut() {
            buffer.fill(0);
        }
        parsed
    }

    /// The public key bytes without their `keytype` wrapper.
    pub fn public_key(&self) -> Result<&[u8]> {
        let (ktype, key) = proto::split_public_blob(&self.public_blob)?;
        if ktype != self.ktype {
            return Err(Error::KeyIntegrity(
                "public key blob does not match the key type",
            ));
        }
        Ok(key)
    }

    /// `authorized_keys` form: `ssh-ed25519 AAAA… comment`.
    pub fn public_openssh_line(&self) -> String {
        let mut line = format!("{} {}", self.ktype, b64_encode(&self.public_blob));
        if !self.comment.is_empty() {
            line.push(' ');
            line.push_str(&self.comment);
        }
        line
    }

    /// Serialise as an armored, unencrypted `openssh-key-v1` private key.
    ///
    /// This is what `ssh-keygen` would write (`ciphername = none`), so it can
    /// be exported to a user who wants to keep a backup, or fed back into
    /// [`SshKey::from_openssh_private_key`]. The string is sensitive: the
    /// caller decides where it goes (and `wsecret` never writes it to disk).
    pub fn to_openssh_private_key_pem(&self) -> Result<String> {
        if self.ktype != ED25519 {
            return Err(Error::UnsupportedKeyType(self.ktype.clone()));
        }
        let public_key = self.public_key()?;
        if self.private_blob.len() != 64 {
            return Err(Error::KeyIntegrity(
                "ed25519 private key must be 64 bytes (seed || public key)",
            ));
        }

        let mut private_section = Vec::new();
        let checkint = random_u32()?;
        proto::push_uint32(&mut private_section, checkint);
        proto::push_uint32(&mut private_section, checkint);
        proto::push_str(&mut private_section, ED25519)?;
        proto::push_string(&mut private_section, public_key)?;
        proto::push_string(&mut private_section, &self.private_blob)?;
        proto::push_str(&mut private_section, &self.comment)?;
        // `ssh-keygen` always writes `block - len % block` pad bytes (1,2,3,…),
        // i.e. a full block when the section is already aligned. Forcing the
        // same shape keeps third-party OpenSSH implementations happy even when
        // they insist on the documented pad sequence.
        let padding = BLOCK_SIZE - private_section.len() % BLOCK_SIZE;
        for step in 0..padding {
            // step < BLOCK_SIZE, so the conversion is lossless.
            private_section.push(step as u8 + 1);
        }

        let mut container = Vec::new();
        container.extend_from_slice(MAGIC);
        proto::push_str(&mut container, CIPHER_NONE)?;
        proto::push_str(&mut container, KDF_NONE)?;
        proto::push_string(&mut container, b"")?;
        proto::push_uint32(&mut container, 1);
        proto::push_string(&mut container, &self.public_blob)?;
        proto::push_string(&mut container, &private_section)?;

        let body = b64_encode(&container);
        // Wipe the intermediates that contain the private key.
        private_section.fill(0);
        container.fill(0);

        let mut pem = String::with_capacity(body.len() + 128);
        pem.push_str(PEM_BEGIN);
        pem.push('\n');
        push_wrapped_body(&mut pem, &body)?;
        pem.push_str(PEM_END);
        pem.push('\n');
        Ok(pem)
    }

    fn parse_container(raw: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(raw);
        let magic = reader.read_bytes(MAGIC.len())?;
        if magic != MAGIC {
            return Err(Error::Malformed {
                what: "OpenSSH private key",
                reason: "missing openssh-key-v1 magic",
            });
        }
        let cipher = reader.read_utf8()?;
        let kdf = reader.read_utf8()?;
        let _kdf_options = reader.read_string()?;
        if cipher != CIPHER_NONE {
            return Err(Error::EncryptedKey(cipher.to_string()));
        }
        if kdf != KDF_NONE {
            return Err(Error::KeyIntegrity(
                "encrypted key derivations are not supported (kdfname must be \"none\")",
            ));
        }
        let key_count = reader.read_u32()?;
        if key_count != 1 {
            return Err(Error::KeyIntegrity(
                "only containers with exactly one key are supported",
            ));
        }
        let public_blob = reader.read_string()?;
        let private_section = reader.read_string()?;
        reader.finish()?;

        let mut private = Reader::new(private_section);
        let checkint1 = private.read_u32()?;
        let checkint2 = private.read_u32()?;
        if checkint1 != checkint2 {
            return Err(Error::KeyIntegrity(
                "checkint fields differ: the key is corrupt or passphrase-protected",
            ));
        }
        let ktype = private.read_utf8()?;
        if ktype != ED25519 {
            return Err(Error::UnsupportedKeyType(ktype.to_string()));
        }

        let public_key = private.read_string()?;
        let private_blob = private.read_string()?;
        let comment = private.read_string()?;

        if public_key.len() != 32 {
            return Err(Error::KeyIntegrity("ed25519 public key must be 32 bytes"));
        }
        if private_blob.len() != 64 {
            return Err(Error::KeyIntegrity(
                "ed25519 private key must be 64 bytes (seed || public key)",
            ));
        }
        if private_blob.get(32..) != Some(public_key) {
            return Err(Error::KeyIntegrity(
                "ed25519 private key does not embed its public key",
            ));
        }
        let expected_public_blob = proto::encode_public_blob(ED25519, public_key)?;
        if expected_public_blob.as_slice() != public_blob {
            return Err(Error::KeyIntegrity(
                "public key blob does not match the private key section",
            ));
        }

        // Padding must be 1,2,3,… and at most one block long.
        let padding = private.remaining();
        if padding > BLOCK_SIZE {
            return Err(Error::KeyIntegrity(
                "private section padding is longer than one block",
            ));
        }
        for step in 0..padding {
            let byte = private.read_u8()?;
            if byte != step as u8 + 1 {
                return Err(Error::KeyIntegrity("private section padding is malformed"));
            }
        }
        private.finish()?;

        Ok(Self {
            ktype: ED25519.to_string(),
            public_blob: expected_public_blob,
            private_blob: private_blob.to_vec(),
            comment: String::from_utf8_lossy(comment).into_owned(),
        })
    }

    /// Generate a fresh ed25519 key in memory.
    ///
    /// Nothing touches the disk, and `ssh-keygen` is never executed.
    #[cfg(feature = "keygen")]
    #[must_use = "the generated key holds the only copy of the private key"]
    pub fn generate_ed25519(comment: &str) -> Result<Self> {
        let mut seed = [0u8; 32];
        crate::sys::fill_random(&mut seed)?;
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
        let public_key = signing_key.verifying_key().to_bytes();

        let mut private_blob = [0u8; 64];
        private_blob
            .get_mut(..32)
            .ok_or(Error::KeyIntegrity("internal buffer too small"))?
            .copy_from_slice(&seed);
        private_blob
            .get_mut(32..)
            .ok_or(Error::KeyIntegrity("internal buffer too small"))?
            .copy_from_slice(&public_key);
        let public_blob = proto::encode_public_blob(ED25519, &public_key)?;

        // Wipe the seed: `SigningKey` zeroizes itself on drop (feature zeroize).
        seed.fill(0);
        Ok(Self {
            ktype: ED25519.to_string(),
            public_blob,
            private_blob: private_blob.to_vec(),
            comment: comment.to_string(),
        })
    }
}

impl Clone for SshKey {
    fn clone(&self) -> Self {
        Self {
            ktype: self.ktype.clone(),
            public_blob: self.public_blob.clone(),
            private_blob: self.private_blob.clone(),
            comment: self.comment.clone(),
        }
    }
}

impl Drop for SshKey {
    fn drop(&mut self) {
        // Best effort: the allocation is wiped before it is released. Rust does
        // not promise the bytes are not copied by a realloc, so this is a
        // mitigation, not a guarantee (documented in SSH-ON-WINDOWS.md §3).
        self.private_blob.fill(0);
    }
}

impl fmt::Debug for SshKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshKey")
            .field("ktype", &self.ktype)
            .field("public_blob_len", &self.public_blob.len())
            .field("private_blob", &"<redacted>")
            .field("comment", &self.comment)
            .finish()
    }
}

/// Generate a fresh ed25519 key in memory (feature `keygen`).
///
/// Convenience wrapper around [`SshKey::generate_ed25519`].
#[cfg(feature = "keygen")]
pub fn generate_ed25519(comment: &str) -> Result<SshKey> {
    SshKey::generate_ed25519(comment)
}

fn push_wrapped_body(pem: &mut String, body: &str) -> Result<()> {
    let length = body.len();
    let mut start = 0;
    while start < length {
        let end = (start + PEM_LINE_WIDTH).min(length);
        let line = body.get(start..end).ok_or(Error::Malformed {
            what: "PEM armor",
            reason: "armored body is not ASCII",
        })?;
        pem.push_str(line);
        pem.push('\n');
        start = end;
    }
    Ok(())
}

fn looks_armored(data: &[u8]) -> bool {
    let start = data
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .unwrap_or(data.len());
    data.get(start..)
        .is_some_and(|rest| rest.starts_with(b"-----BEGIN"))
}

fn decode_armor(data: &[u8]) -> Result<Vec<u8>> {
    let text = core::str::from_utf8(data).map_err(|_| Error::InvalidUtf8 {
        what: "OpenSSH private key armor",
    })?;
    let mut started = false;
    let mut ended = false;
    let mut body = String::with_capacity(text.len());
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if !started {
            if line == PEM_BEGIN {
                started = true;
                continue;
            }
            return Err(Error::Malformed {
                what: "PEM armor",
                reason: "missing -----BEGIN OPENSSH PRIVATE KEY-----",
            });
        }
        if line == PEM_END {
            ended = true;
            break;
        }
        if line.starts_with("-----") {
            return Err(Error::Malformed {
                what: "PEM armor",
                reason: "unexpected armor line inside the body",
            });
        }
        body.push_str(line);
    }
    if !started {
        return Err(Error::Malformed {
            what: "PEM armor",
            reason: "missing -----BEGIN OPENSSH PRIVATE KEY-----",
        });
    }
    if !ended {
        return Err(Error::Malformed {
            what: "PEM armor",
            reason: "missing -----END OPENSSH PRIVATE KEY-----",
        });
    }
    b64_decode(body.as_bytes())
}

fn random_u32() -> Result<u32> {
    let mut bytes = [0u8; 4];
    crate::sys::fill_random(&mut bytes)?;
    Ok(u32::from_be_bytes(bytes))
}

#[cfg(test)]
mod tests {
    // Tests may unwrap freely; the library must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    /// Deterministic key so wire-byte assertions are stable.
    fn fixed_key(comment: &str) -> SshKey {
        fixed_key_with(0, comment)
    }

    /// Deterministic key with a different seed, for "this is not that key" tests.
    fn fixed_key_with(seed_byte: u8, comment: &str) -> SshKey {
        let mut seed = [0u8; 32];
        for (index, byte) in seed.iter_mut().enumerate() {
            *byte = (index as u8) ^ seed_byte;
        }
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
        let public_key = signing_key.verifying_key().to_bytes();
        let mut private_blob = Vec::with_capacity(64);
        private_blob.extend_from_slice(&seed);
        private_blob.extend_from_slice(&public_key);
        SshKey {
            ktype: ED25519.to_string(),
            public_blob: proto::encode_public_blob(ED25519, &public_key).unwrap(),
            private_blob,
            comment: comment.to_string(),
        }
    }

    /// Build a container by hand, so tests can construct hostile variants.
    fn build_container(
        cipher: &str,
        kdf: &str,
        public_blob: &[u8],
        private_section: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(MAGIC);
        proto::push_str(&mut out, cipher).unwrap();
        proto::push_str(&mut out, kdf).unwrap();
        proto::push_string(&mut out, b"").unwrap();
        proto::push_uint32(&mut out, 1);
        proto::push_string(&mut out, public_blob).unwrap();
        proto::push_string(&mut out, private_section).unwrap();
        out
    }

    fn private_section(
        checkint1: u32,
        checkint2: u32,
        ktype: &str,
        public_key: &[u8],
        private_blob: &[u8],
        comment: &str,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        proto::push_uint32(&mut out, checkint1);
        proto::push_uint32(&mut out, checkint2);
        proto::push_str(&mut out, ktype).unwrap();
        proto::push_string(&mut out, public_key).unwrap();
        proto::push_string(&mut out, private_blob).unwrap();
        proto::push_str(&mut out, comment).unwrap();
        let padding = BLOCK_SIZE - out.len() % BLOCK_SIZE;
        for step in 0..padding {
            out.push(step as u8 + 1);
        }
        out
    }

    fn armor(container: &[u8]) -> String {
        let body = b64_encode(container);
        let mut pem = String::new();
        pem.push_str(PEM_BEGIN);
        pem.push('\n');
        push_wrapped_body(&mut pem, &body).unwrap();
        pem.push_str(PEM_END);
        pem.push('\n');
        pem
    }

    #[test]
    fn fixed_key_wire_shape() {
        let key = fixed_key("cmt");
        assert_eq!(key.ktype, "ssh-ed25519");
        assert_eq!(key.public_key().unwrap().len(), 32);
        assert_eq!(key.private_blob.len(), 64);
        assert_eq!(key.private_blob.get(32..), Some(key.public_key().unwrap()));
    }

    #[test]
    fn pem_roundtrip_preserves_everything() {
        let key = fixed_key("wsecret-selftest-roundtrip");
        let pem = key.to_openssh_private_key_pem().unwrap();
        let parsed = SshKey::from_openssh_private_key(pem.as_bytes()).unwrap();
        assert_eq!(parsed.ktype, key.ktype);
        assert_eq!(parsed.public_blob, key.public_blob);
        assert_eq!(parsed.private_blob, key.private_blob);
        assert_eq!(parsed.comment, key.comment);
    }

    #[test]
    fn pem_armor_is_what_openssh_expects() {
        let key = fixed_key("armor");
        let pem = key.to_openssh_private_key_pem().unwrap();
        let lines: Vec<&str> = pem.lines().collect();
        assert_eq!(lines.first().copied(), Some(PEM_BEGIN));
        assert_eq!(lines.last().copied(), Some(PEM_END));
        for body in &lines[1..lines.len() - 1] {
            assert!(!body.is_empty());
            assert!(body.len() <= PEM_LINE_WIDTH, "line too long: {body:?}");
        }
        assert!(pem.ends_with('\n'));
        // The body decodes and the container's private section is block-aligned.
        let body: String = lines[1..lines.len() - 1].concat();
        let container = b64_decode(body.as_bytes()).unwrap();
        assert!(container.starts_with(MAGIC));
    }

    #[test]
    fn armored_container_with_fixed_key_parses() {
        let key = fixed_key("armored-fixed");
        let public_key = key.public_key().unwrap();
        let section = private_section(
            0x1122_3344,
            0x1122_3344,
            ED25519,
            public_key,
            &key.private_blob,
            "armored-fixed",
        );
        let container = build_container(CIPHER_NONE, KDF_NONE, &key.public_blob, &section);
        let parsed = SshKey::from_openssh_private_key(armor(&container).as_bytes()).unwrap();
        assert_eq!(parsed.public_blob, key.public_blob);
        assert_eq!(parsed.private_blob, key.private_blob);
        assert_eq!(parsed.comment, "armored-fixed");
    }

    #[test]
    fn armored_keys_with_crlf_line_endings_parse() {
        let key = fixed_key("crlf");
        let pem = key.to_openssh_private_key_pem().unwrap();
        let crlf = pem.replace('\n', "\r\n");
        let parsed = SshKey::from_openssh_private_key(crlf.as_bytes()).unwrap();
        assert_eq!(parsed.private_blob, key.private_blob);
    }

    #[test]
    fn armored_and_binary_forms_parse_identically() {
        let key = fixed_key("binary");
        let pem = key.to_openssh_private_key_pem().unwrap();
        let body: String = pem
            .lines()
            .filter(|line| !line.starts_with("-----") && !line.is_empty())
            .collect();
        let binary = b64_decode(body.as_bytes()).unwrap();
        let from_binary = SshKey::from_openssh_private_key(&binary).unwrap();
        let from_pem = SshKey::from_openssh_private_key(pem.as_bytes()).unwrap();
        assert_eq!(from_binary.public_blob, from_pem.public_blob);
        assert_eq!(from_binary.private_blob, from_pem.private_blob);
    }

    #[test]
    fn container_padding_is_block_aligned() {
        for comment in ["", "x", "a longer comment that shifts the padding"] {
            let key = fixed_key(comment);
            let pem = key.to_openssh_private_key_pem().unwrap();
            let body: String = pem
                .lines()
                .filter(|line| !line.starts_with("-----") && !line.is_empty())
                .collect();
            let container = b64_decode(body.as_bytes()).unwrap();
            let mut reader = Reader::new(&container);
            reader.read_bytes(MAGIC.len()).unwrap(); // magic
            reader.read_string().unwrap(); // cipher
            reader.read_string().unwrap(); // kdf
            reader.read_string().unwrap(); // kdf options
            reader.read_u32().unwrap(); // count
            reader.read_string().unwrap(); // public blob
            let section = reader.read_string().unwrap();
            assert_eq!(section.len() % BLOCK_SIZE, 0, "comment {comment:?}");
        }
    }

    #[cfg(feature = "keygen")]
    #[test]
    fn generated_key_roundtrips_and_is_unique() {
        let first = SshKey::generate_ed25519("wsecret-selftest-a").unwrap();
        let second = SshKey::generate_ed25519("wsecret-selftest-b").unwrap();
        assert_ne!(first.public_blob, second.public_blob);
        let pem = first.to_openssh_private_key_pem().unwrap();
        let parsed = SshKey::from_openssh_private_key(pem.as_bytes()).unwrap();
        assert_eq!(parsed.private_blob, first.private_blob);
        assert_eq!(parsed.comment, "wsecret-selftest-a");
    }

    #[cfg(feature = "keygen")]
    #[test]
    fn generated_private_blob_signs_for_the_public_key() {
        use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};

        let key = SshKey::generate_ed25519("signer").unwrap();
        let seed: [u8; 32] = key.private_blob.get(..32).unwrap().try_into().unwrap();
        let signing = SigningKey::from_bytes(&seed);
        let public: [u8; 32] = key.public_key().unwrap().try_into().unwrap();
        assert_eq!(signing.verifying_key().to_bytes(), public);

        let message = b"wsecret selftest challenge";
        let signature = signing.sign(message);
        let verifying = VerifyingKey::from_bytes(&public).unwrap();
        verifying.verify(message, &signature).unwrap();
    }

    #[test]
    fn public_line_is_authorized_keys_format() {
        let key = fixed_key("user@host");
        let line = key.public_openssh_line();
        let mut parts = line.split(' ');
        assert_eq!(parts.next(), Some("ssh-ed25519"));
        let blob = parts.next().unwrap();
        assert_eq!(b64_decode(blob.as_bytes()).unwrap(), key.public_blob);
        assert_eq!(parts.next(), Some("user@host"));

        let key = fixed_key("");
        assert!(!key.public_openssh_line().ends_with(' '));
    }

    #[test]
    fn rejects_encrypted_container_with_actionable_error() {
        let key = fixed_key("encrypted");
        let public_key = key.public_key().unwrap();
        let section = private_section(1, 1, ED25519, public_key, &key.private_blob, "c");
        let container = build_container("aes256-ctr", "bcrypt", &key.public_blob, &section);
        let error = SshKey::from_openssh_private_key(&container).unwrap_err();
        match error {
            Error::EncryptedKey(ref cipher) => assert_eq!(cipher, "aes256-ctr"),
            other => panic!("unexpected error: {other}"),
        }
        let text = error.to_string();
        assert!(text.contains("ssh-keygen -p"), "unhelpful: {text}");
    }

    #[test]
    fn rejects_checkint_mismatch() {
        let key = fixed_key("bad-checkint");
        let public_key = key.public_key().unwrap();
        let section = private_section(7, 8, ED25519, public_key, &key.private_blob, "c");
        let container = build_container(CIPHER_NONE, KDF_NONE, &key.public_blob, &section);
        assert!(matches!(
            SshKey::from_openssh_private_key(&container),
            Err(Error::KeyIntegrity(_))
        ));
    }

    #[test]
    fn rejects_unsupported_key_types() {
        for ktype in [
            "ssh-rsa",
            "rsa-sha2-256",
            "ecdsa-sha2-nistp256",
            "ssh-dss",
            "sk-ssh-ed25519@openssh.com",
            "sk-ecdsa-sha2-nistp256@openssh.com",
        ] {
            let public_key = [3u8; 32];
            let public_blob = proto::encode_public_blob(ktype, &public_key).unwrap();
            let section = private_section(1, 1, ktype, &public_key, &[0u8; 64], "unsupported");
            let container = build_container(CIPHER_NONE, KDF_NONE, &public_blob, &section);
            let error = SshKey::from_openssh_private_key(&container).unwrap_err();
            match &error {
                Error::UnsupportedKeyType(found) => assert_eq!(found, ktype),
                other => panic!("unexpected error for {ktype}: {other}"),
            }
            assert!(error.to_string().contains("ssh-ed25519"));
        }
    }

    #[test]
    fn rejects_public_blob_that_lies_about_the_key() {
        let key = fixed_key("mismatch");
        let other = fixed_key_with(0x7f, "other");
        let public_key = key.public_key().unwrap();
        let section = private_section(1, 1, ED25519, public_key, &key.private_blob, "c");
        // Container claims `other`'s public blob, private section holds `key`.
        let container = build_container(CIPHER_NONE, KDF_NONE, &other.public_blob, &section);
        let error = SshKey::from_openssh_private_key(&container).unwrap_err();
        assert!(matches!(error, Error::KeyIntegrity(_)), "{error}");
    }

    #[test]
    fn rejects_private_blob_not_embedding_its_public_key() {
        let key = fixed_key("bad-priv");
        let public_key = key.public_key().unwrap();
        let mut private_blob = key.private_blob.clone();
        private_blob[63] ^= 0xff;
        let section = private_section(1, 1, ED25519, public_key, &private_blob, "c");
        let container = build_container(CIPHER_NONE, KDF_NONE, &key.public_blob, &section);
        assert!(matches!(
            SshKey::from_openssh_private_key(&container),
            Err(Error::KeyIntegrity(_))
        ));
    }

    #[test]
    fn rejects_garbage_inputs() {
        let cases: [&[u8]; 7] = [
            b"",
            b"not a key",
            b"-----BEGIN OPENSSH PRIVATE KEY-----\nnot base64!!!\n-----END OPENSSH PRIVATE KEY-----\n",
            b"-----BEGIN OPENSSH PRIVATE KEY-----\nZm9v\n",
            b"-----BEGIN RSA PRIVATE KEY-----\nZm9v\n-----END RSA PRIVATE KEY-----\n",
            b"openssh-key-v1\0",
            b"openssh-key-v1\0\x04none",
        ];
        for case in cases {
            let result = SshKey::from_openssh_private_key(case);
            assert!(result.is_err(), "accepted {case:?}");
        }
    }

    #[test]
    fn rejects_multi_key_containers() {
        let key = fixed_key("multi");
        let public_key = key.public_key().unwrap();
        let section = private_section(1, 1, ED25519, public_key, &key.private_blob, "c");
        let mut container = Vec::new();
        container.extend_from_slice(MAGIC);
        proto::push_str(&mut container, CIPHER_NONE).unwrap();
        proto::push_str(&mut container, KDF_NONE).unwrap();
        proto::push_string(&mut container, b"").unwrap();
        proto::push_uint32(&mut container, 2);
        proto::push_string(&mut container, &key.public_blob).unwrap();
        proto::push_string(&mut container, &section).unwrap();
        assert!(matches!(
            SshKey::from_openssh_private_key(&container),
            Err(Error::KeyIntegrity(_))
        ));
    }

    #[test]
    fn debug_redacts_the_private_blob() {
        let key = fixed_key("redaction");
        let text = format!("{key:?}");
        assert!(text.contains("<redacted>"));
        assert!(!text.contains("private_blob_len"));
        assert!(!text.contains("0, 1, 2"));
    }

    #[test]
    fn clone_keeps_key_material_usable() {
        let key = fixed_key("clone");
        let copy = key.clone();
        assert_eq!(copy.public_blob, key.public_blob);
        assert_eq!(copy.private_blob, key.private_blob);
    }
}
