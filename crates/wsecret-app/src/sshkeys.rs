//! The store's SSH-key entry format, and the public half of it.
//!
//! `docs/SSH-ON-WINDOWS.md` §5 fixes the layout: an entry whose secret is exactly
//! the body of `SSH2_AGENTC_ADD_IDENTITY`
//!
//! ```text
//! string  key type    ("ssh-ed25519")
//! string  public key  (32 bytes)
//! string  private key (64 bytes, seed || public key)
//! string  comment
//! ```
//!
//! so that loading a key is a replay into the pipe with no parsing at all. The
//! same shape is how the SSH page recognises stored keys: anything else is a
//! normal secret and is not listed there.
//!
//! [`StoredSshKey`] keeps the private half in a zeroizing buffer, has a redacting
//! [`Debug`], and is only ever constructed on a background thread — the UI thread
//! only ever sees [`PublicKeyRow`], which is public data.

use core::fmt;

use wsecret_core::Zeroizing;
use wsecret_ssh::{proto, SshKey};

/// The only key type v1 stores (`docs/DEVIATIONS.md` D7).
pub const KEY_TYPE: &str = "ssh-ed25519";

/// One stored SSH key, private half included.
pub struct StoredSshKey {
    ktype: String,
    public_blob: Vec<u8>,
    private_blob: Zeroizing<Vec<u8>>,
    comment: String,
}

impl StoredSshKey {
    /// Encode a generated or imported key into the bytes the store holds.
    pub fn encode(key: &SshKey) -> Result<Zeroizing<Vec<u8>>, String> {
        let public_key = key
            .public_key()
            .map_err(|error| format!("the key's public half is unusable: {error}"))?;
        let mut body = proto::encode_add_identity(
            &key.ktype,
            public_key,
            &key.private_blob,
            &key.comment,
            None,
        )
        .map_err(|error| format!("could not encode the key: {error}"))?;
        // Drop the leading message type: the entry is the body only.
        if body.is_empty() {
            return Err("could not encode the key: empty body".to_string());
        }
        body.remove(0);
        Ok(Zeroizing::new(body))
    }

    /// Parse a stored entry's secret, rejecting anything that is not an ed25519
    /// agent identity in the expected shape.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let mut reader = proto::Reader::new(bytes);
        let ktype = reader
            .read_utf8()
            .map_err(|_| "the key type field is malformed".to_string())?
            .to_string();
        if ktype != KEY_TYPE {
            return Err(format!("unsupported key type {ktype}"));
        }
        let public_key = reader
            .read_string()
            .map_err(|_| "the public key field is malformed".to_string())?;
        let private_blob = reader
            .read_string()
            .map_err(|_| "the private key field is malformed".to_string())?;
        let comment = reader
            .read_string()
            .map_err(|_| "the comment field is malformed".to_string())?;
        reader
            .finish()
            .map_err(|_| "trailing bytes after the key".to_string())?;
        if public_key.len() != 32 {
            return Err("an ed25519 public key must be 32 bytes".to_string());
        }
        if private_blob.len() != 64 {
            return Err("an ed25519 private key must be 64 bytes".to_string());
        }
        if private_blob.get(32..) != Some(public_key) {
            return Err("the private key does not embed its public key".to_string());
        }
        Ok(Self {
            ktype,
            public_blob: proto::encode_public_blob(KEY_TYPE, public_key)
                .map_err(|error| format!("could not encode the public key: {error}"))?,
            private_blob: Zeroizing::new(private_blob.to_vec()),
            comment: String::from_utf8_lossy(comment).into_owned(),
        })
    }

    /// The key in the shape [`wsecret_ssh::Agent::add_identity`] wants.
    ///
    /// The returned `SshKey` holds its own copy of the private blob and wipes it
    /// on drop (its `Drop` is best effort; the [`Zeroizing`] original in `self`
    /// is the copy we control).
    pub fn to_ssh_key(&self) -> SshKey {
        SshKey {
            ktype: self.ktype.clone(),
            public_blob: self.public_blob.clone(),
            private_blob: self.private_blob.to_vec(),
            comment: self.comment.clone(),
        }
    }

    /// The agent's handle for this key (public data).
    pub fn public_blob(&self) -> &[u8] {
        &self.public_blob
    }

    /// `ssh-ed25519 AAAA… comment`, the `authorized_keys` form.
    pub fn public_line(&self) -> String {
        self.to_ssh_key().public_openssh_line()
    }
}

impl fmt::Debug for StoredSshKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StoredSshKey")
            .field("ktype", &self.ktype)
            .field("comment", &self.comment)
            .field("public_blob_len", &self.public_blob.len())
            .field("private_blob", &"<redacted>")
            .finish()
    }
}

/// One row of the SSH page: a stored key, public half only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKeyRow {
    /// The entry name in the store.
    pub name: String,
    /// `ssh-ed25519 AAAA… comment`.
    pub public_line: String,
    /// Whether the agent currently holds this key.
    pub loaded: bool,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    fn sample() -> SshKey {
        SshKey::generate_ed25519("wsecret-app-test").unwrap()
    }

    #[test]
    fn round_trips_through_the_store_form() {
        let key = sample();
        let encoded = StoredSshKey::encode(&key).unwrap();
        let parsed = StoredSshKey::parse(&encoded).unwrap();
        assert_eq!(parsed.public_blob(), key.public_blob.as_slice());
        assert_eq!(parsed.to_ssh_key().comment, "wsecret-app-test");
        assert!(parsed.public_line().starts_with("ssh-ed25519 AAAA"));
    }

    #[test]
    fn debug_never_prints_the_private_half() {
        let key = sample();
        let encoded = StoredSshKey::encode(&key).unwrap();
        let parsed = StoredSshKey::parse(&encoded).unwrap();
        let rendered = format!("{parsed:?}");
        let private = String::from_utf8_lossy(&key.private_blob).into_owned();
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains(&private));
    }

    #[test]
    fn rejects_anything_that_is_not_an_ed25519_identity() {
        assert!(StoredSshKey::parse(b"hunter2").is_err());
        assert!(StoredSshKey::parse(&[]).is_err());
        // A well-formed container for another key type is rejected by name.
        let mut wrong = Vec::new();
        proto::push_str(&mut wrong, "ssh-rsa").unwrap();
        assert!(StoredSshKey::parse(&wrong).is_err());
    }
}
