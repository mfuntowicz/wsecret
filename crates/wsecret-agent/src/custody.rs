//! In-memory Ed25519 custody and protocol dispatch.

use core::fmt;

use ed25519_dalek::{Signer, SigningKey};
use wsecret_ssh::proto::{self, Identity, Request};
use wsecret_ssh::SshKey;

/// The loaded Ed25519 keys, shared by native connection workers.
///
/// `SigningKey` owns and zeroizes its secret seed on drop. No private key is
/// cloned for listing, removal or request logging.
#[derive(Default)]
pub struct KeyStore {
    keys: Vec<HeldKey>,
}

struct HeldKey {
    signing: SigningKey,
    public_blob: Vec<u8>,
    comment: String,
}

impl HeldKey {
    fn new(key: SshKey) -> Option<Self> {
        let public_key = key.public_key().ok()?;
        let seed: &[u8; 32] = key.private_blob.get(..32)?.try_into().ok()?;
        let signing = SigningKey::from_bytes(seed);
        // SshKey::validate checks the embedded public half. This second check
        // binds the seed itself to the advertised public key, so a malformed add
        // can never create an identity whose signatures fail verification.
        if signing.verifying_key().to_bytes().as_slice() != public_key {
            return None;
        }
        Some(Self {
            signing,
            public_blob: key.public_blob.clone(),
            comment: key.comment.clone(),
        })
    }

    fn identity(&self) -> Identity {
        Identity {
            public_blob: self.public_blob.clone(),
            comment: self.comment.clone(),
        }
    }
}

impl fmt::Debug for KeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyStore")
            .field("loaded_keys", &self.keys.len())
            .field("key_material", &"<redacted>")
            .finish()
    }
}

impl KeyStore {
    /// Construct an empty agent key store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of loaded keys.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether no keys are loaded.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Execute one decoded request and return its unframed response payload.
    ///
    /// Unknown keys, unsupported messages, inconsistent private keys and
    /// over-sized replies are ordinary `SSH_AGENT_FAILURE` responses. Codec
    /// failures that prevent a valid response are returned to the connection.
    pub fn dispatch(&mut self, request: Request) -> wsecret_ssh::Result<Vec<u8>> {
        match request {
            Request::Identities => {
                let identities: Vec<_> = self.keys.iter().map(HeldKey::identity).collect();
                match proto::encode_identities_response(&identities) {
                    Ok(response) => Ok(response),
                    Err(_) => Ok(failure()),
                }
            }
            Request::AddIdentity(key) => {
                if self.keys.len() >= proto::MAX_IDENTITIES as usize
                    && !self
                        .keys
                        .iter()
                        .any(|held| held.public_blob == key.public_blob)
                {
                    return Ok(failure());
                }
                let Some(held) = HeldKey::new(key) else {
                    return Ok(failure());
                };
                if let Some(index) = self
                    .keys
                    .iter()
                    .position(|existing| existing.public_blob == held.public_blob)
                {
                    self.keys[index] = held;
                } else {
                    self.keys.push(held);
                }
                Ok(success())
            }
            Request::RemoveIdentity(public_blob) => {
                let Some(index) = self
                    .keys
                    .iter()
                    .position(|held| held.public_blob == public_blob)
                else {
                    return Ok(failure());
                };
                let removed = self.keys.remove(index);
                drop(removed);
                Ok(success())
            }
            Request::Sign {
                public_blob,
                data,
                flags: _,
            } => {
                let Some(held) = self
                    .keys
                    .iter()
                    .find(|held| held.public_blob == public_blob)
                else {
                    return Ok(failure());
                };
                let Ok(signature) = held.signing.try_sign(&data) else {
                    return Ok(failure());
                };
                let mut blob = Vec::with_capacity(4 + "ssh-ed25519".len() + 4 + 64);
                proto::push_str(&mut blob, "ssh-ed25519")?;
                proto::push_string(&mut blob, &signature.to_bytes())?;
                proto::encode_sign_response(&blob)
            }
            Request::Unknown(_) => Ok(failure()),
        }
    }
}

fn success() -> Vec<u8> {
    vec![proto::SSH_AGENT_SUCCESS]
}

fn failure() -> Vec<u8> {
    vec![proto::SSH_AGENT_FAILURE]
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    use super::*;

    fn key(seed_byte: u8, comment: &str) -> SshKey {
        let seed = [seed_byte; 32];
        let signing = SigningKey::from_bytes(&seed);
        let public = signing.verifying_key().to_bytes();
        let mut private_blob = seed.to_vec();
        private_blob.extend_from_slice(&public);
        SshKey {
            ktype: "ssh-ed25519".to_string(),
            public_blob: proto::encode_public_blob("ssh-ed25519", &public).unwrap(),
            private_blob,
            comment: comment.to_string(),
        }
    }

    #[test]
    fn add_list_sign_remove_is_one_complete_lifecycle() {
        let key = key(7, "lifecycle");
        let public_blob = key.public_blob.clone();
        let public_key = key.public_key().unwrap().to_vec();
        let mut store = KeyStore::new();

        assert_eq!(
            store.dispatch(Request::AddIdentity(key)).unwrap(),
            success()
        );
        assert_eq!(store.len(), 1);
        let listed = match store.dispatch(Request::Identities).unwrap().as_slice() {
            [proto::SSH_AGENT_IDENTITIES_ANSWER, rest @ ..] => {
                let mut payload = vec![proto::SSH_AGENT_IDENTITIES_ANSWER];
                payload.extend_from_slice(rest);
                proto::decode_response(&payload).unwrap()
            }
            _ => panic!("wrong list response"),
        };
        let proto::Response::Identities(identities) = listed else {
            panic!("wrong list response");
        };
        assert_eq!(identities.len(), 1);
        assert_eq!(identities[0].public_blob, public_blob);
        assert_eq!(identities[0].comment, "lifecycle");

        let challenge = b"stock OpenSSH challenge shape";
        let response = store
            .dispatch(Request::Sign {
                public_blob: public_blob.clone(),
                data: wsecret_core::Zeroizing::new(challenge.to_vec()),
                flags: 0,
            })
            .unwrap();
        let proto::Response::Signature(blob) = proto::decode_response(&response).unwrap() else {
            panic!("wrong sign response");
        };
        let (algorithm, signature) = proto::split_signature_blob(&blob).unwrap();
        assert_eq!(algorithm, "ssh-ed25519");
        let verifying = VerifyingKey::from_bytes(&public_key.try_into().unwrap()).unwrap();
        verifying
            .verify(
                challenge,
                &Signature::from_bytes(&signature.try_into().unwrap()),
            )
            .unwrap();

        assert_eq!(
            store
                .dispatch(Request::RemoveIdentity(public_blob.clone()))
                .unwrap(),
            success()
        );
        assert!(store.is_empty());
        assert_eq!(
            store
                .dispatch(Request::Sign {
                    public_blob,
                    data: wsecret_core::Zeroizing::new(challenge.to_vec()),
                    flags: 0,
                })
                .unwrap(),
            failure()
        );
    }

    #[test]
    fn seed_must_actually_match_the_advertised_public_key() {
        let mut key = key(9, "mismatch");
        key.private_blob[..32].fill(10);
        let mut store = KeyStore::new();
        assert_eq!(
            store.dispatch(Request::AddIdentity(key)).unwrap(),
            failure()
        );
        assert!(store.is_empty());
    }

    #[test]
    fn missing_keys_unknown_messages_and_second_remove_fail_cleanly() {
        let key = key(11, "absent");
        let mut store = KeyStore::new();
        assert_eq!(
            store
                .dispatch(Request::RemoveIdentity(key.public_blob.clone()))
                .unwrap(),
            failure()
        );
        assert_eq!(store.dispatch(Request::Unknown(25)).unwrap(), failure());
        store.dispatch(Request::AddIdentity(key.clone())).unwrap();
        store
            .dispatch(Request::RemoveIdentity(key.public_blob.clone()))
            .unwrap();
        assert_eq!(
            store
                .dispatch(Request::RemoveIdentity(key.public_blob.clone()))
                .unwrap(),
            failure()
        );
    }

    #[test]
    fn diagnostics_are_redacted() {
        let key = key(12, "not-for-logs");
        let request = format!("{:?}", Request::AddIdentity(key.clone()));
        assert!(!request.contains("not-for-logs"));
        assert!(request.contains("redacted"));
        let store = format!("{:?}", KeyStore::new());
        assert!(store.contains("redacted"));
    }
}
