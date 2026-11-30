//! **Live** integration test against the real Windows OpenSSH agent.
//!
//! Safety contract (see `PROJECT.md` §4 and `docs/SSH-ON-WINDOWS.md`):
//!
//! * the test adds exactly **one** throwaway ed25519 key, generated in memory,
//!   whose comment starts with `wsecret-selftest-`;
//! * it never enumerates, modifies or removes any other key;
//! * removal targets only that key's public blob and is repeated, best effort,
//!   from a `Drop` guard so a failed assertion cannot leave the key loaded;
//! * if the agent pipe is not reachable (service stopped, wrong path, access
//!   denied) the test prints `SKIP ...` and passes — a clean checkout on a
//!   machine without the agent must stay green.
//!
//! Run just this test with:
//! `cargo test -p wsecret-ssh --test live_agent -- --nocapture`

#![cfg(feature = "keygen")]
// Tests may unwrap freely; the library must not.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use wsecret_ssh::{proto, Agent, Error, SshKey};

/// Best-effort cleanup: removes our key even if a test assertion panics.
struct RemoveOnDrop {
    path: String,
    public_blob: Vec<u8>,
    armed: bool,
}

impl RemoveOnDrop {
    fn new(path: String, public_blob: Vec<u8>) -> Self {
        Self {
            path,
            public_blob,
            armed: true,
        }
    }

    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Ok(mut agent) = Agent::connect(&self.path) {
            let _ = agent.remove_identity(&self.public_blob);
        }
    }
}

/// A non-cryptographic unique tag: only used to make the comment identifiable in
/// `ssh-add -l` output. Removal is by public key blob, never by comment.
fn uuid_like() -> String {
    let mut bytes = [0u8; 16];
    for (index, chunk) in bytes.chunks_mut(8).enumerate() {
        let mut hasher = RandomState::new().build_hasher();
        hasher.write_u128(index as u128);
        hasher.write_u32(std::process::id());
        if let Ok(elapsed) = SystemTime::now().duration_since(UNIX_EPOCH) {
            hasher.write_u128(elapsed.as_nanos());
        }
        chunk.copy_from_slice(&hasher.finish().to_le_bytes());
    }
    // Version 4 / variant bits, purely cosmetic.
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8],
        bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

/// Reasons to skip: the endpoint is missing or the environment denies access.
fn skip_reason(error: &Error) -> Option<String> {
    match error {
        Error::AgentUnavailable(detail) => Some(detail.clone()),
        Error::Timeout { .. } => Some(format!("agent did not answer within the deadline: {error}")),
        Error::Transport { .. } => Some(format!("transport error: {error}")),
        Error::UnsupportedPlatform(_) => Some(format!("platform: {error}")),
        _ => None,
    }
}

#[test]
fn live_add_sign_verify_remove() {
    let path = wsecret_ssh::default_agent_path();
    let mut agent = match Agent::connect_default() {
        Ok(agent) => agent,
        Err(error) => {
            println!("SKIP live agent test: {error}");
            return;
        }
    };

    let baseline = match agent.identities() {
        Ok(identities) => identities,
        Err(error) => match skip_reason(&error) {
            Some(reason) => {
                println!("SKIP live agent test: {reason}");
                return;
            }
            None => panic!("the live agent answered with an unusable reply: {error}"),
        },
    };
    println!(
        "live agent at {path}: {} key(s) already loaded (left untouched)",
        baseline.len()
    );

    let comment = format!("wsecret-selftest-{}", uuid_like());
    let key = SshKey::generate_ed25519(&comment).expect("generate throwaway ed25519 key");
    assert!(
        key.comment.starts_with("wsecret-selftest-"),
        "self-test keys must be identifiable"
    );
    let guard = RemoveOnDrop::new(path.clone(), key.public_blob.clone());

    // 1. ADD_IDENTITY
    let started = Instant::now();
    agent
        .add_identity(&key)
        .expect("the agent should accept the throwaway ed25519 key");
    let add_time = started.elapsed();
    println!("1. SSH2_AGENTC_ADD_IDENTITY      ok in {add_time:?}");

    // 2. it must be listed
    let listed = agent.identities().expect("list identities after add");
    let ours = listed
        .iter()
        .find(|identity| identity.public_blob == key.public_blob)
        .expect("our throwaway key should be listed");
    assert_eq!(ours.comment, comment);
    println!(
        "2. SSH_AGENTC_REQUEST_IDENTITIES ok, ours listed ({} key(s) total)",
        listed.len()
    );

    // 3. it must actually sign, and the signature must verify
    let challenge = b"wsecret selftest challenge";
    let started = Instant::now();
    let signature_blob = agent
        .sign(&key.public_blob, challenge, 0)
        .expect("the agent should sign with the new key");
    let sign_time = started.elapsed();
    let (algorithm, signature_bytes) =
        proto::split_signature_blob(&signature_blob).expect("signature blob should parse");
    assert_eq!(algorithm, "ssh-ed25519");
    assert_eq!(signature_bytes.len(), 64);

    let public: [u8; 32] = key
        .public_key()
        .expect("public key")
        .try_into()
        .expect("ed25519 public key is 32 bytes");
    let verifying = VerifyingKey::from_bytes(&public).expect("valid ed25519 public key");
    let signature = Signature::from_slice(signature_bytes).expect("valid ed25519 signature");
    verifying
        .verify(challenge, &signature)
        .expect("the agent's signature must verify against the public key");
    println!("3. SSH_AGENTC_SIGN_REQUEST        ok, ed25519 signature verified in {sign_time:?}");

    // 4. remove exactly our key
    let started = Instant::now();
    agent
        .remove_identity(&key.public_blob)
        .expect("the agent should remove our throwaway key");
    let remove_time = started.elapsed();
    let after = agent.identities().expect("list identities after remove");
    assert!(
        !after
            .iter()
            .any(|identity| identity.public_blob == key.public_blob),
        "our key must be gone"
    );
    assert_eq!(
        after.len(),
        baseline.len(),
        "the agent key count must return to its baseline"
    );
    println!("4. SSH2_AGENTC_REMOVE_IDENTITY   ok in {remove_time:?}");
    guard.disarm();

    // The 20 ms target from PROJECT.md §4 is about add/remove round-trips; keep
    // a loose sanity bound so a pathological machine does not make this flaky.
    for (label, elapsed) in [
        ("add", add_time),
        ("sign", sign_time),
        ("remove", remove_time),
    ] {
        assert!(
            elapsed < Duration::from_secs(2),
            "{label} took {elapsed:?}, far above the expected latency"
        );
    }

    println!("LIVE TEST PASSED: add {add_time:?}, sign {sign_time:?}, remove {remove_time:?}");
}
