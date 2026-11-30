//! Disposable real-device L3 evidence. Never uses an existing store/credential.

#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use wsecret_agent::{
    probe_hello, CredentialRemoval, Error, HelloAgent, HelloStoreConfig, StoreBinding,
};
use wsecret_ssh::{proto, SshKey};

#[test]
fn hello_capability_probe_never_substitutes_a_lower_tier() {
    match probe_hello() {
        Ok(capability) => {
            assert!(capability.configured);
            assert_ne!(capability.owner_id, [0; 32]);
        }
        Err(
            Error::VbsUnsupported
            | Error::HelloBindingUnsupported
            | Error::HelloBindingUnavailable
            | Error::HelloNotConfigured
            | Error::HelloFailed { .. },
        ) => {}
        Err(error) => panic!("unexpected Hello capability failure: {error}"),
    }
}

struct Cleanup {
    config: HelloStoreConfig,
    armed: bool,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        if self.armed {
            let _ignored = HelloAgent::remove_enrollment(&self.config);
        }
        let _ignored = std::fs::remove_file(&self.config.sidecar_path);
        let mut temp = self.config.sidecar_path.as_os_str().to_os_string();
        temp.push(".tmp");
        let _ignored = std::fs::remove_file(PathBuf::from(temp));
    }
}

#[test]
#[ignore = "requires WSECRET_TEST_ENCLAVE_IMAGE and interactive disposable Windows Hello"]
fn real_hello_enroll_restart_sign_tamper_and_remove() {
    let image = std::env::var_os("WSECRET_TEST_ENCLAVE_IMAGE")
        .expect("set WSECRET_TEST_ENCLAVE_IMAGE to a disposable test-signed image");
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let sidecar = std::env::temp_dir().join(format!(
        "wsecret-agent-device-{}-{nonce}.agent.hello",
        std::process::id()
    ));
    let config = HelloStoreConfig::new(sidecar, StoreBinding::new([0x51; 32], 100_000));
    let mut cleanup = Cleanup {
        config: config.clone(),
        armed: true,
    };
    let key = SshKey::generate_ed25519("disposable-real-hello-device").unwrap();
    let agent = HelloAgent::enroll(
        std::path::Path::new(&image),
        &config,
        std::slice::from_ref(&key),
    )
    .expect("candidate enrollment/fresh unlock did not complete");
    assert!(agent.is_unlocked());
    drop(agent);

    let agent = HelloAgent::open(std::path::Path::new(&image), &config)
        .expect("public manifest recovery failed");
    assert!(!agent.is_unlocked());
    let listed = agent.dispatch(proto::Request::Identities).unwrap();
    let proto::Response::Identities(identities) = proto::decode_response(&listed).unwrap() else {
        panic!("manifest listing did not return identities");
    };
    assert_eq!(identities.len(), 1);
    assert_eq!(identities[0].public_blob, key.public_blob);
    assert!(!agent.is_unlocked(), "listing must not unseal or prompt");

    for challenge in [
        b"first exact device payload".as_slice(),
        b"second exact device payload".as_slice(),
    ] {
        let response = agent
            .dispatch(proto::Request::Sign {
                public_blob: key.public_blob.clone(),
                data: challenge.to_vec(),
                flags: 0,
            })
            .unwrap();
        let proto::Response::Signature(blob) = proto::decode_response(&response).unwrap() else {
            panic!("interactive Hello sign was refused");
        };
        let (algorithm, signature) = proto::split_signature_blob(&blob).unwrap();
        assert_eq!(algorithm, "ssh-ed25519");
        let public: [u8; 32] = key.public_key().unwrap().try_into().unwrap();
        VerifyingKey::from_bytes(&public)
            .unwrap()
            .verify(
                challenge,
                &Signature::from_bytes(&signature.try_into().unwrap()),
            )
            .unwrap();
    }
    drop(agent);

    let mut wrong = config.clone();
    wrong.store = StoreBinding::new([0x52; 32], 100_000);
    assert!(matches!(
        HelloAgent::open(std::path::Path::new(&image), &wrong),
        Err(Error::WrongStore)
    ));

    // The final sidecar field is the sealed blob. Public recovery still works,
    // but a protected operation must fail closed without emitting a signature.
    let mut bytes = std::fs::read(&config.sidecar_path).unwrap();
    let last = bytes.last_mut().unwrap();
    *last ^= 1;
    std::fs::write(&config.sidecar_path, bytes).unwrap();
    let agent = HelloAgent::open(std::path::Path::new(&image), &config).unwrap();
    let response = agent
        .dispatch(proto::Request::Sign {
            public_blob: key.public_blob.clone(),
            data: b"tampered seal must fail".to_vec(),
            flags: 0,
        })
        .unwrap();
    assert_eq!(response, vec![proto::SSH_AGENT_FAILURE]);
    drop(agent);

    let removed = HelloAgent::remove_enrollment(&config).unwrap();
    assert!(matches!(
        removed.credential,
        CredentialRemoval::Deleted | CredentialRemoval::AlreadyGone
    ));
    cleanup.armed = false;
}
