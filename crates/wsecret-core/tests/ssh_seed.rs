#![cfg(all(windows, feature = "ssh-seed"))]

use std::cell::RefCell;
use std::process::Command;
use std::sync::{Once, mpsc};
use std::time::Duration;

use base64ct::{Base64, Encoding as _};
use crypto_bigint::BoxedUint;
use libcrux_ml_dsa::{ml_dsa_44, ml_dsa_87};
use p384::ecdsa::signature::Verifier as _;
use sha2_011::{Digest as _, Sha256, Sha512};
use wsecret_core::ssh_seed::{
    Algorithm, SeedIdentity, generate_seed, public_key, with_private_key,
};
use wsecret_core::{Error, SecretBytes};

const NAMES: &[&[u8]] = &[b"core", b"seed"];
const DATA: &[u8] = b"SSH session and exchange hash";

thread_local! {
    // Libtest uses a fresh thread even for sequential tests. Keep each
    // thread's registration alive until that thread exits.
    static REGISTRATION: RefCell<Option<wsecret_core::windows::security::RegisteredThread>> =
        const { RefCell::new(None) };
}

fn init() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        libhydrogen_sys::init();
        wsecret_core::windows::security::init_process_protection().expect("process protection");
    });
    REGISTRATION.with(|registration| {
        if registration.borrow().is_none() {
            *registration.borrow_mut() = Some(
                wsecret_core::windows::security::register_hardened_thread()
                    .expect("register test thread"),
            );
        }
    });
}

fn fixed_seed() -> SecretBytes {
    SecretBytes::from_slice(&[0x42; 32]).unwrap()
}

fn activate(algorithm: Algorithm) -> SeedIdentity {
    init();
    SeedIdentity::activate(&fixed_seed(), algorithm, NAMES).expect("activate")
}

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn take(&mut self, len: usize) -> &'a [u8] {
        let out = &self.bytes[self.offset..self.offset + len];
        self.offset += len;
        out
    }

    fn u32(&mut self) -> u32 {
        u32::from_be_bytes(self.take(4).try_into().unwrap())
    }

    fn string(&mut self) -> &'a [u8] {
        let len = self.u32() as usize;
        self.take(len)
    }

    fn done(&self) -> bool {
        self.offset == self.bytes.len()
    }
}

fn signature_parts(blob: &[u8]) -> (&[u8], &[u8]) {
    let mut reader = Reader::new(blob);
    let kind = reader.string();
    let body = reader.string();
    assert!(reader.done());
    (kind, body)
}

fn public_parts(identity: &SeedIdentity) -> &[u8] {
    let mut reader = Reader::new(identity.public_blob());
    reader.string();
    reader.string()
}

fn composite(label: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = b"CompositeAlgorithmSignatures2025".to_vec();
    out.extend_from_slice(label);
    out.push(0);
    out.extend_from_slice(&Sha512::digest(data));
    out
}

fn read_mpint(reader: &mut Reader<'_>) -> [u8; 48] {
    let bytes = reader.string();
    assert!((1..=49).contains(&bytes.len()));
    if bytes.len() > 1 && bytes[0] == 0 {
        assert_ne!(bytes[1] & 0x80, 0, "nonminimal mpint");
    }
    assert_eq!(bytes[0] & 0x80, 0, "negative mpint");
    let mut out = [0u8; 48];
    let start = usize::from(bytes.len() == 49);
    out[48 - (bytes.len() - start)..].copy_from_slice(&bytes[start..]);
    out
}

#[test]
fn generate_is_exactly_32_bytes_and_other_lengths_are_rejected() {
    init();
    assert_eq!(generate_seed().expect("generate").len(), 32);
    for len in [31, 33, 64] {
        let seed = SecretBytes::from_slice(&vec![0x5a; len]).unwrap();
        assert!(matches!(
            public_key(&seed, Algorithm::P384, NAMES, b""),
            Err(Error::Crypto)
        ));
        assert!(matches!(
            SeedIdentity::activate(&seed, Algorithm::P384, NAMES),
            Err(Error::Crypto)
        ));
        let mut called = false;
        let result = with_private_key(&seed, Algorithm::P384, NAMES, b"", |_| {
            called = true;
            Ok(())
        });
        assert!(matches!(result, Err(Error::Crypto)));
        assert!(!called, "invalid seeds never reach the export writer");
    }
}

#[test]
fn public_lines_match_the_portable_crate_for_every_profile() {
    init();
    let seed = fixed_seed();
    for algorithm in Algorithm::ALL {
        let actual = public_key(&seed, algorithm, NAMES, b"display comment").expect("public");
        let mut expected = Vec::new();
        wsecret_seed::public_line_into(
            seed.as_slice().try_into().unwrap(),
            algorithm,
            NAMES,
            b"display comment",
            &mut expected,
        )
        .unwrap();
        assert_eq!(actual, expected, "{algorithm}");
    }
}

fn decode_private(pem: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let text = std::str::from_utf8(pem).unwrap();
    assert!(text.starts_with(concat!("-----BEGIN OPENSSH ", "PRIVATE KEY-----\n")));
    assert!(text.lines().all(|line| line.len() <= 70));
    let encoded: String = text
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let raw = Base64::decode_vec(&encoded).unwrap();
    let mut reader = Reader::new(&raw);
    assert_eq!(reader.take(15), b"openssh-key-v1\0");
    assert_eq!(reader.string(), b"none");
    assert_eq!(reader.string(), b"none");
    assert_eq!(reader.string(), b"");
    assert_eq!(reader.u32(), 1);
    let public = reader.string().to_vec();
    let private = reader.string().to_vec();
    assert!(reader.done());
    (public, private)
}

#[test]
fn private_export_uses_the_guard_and_matching_fresh_checkints() {
    init();
    let seed = fixed_seed();
    let mut exports = Vec::new();
    for _ in 0..2 {
        let mut pem = Vec::new();
        with_private_key(&seed, Algorithm::P384, NAMES, b"export comment", |bytes| {
            pem.extend_from_slice(bytes);
            Ok(())
        })
        .expect("private export");
        exports.push(pem);
    }

    let mut expected_public = Vec::new();
    wsecret_seed::public_blob_into(&[0x42; 32], Algorithm::P384, NAMES, &mut expected_public)
        .unwrap();
    let (public_a, private_a) = decode_private(&exports[0]);
    let (public_b, private_b) = decode_private(&exports[1]);
    assert_eq!(public_a, expected_public);
    assert_eq!(public_b, expected_public);
    let check_a = u32::from_be_bytes(private_a[..4].try_into().unwrap());
    assert_eq!(private_a[..4], private_a[4..8]);
    let check_b = u32::from_be_bytes(private_b[..4].try_into().unwrap());
    assert_eq!(private_b[..4], private_b[4..8]);
    assert_ne!(
        check_a, check_b,
        "each export draws a fresh OS-random checkint"
    );
}

#[test]
fn hybrid44_signature_components_verify_independently() {
    let identity = activate(Algorithm::Mldsa44Ed25519);
    let signature = identity.sign(DATA, 0).expect("sign");
    let (kind, body) = signature_parts(&signature);
    assert_eq!(kind, b"ssh-mldsa44-ed25519");
    assert_eq!(body.len(), 2420 + 64);
    let parts = public_parts(&identity);
    assert_eq!(parts.len(), 1312 + 32);
    let label = b"COMPSIG-MLDSA44-Ed25519-SHA512";
    let message = composite(label, DATA);
    let verification_key =
        ml_dsa_44::MLDSA44VerificationKey::new(parts[..1312].try_into().unwrap());
    let ml_signature = ml_dsa_44::MLDSA44Signature::new(body[..2420].try_into().unwrap());
    ml_dsa_44::verify(&verification_key, &message, label, &ml_signature).unwrap();
    assert!(ml_dsa_44::verify(&verification_key, &message, b"", &ml_signature).is_err());
    let ed_key =
        ed25519_dalek::VerifyingKey::from_bytes(parts[1312..].try_into().unwrap()).unwrap();
    let ed_signature = ed25519_dalek::Signature::from_bytes(&body[2420..].try_into().unwrap());
    ed_key.verify_strict(&message, &ed_signature).unwrap();
    assert!(
        ed_key
            .verify_strict(&composite(label, b"changed"), &ed_signature)
            .is_err()
    );
    assert!(matches!(identity.sign(DATA, 2), Err(Error::Crypto)));
}

#[test]
fn hybrid87_signature_components_verify_independently() {
    let identity = activate(Algorithm::Mldsa87P384);
    let signature = identity.sign(DATA, 0).expect("sign");
    let (kind, body) = signature_parts(&signature);
    assert_eq!(kind, b"ssh-mldsa87-p384");
    let parts = public_parts(&identity);
    assert_eq!(parts.len(), 2592 + 4 + 97);
    assert_eq!(
        u32::from_be_bytes(parts[2592..2596].try_into().unwrap()),
        97
    );
    let label = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";
    let message = composite(label, DATA);
    let verification_key =
        ml_dsa_87::MLDSA87VerificationKey::new(parts[..2592].try_into().unwrap());
    let ml_signature = ml_dsa_87::MLDSA87Signature::new(body[..4627].try_into().unwrap());
    ml_dsa_87::verify(&verification_key, &message, label, &ml_signature).unwrap();
    assert!(ml_dsa_87::verify(&verification_key, &message, b"wrong", &ml_signature).is_err());

    let mut reader = Reader::new(&body[4627..]);
    let r = read_mpint(&mut reader);
    let s = read_mpint(&mut reader);
    assert!(reader.done());
    let signature = p384::ecdsa::Signature::from_scalars(r, s).unwrap();
    let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(&parts[2596..]).unwrap();
    key.verify(&message, &signature).unwrap();
    assert!(
        key.verify(&composite(label, b"changed"), &signature)
            .is_err()
    );
    assert!(matches!(identity.sign(DATA, 4), Err(Error::Crypto)));
}

#[test]
fn standalone_p384_signs_the_plain_request() {
    let identity = activate(Algorithm::P384);
    let signer: &dyn wsecret_core::windows::seed_agent::SeedAgentSigner = &identity;
    let signature = signer.sign(DATA, 0).expect("sign");
    let (kind, body) = signature_parts(&signature);
    assert_eq!(kind, b"ecdsa-sha2-nistp384");
    let mut reader = Reader::new(body);
    let r = read_mpint(&mut reader);
    let s = read_mpint(&mut reader);
    assert!(reader.done());
    let signature = p384::ecdsa::Signature::from_scalars(r, s).unwrap();
    let mut public = Reader::new(signer.public_blob());
    public.string();
    assert_eq!(public.string(), b"nistp384");
    let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(public.string()).unwrap();
    key.verify(DATA, &signature).unwrap();
    assert!(key.verify(b"changed", &signature).is_err());
    let error = signer.sign(DATA, 1).expect_err("invalid flags");
    assert_eq!(error.to_string(), "seed signing failed");
}

#[test]
fn rsa_signs_both_sha2_flags_and_rejects_every_other_flag() {
    let identity = activate(Algorithm::Rsa4096);
    let mut public = Reader::new(identity.public_blob());
    assert_eq!(public.string(), b"ssh-rsa");
    assert_eq!(public.string(), &[1, 0, 1]);
    let n = public.string();
    assert!(public.done());
    let n = n.strip_prefix(&[0]).unwrap_or(n);
    let public = rsa::PublicKey::new(
        BoxedUint::from_be_slice(n, 4096).unwrap(),
        BoxedUint::from(65_537u64),
    )
    .unwrap();
    for (flags, kind) in [
        (2, b"rsa-sha2-256".as_slice()),
        (4, b"rsa-sha2-512".as_slice()),
    ] {
        let signature = identity.sign(DATA, flags).expect("sign");
        let (actual_kind, body) = signature_parts(&signature);
        assert_eq!(actual_kind, kind);
        assert_eq!(body.len(), 512);
        match flags {
            2 => public.pkcs1v15_verify::<Sha256>(DATA, body).unwrap(),
            4 => public.pkcs1v15_verify::<Sha512>(DATA, body).unwrap(),
            _ => unreachable!(),
        }
    }
    for flags in [0, 1, 3, 6, 8, u32::MAX] {
        assert!(matches!(identity.sign(DATA, flags), Err(Error::Crypto)));
    }
}

#[test]
fn revocation_erases_access_and_preserves_only_the_public_identity() {
    let identity = activate(Algorithm::P384);
    let public = identity.public_blob().to_vec();
    assert!(!identity.is_revoked());
    identity.revoke();
    identity.revoke();
    assert!(identity.is_revoked());
    assert_eq!(identity.public_blob(), public);
    assert!(matches!(identity.sign(DATA, 0), Err(Error::Locked)));
}

#[test]
fn core_poison_refuses_signing_in_an_isolated_process() {
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "poisoned_core_helper",
            "--ignored",
            "--test-threads=1",
        ])
        .env("WSECRET_CORE_SEED_POISON_HELPER", "1")
        .output()
        .expect("run poison helper");
    assert!(
        output.status.success(),
        "helper failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
#[ignore]
fn poisoned_core_helper() {
    if std::env::var_os("WSECRET_CORE_SEED_POISON_HELPER").is_none() {
        return;
    }
    let identity = activate(Algorithm::P384);
    let (started_tx, started_rx) = mpsc::channel();
    let worker = wsecret_core::windows::security::spawn_hardened_thread(move || {
        let seed = fixed_seed();
        started_tx.send(()).unwrap();
        // RSA's prime search keeps the acquisition open while the main thread
        // introduces a deliberately unregistered live thread.
        let _ = SeedIdentity::activate(&seed, Algorithm::Rsa4096, NAMES);
    })
    .expect("hardened worker");
    started_rx.recv().unwrap();
    std::thread::sleep(Duration::from_millis(20));
    let (release_tx, release_rx) = mpsc::channel();
    let unregistered = std::thread::spawn(move || {
        release_rx.recv().unwrap();
    });
    worker.join().expect("worker join");
    assert!(wsecret_core::windows::security::process_is_poisoned());
    assert!(matches!(
        identity.sign(DATA, 0),
        Err(Error::MemoryProtection)
    ));
    release_tx.send(()).unwrap();
    unregistered.join().unwrap();
}
