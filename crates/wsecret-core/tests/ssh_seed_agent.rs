#![cfg(all(windows, feature = "ssh-seed"))]

use std::cell::RefCell;
use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::sync::{Arc, Once};
use std::thread::sleep;
use std::time::Duration;

use base64ct::{Base64, Encoding as _};
use crypto_bigint::BoxedUint;
use libcrux_ml_dsa::{ml_dsa_44, ml_dsa_87};
use p384::ecdsa::signature::Verifier as _;
use sha2_011::{Digest as _, Sha256, Sha512};
use wsecret_core::SecretBytes;
use wsecret_core::ssh_seed::{Algorithm, SeedIdentity};
use wsecret_core::windows::seed_agent::SeedAgent;

const NAMES: &[&[u8]] = &[b"core", b"seed"];
const DATA: &[u8] = b"SSH session and exchange hash from a synthetic challenge";
const LABEL44: &[u8] = b"COMPSIG-MLDSA44-Ed25519-SHA512";
const LABEL87: &[u8] = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";
const ENV_ALGORITHM: &str = "WSECRET_CORE_TEST_SSH_SEED_ALGORITHM";
const ENV_PUBLIC: &str = "WSECRET_CORE_TEST_SSH_SEED_PUBLIC";

thread_local! {
    // Libtest uses a fresh thread even for sequential tests. Keep this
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

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], &'static str> {
        let end = self.offset.checked_add(len).ok_or("length overflow")?;
        let out = self.bytes.get(self.offset..end).ok_or("truncated input")?;
        self.offset = end;
        Ok(out)
    }

    fn u32(&mut self) -> Result<u32, &'static str> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().map_err(|_| "uint32")?,
        ))
    }

    fn string(&mut self) -> Result<&'a [u8], &'static str> {
        let len = self.u32()? as usize;
        self.take(len)
    }

    fn done(&self) -> bool {
        self.offset == self.bytes.len()
    }
}

fn put_string(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(&(value.len() as u32).to_be_bytes());
    out.extend_from_slice(value);
}

fn endpoint() -> String {
    std::env::var("SSH_AUTH_SOCK").expect("seed endpoint in child")
}

fn connect() -> File {
    let endpoint = endpoint();
    let mut last = None;
    for _ in 0..50 {
        match OpenOptions::new().read(true).write(true).open(&endpoint) {
            Ok(file) => return file,
            Err(error) => {
                last = Some(error);
                sleep(Duration::from_millis(20));
            }
        }
    }
    panic!("connect seed endpoint: {last:?}");
}

fn framed(payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn write_frame(file: &mut File, payload: &[u8], fragmented: bool) -> io::Result<()> {
    let frame = framed(payload);
    if fragmented {
        // Split the uint32 length and every SSH field across pipe writes.
        for chunk in frame.chunks(3) {
            file.write_all(chunk)?;
        }
    } else {
        file.write_all(&frame)?;
    }
    file.flush()
}

fn read_frame(file: &mut File) -> io::Result<Vec<u8>> {
    let mut header = [0u8; 4];
    file.read_exact(&mut header)?;
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 || length > 256 * 1024 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad test frame"));
    }
    let mut payload = vec![0u8; length];
    file.read_exact(&mut payload)?;
    Ok(payload)
}

fn request(file: &mut File, payload: &[u8]) -> io::Result<Vec<u8>> {
    write_frame(file, payload, false)?;
    read_frame(file)
}

fn check_identity_list(response: &[u8], expected_public: &[u8]) {
    let mut reader = Reader::new(response);
    assert_eq!(reader.take(1).unwrap(), &[12]);
    assert_eq!(reader.u32().unwrap(), 1, "exactly one enrolled identity");
    assert_eq!(reader.string().unwrap(), expected_public);
    assert_eq!(reader.string().unwrap(), b"", "no vault name or comment");
    assert!(reader.done());
}

fn list_identities(file: &mut File, expected_public: &[u8], fragmented: bool) {
    write_frame(file, &[11], fragmented).unwrap();
    check_identity_list(&read_frame(file).unwrap(), expected_public);
}

fn sign_payload(public: &[u8], data: &[u8], flags: u32) -> Vec<u8> {
    let mut payload = vec![13];
    put_string(&mut payload, public);
    put_string(&mut payload, data);
    payload.extend_from_slice(&flags.to_be_bytes());
    payload
}

fn sign(file: &mut File, public: &[u8], data: &[u8], flags: u32, fragmented: bool) -> Vec<u8> {
    let payload = sign_payload(public, data, flags);
    write_frame(file, &payload, fragmented).unwrap();
    let response = read_frame(file).unwrap();
    let mut reader = Reader::new(&response);
    assert_eq!(reader.take(1).unwrap(), &[14]);
    let signature = reader.string().unwrap().to_vec();
    assert!(reader.done());
    signature
}

fn signature_parts(blob: &[u8]) -> Result<(&[u8], &[u8]), &'static str> {
    let mut reader = Reader::new(blob);
    let kind = reader.string()?;
    let body = reader.string()?;
    if !reader.done() {
        return Err("trailing signature fields");
    }
    Ok((kind, body))
}

fn composite(label: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = b"CompositeAlgorithmSignatures2025".to_vec();
    out.extend_from_slice(label);
    out.push(0);
    out.extend_from_slice(&Sha512::digest(data));
    out
}

fn decode_mpint(reader: &mut Reader<'_>) -> Result<[u8; 48], &'static str> {
    let bytes = reader.string()?;
    if !(1..=49).contains(&bytes.len()) {
        return Err("mpint length");
    }
    if bytes[0] & 0x80 != 0 {
        return Err("negative mpint");
    }
    if bytes.len() > 1 && bytes[0] == 0 && bytes[1] & 0x80 == 0 {
        return Err("nonminimal mpint");
    }
    if bytes.len() == 49 && bytes[0] != 0 {
        return Err("mpint overflow");
    }
    let mut out = [0u8; 48];
    let start = usize::from(bytes.len() == 49);
    out[48 - (bytes.len() - start)..].copy_from_slice(&bytes[start..]);
    Ok(out)
}

fn decode_p384_body(body: &[u8]) -> Result<([u8; 48], [u8; 48]), &'static str> {
    let mut reader = Reader::new(body);
    let r = decode_mpint(&mut reader)?;
    let s = decode_mpint(&mut reader)?;
    if !reader.done() {
        return Err("trailing ECDSA fields");
    }
    Ok((r, s))
}

fn put_mpint(out: &mut Vec<u8>, scalar: &[u8; 48]) {
    let first = scalar
        .iter()
        .position(|&byte| byte != 0)
        .unwrap_or(scalar.len() - 1);
    let bytes = &scalar[first..];
    if bytes[0] & 0x80 == 0 {
        put_string(out, bytes);
    } else {
        let mut positive = Vec::with_capacity(1 + bytes.len());
        positive.push(0);
        positive.extend_from_slice(bytes);
        put_string(out, &positive);
    }
}

fn verify_p384(
    key: &p384::ecdsa::VerifyingKey,
    message: &[u8],
    body: &[u8],
) -> Result<(), &'static str> {
    let (r, s) = decode_p384_body(body)?;
    let signature =
        p384::ecdsa::Signature::from_scalars(r, s).map_err(|_| "invalid ECDSA scalar")?;
    key.verify(message, &signature)
        .map_err(|_| "ECDSA verification failed")
}

fn assert_malformed_p384_mpints_are_rejected(valid_body: &[u8]) {
    let mut reader = Reader::new(valid_body);
    let r = reader.string().unwrap().to_vec();
    let s = reader.string().unwrap().to_vec();
    assert!(reader.done());

    // Preserve a representable length while making r's leading zero
    // unnecessary, regardless of whether the valid r used 48 or 49 bytes.
    let mut nonminimal = r.clone();
    if nonminimal.len() == 49 {
        assert_eq!(nonminimal[0], 0);
        nonminimal[1] &= 0x7f;
    } else {
        nonminimal.insert(0, 0);
    }
    let mut body = Vec::new();
    put_string(&mut body, &nonminimal);
    put_string(&mut body, &s);
    assert_eq!(decode_p384_body(&body), Err("nonminimal mpint"));

    let mut negative = if r.len() == 49 {
        r[1..].to_vec()
    } else {
        r.clone()
    };
    negative[0] |= 0x80;
    let mut body = Vec::new();
    put_string(&mut body, &negative);
    put_string(&mut body, &s);
    assert_eq!(decode_p384_body(&body), Err("negative mpint"));

    for malformed in [Vec::new(), vec![0; 50], vec![1; 49]] {
        let mut body = Vec::new();
        put_string(&mut body, &malformed);
        put_string(&mut body, &s);
        assert!(decode_p384_body(&body).is_err());
    }

    // Apply the same strictness to s, not just the first component.
    for (malformed, expected) in [
        (vec![0, 0, 1], "nonminimal mpint"),
        (vec![0x80], "negative mpint"),
        (vec![0; 50], "mpint length"),
    ] {
        let mut body = Vec::new();
        put_string(&mut body, &r);
        put_string(&mut body, &malformed);
        assert_eq!(decode_p384_body(&body), Err(expected));
    }

    let mut trailing = valid_body.to_vec();
    trailing.push(0);
    assert_eq!(decode_p384_body(&trailing), Err("trailing ECDSA fields"));
}

fn exercise_hybrid44(file: &mut File, public: &[u8]) {
    let blob = sign(file, public, DATA, 0, true);
    let (kind, body) = signature_parts(&blob).unwrap();
    assert_eq!(kind, b"ssh-mldsa44-ed25519");
    assert_eq!(body.len(), 2420 + 64);

    let mut public_reader = Reader::new(public);
    assert_eq!(public_reader.string().unwrap(), kind);
    let components = public_reader.string().unwrap();
    assert!(public_reader.done());
    assert_eq!(components.len(), 1312 + 32);

    let message = composite(LABEL44, DATA);
    let ml_key = ml_dsa_44::MLDSA44VerificationKey::new(components[..1312].try_into().unwrap());
    let ml_signature = ml_dsa_44::MLDSA44Signature::new(body[..2420].try_into().unwrap());
    ml_dsa_44::verify(&ml_key, &message, LABEL44, &ml_signature).unwrap();
    let ed_key =
        ed25519_dalek::VerifyingKey::from_bytes(components[1312..].try_into().unwrap()).unwrap();
    let ed_signature = ed25519_dalek::Signature::from_bytes(&body[2420..].try_into().unwrap());
    ed_key.verify_strict(&message, &ed_signature).unwrap();

    // The SSH context is empty, but the inner ML-DSA context is exactly L.
    // Neither an empty/wrong context nor a differently labelled M' verifies.
    for wrong_context in [
        b"".as_slice(),
        LABEL87,
        b"COMPSIG-MLDSA44-ECDSA-P384-SHA512",
    ] {
        assert!(
            ml_dsa_44::verify(&ml_key, &message, wrong_context, &ml_signature).is_err(),
            "accepted wrong ML-DSA-44 context"
        );
    }
    let wrong_label_message = composite(LABEL87, DATA);
    assert!(ml_dsa_44::verify(&ml_key, &wrong_label_message, LABEL44, &ml_signature).is_err());
    assert!(
        ed_key
            .verify_strict(&wrong_label_message, &ed_signature)
            .is_err()
    );

    let changed_message = composite(LABEL44, b"altered SSH exchange hash");
    assert!(ml_dsa_44::verify(&ml_key, &changed_message, LABEL44, &ml_signature).is_err());
    assert!(
        ed_key
            .verify_strict(&changed_message, &ed_signature)
            .is_err()
    );

    let mut altered_ml = body.to_vec();
    altered_ml[0] ^= 1;
    let altered_ml = ml_dsa_44::MLDSA44Signature::new(altered_ml[..2420].try_into().unwrap());
    assert!(ml_dsa_44::verify(&ml_key, &message, LABEL44, &altered_ml).is_err());
    let mut altered_ed = body.to_vec();
    altered_ed[2420] ^= 1;
    let altered_ed = ed25519_dalek::Signature::from_bytes(&altered_ed[2420..].try_into().unwrap());
    assert!(ed_key.verify_strict(&message, &altered_ed).is_err());
}

fn exercise_hybrid87(file: &mut File, public: &[u8]) {
    let blob = sign(file, public, DATA, 0, true);
    let (kind, body) = signature_parts(&blob).unwrap();
    assert_eq!(kind, b"ssh-mldsa87-p384");
    assert!(body.len() > 4627);

    let mut public_reader = Reader::new(public);
    assert_eq!(public_reader.string().unwrap(), kind);
    let mut components = Reader::new(public_reader.string().unwrap());
    assert!(public_reader.done());
    let ml_public = components.take(2592).unwrap();
    let p384_public = components.string().unwrap();
    assert!(components.done());

    let message = composite(LABEL87, DATA);
    let ml_key = ml_dsa_87::MLDSA87VerificationKey::new(ml_public.try_into().unwrap());
    let ml_signature = ml_dsa_87::MLDSA87Signature::new(body[..4627].try_into().unwrap());
    ml_dsa_87::verify(&ml_key, &message, LABEL87, &ml_signature).unwrap();
    let p384_key = p384::ecdsa::VerifyingKey::from_sec1_bytes(p384_public).unwrap();
    verify_p384(&p384_key, &message, &body[4627..]).unwrap();

    for wrong_context in [b"".as_slice(), LABEL44, b"COMPSIG-MLDSA87-Ed25519-SHA512"] {
        assert!(
            ml_dsa_87::verify(&ml_key, &message, wrong_context, &ml_signature).is_err(),
            "accepted wrong ML-DSA-87 context"
        );
    }
    let wrong_label_message = composite(LABEL44, DATA);
    assert!(ml_dsa_87::verify(&ml_key, &wrong_label_message, LABEL87, &ml_signature).is_err());
    assert!(verify_p384(&p384_key, &wrong_label_message, &body[4627..]).is_err());

    let changed_message = composite(LABEL87, b"altered SSH exchange hash");
    assert!(ml_dsa_87::verify(&ml_key, &changed_message, LABEL87, &ml_signature).is_err());
    assert!(verify_p384(&p384_key, &changed_message, &body[4627..]).is_err());

    let mut altered_ml = body.to_vec();
    altered_ml[0] ^= 1;
    let altered_ml = ml_dsa_87::MLDSA87Signature::new(altered_ml[..4627].try_into().unwrap());
    assert!(ml_dsa_87::verify(&ml_key, &message, LABEL87, &altered_ml).is_err());
    let mut altered_p384 = body[4627..].to_vec();
    let last = altered_p384.len() - 1;
    altered_p384[last] ^= 1;
    assert!(verify_p384(&p384_key, &message, &altered_p384).is_err());
    assert_malformed_p384_mpints_are_rejected(&body[4627..]);
}

fn exercise_p384(file: &mut File, public: &[u8]) {
    let blob = sign(file, public, DATA, 0, true);
    let (kind, body) = signature_parts(&blob).unwrap();
    assert_eq!(kind, b"ecdsa-sha2-nistp384");

    let mut public_reader = Reader::new(public);
    assert_eq!(public_reader.string().unwrap(), kind);
    assert_eq!(public_reader.string().unwrap(), b"nistp384");
    let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(public_reader.string().unwrap()).unwrap();
    assert!(public_reader.done());
    verify_p384(&key, DATA, body).unwrap();
    assert!(verify_p384(&key, b"altered SSH exchange hash", body).is_err());
    assert!(verify_p384(&key, &composite(LABEL87, DATA), body).is_err());

    let (r, s) = decode_p384_body(body).unwrap();
    let mut altered_r = r;
    altered_r[47] ^= 1;
    let mut altered = Vec::new();
    put_mpint(&mut altered, &altered_r);
    put_mpint(&mut altered, &s);
    assert!(verify_p384(&key, DATA, &altered).is_err());
    let mut altered_s = s;
    altered_s[47] ^= 1;
    let mut altered = Vec::new();
    put_mpint(&mut altered, &r);
    put_mpint(&mut altered, &altered_s);
    assert!(verify_p384(&key, DATA, &altered).is_err());
    assert_malformed_p384_mpints_are_rejected(body);
}

fn rsa_public(public: &[u8]) -> rsa::PublicKey {
    let mut reader = Reader::new(public);
    assert_eq!(reader.string().unwrap(), b"ssh-rsa");
    assert_eq!(reader.string().unwrap(), &[1, 0, 1]);
    let n = reader.string().unwrap();
    assert!(reader.done());
    let n = n.strip_prefix(&[0]).unwrap_or(n);
    rsa::PublicKey::new(
        BoxedUint::from_be_slice(n, 4096).unwrap(),
        BoxedUint::from(65_537u64),
    )
    .unwrap()
}

fn verify_rsa(
    public: &rsa::PublicKey,
    data: &[u8],
    flags: u32,
    body: &[u8],
) -> Result<(), &'static str> {
    assert_eq!(body.len(), 512, "RSA signatures retain all leading zeroes");
    match flags {
        2 => public
            .pkcs1v15_verify::<Sha256>(data, body)
            .map_err(|_| "RSA-SHA2-256 verification failed"),
        4 => public
            .pkcs1v15_verify::<Sha512>(data, body)
            .map_err(|_| "RSA-SHA2-512 verification failed"),
        _ => Err("invalid RSA flags"),
    }
}

fn exercise_rsa(file: &mut File, public: &[u8]) {
    let key = rsa_public(public);
    for (flags, expected_kind) in [
        (2, b"rsa-sha2-256".as_slice()),
        (4, b"rsa-sha2-512".as_slice()),
    ] {
        let blob = sign(file, public, DATA, flags, flags == 2);
        let (kind, body) = signature_parts(&blob).unwrap();
        assert_eq!(kind, expected_kind);
        verify_rsa(&key, DATA, flags, body).unwrap();
        assert!(verify_rsa(&key, b"altered SSH exchange hash", flags, body).is_err());
        let wrong_flags = if flags == 2 { 4 } else { 2 };
        assert!(verify_rsa(&key, DATA, wrong_flags, body).is_err());
        let mut altered = body.to_vec();
        altered[511] ^= 1;
        assert!(verify_rsa(&key, DATA, flags, &altered).is_err());
    }

    // This deterministic challenge produces a signature beginning with 0x00
    // for the synthetic seed and ordered names above. All 512 bytes must
    // survive SSH string framing and independent RSA verification.
    let challenge = b"wsecret synthetic RSA leading-zero challenge 37";
    let blob = sign(file, public, challenge, 2, false);
    let (kind, body) = signature_parts(&blob).unwrap();
    assert_eq!(kind, b"rsa-sha2-256");
    assert_eq!(body.len(), 512);
    assert_eq!(body[0], 0, "leading zero was not preserved");
    verify_rsa(&key, challenge, 2, body).unwrap();
}

fn exercise_refusals(file: &mut File, public: &[u8], algorithm: Algorithm) {
    let mut unknown = public.to_vec();
    let last = unknown.len() - 1;
    unknown[last] ^= 1;
    let valid_flags = if algorithm == Algorithm::Rsa4096 {
        2
    } else {
        0
    };
    assert_eq!(
        request(file, &sign_payload(&unknown, DATA, valid_flags)).unwrap(),
        vec![5],
        "unknown key must fail"
    );

    let invalid_flags: &[u32] = if algorithm == Algorithm::Rsa4096 {
        &[0, 1, 3, 5, 6, 8, u32::MAX]
    } else {
        &[1, 2, 3, 4, 5, 6, u32::MAX]
    };
    for &flags in invalid_flags {
        assert_eq!(
            request(file, &sign_payload(public, DATA, flags)).unwrap(),
            vec![5],
            "{algorithm} accepted flags {flags}"
        );
    }

    // Add/remove/lock/unlock/extensions and unknown operations are not
    // implemented by this single-identity, read-only agent.
    for operation in [17u8, 18, 19, 22, 23, 27, 255] {
        assert_eq!(
            request(file, &[operation]).unwrap(),
            vec![5],
            "unsupported operation {operation}"
        );
    }
}

fn exercise_agent() {
    let algorithm: Algorithm = std::env::var(ENV_ALGORITHM)
        .expect("synthetic algorithm in child")
        .parse()
        .expect("known synthetic algorithm");
    let public =
        Base64::decode_vec(&std::env::var(ENV_PUBLIC).expect("canonical public blob in child"))
            .expect("decode canonical public blob");

    let mut file = connect();
    list_identities(&mut file, &public, true);

    // Coalesced requests retain their independent frame boundaries.
    let mut coalesced = framed(&[11]);
    coalesced.extend_from_slice(&framed(&[17]));
    file.write_all(&coalesced).unwrap();
    file.flush().unwrap();
    check_identity_list(&read_frame(&mut file).unwrap(), &public);
    assert_eq!(read_frame(&mut file).unwrap(), vec![5]);

    match algorithm {
        Algorithm::Mldsa44Ed25519 => exercise_hybrid44(&mut file, &public),
        Algorithm::Mldsa87P384 => exercise_hybrid87(&mut file, &public),
        Algorithm::P384 => exercise_p384(&mut file, &public),
        Algorithm::Rsa4096 => exercise_rsa(&mut file, &public),
    }
    exercise_refusals(&mut file, &public, algorithm);
}

#[test]
fn protected_identities_sign_and_verify_over_the_real_agent_transport() {
    init();
    // One test owns the process-wide debug-event queue and serializes all four
    // invocations. SeedAgent::wait consumes and fully tears down each agent.
    for algorithm in Algorithm::ALL {
        let mut seed = SecretBytes::from_slice(&[0x42; 32]).unwrap();
        let identity = SeedIdentity::activate(&seed, algorithm, NAMES).expect("activate identity");
        seed.clear();
        assert!(
            seed.is_empty(),
            "master must be cleared before child launch"
        );
        let public = identity.public_blob().to_vec();

        // This integration test has one non-ignored test and no concurrent
        // environment readers. SeedAgent snapshots this synthetic public data
        // into the child's environment during launch; no master seed is sent.
        unsafe {
            std::env::set_var(ENV_ALGORITHM, algorithm.selector());
            std::env::set_var(ENV_PUBLIC, Base64::encode_string(&public));
        }
        let executable = std::env::current_exe().unwrap();
        let argv = [
            executable.as_os_str(),
            OsStr::new("--exact"),
            OsStr::new("ssh_seed_agent_child_helper"),
            OsStr::new("--ignored"),
            OsStr::new("--nocapture"),
            OsStr::new("--test-threads=1"),
        ];
        let agent = SeedAgent::launch(executable.as_os_str(), &argv, Arc::new(identity))
            .expect("launch protected seed agent");
        assert_eq!(
            agent.wait().expect("wait for child helper"),
            0,
            "{algorithm}"
        );
    }
    unsafe {
        std::env::remove_var(ENV_ALGORITHM);
        std::env::remove_var(ENV_PUBLIC);
    }
}

#[test]
#[ignore]
fn ssh_seed_agent_child_helper() {
    exercise_agent();
}
