use std::convert::Infallible;

use crypto_bigint::BoxedUint;
use libcrux_ml_dsa::{ml_dsa_44, ml_dsa_87};
use p384::ecdsa::signature::Verifier as _;
use rand_core::{TryCryptoRng, TryRng};
use rsa::PrivateKey;
use sha2::{Digest, Sha256, Sha512};
use wsecret_seed::{
    Algorithm, SeedError, Zeroizing, activate_into, private_openssh_into, sign_ssh_blob_into,
    sign_ssh_request_into,
};

struct TestRng(u64);
impl TestRng {
    fn new() -> Self {
        Self(0x9e3779b97f4a7c15)
    }
}
impl TryRng for TestRng {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.try_next_u64()? as u32)
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        Ok(self.0)
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in dst.chunks_mut(8) {
            let bytes = self.try_next_u64()?.to_be_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        Ok(())
    }
}
impl TryCryptoRng for TestRng {}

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

fn activation(algorithm: Algorithm) -> (wsecret_seed::Activation, Zeroizing<Vec<u8>>) {
    let mut components = Zeroizing::new(Vec::new());
    let activation = activate_into(
        &[0x42; 32],
        algorithm,
        &[b"signing", b"test"],
        &mut components,
    )
    .unwrap();
    (activation, components)
}

fn signature(
    algorithm: Algorithm,
    components: &[u8],
    data: &[u8],
    flags: u32,
) -> (String, Vec<u8>, Vec<u8>) {
    let mut encoded = Vec::new();
    sign_ssh_blob_into(
        algorithm,
        components,
        data,
        flags,
        &mut TestRng::new(),
        &mut encoded,
    )
    .unwrap();
    let mut reader = Reader::new(&encoded);
    let kind = String::from_utf8(reader.string().to_vec()).unwrap();
    let body = reader.string().to_vec();
    assert!(reader.done());
    (kind, body, encoded)
}

fn public_parts(activation: &wsecret_seed::Activation) -> &[u8] {
    let mut reader = Reader::new(activation.public_blob());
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
        assert!(bytes[1] & 0x80 != 0, "nonminimal mpint");
    }
    assert!(bytes[0] & 0x80 == 0, "negative mpint");
    let mut out = [0u8; 48];
    let start = if bytes.len() == 49 { 1 } else { 0 };
    out[48 - (bytes.len() - start)..].copy_from_slice(&bytes[start..]);
    out
}

#[test]
fn hybrid44_signature_has_independently_verified_components_and_context() {
    let data = b"SSH session and exchange hash";
    let (activation, components) = activation(Algorithm::Mldsa44Ed25519);
    let (kind, body, _) = signature(Algorithm::Mldsa44Ed25519, &components, data, 0);
    assert_eq!(kind, "ssh-mldsa44-ed25519");
    assert_eq!(body.len(), 2420 + 64);
    let parts = public_parts(&activation);
    assert_eq!(parts.len(), 1312 + 32);
    let label = b"COMPSIG-MLDSA44-Ed25519-SHA512";
    let message = composite(label, data);
    let verification_key =
        ml_dsa_44::MLDSA44VerificationKey::new(parts[..1312].try_into().unwrap());
    let ml_signature = ml_dsa_44::MLDSA44Signature::new(body[..2420].try_into().unwrap());
    ml_dsa_44::verify(&verification_key, &message, label, &ml_signature).unwrap();
    assert!(ml_dsa_44::verify(&verification_key, &message, b"", &ml_signature).is_err());
    assert!(
        ml_dsa_44::verify(
            &verification_key,
            &message,
            b"COMPSIG-MLDSA87-ECDSA-P384-SHA512",
            &ml_signature
        )
        .is_err()
    );
    let mut changed = message.clone();
    changed[0] ^= 1;
    assert!(ml_dsa_44::verify(&verification_key, &changed, label, &ml_signature).is_err());
    let mut altered = body.clone();
    altered[17] ^= 1;
    let altered = ml_dsa_44::MLDSA44Signature::new(altered[..2420].try_into().unwrap());
    assert!(ml_dsa_44::verify(&verification_key, &message, label, &altered).is_err());

    let ed_key =
        ed25519_dalek::VerifyingKey::from_bytes(parts[1312..].try_into().unwrap()).unwrap();
    let ed_signature = ed25519_dalek::Signature::from_bytes(&body[2420..].try_into().unwrap());
    ed_key.verify_strict(&message, &ed_signature).unwrap();
    assert!(ed_key.verify_strict(&changed, &ed_signature).is_err());
}

#[test]
fn hybrid87_signature_has_independently_verified_components_and_context() {
    let data = b"another SSH request";
    let (activation, components) = activation(Algorithm::Mldsa87P384);
    let (kind, body, _) = signature(Algorithm::Mldsa87P384, &components, data, 0);
    assert_eq!(kind, "ssh-mldsa87-p384");
    let parts = public_parts(&activation);
    assert_eq!(parts.len(), 2592 + 4 + 97);
    assert_eq!(
        u32::from_be_bytes(parts[2592..2596].try_into().unwrap()),
        97
    );
    let label = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";
    let message = composite(label, data);
    let verification_key =
        ml_dsa_87::MLDSA87VerificationKey::new(parts[..2592].try_into().unwrap());
    let ml_signature = ml_dsa_87::MLDSA87Signature::new(body[..4627].try_into().unwrap());
    ml_dsa_87::verify(&verification_key, &message, label, &ml_signature).unwrap();
    assert!(ml_dsa_87::verify(&verification_key, &message, b"", &ml_signature).is_err());
    assert!(ml_dsa_87::verify(&verification_key, &message, b"wrong", &ml_signature).is_err());
    let mut changed = message.clone();
    changed[0] ^= 1;
    assert!(ml_dsa_87::verify(&verification_key, &changed, label, &ml_signature).is_err());

    let mut reader = Reader::new(&body[4627..]);
    let r = read_mpint(&mut reader);
    let s = read_mpint(&mut reader);
    assert!(reader.done());
    let signature = p384::ecdsa::Signature::from_scalars(r, s).unwrap();
    let p384_key = p384::ecdsa::VerifyingKey::from_sec1_bytes(&parts[2596..]).unwrap();
    p384_key.verify(&message, &signature).unwrap();
    assert!(p384_key.verify(&changed, &signature).is_err());

    let mut malformed = body[4627..].to_vec();
    if malformed[4] == 0 {
        malformed[3] -= 1; // Remove the required positive-sign padding.
        malformed.remove(4);
    } else {
        malformed[3] += 1; // Insert a nonminimal leading zero.
        malformed.insert(4, 0);
    }
    let mut reader = Reader::new(&malformed);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| read_mpint(&mut reader)));
    assert!(result.is_err(), "malformed P-384 mpint must be rejected");
}

#[test]
fn standalone_p384_signs_request_not_composite_message() {
    let data = b"plain ECDSA request";
    let (activation, components) = activation(Algorithm::P384);
    let (kind, body, _) = signature(Algorithm::P384, &components, data, 0);
    assert_eq!(kind, "ecdsa-sha2-nistp384");
    let mut reader = Reader::new(&body);
    let r = read_mpint(&mut reader);
    let s = read_mpint(&mut reader);
    assert!(reader.done());
    let signature = p384::ecdsa::Signature::from_scalars(r, s).unwrap();
    let mut public = Reader::new(activation.public_blob());
    public.string();
    public.string();
    let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(public.string()).unwrap();
    key.verify(data, &signature).unwrap();
    assert!(
        key.verify(b"CompositeAlgorithmSignatures2025", &signature)
            .is_err()
    );
}

fn rsa_public(components: &[u8]) -> rsa::PublicKey {
    let p = BoxedUint::from_be_slice(&components[..256], 2048).unwrap();
    let q = BoxedUint::from_be_slice(&components[256..], 2048).unwrap();
    PrivateKey::from_p_q(p, q, BoxedUint::from(65537u64))
        .unwrap()
        .to_public_key()
}

#[test]
fn rsa_sha2_flags_and_outer_agent_string() {
    let data = b"RSA challenge";
    let (_, components) = activation(Algorithm::Rsa4096);
    let public = rsa_public(&components);
    for (flags, kind) in [(2, "rsa-sha2-256"), (4, "rsa-sha2-512")] {
        let (actual_kind, body, blob) = signature(Algorithm::Rsa4096, &components, data, flags);
        assert_eq!(actual_kind, kind);
        assert_eq!(body.len(), 512);
        match flags {
            2 => public.pkcs1v15_verify::<Sha256>(data, &body).unwrap(),
            4 => public.pkcs1v15_verify::<Sha512>(data, &body).unwrap(),
            _ => unreachable!(),
        }
        let mut outer = Vec::new();
        sign_ssh_request_into(
            Algorithm::Rsa4096,
            &components,
            data,
            flags,
            &mut TestRng::new(),
            &mut outer,
        )
        .unwrap();
        let mut reader = Reader::new(&outer);
        assert_eq!(reader.string(), blob);
        assert!(reader.done());
    }
    for flags in [0, 1, 3, 6, 8, u32::MAX] {
        let mut out = vec![1];
        assert_eq!(
            sign_ssh_blob_into(
                Algorithm::Rsa4096,
                &components,
                data,
                flags,
                &mut TestRng::new(),
                &mut out
            ),
            Err(SeedError::InvalidFlags(flags))
        );
        assert!(out.is_empty());
    }
}

#[test]
fn rsa_leading_zero_signature_remains_512_bytes() {
    let (_, components) = activation(Algorithm::Rsa4096);
    let public = rsa_public(&components);
    let data = b"leading-zero-282";
    let (_, body, _) = signature(Algorithm::Rsa4096, &components, data, 2);
    assert_eq!(body.len(), 512);
    assert_eq!(body[0], 0);
    public.pkcs1v15_verify::<Sha256>(data, &body).unwrap();
}

#[test]
fn compact_component_lengths_are_checked() {
    for (algorithm, flags, expected) in [
        (Algorithm::Mldsa44Ed25519, 0, 64),
        (Algorithm::Mldsa87P384, 0, 80),
        (Algorithm::P384, 0, 48),
        (Algorithm::Rsa4096, 2, 512),
    ] {
        let mut out = vec![1];
        assert_eq!(
            sign_ssh_blob_into(
                algorithm,
                &[],
                b"data",
                flags,
                &mut TestRng::new(),
                &mut out
            ),
            Err(SeedError::OutputLength {
                expected,
                actual: 0
            })
        );
        assert!(out.is_empty());
    }
}

struct FailRng;
impl TryRng for FailRng {
    type Error = core::fmt::Error;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Err(core::fmt::Error)
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Err(core::fmt::Error)
    }
    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Self::Error> {
        Err(core::fmt::Error)
    }
}
impl TryCryptoRng for FailRng {}

#[test]
fn rng_failures_publish_no_signature() {
    let mut private = Zeroizing::new(vec![1, 2, 3]);
    assert_eq!(
        private_openssh_into(
            &[0x42; 32],
            Algorithm::P384,
            &[],
            b"",
            &mut FailRng,
            &mut private
        ),
        Err(SeedError::RandomFailure)
    );
    assert!(private.is_empty());
    for (algorithm, flags) in [
        (Algorithm::P384, 0),
        (Algorithm::Mldsa87P384, 0),
        (Algorithm::Rsa4096, 2),
    ] {
        let (_, components) = activation(algorithm);
        let mut out = vec![1];
        assert_eq!(
            sign_ssh_blob_into(
                algorithm,
                &components,
                b"data",
                flags,
                &mut FailRng,
                &mut out
            ),
            Err(SeedError::CryptoFailure)
        );
        assert!(out.is_empty());
    }
}

#[test]
fn non_rsa_profiles_require_zero_flags() {
    for algorithm in [
        Algorithm::Mldsa44Ed25519,
        Algorithm::Mldsa87P384,
        Algorithm::P384,
    ] {
        let (_, components) = activation(algorithm);
        for flags in [1, 2, 4, u32::MAX] {
            let mut out = Vec::new();
            assert_eq!(
                sign_ssh_blob_into(
                    algorithm,
                    &components,
                    b"data",
                    flags,
                    &mut TestRng::new(),
                    &mut out
                ),
                Err(SeedError::InvalidFlags(flags))
            );
            assert!(out.is_empty());
        }
    }
}
