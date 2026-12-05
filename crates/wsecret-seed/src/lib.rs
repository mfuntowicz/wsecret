#![deny(unsafe_code, unsafe_op_in_unsafe_fn)]

mod algorithm;
mod derive;
mod error;
mod mldsa_aws_lc;
mod rsa4096;
mod wire;

pub use algorithm::Algorithm;
pub use error::SeedError;
pub use rand_core::{TryCryptoRng, TryRng};
pub use zeroize::Zeroizing;

use base64ct::{Base64, Encoding};
use crypto_bigint::BoxedUint;
use ed25519_dalek::Signer as _;
use p384::ecdsa::signature::RandomizedSigner as _;
use rsa::PrivateKey;
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroize;

use derive::{P384Material, derive_p384, derive_prk, expand};
use mldsa_aws_lc::{MldsaProfile, public_into as mldsa_public_into, sign_into as mldsa_sign_into};
use rsa4096::RsaKeyMaterial;
use wire::{
    PRIVATE_BASE64_CAPACITY, PRIVATE_RAW_CAPACITY, PRIVATE_SECTION_CAPACITY, PUBLIC_BLOB_CAPACITY,
};

/// Upstream v0.1 output bounds. Writers fail rather than truncate.
pub const PUBLIC_LINE_CAPACITY: usize = 4_200;
pub const PRIVATE_OPENSSH_CAPACITY: usize = 9_216;
pub const SIGNATURE_CAPACITY: usize = 9_216;

const OPENSSH_HEADER: &[u8] = concat!("-----BEGIN OPENSSH ", "PRIVATE KEY-----\n").as_bytes();
const OPENSSH_FOOTER: &[u8] = concat!("-----END OPENSSH ", "PRIVATE KEY-----\n").as_bytes();
const COMPOSITE_PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";

/// The non-secret half of an activation. The caller owns the matching compact
/// component buffer passed to [`activate_into`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Activation {
    algorithm: Algorithm,
    public_blob: Vec<u8>,
}

impl Activation {
    pub const fn algorithm(&self) -> Algorithm {
        self.algorithm
    }
    pub fn public_blob(&self) -> &[u8] {
        &self.public_blob
    }

    pub fn public_line_into(&self, comment: &[u8], out: &mut Vec<u8>) -> Result<(), SeedError> {
        format_public_line(self.algorithm, &self.public_blob, comment, out)
    }
}

enum DerivedKind {
    Hybrid44,
    Hybrid87,
    P384 { point: [u8; 97] },
    Rsa(Zeroizing<RsaKeyMaterial>),
}

struct Derived {
    public_blob: Vec<u8>,
    components: Zeroizing<Vec<u8>>,
    kind: DerivedKind,
}

fn p384_components(material: &P384Material) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(material.scalar.to_vec())
}

fn derive_full(
    master_seed: &[u8; 32],
    algorithm: Algorithm,
    names: &[&[u8]],
    rsa_private: bool,
) -> Result<Derived, SeedError> {
    let prk = derive_prk(master_seed, names);
    derive_full_prk(algorithm, &prk, rsa_private)
}

fn derive_full_prk(
    algorithm: Algorithm,
    prk: &[u8; 32],
    rsa_private: bool,
) -> Result<Derived, SeedError> {
    match algorithm {
        Algorithm::Mldsa44Ed25519 => {
            let xi = expand::<32>(&prk, b"ssh-mldsa44-ed25519:mldsa44")?;
            let ed_seed = expand::<32>(&prk, b"ssh-mldsa44-ed25519:ed25519")?;
            let mut ml_public = [0u8; 1_312];
            mldsa_public_into(MldsaProfile::Mldsa44, &xi, &mut ml_public)?;
            let ed = ed25519_dalek::SigningKey::from_bytes(&ed_seed);
            let mut public_parts = Vec::with_capacity(1_344);
            public_parts.extend_from_slice(&ml_public);
            public_parts.extend_from_slice(ed.verifying_key().as_bytes());
            let mut public_blob = Vec::new();
            wire::string(
                &mut public_blob,
                algorithm.ssh_name().as_bytes(),
                PUBLIC_BLOB_CAPACITY,
            )?;
            wire::string(&mut public_blob, &public_parts, PUBLIC_BLOB_CAPACITY)?;
            let mut components = Zeroizing::new(Vec::with_capacity(64));
            components.extend_from_slice(xi.as_slice());
            components.extend_from_slice(ed_seed.as_slice());
            Ok(Derived {
                public_blob,
                components,
                kind: DerivedKind::Hybrid44,
            })
        }
        Algorithm::Mldsa87P384 => {
            let xi = expand::<32>(&prk, b"ssh-mldsa87-p384:mldsa87")?;
            let p384 = derive_p384(&prk, b"ssh-mldsa87-p384:p384")?;
            let mut ml_public = [0u8; 2_592];
            mldsa_public_into(MldsaProfile::Mldsa87, &xi, &mut ml_public)?;
            let mut public_parts = Vec::new();
            wire::raw(&mut public_parts, &ml_public, PUBLIC_BLOB_CAPACITY)?;
            wire::string(&mut public_parts, &p384.point, PUBLIC_BLOB_CAPACITY)?;
            let mut public_blob = Vec::new();
            wire::string(
                &mut public_blob,
                algorithm.ssh_name().as_bytes(),
                PUBLIC_BLOB_CAPACITY,
            )?;
            wire::string(&mut public_blob, &public_parts, PUBLIC_BLOB_CAPACITY)?;
            let mut components = Zeroizing::new(Vec::with_capacity(80));
            components.extend_from_slice(xi.as_slice());
            components.extend_from_slice(p384.scalar.as_slice());
            Ok(Derived {
                public_blob,
                components,
                kind: DerivedKind::Hybrid87,
            })
        }
        Algorithm::P384 => {
            let p384 = derive_p384(&prk, b"ecdsa-sha2-nistp384")?;
            let mut public_blob = Vec::new();
            wire::string(
                &mut public_blob,
                algorithm.ssh_name().as_bytes(),
                PUBLIC_BLOB_CAPACITY,
            )?;
            wire::string(&mut public_blob, b"nistp384", PUBLIC_BLOB_CAPACITY)?;
            wire::string(&mut public_blob, &p384.point, PUBLIC_BLOB_CAPACITY)?;
            Ok(Derived {
                public_blob,
                components: p384_components(&p384),
                kind: DerivedKind::P384 { point: p384.point },
            })
        }
        Algorithm::Rsa4096 => {
            let seed = expand::<32>(&prk, b"ssh-rsa4096")?;
            let material = rsa4096::generate(seed.as_slice(), rsa_private)?;
            let mut public_blob = Vec::new();
            wire::string(
                &mut public_blob,
                algorithm.ssh_name().as_bytes(),
                PUBLIC_BLOB_CAPACITY,
            )?;
            wire::mpint(&mut public_blob, &[1, 0, 1], PUBLIC_BLOB_CAPACITY)?;
            wire::mpint(&mut public_blob, &material.n, PUBLIC_BLOB_CAPACITY)?;
            let mut components = Zeroizing::new(Vec::with_capacity(512));
            components.extend_from_slice(&material.p);
            components.extend_from_slice(&material.q);
            Ok(Derived {
                public_blob,
                components,
                kind: DerivedKind::Rsa(material),
            })
        }
    }
}

/// Derive one identity and write its pointer-free resident components.
///
/// Component encodings are exactly `xi || Ed25519 seed` (64 bytes),
/// `xi || P-384 scalar` (80 bytes), `P-384 scalar` (48 bytes), and ordered
/// `p || q` (512 bytes). RSA prime search happens here, never while signing.
pub fn activate_into(
    master_seed: &[u8; 32],
    algorithm: Algorithm,
    names: &[&[u8]],
    components_out: &mut Zeroizing<Vec<u8>>,
) -> Result<Activation, SeedError> {
    components_out.zeroize();
    let derived = derive_full(master_seed, algorithm, names, false)?;
    components_out.extend_from_slice(&derived.components);
    Ok(Activation {
        algorithm,
        public_blob: derived.public_blob,
    })
}

/// Derive only the requested canonical SSH public blob.
pub fn public_blob_into(
    master_seed: &[u8; 32],
    algorithm: Algorithm,
    names: &[&[u8]],
    out: &mut Vec<u8>,
) -> Result<(), SeedError> {
    out.clear();
    let derived = derive_full(master_seed, algorithm, names, false)?;
    out.extend_from_slice(&derived.public_blob);
    Ok(())
}

fn validate_comment(comment: &[u8]) -> Result<(), SeedError> {
    if comment.iter().any(|&b| matches!(b, 0 | b'\r' | b'\n')) {
        Err(SeedError::InvalidComment)
    } else {
        Ok(())
    }
}

fn format_public_line(
    algorithm: Algorithm,
    blob: &[u8],
    comment: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), SeedError> {
    out.clear();
    validate_comment(comment)?;
    let encoded = Base64::encode_string(blob);
    let result = (|| {
        wire::raw(out, algorithm.ssh_name().as_bytes(), PUBLIC_LINE_CAPACITY)?;
        wire::byte(out, b' ', PUBLIC_LINE_CAPACITY)?;
        wire::raw(out, encoded.as_bytes(), PUBLIC_LINE_CAPACITY)?;
        if !comment.is_empty() {
            wire::byte(out, b' ', PUBLIC_LINE_CAPACITY)?;
            wire::raw(out, comment, PUBLIC_LINE_CAPACITY)?;
        }
        wire::byte(out, b'\n', PUBLIC_LINE_CAPACITY)
    })();
    if result.is_err() {
        out.clear();
    }
    result
}

/// Write `type base64(blob)[ comment]\n` without deriving any other identity.
pub fn public_line_into(
    master_seed: &[u8; 32],
    algorithm: Algorithm,
    names: &[&[u8]],
    comment: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), SeedError> {
    out.clear();
    validate_comment(comment)?;
    let derived = derive_full(master_seed, algorithm, names, false)?;
    format_public_line(algorithm, &derived.public_blob, comment, out)
}

fn public_parts(public_blob: &[u8]) -> Result<&[u8], SeedError> {
    let mut offset = 0usize;
    let read_string = |offset: &mut usize| -> Result<&[u8], SeedError> {
        let prefix = public_blob
            .get(*offset..*offset + 4)
            .ok_or(SeedError::InvalidEncoding)?;
        let len =
            u32::from_be_bytes(prefix.try_into().map_err(|_| SeedError::InvalidEncoding)?) as usize;
        *offset += 4;
        let value = public_blob
            .get(*offset..*offset + len)
            .ok_or(SeedError::InvalidEncoding)?;
        *offset += len;
        Ok(value)
    };
    let _ = read_string(&mut offset)?;
    read_string(&mut offset)
}

fn write_private_section(
    derived: &Derived,
    comment: &[u8],
    checkint: u32,
    out: &mut Zeroizing<Vec<u8>>,
) -> Result<(), SeedError> {
    wire::u32be(out, checkint, PRIVATE_SECTION_CAPACITY)?;
    wire::u32be(out, checkint, PRIVATE_SECTION_CAPACITY)?;
    match &derived.kind {
        DerivedKind::Hybrid44 => {
            wire::string(
                out,
                Algorithm::Mldsa44Ed25519.ssh_name().as_bytes(),
                PRIVATE_SECTION_CAPACITY,
            )?;
            wire::string(
                out,
                public_parts(&derived.public_blob)?,
                PRIVATE_SECTION_CAPACITY,
            )?;
            wire::string(out, &derived.components, PRIVATE_SECTION_CAPACITY)?;
        }
        DerivedKind::Hybrid87 => {
            wire::string(
                out,
                Algorithm::Mldsa87P384.ssh_name().as_bytes(),
                PRIVATE_SECTION_CAPACITY,
            )?;
            wire::string(
                out,
                public_parts(&derived.public_blob)?,
                PRIVATE_SECTION_CAPACITY,
            )?;
            let mut composite = Zeroizing::new(Vec::new());
            wire::raw(
                &mut composite,
                &derived.components[..32],
                PRIVATE_SECTION_CAPACITY,
            )?;
            wire::mpint(
                &mut composite,
                &derived.components[32..],
                PRIVATE_SECTION_CAPACITY,
            )?;
            wire::string(out, &composite, PRIVATE_SECTION_CAPACITY)?;
        }
        DerivedKind::P384 { point } => {
            wire::string(
                out,
                Algorithm::P384.ssh_name().as_bytes(),
                PRIVATE_SECTION_CAPACITY,
            )?;
            wire::string(out, b"nistp384", PRIVATE_SECTION_CAPACITY)?;
            wire::string(out, point, PRIVATE_SECTION_CAPACITY)?;
            wire::mpint(out, &derived.components, PRIVATE_SECTION_CAPACITY)?;
        }
        DerivedKind::Rsa(material) => {
            let private = material
                .private
                .as_ref()
                .ok_or(SeedError::DerivationFailed)?;
            wire::string(
                out,
                Algorithm::Rsa4096.ssh_name().as_bytes(),
                PRIVATE_SECTION_CAPACITY,
            )?;
            wire::mpint(out, &material.n, PRIVATE_SECTION_CAPACITY)?;
            wire::mpint(out, &[1, 0, 1], PRIVATE_SECTION_CAPACITY)?;
            wire::mpint(out, &private.d, PRIVATE_SECTION_CAPACITY)?;
            wire::mpint(out, &private.iqmp, PRIVATE_SECTION_CAPACITY)?;
            wire::mpint(out, &material.p, PRIVATE_SECTION_CAPACITY)?;
            wire::mpint(out, &material.q, PRIVATE_SECTION_CAPACITY)?;
        }
    }
    wire::string(out, comment, PRIVATE_SECTION_CAPACITY)?;
    let padding = (8 - out.len() % 8) % 8;
    for value in 1..=padding {
        wire::byte(out, value as u8, PRIVATE_SECTION_CAPACITY)?;
    }
    Ok(())
}

fn private_with_checkint(
    master_seed: &[u8; 32],
    algorithm: Algorithm,
    names: &[&[u8]],
    comment: &[u8],
    checkint: u32,
    out: &mut Zeroizing<Vec<u8>>,
) -> Result<(), SeedError> {
    out.zeroize();
    let result = (|| {
        validate_comment(comment)?;
        let derived = derive_full(master_seed, algorithm, names, true)?;
        let mut private_section = Zeroizing::new(Vec::new());
        write_private_section(&derived, comment, checkint, &mut private_section)?;
        let mut raw = Zeroizing::new(Vec::new());
        wire::raw(&mut raw, b"openssh-key-v1\0", PRIVATE_RAW_CAPACITY)?;
        wire::string(&mut raw, b"none", PRIVATE_RAW_CAPACITY)?;
        wire::string(&mut raw, b"none", PRIVATE_RAW_CAPACITY)?;
        wire::string(&mut raw, b"", PRIVATE_RAW_CAPACITY)?;
        wire::u32be(&mut raw, 1, PRIVATE_RAW_CAPACITY)?;
        wire::string(&mut raw, &derived.public_blob, PRIVATE_RAW_CAPACITY)?;
        wire::string(&mut raw, &private_section, PRIVATE_RAW_CAPACITY)?;
        let mut encoded = Zeroizing::new(vec![0u8; Base64::encoded_len(&raw)]);
        if encoded.len() > PRIVATE_BASE64_CAPACITY {
            return Err(SeedError::CapacityExceeded);
        }
        let encoded_str =
            Base64::encode(&raw, &mut encoded).map_err(|_| SeedError::CapacityExceeded)?;
        wire::raw(out, OPENSSH_HEADER, PRIVATE_OPENSSH_CAPACITY)?;
        for line in encoded_str.as_bytes().chunks(70) {
            wire::raw(out, line, PRIVATE_OPENSSH_CAPACITY)?;
            wire::byte(out, b'\n', PRIVATE_OPENSSH_CAPACITY)?;
        }
        wire::raw(out, OPENSSH_FOOTER, PRIVATE_OPENSSH_CAPACITY)
    })();
    if result.is_err() {
        out.zeroize();
    }
    result
}

/// Export unencrypted OpenSSH using a fresh caller-supplied random checkint.
/// The destination is wiped on entry and on every failure; no private `String`
/// or unencrypted temporary file is created.
pub fn private_openssh_into<R: TryCryptoRng + ?Sized>(
    master_seed: &[u8; 32],
    algorithm: Algorithm,
    names: &[&[u8]],
    comment: &[u8],
    rng: &mut R,
    out: &mut Zeroizing<Vec<u8>>,
) -> Result<(), SeedError> {
    out.zeroize();
    let mut random = [0u8; 4];
    rng.try_fill_bytes(&mut random)
        .map_err(|_| SeedError::RandomFailure)?;
    private_with_checkint(
        master_seed,
        algorithm,
        names,
        comment,
        u32::from_be_bytes(random),
        out,
    )
}

fn composite_message(label: &[u8], data: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(COMPOSITE_PREFIX.len() + label.len() + 1 + 64);
    message.extend_from_slice(COMPOSITE_PREFIX);
    message.extend_from_slice(label);
    message.push(0);
    message.extend_from_slice(&Sha512::digest(data));
    message
}

fn p384_signature<R: TryCryptoRng + ?Sized>(
    scalar: &[u8],
    message: &[u8],
    rng: &mut R,
    out: &mut Vec<u8>,
) -> Result<(), SeedError> {
    let key = p384::ecdsa::SigningKey::from_slice(scalar).map_err(|_| SeedError::CryptoFailure)?;
    let signature: p384::ecdsa::Signature = key
        .try_sign_with_rng(rng, message)
        .map_err(|_| SeedError::CryptoFailure)?;
    let (r, s) = signature.split_bytes();
    wire::mpint(out, &r, SIGNATURE_CAPACITY)?;
    wire::mpint(out, &s, SIGNATURE_CAPACITY)
}

fn rsa_key(components: &[u8]) -> Result<PrivateKey, SeedError> {
    if components.len() != 512 {
        return Err(SeedError::OutputLength {
            expected: 512,
            actual: components.len(),
        });
    }
    let p =
        BoxedUint::from_be_slice(&components[..256], 2048).map_err(|_| SeedError::CryptoFailure)?;
    let q =
        BoxedUint::from_be_slice(&components[256..], 2048).map_err(|_| SeedError::CryptoFailure)?;
    PrivateKey::from_p_q(p, q, BoxedUint::from(65_537u64)).map_err(|_| SeedError::CryptoFailure)
}

/// Sign request data using only an algorithm and its compact activation bytes.
/// The result is the SSH signature blob `string(type) || string(body)`.
pub fn sign_ssh_blob_into<R: TryCryptoRng + ?Sized>(
    algorithm: Algorithm,
    components: &[u8],
    data: &[u8],
    flags: u32,
    rng: &mut R,
    out: &mut Vec<u8>,
) -> Result<(), SeedError> {
    out.clear();
    let mut body = Vec::new();
    let signature_type = match algorithm {
        Algorithm::Mldsa44Ed25519 => {
            if flags != 0 {
                return Err(SeedError::InvalidFlags(flags));
            }
            if components.len() != 64 {
                return Err(SeedError::OutputLength {
                    expected: 64,
                    actual: components.len(),
                });
            }
            let xi: &[u8; 32] = components[..32]
                .try_into()
                .map_err(|_| SeedError::CryptoFailure)?;
            let label = MldsaProfile::Mldsa44.context_label();
            let message = composite_message(label, data);
            let mut ml_signature = [0u8; 2_420];
            mldsa_sign_into(MldsaProfile::Mldsa44, xi, &message, &mut ml_signature)?;
            body.extend_from_slice(&ml_signature);
            let ed_seed: &[u8; 32] = components[32..]
                .try_into()
                .map_err(|_| SeedError::CryptoFailure)?;
            let ed = ed25519_dalek::SigningKey::from_bytes(ed_seed);
            body.extend_from_slice(&ed.sign(&message).to_bytes());
            algorithm.ssh_name()
        }
        Algorithm::Mldsa87P384 => {
            if flags != 0 {
                return Err(SeedError::InvalidFlags(flags));
            }
            if components.len() != 80 {
                return Err(SeedError::OutputLength {
                    expected: 80,
                    actual: components.len(),
                });
            }
            let xi: &[u8; 32] = components[..32]
                .try_into()
                .map_err(|_| SeedError::CryptoFailure)?;
            let label = MldsaProfile::Mldsa87.context_label();
            let message = composite_message(label, data);
            let mut ml_signature = [0u8; 4_627];
            mldsa_sign_into(MldsaProfile::Mldsa87, xi, &message, &mut ml_signature)?;
            body.extend_from_slice(&ml_signature);
            p384_signature(&components[32..], &message, rng, &mut body)?;
            algorithm.ssh_name()
        }
        Algorithm::P384 => {
            if flags != 0 {
                return Err(SeedError::InvalidFlags(flags));
            }
            if components.len() != 48 {
                return Err(SeedError::OutputLength {
                    expected: 48,
                    actual: components.len(),
                });
            }
            p384_signature(components, data, rng, &mut body)?;
            algorithm.ssh_name()
        }
        Algorithm::Rsa4096 => {
            let signature_type = match flags {
                2 => "rsa-sha2-256",
                4 => "rsa-sha2-512",
                _ => return Err(SeedError::InvalidFlags(flags)),
            };
            let key = rsa_key(components)?;
            let signature = match flags {
                2 => key.pkcs1v15_sign_with_rng::<Sha256, _>(rng, data),
                4 => key.pkcs1v15_sign_with_rng::<Sha512, _>(rng, data),
                _ => unreachable!("flags were validated above"),
            }
            .map_err(|_| SeedError::CryptoFailure)?;
            if signature.len() > 512 {
                return Err(SeedError::CryptoFailure);
            }
            let start = 512 - signature.len();
            body.resize(512, 0);
            body[start..].copy_from_slice(&signature);
            signature_type
        }
    };
    let result = (|| {
        wire::string(out, signature_type.as_bytes(), SIGNATURE_CAPACITY)?;
        wire::string(out, &body, SIGNATURE_CAPACITY)
    })();
    if result.is_err() {
        out.clear();
    }
    result
}

/// Agent-response form: one SSH string containing [`sign_ssh_blob_into`]'s blob.
pub fn sign_ssh_request_into<R: TryCryptoRng + ?Sized>(
    algorithm: Algorithm,
    components: &[u8],
    data: &[u8],
    flags: u32,
    rng: &mut R,
    out: &mut Vec<u8>,
) -> Result<(), SeedError> {
    out.clear();
    let mut blob = Vec::new();
    sign_ssh_blob_into(algorithm, components, data, flags, rng, &mut blob)?;
    let result = wire::string(out, &blob, SIGNATURE_CAPACITY);
    if result.is_err() {
        out.clear();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_mldsa_destination_is_rejected_before_native_write() {
        let xi = [7u8; 32];
        let mut short = [0u8; 16];
        assert!(matches!(
            mldsa_public_into(MldsaProfile::Mldsa44, &xi, &mut short),
            Err(SeedError::OutputLength { .. })
        ));
        assert!(matches!(
            mldsa_sign_into(MldsaProfile::Mldsa87, &xi, b"message", &mut short),
            Err(SeedError::OutputLength { .. })
        ));
    }

    #[test]
    fn comments_cannot_inject_lines() {
        let mut out = Vec::new();
        assert_eq!(
            format_public_line(Algorithm::P384, b"blob", b"a\nb", &mut out),
            Err(SeedError::InvalidComment)
        );
        assert!(out.is_empty());
    }

    fn post_name_prk(seed: &[u8; 32]) -> [u8; 32] {
        hkdf::Hkdf::<Sha256>::extract(Some(b"ssh-seed-v1"), seed)
            .0
            .into()
    }

    #[test]
    fn rfc10073_empty_context_message_representative() {
        let message: Vec<u8> = (0u8..=9).collect();
        let actual = composite_message(b"COMPSIG-MLDSA65-ECDSA-P256-SHA512", &message);
        let actual: String = actual.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            actual,
            concat!(
                "436f6d706f73697465416c676f726974686d5369676e61747572657332303235",
                "434f4d505349472d4d4c44534136352d45434453412d503235362d534841353132",
                "00",
                "0f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f9a3f2",
                "02f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d854c342f903533",
            )
        );
    }

    #[test]
    fn upstream_inline_rsa_blob_starts_after_name_extract() {
        let derived =
            derive_full_prk(Algorithm::Rsa4096, &post_name_prk(&[0x42; 32]), false).unwrap();
        let actual: String = Sha256::digest(&derived.public_blob)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            actual,
            "8a6d725dbaec64f48e4a86ed48e26f6dd2c36033843ad90bd0ce281797a55e05"
        );
    }

    #[test]
    fn upstream_hybrid_mpint_edges_start_after_name_extract() {
        for (suffix, expected_mpint) in [(0u16, 49usize), (1, 48), (586, 47)] {
            let mut seed = [0u8; 32];
            seed[30..].copy_from_slice(&suffix.to_be_bytes());
            let derived =
                derive_full_prk(Algorithm::Mldsa87P384, &post_name_prk(&seed), true).unwrap();
            let parts = public_parts(&derived.public_blob).unwrap();
            assert_eq!(parts.len(), 2592 + 4 + 97);
            assert_eq!(
                u32::from_be_bytes(parts[2592..2596].try_into().unwrap()),
                97
            );
            assert_eq!(parts[2596], 4);

            let mut section = Zeroizing::new(Vec::new());
            write_private_section(&derived, b"", 0x11223344, &mut section).unwrap();
            let mut offset = 8;
            let string = |offset: &mut usize| {
                let len =
                    u32::from_be_bytes(section[*offset..*offset + 4].try_into().unwrap()) as usize;
                *offset += 4;
                let start = *offset;
                *offset += len;
                (start, len)
            };
            string(&mut offset); // key type
            string(&mut offset); // public parts
            let (private_start, private_len) = string(&mut offset);
            assert_eq!(private_len, 32 + 4 + expected_mpint);
            let mpint_len_offset = private_start + 32;
            assert_eq!(
                u32::from_be_bytes(
                    section[mpint_len_offset..mpint_len_offset + 4]
                        .try_into()
                        .unwrap()
                ) as usize,
                expected_mpint
            );
            let mut padded = [0u8; 49];
            padded[1..].copy_from_slice(&derived.components[32..]);
            assert_eq!(
                &section[mpint_len_offset + 4..mpint_len_offset + 4 + expected_mpint],
                &padded[49 - expected_mpint..]
            );
        }
    }
}
