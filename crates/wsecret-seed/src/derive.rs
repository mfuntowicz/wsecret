use hkdf::Hkdf;
use p384::elliptic_curve::sec1::ToSec1Point;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::SeedError;

pub(crate) type Prk = Zeroizing<[u8; 32]>;

pub(crate) fn name_salt(names: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    for name in names {
        hash.update(name);
        hash.update([0]);
    }
    hash.finalize().into()
}

/// v0.1 always performs both extracts, including SHA256(empty) for no names.
pub(crate) fn derive_prk(master_seed: &[u8; 32], names: &[&[u8]]) -> Prk {
    let salt = Zeroizing::new(name_salt(names));
    let (subseed, _) = Hkdf::<Sha256>::extract(Some(salt.as_slice()), master_seed);
    let subseed = Zeroizing::new(<[u8; 32]>::from(subseed));
    let (prk, _) = Hkdf::<Sha256>::extract(Some(b"ssh-seed-v1"), subseed.as_slice());
    Zeroizing::new(prk.into())
}

pub(crate) fn expand<const N: usize>(
    prk: &[u8; 32],
    info: &[u8],
) -> Result<Zeroizing<[u8; N]>, SeedError> {
    let hkdf = Hkdf::<Sha256>::from_prk(prk).map_err(|_| SeedError::DerivationFailed)?;
    let mut out = Zeroizing::new([0u8; N]);
    hkdf.expand(info, out.as_mut_slice())
        .map_err(|_| SeedError::DerivationFailed)?;
    Ok(out)
}

pub(crate) struct P384Material {
    pub scalar: Zeroizing<[u8; 48]>,
    pub point: [u8; 97],
}

pub(crate) fn derive_p384(prk: &[u8; 32], label: &'static [u8]) -> Result<P384Material, SeedError> {
    let hkdf = Hkdf::<Sha256>::from_prk(prk).map_err(|_| SeedError::DerivationFailed)?;
    derive_p384_with(label, |info, candidate| {
        hkdf.expand(info, candidate)
            .map_err(|_| SeedError::DerivationFailed)
    })
}

/// Kept generic over expansion so the otherwise unreachable scalar-retry branch
/// can be tested without weakening the production rejection rule.
fn derive_p384_with<F>(label: &'static [u8], mut expand: F) -> Result<P384Material, SeedError>
where
    F: FnMut(&[u8], &mut [u8; 48]) -> Result<(), SeedError>,
{
    let mut retry_label = [0u8; 64];
    if label.len() + 1 > retry_label.len() {
        return Err(SeedError::DerivationFailed);
    }
    retry_label[..label.len()].copy_from_slice(label);
    let mut candidate = Zeroizing::new([0u8; 48]);
    for counter in 0u8..=254 {
        let info = if counter == 0 {
            label
        } else {
            retry_label[label.len()] = counter;
            &retry_label[..label.len() + 1]
        };
        expand(info, &mut candidate)?;
        // SecretKey::from_slice accepts precisely 1..order-1. In particular,
        // never reduce an out-of-range candidate modulo the group order.
        let Ok(secret) = p384::SecretKey::from_slice(candidate.as_slice()) else {
            continue;
        };
        let encoded = secret.public_key().to_sec1_point(false);
        let bytes = encoded.as_bytes();
        if bytes.len() != 97 {
            return Err(SeedError::CryptoFailure);
        }
        let mut point = [0u8; 97];
        point.copy_from_slice(bytes);
        return Ok(P384Material {
            scalar: candidate,
            point,
        });
    }
    Err(SeedError::DerivationFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p384::elliptic_curve::Curve;

    #[test]
    fn name_hash_has_no_prefix_and_always_terminates_each_name() {
        assert_eq!(name_salt(&[]), <[u8; 32]>::from(Sha256::digest([])));
        let mut expected = Sha256::new();
        expected.update(b"a\0bc\0a\0");
        assert_eq!(
            name_salt(&[b"a", b"bc", b"a"]),
            <[u8; 32]>::from(expected.finalize())
        );
        assert_ne!(name_salt(&[b"ab", b"c"]), name_salt(&[b"a", b"bc"]));
    }

    #[test]
    fn p384_retries_with_one_binary_counter_byte() {
        let mut calls = 0;
        let material = derive_p384_with(b"ecdsa-sha2-nistp384", |info, out| {
            calls += 1;
            if calls == 1 {
                assert_eq!(info, b"ecdsa-sha2-nistp384");
                out.fill(0); // Invalid: zero is rejected, never reduced.
            } else {
                assert_eq!(info, b"ecdsa-sha2-nistp384\x01");
                out.fill(0);
                out[47] = 1;
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(calls, 2);
        assert_eq!(material.scalar[47], 1);
        assert_eq!(material.point[0], 4);
    }

    #[test]
    fn p384_rejects_order_and_all_invalid_attempts() {
        let order = p384::NistP384::ORDER.to_be_bytes();
        let mut calls = 0;
        let result = derive_p384_with(b"x", |info, out| {
            calls += 1;
            if calls == 1 {
                assert_eq!(info, b"x");
            } else {
                assert_eq!(info[1], calls - 1);
            }
            out.copy_from_slice(&order);
            Ok(())
        });
        assert!(matches!(result, Err(SeedError::DerivationFailed)));
        assert_eq!(calls, 255);
    }
}
