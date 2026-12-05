//! Narrow AWS-LC EVP adapter. This is the only module permitted to use unsafe.
#![allow(unsafe_code)]

use core::ptr::{null, null_mut};

use aws_lc_sys as aws;
use zeroize::Zeroize;

use crate::SeedError;

#[derive(Clone, Copy)]
pub(crate) enum MldsaProfile {
    Mldsa44,
    Mldsa87,
}

impl MldsaProfile {
    fn nid(self) -> i32 {
        match self {
            Self::Mldsa44 => aws::NID_MLDSA44,
            Self::Mldsa87 => aws::NID_MLDSA87,
        }
    }

    pub(crate) const fn public_len(self) -> usize {
        match self {
            Self::Mldsa44 => 1_312,
            Self::Mldsa87 => 2_592,
        }
    }

    pub(crate) const fn signature_len(self) -> usize {
        match self {
            Self::Mldsa44 => 2_420,
            Self::Mldsa87 => 4_627,
        }
    }

    pub(crate) const fn context_label(self) -> &'static [u8] {
        match self {
            Self::Mldsa44 => b"COMPSIG-MLDSA44-Ed25519-SHA512",
            Self::Mldsa87 => b"COMPSIG-MLDSA87-ECDSA-P384-SHA512",
        }
    }
}

struct Pkey(*mut aws::EVP_PKEY);
impl Drop for Pkey {
    fn drop(&mut self) {
        // SAFETY: the pointer is owned, non-null, and freed exactly once here.
        unsafe { aws::EVP_PKEY_free(self.0) };
    }
}

struct MdCtx(*mut aws::EVP_MD_CTX);
impl Drop for MdCtx {
    fn drop(&mut self) {
        // SAFETY: the pointer is owned, non-null, and freed exactly once here.
        unsafe { aws::EVP_MD_CTX_free(self.0) };
    }
}

fn key(profile: MldsaProfile, xi: &[u8; 32]) -> Result<Pkey, SeedError> {
    // SAFETY: xi points to exactly 32 initialized bytes for this call. The
    // returned key, when non-null, is owned and immediately wrapped in RAII.
    let raw =
        unsafe { aws::EVP_PKEY_pqdsa_new_raw_private_key(profile.nid(), xi.as_ptr(), xi.len()) };
    if raw.is_null() {
        Err(SeedError::CryptoFailure)
    } else {
        Ok(Pkey(raw))
    }
}

pub(crate) fn public_into(
    profile: MldsaProfile,
    xi: &[u8; 32],
    out: &mut [u8],
) -> Result<(), SeedError> {
    let expected = profile.public_len();
    if out.len() != expected {
        return Err(SeedError::OutputLength {
            expected,
            actual: out.len(),
        });
    }
    let key = key(profile, xi)?;
    let mut temporary = [0u8; 2_592];
    let mut written = expected;
    // SAFETY: key is live; temporary has `written` writable bytes and the
    // length pointer is valid. AWS-LC writes at most the supplied capacity.
    let ok =
        unsafe { aws::EVP_PKEY_get_raw_public_key(key.0, temporary.as_mut_ptr(), &mut written) };
    if ok != 1 || written != expected {
        temporary.zeroize();
        return Err(SeedError::CryptoFailure);
    }
    out.copy_from_slice(&temporary[..expected]);
    temporary.zeroize();
    Ok(())
}

pub(crate) fn sign_into(
    profile: MldsaProfile,
    xi: &[u8; 32],
    m_prime: &[u8],
    out: &mut [u8],
) -> Result<(), SeedError> {
    let expected = profile.signature_len();
    if out.len() != expected {
        return Err(SeedError::OutputLength {
            expected,
            actual: out.len(),
        });
    }
    let key = key(profile, xi)?;
    // SAFETY: no arguments; null indicates allocation failure.
    let raw_ctx = unsafe { aws::EVP_MD_CTX_new() };
    if raw_ctx.is_null() {
        return Err(SeedError::CryptoFailure);
    }
    let ctx = MdCtx(raw_ctx);
    let mut pctx = null_mut();
    // SAFETY: all pointers are live. Null digest/engine select ML-DSA's
    // one-shot interface. `pctx` is borrowed from ctx and must not be freed.
    let ok = unsafe { aws::EVP_DigestSignInit(ctx.0, &mut pctx, null(), null_mut(), key.0) };
    if ok != 1 || pctx.is_null() {
        return Err(SeedError::CryptoFailure);
    }
    let label = profile.context_label();
    // SAFETY: pctx is a live borrowed context and label is fully initialized.
    let ok = unsafe {
        aws::EVP_PKEY_CTX_set1_signature_context_string(pctx, label.as_ptr(), label.len())
    };
    if ok != 1 {
        return Err(SeedError::CryptoFailure);
    }
    let mut temporary = [0u8; 4_627];
    let mut written = expected;
    // SAFETY: ctx is initialized for one-shot ML-DSA, the message is readable,
    // and temporary exposes exactly `written` writable bytes.
    let ok = unsafe {
        aws::EVP_DigestSign(
            ctx.0,
            temporary.as_mut_ptr(),
            &mut written,
            m_prime.as_ptr(),
            m_prime.len(),
        )
    };
    if ok != 1 || written != expected {
        temporary.zeroize();
        return Err(SeedError::CryptoFailure);
    }
    out.copy_from_slice(&temporary[..expected]);
    temporary.zeroize();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_keys_match_independent_fips_204_generation() {
        let xi44 = [0x42u8; 32];
        let independent44 = libcrux_ml_dsa::ml_dsa_44::generate_key_pair(xi44);
        let mut aws44 = [0u8; 1_312];
        public_into(MldsaProfile::Mldsa44, &xi44, &mut aws44).unwrap();
        assert_eq!(&aws44, independent44.verification_key.as_ref());

        let xi87 = [0x24u8; 32];
        let independent87 = libcrux_ml_dsa::ml_dsa_87::generate_key_pair(xi87);
        let mut aws87 = [0u8; 2_592];
        public_into(MldsaProfile::Mldsa87, &xi87, &mut aws87).unwrap();
        assert_eq!(&aws87, independent87.verification_key.as_ref());
    }
}
