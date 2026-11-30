//! Versioned L2/L3 host/enclave ABI and secret-safe binary codecs.
//!
//! only this fixed header is `repr(C)`. Every variable-length integer is
//! little-endian and every input must be consumed exactly.

// Host and enclave intentionally consume complementary halves of this module.
#![allow(dead_code)]

use core::ffi::c_void;

use alloc::vec::Vec;

pub(crate) const ABI_VERSION: u32 = 3;
pub(crate) const MAX_ABI_LEN: usize = 1024 * 1024;
pub(crate) const MAX_IDENTITIES: usize = 4096;
pub(crate) const MAX_CREDENTIAL_NAME: usize = 256;
pub(crate) const MAX_HELLO_PUBLIC: usize = 1024;
pub(crate) const CHALLENGE_LEN: usize = 192;
pub(crate) const RSA_SIGNATURE_LEN: usize = 256;
pub(crate) const ENCLAVE_SIZE: usize = 0x1000_0000;
pub(crate) const ENCLAVE_SECURITY_VERSION: u32 = 2;
pub(crate) const ENCLAVE_TYPE_VBS: u32 = 0x10;
pub(crate) const ENCLAVE_DEBUG_FLAGS: u32 = 7;

/// Identity fields returned by `EnclaveUnsealData`, mirrored without pointers so
/// the exact rollback policy can be tested on the host and enforced in VTL1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SealingIdentity {
    pub owner_id: [u8; 32],
    pub unique_id: [u8; 32],
    pub author_id: [u8; 32],
    pub family_id: [u8; 16],
    pub image_id: [u8; 16],
    pub enclave_svn: u32,
    pub secure_kernel_svn: u32,
    pub platform_svn: u32,
    pub flags: u32,
    pub enclave_type: u32,
}

/// A same-image seal is accepted only on that exact non-debug image. Platform
/// and secure-kernel SVNs may move forward, never backward; accepting a seal
/// from a higher SVN would reintroduce a rollback through the current image.
pub(crate) fn unseal_identity_is_current(
    current: &SealingIdentity,
    sealed: &SealingIdentity,
) -> bool {
    sealed.owner_id == current.owner_id
        && sealed.unique_id == current.unique_id
        && sealed.author_id == current.author_id
        && sealed.family_id == current.family_id
        && sealed.image_id == current.image_id
        && sealed.enclave_svn == current.enclave_svn
        && sealed.secure_kernel_svn <= current.secure_kernel_svn
        && sealed.platform_svn <= current.platform_svn
        && current.enclave_type == ENCLAVE_TYPE_VBS
        && sealed.enclave_type == ENCLAVE_TYPE_VBS
        && current.flags & ENCLAVE_DEBUG_FLAGS == 0
        && sealed.flags & ENCLAVE_DEBUG_FLAGS == 0
}

pub(crate) const OP_ADD: u32 = 1;
pub(crate) const OP_LIST: u32 = 2;
pub(crate) const OP_REMOVE: u32 = 3;
pub(crate) const OP_SIGN: u32 = 4;
pub(crate) const OP_CLEAR: u32 = 5;
pub(crate) const OP_SELF_CHECK: u32 = 6;
pub(crate) const OP_PREPARE_ENROLLMENT: u32 = 7;
pub(crate) const OP_SEAL: u32 = 8;
pub(crate) const OP_LOAD_SEALED: u32 = 9;
pub(crate) const OP_UNLOCK_SIGN: u32 = 10;
pub(crate) const OP_AUTHORIZE: u32 = 11;
pub(crate) const OP_RESEAL: u32 = 12;

pub(crate) const STATUS_OK: i32 = 0;
pub(crate) const STATUS_FAILURE: i32 = 1;
pub(crate) const STATUS_INVALID: i32 = 2;
pub(crate) const STATUS_BUFFER_TOO_SMALL: i32 = 3;
pub(crate) const STATUS_UNSUPPORTED: i32 = 4;
pub(crate) const STATUS_SELF_CHECK: i32 = 5;
pub(crate) const STATUS_AUTH_REQUIRED: i32 = 6;
pub(crate) const STATUS_AUTH_FAILED: i32 = 7;
pub(crate) const STATUS_REPLAY: i32 = 8;
pub(crate) const STATUS_WRONG_STORE: i32 = 9;
pub(crate) const STATUS_STALE: i32 = 10;
pub(crate) const STATUS_MANIFEST: i32 = 11;

pub(crate) const AUTH_LOAD: u32 = 1;
pub(crate) const AUTH_SIGN: u32 = 2;
pub(crate) const AUTH_ENROLL: u32 = 3;
pub(crate) const AUTH_MAGIC: &[u8; 16] = b"WSECRET-AUTH-V1\0";

/// Exact transcript approved by a Windows Hello RSA-PSS signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuthChallenge {
    pub op: u32,
    pub nonce: [u8; 32],
    pub owner_id: [u8; 32],
    pub store_id: [u8; 32],
    pub key_id: [u8; 32],
    pub data_id: [u8; 32],
    pub data_len: u64,
}

impl AuthChallenge {
    pub fn encode(&self) -> [u8; CHALLENGE_LEN] {
        let mut output = [0u8; CHALLENGE_LEN];
        output[..16].copy_from_slice(AUTH_MAGIC);
        output[16..20].copy_from_slice(&self.op.to_le_bytes());
        // flags [20..24] remain zero.
        output[24..56].copy_from_slice(&self.nonce);
        output[56..88].copy_from_slice(&self.owner_id);
        output[88..120].copy_from_slice(&self.store_id);
        output[120..152].copy_from_slice(&self.key_id);
        output[152..184].copy_from_slice(&self.data_id);
        output[184..192].copy_from_slice(&self.data_len.to_le_bytes());
        output
    }

    pub fn decode(input: &[u8]) -> Option<Self> {
        if input.len() != CHALLENGE_LEN
            || input.get(..16)? != AUTH_MAGIC
            || input.get(20..24)? != [0; 4]
        {
            return None;
        }
        let mut cursor = Cursor::new(input.get(16..)?);
        let op = cursor.u32()?;
        let _flags = cursor.u32()?;
        Some(Self {
            op,
            nonce: cursor.array::<32>()?,
            owner_id: cursor.array::<32>()?,
            store_id: cursor.array::<32>()?,
            key_id: cursor.array::<32>()?,
            data_id: cursor.array::<32>()?,
            data_len: cursor.u64()?,
        })
    }
}

/// Consume a pending challenge before checking its proof. A cancelled, invalid
/// or already-used proof therefore cannot be replayed against the same nonce.
pub(crate) fn authorize_once<T, E>(
    pending: &mut Option<T>,
    verify: impl FnOnce(&T) -> Result<(), E>,
) -> Result<T, AuthorizationError<E>> {
    let pending = pending.take().ok_or(AuthorizationError::Replay)?;
    verify(&pending).map_err(AuthorizationError::Rejected)?;
    Ok(pending)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuthorizationError<E> {
    Replay,
    Rejected(E),
}

/// Fixed VTL0 call header. The enclave copies this structure before reading
/// any field and copies the final status/length fields back on return.
#[repr(C)]
pub(crate) struct CallHeader {
    pub abi_version: u32,
    pub op: u32,
    pub status: i32,
    pub flags: u32,
    pub input: *const c_void,
    pub input_len: u32,
    pub output: *mut c_void,
    pub output_len: u32,
    pub needed_len: u32,
    pub hello_routine: *mut c_void,
    pub hello_context: *mut c_void,
}

#[cfg(target_pointer_width = "64")]
const _: [(); 64] = [(); core::mem::size_of::<CallHeader>()];
#[cfg(target_pointer_width = "64")]
const _: [(); 16] = [(); core::mem::offset_of!(CallHeader, input)];
#[cfg(target_pointer_width = "64")]
const _: [(); 32] = [(); core::mem::offset_of!(CallHeader, output)];
#[cfg(target_pointer_width = "64")]
const _: [(); 48] = [(); core::mem::offset_of!(CallHeader, hello_routine)];

pub(crate) struct AddInput<'a> {
    pub public: [u8; 32],
    pub private: &'a [u8],
    pub comment: &'a str,
}

pub(crate) struct ListedIdentity<'a> {
    pub public: [u8; 32],
    pub comment: &'a str,
}

pub(crate) struct EnrollmentInput<'a> {
    pub master: [u8; 32],
    pub opslimit: u64,
    pub credential_name: &'a str,
    pub hello_public: &'a [u8],
}

/// Canonical public fields hashed into both the sidecar and sealed record. The
/// sidecar copy detects torn edits; the sealed copy makes a recomputed host hash
/// insufficient to substitute identities, comments or the credential target.
pub(crate) fn encode_manifest_binding(
    master: &[u8; 32],
    opslimit: u64,
    owner_id: &[u8; 32],
    credential_name: &str,
    identities: &[(&[u8], &str)],
) -> Option<Vec<u8>> {
    if credential_name.is_empty()
        || credential_name.len() > MAX_CREDENTIAL_NAME
        || identities.len() > MAX_IDENTITIES
    {
        return None;
    }
    let mut length = 26usize.checked_add(32 + 8 + 32 + 4 + credential_name.len() + 4)?;
    for (public, comment) in identities {
        if public.len() != 32 {
            return None;
        }
        length = length.checked_add(4 + public.len() + 4 + comment.len())?;
    }
    if length > 2 * MAX_ABI_LEN || length > u32::MAX as usize {
        return None;
    }
    let mut output = Vec::with_capacity(length);
    output.extend_from_slice(b"WSECRET-AGENT-MANIFEST-V2\0");
    output.extend_from_slice(master);
    push_u64(&mut output, opslimit);
    output.extend_from_slice(owner_id);
    push_u32(&mut output, credential_name.len() as u32);
    output.extend_from_slice(credential_name.as_bytes());
    push_u32(&mut output, identities.len() as u32);
    for (public, comment) in identities {
        push_u32(&mut output, public.len() as u32);
        output.extend_from_slice(public);
        push_u32(&mut output, comment.len() as u32);
        output.extend_from_slice(comment.as_bytes());
    }
    Some(output)
}

pub(crate) fn decode_enrollment(input: &[u8]) -> Option<EnrollmentInput<'_>> {
    let mut cursor = Cursor::new(input);
    let master = cursor.array::<32>()?;
    let opslimit = cursor.u64()?;
    let name_len = cursor.u32()? as usize;
    if name_len == 0 || name_len > MAX_CREDENTIAL_NAME {
        return None;
    }
    let credential_name = core::str::from_utf8(cursor.take(name_len)?).ok()?;
    let public_len = cursor.u32()? as usize;
    if public_len == 0 || public_len > MAX_HELLO_PUBLIC {
        return None;
    }
    let hello_public = cursor.take(public_len)?;
    cursor.finish()?;
    Some(EnrollmentInput {
        master,
        opslimit,
        credential_name,
        hello_public,
    })
}

pub(crate) type LoadInput<'a> = ([u8; 32], u64, &'a [u8], [u8; 32]);

pub(crate) fn decode_load(input: &[u8]) -> Option<LoadInput<'_>> {
    let mut cursor = Cursor::new(input);
    let master = cursor.array::<32>()?;
    let opslimit = cursor.u64()?;
    let sealed_len = cursor.u32()? as usize;
    if sealed_len == 0 || sealed_len > MAX_ABI_LEN {
        return None;
    }
    let sealed = cursor.take(sealed_len)?;
    let manifest_id = cursor.array::<32>()?;
    cursor.finish()?;
    Some((master, opslimit, sealed, manifest_id))
}

pub(crate) type UnlockSignInput<'a> = ([u8; 32], u64, &'a [u8], [u8; 32], [u8; 32], &'a [u8]);

pub(crate) fn decode_unlock_sign(input: &[u8]) -> Option<UnlockSignInput<'_>> {
    let mut cursor = Cursor::new(input);
    let master = cursor.array::<32>()?;
    let opslimit = cursor.u64()?;
    let sealed_len = cursor.u32()? as usize;
    if sealed_len == 0 || sealed_len > MAX_ABI_LEN {
        return None;
    }
    let sealed = cursor.take(sealed_len)?;
    let manifest_id = cursor.array::<32>()?;
    let public = cursor.array::<32>()?;
    let data = cursor.take(cursor.remaining())?;
    Some((master, opslimit, sealed, manifest_id, public, data))
}

pub(crate) fn decode_signature(input: &[u8]) -> Option<&[u8; RSA_SIGNATURE_LEN]> {
    input.try_into().ok()
}

pub(crate) fn encode_auth_request(
    credential_name: &str,
    challenge: &AuthChallenge,
    resealed: &[u8],
) -> Option<Vec<u8>> {
    if credential_name.is_empty()
        || credential_name.len() > MAX_CREDENTIAL_NAME
        || resealed.len() > MAX_ABI_LEN
    {
        return None;
    }
    let mut output = Vec::with_capacity(8 + credential_name.len() + CHALLENGE_LEN + resealed.len());
    push_u32(&mut output, credential_name.len() as u32);
    output.extend_from_slice(credential_name.as_bytes());
    output.extend_from_slice(&challenge.encode());
    push_u32(&mut output, resealed.len() as u32);
    output.extend_from_slice(resealed);
    Some(output)
}

pub(crate) fn decode_auth_request(input: &[u8]) -> Option<(&str, AuthChallenge, &[u8])> {
    let mut cursor = Cursor::new(input);
    let name_len = cursor.u32()? as usize;
    if name_len == 0 || name_len > MAX_CREDENTIAL_NAME {
        return None;
    }
    let name = core::str::from_utf8(cursor.take(name_len)?).ok()?;
    let challenge = AuthChallenge::decode(cursor.take(CHALLENGE_LEN)?)?;
    let resealed_len = cursor.u32()? as usize;
    if resealed_len > MAX_ABI_LEN {
        return None;
    }
    let resealed = cursor.take(resealed_len)?;
    cursor.finish()?;
    Some((name, challenge, resealed))
}

pub(crate) fn decode_add(input: &[u8]) -> Option<AddInput<'_>> {
    let mut cursor = Cursor::new(input);
    let comment_len = cursor.u32()? as usize;
    let public = cursor.array::<32>()?;
    let private = cursor.take(64)?;
    let comment = core::str::from_utf8(cursor.take(comment_len)?).ok()?;
    cursor.finish()?;
    Some(AddInput {
        public,
        private,
        comment,
    })
}

pub(crate) fn decode_public(input: &[u8]) -> Option<[u8; 32]> {
    if input.len() != 32 {
        return None;
    }
    let mut cursor = Cursor::new(input);
    let public = cursor.array::<32>()?;
    cursor.finish()?;
    Some(public)
}

pub(crate) fn decode_sign(input: &[u8]) -> Option<([u8; 32], &[u8])> {
    if input.len() < 32 || input.len() > MAX_ABI_LEN {
        return None;
    }
    let mut cursor = Cursor::new(input);
    let public = cursor.array::<32>()?;
    let data = cursor.take(cursor.remaining())?;
    cursor.finish()?;
    Some((public, data))
}

pub(crate) fn decode_identities(input: &[u8]) -> Option<Vec<ListedIdentity<'_>>> {
    let mut cursor = Cursor::new(input);
    let count = cursor.u32()? as usize;
    if count > MAX_IDENTITIES || count > cursor.remaining() / 36 {
        return None;
    }
    let mut identities = Vec::with_capacity(count);
    for _ in 0..count {
        let comment_len = cursor.u32()? as usize;
        let public = cursor.array::<32>()?;
        let comment = core::str::from_utf8(cursor.take(comment_len)?).ok()?;
        identities.push(ListedIdentity { public, comment });
    }
    cursor.finish()?;
    Some(identities)
}

pub(crate) fn push_u32(output: &mut Vec<u8>, value: u32) {
    output.extend_from_slice(&value.to_le_bytes());
}

pub(crate) fn push_u64(output: &mut Vec<u8>, value: u64) {
    output.extend_from_slice(&value.to_le_bytes());
}

struct Cursor<'a> {
    input: &'a [u8],
    position: usize,
}

impl<'a> Cursor<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input, position: 0 }
    }

    fn remaining(&self) -> usize {
        self.input.len().saturating_sub(self.position)
    }

    fn take(&mut self, length: usize) -> Option<&'a [u8]> {
        let end = self.position.checked_add(length)?;
        let bytes = self.input.get(self.position..end)?;
        self.position = end;
        Some(bytes)
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.array::<4>()?))
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.array::<8>()?))
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let mut output = [0u8; N];
        output.copy_from_slice(self.take(N)?);
        Some(output)
    }

    fn finish(&self) -> Option<()> {
        (self.position == self.input.len()).then_some(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use alloc::vec;

    use super::*;

    fn sealing_identity() -> SealingIdentity {
        SealingIdentity {
            owner_id: [1; 32],
            unique_id: [2; 32],
            author_id: [3; 32],
            family_id: [4; 16],
            image_id: [5; 16],
            enclave_svn: ENCLAVE_SECURITY_VERSION,
            secure_kernel_svn: 10,
            platform_svn: 20,
            flags: 0,
            enclave_type: ENCLAVE_TYPE_VBS,
        }
    }

    #[test]
    fn unseal_identity_rejects_image_and_svn_rollback() {
        let current = sealing_identity();
        assert!(unseal_identity_is_current(&current, &current));
        assert!(unseal_identity_is_current(
            &current,
            &SealingIdentity {
                secure_kernel_svn: current.secure_kernel_svn - 1,
                platform_svn: current.platform_svn - 1,
                ..current
            }
        ));

        let mismatches = [
            SealingIdentity {
                unique_id: [9; 32],
                ..current
            },
            SealingIdentity {
                enclave_svn: current.enclave_svn - 1,
                ..current
            },
            SealingIdentity {
                enclave_svn: current.enclave_svn + 1,
                ..current
            },
            SealingIdentity {
                secure_kernel_svn: current.secure_kernel_svn + 1,
                ..current
            },
            SealingIdentity {
                platform_svn: current.platform_svn + 1,
                ..current
            },
            SealingIdentity {
                flags: 1,
                ..current
            },
        ];
        for sealed in mismatches {
            assert!(
                !unseal_identity_is_current(&current, &sealed),
                "accepted mismatched sealing identity: {sealed:?}"
            );
        }
    }

    #[test]
    fn add_and_list_decoders_reject_truncation_and_trailing_bytes() {
        let mut add = Vec::new();
        push_u32(&mut add, 3);
        add.extend_from_slice(&[7; 32]);
        add.extend_from_slice(&[9; 64]);
        add.extend_from_slice(b"abc");
        let decoded = decode_add(&add).unwrap();
        assert_eq!(decoded.public, [7; 32]);
        assert_eq!(decoded.private, &[9; 64]);
        assert_eq!(decoded.comment, "abc");
        assert!(decode_add(&add[..add.len() - 1]).is_none());
        add.push(0);
        assert!(decode_add(&add).is_none());

        let mut list = Vec::new();
        push_u32(&mut list, 1);
        push_u32(&mut list, 3);
        list.extend_from_slice(&[7; 32]);
        list.extend_from_slice(b"abc");
        assert_eq!(decode_identities(&list).unwrap().len(), 1);
        list.push(0);
        assert!(decode_identities(&list).is_none());
        assert!(decode_identities(&u32::MAX.to_le_bytes()).is_none());
    }

    #[test]
    fn public_and_sign_shapes_are_exact() {
        assert_eq!(decode_public(&[4; 32]).unwrap(), [4; 32]);
        assert!(decode_public(&[4; 31]).is_none());
        assert!(decode_public(&[4; 33]).is_none());
        let mut sign = vec![8; 32];
        assert_eq!(decode_sign(&sign).unwrap().1, b"");
        sign.extend_from_slice(b"challenge");
        assert_eq!(decode_sign(&sign).unwrap().1, b"challenge");
        assert!(decode_sign(&sign[..31]).is_none());
    }

    fn challenge() -> AuthChallenge {
        AuthChallenge {
            op: AUTH_SIGN,
            nonce: [1; 32],
            owner_id: [2; 32],
            store_id: [3; 32],
            key_id: [4; 32],
            data_id: [5; 32],
            data_len: 42,
        }
    }

    #[test]
    fn every_authorization_field_changes_the_exact_transcript() {
        let original = challenge();
        let encoded = original.encode();
        assert_eq!(AuthChallenge::decode(&encoded).unwrap(), original);
        let variants = vec![
            AuthChallenge {
                op: AUTH_LOAD,
                ..original.clone()
            },
            AuthChallenge {
                nonce: [11; 32],
                ..original.clone()
            },
            AuthChallenge {
                owner_id: [12; 32],
                ..original.clone()
            },
            AuthChallenge {
                store_id: [13; 32],
                ..original.clone()
            },
            AuthChallenge {
                key_id: [14; 32],
                ..original.clone()
            },
            AuthChallenge {
                data_id: [15; 32],
                ..original.clone()
            },
            AuthChallenge {
                data_len: 43,
                ..original.clone()
            },
        ];
        for variant in variants {
            assert_ne!(variant.encode(), encoded);
        }
        let mut flags = encoded;
        flags[20] = 1;
        assert!(AuthChallenge::decode(&flags).is_none());
    }

    #[test]
    fn proof_is_consumed_before_verification_and_cannot_be_replayed() {
        let mut pending = Some(challenge());
        let completed = authorize_once(&mut pending, |candidate| {
            assert_eq!(candidate, &challenge());
            Ok::<_, &'static str>(())
        })
        .unwrap();
        assert_eq!(completed, challenge());
        assert!(pending.is_none());
        assert_eq!(
            authorize_once(&mut pending, |_| Ok::<_, &'static str>(())),
            Err(AuthorizationError::Replay)
        );

        let mut pending = Some(challenge());
        assert_eq!(
            authorize_once(&mut pending, |_| Err("changed payload")),
            Err(AuthorizationError::Rejected("changed payload"))
        );
        assert!(pending.is_none());
        assert_eq!(
            authorize_once(&mut pending, |_| Ok::<_, &'static str>(())),
            Err(AuthorizationError::Replay)
        );
    }

    #[test]
    fn authorization_request_and_enrollment_codecs_are_exact() {
        let request = encode_auth_request("agent-credential", &challenge(), &[9, 8, 7]).unwrap();
        let (name, decoded, resealed) = decode_auth_request(&request).unwrap();
        assert_eq!(name, "agent-credential");
        assert_eq!(decoded, challenge());
        assert_eq!(resealed, &[9, 8, 7]);
        let mut trailing = request;
        trailing.push(0);
        assert!(decode_auth_request(&trailing).is_none());

        let mut enrollment = Vec::new();
        enrollment.extend_from_slice(&[3; 32]);
        push_u64(&mut enrollment, 100_000);
        push_u32(&mut enrollment, 4);
        enrollment.extend_from_slice(b"name");
        push_u32(&mut enrollment, 3);
        enrollment.extend_from_slice(&[7, 8, 9]);
        let decoded = decode_enrollment(&enrollment).unwrap();
        assert_eq!(decoded.master, [3; 32]);
        assert_eq!(decoded.opslimit, 100_000);
        assert_eq!(decoded.credential_name, "name");
        assert_eq!(decoded.hello_public, &[7, 8, 9]);
        enrollment.push(0);
        assert!(decode_enrollment(&enrollment).is_none());
    }
}
