//! Versioned L2 host/enclave ABI and secret-safe binary codecs.
//!
//! only this fixed header is `repr(C)`. Every variable-length integer is
//! little-endian and every input must be consumed exactly.

// Host and enclave intentionally consume complementary halves of this module.
#![allow(dead_code)]

use core::ffi::c_void;

use alloc::vec::Vec;

pub(crate) const ABI_VERSION: u32 = 1;
pub(crate) const MAX_ABI_LEN: usize = 1024 * 1024;
pub(crate) const MAX_IDENTITIES: usize = 4096;
pub(crate) const ENCLAVE_SIZE: usize = 0x1000_0000;
pub(crate) const ENCLAVE_SECURITY_VERSION: u32 = 1;

pub(crate) const OP_ADD: u32 = 1;
pub(crate) const OP_LIST: u32 = 2;
pub(crate) const OP_REMOVE: u32 = 3;
pub(crate) const OP_SIGN: u32 = 4;
pub(crate) const OP_CLEAR: u32 = 5;
pub(crate) const OP_SELF_CHECK: u32 = 6;

pub(crate) const STATUS_OK: i32 = 0;
pub(crate) const STATUS_FAILURE: i32 = 1;
pub(crate) const STATUS_INVALID: i32 = 2;
pub(crate) const STATUS_BUFFER_TOO_SMALL: i32 = 3;
pub(crate) const STATUS_UNSUPPORTED: i32 = 4;
pub(crate) const STATUS_SELF_CHECK: i32 = 5;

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
}
