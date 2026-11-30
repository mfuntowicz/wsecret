//! Non-debug VBS primary image holding Ed25519 seeds in VTL1 only.

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use core::ffi::c_void;
use core::panic::PanicInfo;
use core::ptr;

use ed25519_dalek::{Signer, SigningKey};
use zeroize::{Zeroize, Zeroizing};

#[path = "../../src/enclave_abi.rs"]
mod enclave_abi;
use enclave_abi::*;

const ENCLAVE_TYPE_VBS: u32 = 0x10;
const IMAGE_ENCLAVE_POLICY_STRICT_MEMORY: u32 = 2;
const IMAGE_ENCLAVE_FLAG_PRIMARY_IMAGE: u32 = 1;
const ENCLAVE_DEBUG_FLAGS: u32 = 7;
const HEAP_ZERO_MEMORY: u32 = 8;

#[repr(C)]
pub struct ImageEnclaveConfig {
    size: u32,
    minimum_required_config_size: u32,
    policy_flags: u32,
    number_of_imports: u32,
    import_list: u32,
    import_entry_size: u32,
    family_id: [u8; 16],
    image_id: [u8; 16],
    image_version: u32,
    security_version: u32,
    enclave_size: u64,
    number_of_threads: u32,
    enclave_flags: u32,
}

#[no_mangle]
#[allow(non_upper_case_globals)]
pub static __enclave_config: ImageEnclaveConfig = ImageEnclaveConfig {
    size: core::mem::size_of::<ImageEnclaveConfig>() as u32,
    minimum_required_config_size: core::mem::offset_of!(ImageEnclaveConfig, enclave_flags) as u32,
    policy_flags: IMAGE_ENCLAVE_POLICY_STRICT_MEMORY,
    number_of_imports: 0,
    import_list: 0,
    import_entry_size: 0,
    family_id: *b"wsecret-agent-v1",
    image_id: *b"wsecret-ed25519\0",
    image_version: 1,
    security_version: ENCLAVE_SECURITY_VERSION,
    enclave_size: ENCLAVE_SIZE as u64,
    number_of_threads: 1,
    enclave_flags: IMAGE_ENCLAVE_FLAG_PRIMARY_IMAGE,
};

#[repr(C, packed)]
struct EnclaveIdentity {
    owner_id: [u8; 32],
    unique_id: [u8; 32],
    author_id: [u8; 32],
    family_id: [u8; 16],
    image_id: [u8; 16],
    enclave_svn: u32,
    secure_kernel_svn: u32,
    platform_svn: u32,
    flags: u32,
    signing_level: u32,
    enclave_type: u32,
}

#[repr(C)]
struct EnclaveInformation {
    enclave_type: u32,
    reserved: u32,
    base_address: *mut c_void,
    size: usize,
    identity: EnclaveIdentity,
}

#[link(name = "vertdll")]
extern "system" {
    fn EnclaveCopyIntoEnclave(
        enclave_address: *mut c_void,
        unsecure_address: *const c_void,
        number_of_bytes: usize,
    ) -> i32;
    fn EnclaveCopyOutOfEnclave(
        unsecure_address: *mut c_void,
        enclave_address: *const c_void,
        number_of_bytes: usize,
    ) -> i32;
    fn EnclaveGetEnclaveInformation(
        information_size: usize,
        information: *mut EnclaveInformation,
    ) -> i32;
    fn GetProcessHeap() -> *mut c_void;
    fn HeapAlloc(heap: *mut c_void, flags: u32, bytes: usize) -> *mut c_void;
    fn HeapFree(heap: *mut c_void, flags: u32, memory: *const c_void) -> i32;
    fn GetCurrentProcess() -> *mut c_void;
    fn TerminateProcess(process: *mut c_void, exit_code: u32) -> i32;
    fn RtlRaiseStatus(status: i32) -> !;
}

struct EnclaveAllocator;

unsafe impl GlobalAlloc for EnclaveAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the process heap is valid inside VTL1 and HeapAlloc returns
        // memory meeting Windows heap alignment for every Rust allocation.
        unsafe { HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, layout.size()).cast() }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, _layout: Layout) {
        if !pointer.is_null() {
            // SAFETY: ownership came from this exact process heap allocation.
            unsafe {
                HeapFree(GetProcessHeap(), 0, pointer.cast());
            }
        }
    }
}

#[global_allocator]
static ALLOCATOR: EnclaveAllocator = EnclaveAllocator;

#[panic_handler]
fn panic(_information: &PanicInfo<'_>) -> ! {
    // SAFETY: a panic cannot cross the enclave ABI. Terminate the compromised
    // host process; RtlRaiseStatus is a non-returning fallback if termination
    // itself unexpectedly returns.
    unsafe {
        TerminateProcess(GetCurrentProcess(), 0xC000_0409);
        RtlRaiseStatus(0xC000_0409u32 as i32)
    }
}

#[no_mangle]
#[allow(non_snake_case)]
pub extern "system" fn DllMain(
    _dll_handle: *const c_void,
    _reason: u32,
    _reserved: *mut c_void,
) -> i32 {
    1
}

struct HeldKey {
    signing: SigningKey,
    public: [u8; 32],
    comment: Vec<u8>,
}

impl HeldKey {
    fn new(input: AddInput<'_>) -> Option<Self> {
        if input.private.len() != 64 || input.private.get(32..)? != input.public {
            return None;
        }
        let seed: &[u8; 32] = input.private.get(..32)?.try_into().ok()?;
        let signing = SigningKey::from_bytes(seed);
        if signing.verifying_key().to_bytes() != input.public {
            return None;
        }
        Some(Self {
            signing,
            public: input.public,
            comment: input.comment.as_bytes().to_vec(),
        })
    }
}

// The image configuration permits one enclave thread and the host has one
// serialized worker. No reference to this mutable static crosses an enclave call.
static mut KEYS: Option<Vec<HeldKey>> = None;

fn keys() -> &'static mut Option<Vec<HeldKey>> {
    // SAFETY: single-thread image + serialized host worker provide exclusive
    // access. addr_of_mut avoids creating an intermediate static-mut reference.
    unsafe { &mut *core::ptr::addr_of_mut!(KEYS) }
}

/// Sole host-callable export. It never returns private key material.
///
/// # Safety
/// `context` is an untrusted VTL0 pointer. Every access is mediated by the VBS
/// copy APIs and all pointer/length fields are validated before use.
#[no_mangle]
pub unsafe extern "system" fn wsecret_enclave_dispatch(context: *mut c_void) -> *mut c_void {
    if context.is_null() {
        return ptr::null_mut();
    }
    let mut call = core::mem::MaybeUninit::<CallHeader>::zeroed();
    // SAFETY: destination points to VTL1 stack storage; source is copied with
    // the OS accessor rather than dereferenced as a Rust pointer.
    if unsafe {
        EnclaveCopyIntoEnclave(
            call.as_mut_ptr().cast(),
            context,
            core::mem::size_of::<CallHeader>(),
        )
    } < 0
    {
        return ptr::null_mut();
    }
    // SAFETY: every CallHeader bit pattern (integers and raw pointers) is valid,
    // and the OS copied the complete structure above.
    let mut call = unsafe { call.assume_init() };
    call.status = STATUS_INVALID;
    call.needed_len = 0;
    let result = validate_and_dispatch(&mut call);
    match result {
        Ok(output) => {
            if output.len() > MAX_ABI_LEN || output.len() > u32::MAX as usize {
                call.status = STATUS_FAILURE;
                call.output_len = 0;
            } else if output.len() > call.output_len as usize {
                call.status = STATUS_BUFFER_TOO_SMALL;
                call.needed_len = output.len() as u32;
            } else {
                if !output.is_empty()
                    // SAFETY: output is VTL1-owned and the validated VTL0 buffer
                    // has announced sufficient capacity. No secret output op exists.
                    && unsafe {
                        EnclaveCopyOutOfEnclave(
                            call.output,
                            output.as_ptr().cast(),
                            output.len(),
                        )
                    } < 0
                {
                    call.status = STATUS_FAILURE;
                    call.output_len = 0;
                } else {
                    call.status = STATUS_OK;
                    call.output_len = output.len() as u32;
                }
            }
        }
        Err(status) => {
            call.status = status;
            call.output_len = 0;
        }
    }
    // SAFETY: copies back only the fixed public ABI header. Input/output bytes
    // themselves are never included in this write.
    unsafe {
        EnclaveCopyOutOfEnclave(
            context,
            (&call as *const CallHeader).cast(),
            core::mem::size_of::<CallHeader>(),
        );
    }
    ptr::null_mut()
}

fn validate_and_dispatch(call: &mut CallHeader) -> Result<Vec<u8>, i32> {
    if call.abi_version != ABI_VERSION
        || call.flags != 0
        || !call.hello_routine.is_null()
        || !call.hello_context.is_null()
        || call.input_len as usize > MAX_ABI_LEN
        || call.output_len as usize > MAX_ABI_LEN
        || (call.input_len != 0 && call.input.is_null())
        || (call.output_len != 0 && call.output.is_null())
    {
        return Err(STATUS_INVALID);
    }
    let mut input = Zeroizing::new(alloc::vec![0u8; call.input_len as usize]);
    if !input.is_empty()
        // SAFETY: destination is a bounded VTL1 allocation and the untrusted
        // source is accessed exactly once through the OS copy routine.
        && unsafe {
            EnclaveCopyIntoEnclave(input.as_mut_ptr().cast(), call.input, input.len())
        } < 0
    {
        return Err(STATUS_INVALID);
    }
    dispatch(call.op, &input)
}

fn dispatch(op: u32, input: &[u8]) -> Result<Vec<u8>, i32> {
    match op {
        OP_SELF_CHECK => self_check(input).map(|()| Vec::new()),
        OP_ADD => add(input).map(|()| Vec::new()),
        OP_LIST => list(input),
        OP_REMOVE => remove(input).map(|()| Vec::new()),
        OP_SIGN => sign(input),
        OP_CLEAR => {
            if !input.is_empty() {
                return Err(STATUS_INVALID);
            }
            *keys() = None;
            Ok(Vec::new())
        }
        _ => Err(STATUS_UNSUPPORTED),
    }
}

fn self_check(input: &[u8]) -> Result<(), i32> {
    let expected_owner = decode_public(input).ok_or(STATUS_INVALID)?;
    let mut information = core::mem::MaybeUninit::<EnclaveInformation>::zeroed();
    // SAFETY: output is a VTL1 stack allocation of the documented exact size.
    let status = unsafe {
        EnclaveGetEnclaveInformation(
            core::mem::size_of::<EnclaveInformation>(),
            information.as_mut_ptr(),
        )
    };
    if status < 0 {
        return Err(STATUS_SELF_CHECK);
    }
    // SAFETY: a successful OS call initialized the complete information block.
    let information = unsafe { information.assume_init() };
    let owner = information.identity.owner_id;
    let svn = information.identity.enclave_svn;
    let flags = information.identity.flags;
    let identity_type = information.identity.enclave_type;
    if information.enclave_type != ENCLAVE_TYPE_VBS
        || identity_type != ENCLAVE_TYPE_VBS
        || owner != expected_owner
        || svn != ENCLAVE_SECURITY_VERSION
        || flags & ENCLAVE_DEBUG_FLAGS != 0
    {
        return Err(STATUS_SELF_CHECK);
    }
    Ok(())
}

fn add(input: &[u8]) -> Result<(), i32> {
    let decoded = decode_add(input).ok_or(STATUS_INVALID)?;
    let held = HeldKey::new(decoded).ok_or(STATUS_FAILURE)?;
    let store = keys().get_or_insert_with(Vec::new);
    if let Some(index) = store
        .iter()
        .position(|existing| existing.public == held.public)
    {
        store[index] = held;
    } else {
        if store.len() >= MAX_IDENTITIES {
            return Err(STATUS_FAILURE);
        }
        store.push(held);
    }
    Ok(())
}

fn list(input: &[u8]) -> Result<Vec<u8>, i32> {
    if !input.is_empty() {
        return Err(STATUS_INVALID);
    }
    let store = keys().get_or_insert_with(Vec::new);
    let mut length = 4usize;
    for key in store.iter() {
        length = length
            .checked_add(36)
            .and_then(|length| length.checked_add(key.comment.len()))
            .ok_or(STATUS_FAILURE)?;
    }
    if length > MAX_ABI_LEN || length > u32::MAX as usize {
        return Err(STATUS_FAILURE);
    }
    let mut output = Vec::with_capacity(length);
    push_u32(&mut output, store.len() as u32);
    for key in store.iter() {
        push_u32(&mut output, key.comment.len() as u32);
        output.extend_from_slice(&key.public);
        output.extend_from_slice(&key.comment);
    }
    Ok(output)
}

fn remove(input: &[u8]) -> Result<(), i32> {
    let public = decode_public(input).ok_or(STATUS_INVALID)?;
    let store = keys().get_or_insert_with(Vec::new);
    let Some(index) = store.iter().position(|key| key.public == public) else {
        return Err(STATUS_FAILURE);
    };
    let mut removed = store.remove(index);
    removed.comment.zeroize();
    drop(removed);
    Ok(())
}

fn sign(input: &[u8]) -> Result<Vec<u8>, i32> {
    let (public, data) = decode_sign(input).ok_or(STATUS_INVALID)?;
    let store = keys().get_or_insert_with(Vec::new);
    let Some(key) = store.iter().find(|key| key.public == public) else {
        return Err(STATUS_FAILURE);
    };
    let signature = key.signing.try_sign(data).map_err(|_| STATUS_FAILURE)?;
    Ok(signature.to_bytes().to_vec())
}
