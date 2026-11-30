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

const IMAGE_ENCLAVE_POLICY_STRICT_MEMORY: u32 = 2;
const IMAGE_ENCLAVE_FLAG_PRIMARY_IMAGE: u32 = 1;
const ENCLAVE_IDENTITY_POLICY_SEAL_SAME_IMAGE: u32 = 3;
const ENCLAVE_UNSEAL_FLAG_STALE_KEY: u32 = 1;
const HEAP_ZERO_MEMORY: u32 = 8;
const BCRYPT_PAD_PSS: u32 = 8;
const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 2;
const BCRYPT_RSAPUBLIC_MAGIC: u32 = 0x3141_5352;
const SEALED_MAGIC: &[u8; 8] = b"WSAGKEY\0";
const SEALED_VERSION: u32 = 2;
const RSA_ALGORITHM: &[u16] = &[b'R' as u16, b'S' as u16, b'A' as u16, 0];
const SHA256_ALGORITHM: &[u16] = &[
    b'S' as u16,
    b'H' as u16,
    b'A' as u16,
    b'2' as u16,
    b'5' as u16,
    b'6' as u16,
    0,
];
const RSA_PUBLIC_BLOB: &[u16] = &[
    b'R' as u16,
    b'S' as u16,
    b'A' as u16,
    b'P' as u16,
    b'U' as u16,
    b'B' as u16,
    b'L' as u16,
    b'I' as u16,
    b'C' as u16,
    b'B' as u16,
    b'L' as u16,
    b'O' as u16,
    b'B' as u16,
    0,
];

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
    image_version: 2,
    security_version: ENCLAVE_SECURITY_VERSION,
    enclave_size: ENCLAVE_SIZE as u64,
    number_of_threads: 1,
    enclave_flags: IMAGE_ENCLAVE_FLAG_PRIMARY_IMAGE,
};

#[repr(C, packed)]
#[derive(Clone, Copy)]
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

fn sealing_identity(identity: &EnclaveIdentity) -> SealingIdentity {
    SealingIdentity {
        owner_id: identity.owner_id,
        unique_id: identity.unique_id,
        author_id: identity.author_id,
        family_id: identity.family_id,
        image_id: identity.image_id,
        enclave_svn: identity.enclave_svn,
        secure_kernel_svn: identity.secure_kernel_svn,
        platform_svn: identity.platform_svn,
        flags: identity.flags,
        enclave_type: identity.enclave_type,
    }
}

#[repr(C)]
struct EnclaveInformation {
    enclave_type: u32,
    reserved: u32,
    base_address: *mut c_void,
    size: usize,
    identity: EnclaveIdentity,
}

#[repr(C)]
struct BcryptPssPaddingInfo {
    algorithm: *const u16,
    salt_len: u32,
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
    fn EnclaveSealData(
        data: *const c_void,
        data_len: u32,
        identity_policy: u32,
        runtime_policy: u32,
        protected_blob: *mut c_void,
        buffer_len: u32,
        protected_blob_len: *mut u32,
    ) -> i32;
    fn EnclaveUnsealData(
        protected_blob: *const c_void,
        protected_blob_len: u32,
        decrypted_data: *mut c_void,
        buffer_len: u32,
        decrypted_data_len: *mut u32,
        sealing_identity: *mut EnclaveIdentity,
        unsealing_flags: *mut u32,
    ) -> i32;
    fn GetProcessHeap() -> *mut c_void;
    fn HeapAlloc(heap: *mut c_void, flags: u32, bytes: usize) -> *mut c_void;
    fn HeapFree(heap: *mut c_void, flags: u32, memory: *const c_void) -> i32;
    fn GetCurrentProcess() -> *mut c_void;
    fn TerminateProcess(process: *mut c_void, exit_code: u32) -> i32;
    fn RtlRaiseStatus(status: i32) -> !;
}

#[link(name = "bcrypt")]
extern "system" {
    fn BCryptOpenAlgorithmProvider(
        algorithm: *mut *mut c_void,
        identifier: *const u16,
        implementation: *const u16,
        flags: u32,
    ) -> i32;
    fn BCryptCloseAlgorithmProvider(algorithm: *mut c_void, flags: u32) -> i32;
    fn BCryptHash(
        algorithm: *mut c_void,
        secret: *mut u8,
        secret_len: u32,
        input: *mut u8,
        input_len: u32,
        output: *mut u8,
        output_len: u32,
    ) -> i32;
    fn BCryptGenRandom(algorithm: *mut c_void, output: *mut u8, len: u32, flags: u32) -> i32;
    fn BCryptImportKeyPair(
        algorithm: *mut c_void,
        public_key: *mut c_void,
        blob_type: *const u16,
        key: *mut *mut c_void,
        blob: *mut u8,
        blob_len: u32,
        flags: u32,
    ) -> i32;
    fn BCryptVerifySignature(
        key: *mut c_void,
        padding: *const c_void,
        hash: *mut u8,
        hash_len: u32,
        signature: *mut u8,
        signature_len: u32,
        flags: u32,
    ) -> i32;
    fn BCryptDestroyKey(key: *mut c_void) -> i32;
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

impl Drop for HeldKey {
    fn drop(&mut self) {
        self.comment.zeroize();
    }
}

struct HelloConfig {
    master: [u8; 32],
    opslimit: u64,
    credential_name: Vec<u8>,
    hello_public: Vec<u8>,
}

impl HelloConfig {
    fn new(input: EnrollmentInput<'_>) -> Option<Self> {
        validate_rsa_public(input.hello_public)?;
        Some(Self {
            master: input.master,
            opslimit: input.opslimit,
            credential_name: input.credential_name.as_bytes().to_vec(),
            hello_public: input.hello_public.to_vec(),
        })
    }

    fn name(&self) -> Option<&str> {
        core::str::from_utf8(&self.credential_name).ok()
    }

    fn store_id(&self) -> Result<[u8; 32], i32> {
        let mut binding = [0u8; 40];
        binding[..32].copy_from_slice(&self.master);
        binding[32..].copy_from_slice(&self.opslimit.to_le_bytes());
        sha256(&binding)
    }
}

struct HelloState {
    config: HelloConfig,
    keys: Vec<HeldKey>,
    manifest_id: [u8; 32],
}

struct SignRequest {
    public: [u8; 32],
    data: Zeroizing<Vec<u8>>,
}

struct Pending {
    challenge: AuthChallenge,
    action: PendingAction,
}

enum PendingAction {
    Enroll {
        config: HelloConfig,
    },
    Unlock {
        state: HelloState,
        sign: Option<SignRequest>,
    },
    Sign(SignRequest),
}

// The image configuration permits one enclave thread and the host has one
// serialized worker. No reference to these mutable statics crosses a call.
static mut KEYS: Option<Vec<HeldKey>> = None;
static mut HELLO: Option<HelloState> = None;
static mut PENDING: Option<Pending> = None;

fn keys() -> &'static mut Option<Vec<HeldKey>> {
    // SAFETY: single-thread image + serialized host worker provide exclusive
    // access. addr_of_mut avoids creating an intermediate static-mut reference.
    unsafe { &mut *core::ptr::addr_of_mut!(KEYS) }
}

fn hello() -> &'static mut Option<HelloState> {
    // SAFETY: see keys().
    unsafe { &mut *core::ptr::addr_of_mut!(HELLO) }
}

fn pending() -> &'static mut Option<Pending> {
    // SAFETY: see keys().
    unsafe { &mut *core::ptr::addr_of_mut!(PENDING) }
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
                    // has announced sufficient capacity. No private output op exists.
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
                    call.status = if call.status == STATUS_AUTH_REQUIRED {
                        STATUS_AUTH_REQUIRED
                    } else {
                        STATUS_OK
                    };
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
    dispatch(call.op, &input).inspect(|_| {
        if call.op == OP_PREPARE_ENROLLMENT
            || call.op == OP_LOAD_SEALED
            || call.op == OP_UNLOCK_SIGN
            || (call.op == OP_SIGN && hello().is_some())
        {
            call.status = STATUS_AUTH_REQUIRED;
        }
    })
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
            clear();
            Ok(Vec::new())
        }
        OP_PREPARE_ENROLLMENT => prepare_enrollment(input),
        OP_SEAL => authorize(input),
        OP_LOAD_SEALED => load_sealed(input, false),
        OP_UNLOCK_SIGN => load_sealed(input, true),
        OP_AUTHORIZE => authorize(input),
        OP_RESEAL => reseal(input),
        _ => Err(STATUS_UNSUPPORTED),
    }
}

fn clear() {
    *pending() = None;
    *hello() = None;
    *keys() = None;
}

fn self_check(input: &[u8]) -> Result<(), i32> {
    let expected_owner = decode_public(input).ok_or(STATUS_INVALID)?;
    let identity = current_identity()?;
    if identity.owner_id != expected_owner {
        return Err(STATUS_SELF_CHECK);
    }
    Ok(())
}

fn current_identity() -> Result<EnclaveIdentity, i32> {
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
    let identity = information.identity;
    if information.enclave_type != ENCLAVE_TYPE_VBS
        || identity.enclave_type != ENCLAVE_TYPE_VBS
        || identity.enclave_svn < ENCLAVE_SECURITY_VERSION
        || identity.flags & ENCLAVE_DEBUG_FLAGS != 0
    {
        return Err(STATUS_SELF_CHECK);
    }
    Ok(identity)
}

fn add(input: &[u8]) -> Result<(), i32> {
    if hello().is_some() {
        return Err(STATUS_FAILURE);
    }
    *pending() = None;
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
    if let Some(state) = hello().as_ref() {
        encode_identities(&state.keys)
    } else {
        encode_identities(keys().get_or_insert_with(Vec::new))
    }
}

fn encode_identities(store: &[HeldKey]) -> Result<Vec<u8>, i32> {
    let mut length = 4usize;
    for key in store {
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
    for key in store {
        push_u32(&mut output, key.comment.len() as u32);
        output.extend_from_slice(&key.public);
        output.extend_from_slice(&key.comment);
    }
    Ok(output)
}

fn remove(input: &[u8]) -> Result<(), i32> {
    let public = decode_public(input).ok_or(STATUS_INVALID)?;
    *pending() = None;
    if let Some(state) = hello().as_mut() {
        remove_from(&mut state.keys, public)
    } else {
        remove_from(keys().get_or_insert_with(Vec::new), public)
    }
}

fn remove_from(store: &mut Vec<HeldKey>, public: [u8; 32]) -> Result<(), i32> {
    let Some(index) = store.iter().position(|key| key.public == public) else {
        return Err(STATUS_FAILURE);
    };
    drop(store.remove(index));
    Ok(())
}

fn sign(input: &[u8]) -> Result<Vec<u8>, i32> {
    *pending() = None;
    let (public, data) = decode_sign(input).ok_or(STATUS_INVALID)?;
    let request = SignRequest {
        public,
        data: Zeroizing::new(data.to_vec()),
    };
    if hello().is_some() {
        let challenge = make_challenge(
            &hello().as_ref().ok_or(STATUS_FAILURE)?.config,
            AUTH_SIGN,
            Some(&request),
        )?;
        let config = &hello().as_ref().ok_or(STATUS_FAILURE)?.config;
        let output = encode_auth_request(config.name().ok_or(STATUS_INVALID)?, &challenge, &[])
            .ok_or(STATUS_FAILURE)?;
        *pending() = Some(Pending {
            challenge,
            action: PendingAction::Sign(request),
        });
        Ok(output)
    } else {
        *pending() = None;
        sign_with(keys().get_or_insert_with(Vec::new), &request)
    }
}

fn sign_with(store: &[HeldKey], request: &SignRequest) -> Result<Vec<u8>, i32> {
    let Some(key) = store.iter().find(|key| key.public == request.public) else {
        return Err(STATUS_FAILURE);
    };
    let signature = key
        .signing
        .try_sign(&request.data)
        .map_err(|_| STATUS_FAILURE)?;
    Ok(signature.to_bytes().to_vec())
}

fn prepare_enrollment(input: &[u8]) -> Result<Vec<u8>, i32> {
    *pending() = None;
    if hello().is_some()
        || keys()
            .as_ref()
            .is_none_or(|keys| keys.is_empty() || keys.len() > MAX_IDENTITIES)
    {
        return Err(STATUS_FAILURE);
    }
    let decoded = decode_enrollment(input).ok_or(STATUS_INVALID)?;
    let config = HelloConfig::new(decoded).ok_or(STATUS_INVALID)?;
    let challenge = make_challenge(&config, AUTH_ENROLL, None)?;
    let output = encode_auth_request(config.name().ok_or(STATUS_INVALID)?, &challenge, &[])
        .ok_or(STATUS_FAILURE)?;
    *pending() = Some(Pending {
        challenge,
        action: PendingAction::Enroll { config },
    });
    Ok(output)
}

fn load_sealed(input: &[u8], and_sign: bool) -> Result<Vec<u8>, i32> {
    *pending() = None;
    if hello().is_some() {
        return Err(STATUS_FAILURE);
    }
    let (master, opslimit, sealed, manifest_id, sign) = if and_sign {
        let (master, opslimit, sealed, manifest_id, public, data) =
            decode_unlock_sign(input).ok_or(STATUS_INVALID)?;
        (
            master,
            opslimit,
            sealed,
            manifest_id,
            Some(SignRequest {
                public,
                data: Zeroizing::new(data.to_vec()),
            }),
        )
    } else {
        let (master, opslimit, sealed, manifest_id) = decode_load(input).ok_or(STATUS_INVALID)?;
        (master, opslimit, sealed, manifest_id, None)
    };
    let (state, resealed) = unseal_record(sealed, master, opslimit, manifest_id)?;
    if let Some(request) = sign.as_ref() {
        if !state.keys.iter().any(|key| key.public == request.public) {
            return Err(STATUS_FAILURE);
        }
    }
    let challenge = make_challenge(
        &state.config,
        if sign.is_some() { AUTH_SIGN } else { AUTH_LOAD },
        sign.as_ref(),
    )?;
    let output = encode_auth_request(
        state.config.name().ok_or(STATUS_INVALID)?,
        &challenge,
        resealed.as_deref().unwrap_or(&[]),
    )
    .ok_or(STATUS_FAILURE)?;
    *pending() = Some(Pending {
        challenge,
        action: PendingAction::Unlock { state, sign },
    });
    Ok(output)
}

fn authorize(input: &[u8]) -> Result<Vec<u8>, i32> {
    let signature = decode_signature(input).ok_or(STATUS_INVALID)?;
    let authorized = authorize_once(pending(), |pending| {
        let config = match &pending.action {
            PendingAction::Enroll { config } => config,
            PendingAction::Unlock { state, .. } => &state.config,
            PendingAction::Sign(_) => &hello().as_ref().ok_or(STATUS_AUTH_FAILED)?.config,
        };
        verify_hello(config, &pending.challenge, signature)
    });
    let pending = match authorized {
        Ok(pending) => pending,
        Err(AuthorizationError::Replay) => return Err(STATUS_REPLAY),
        Err(AuthorizationError::Rejected(_)) => return Err(STATUS_AUTH_FAILED),
    };
    match pending.action {
        PendingAction::Enroll { config } => {
            let store = keys().as_ref().ok_or(STATUS_FAILURE)?;
            seal_record(&config, store)
        }
        PendingAction::Unlock { state, sign } => {
            let output = match sign.as_ref() {
                Some(request) => sign_with(&state.keys, request)?,
                None => Vec::new(),
            };
            *hello() = Some(state);
            *keys() = None;
            Ok(output)
        }
        PendingAction::Sign(request) => {
            let state = hello().as_ref().ok_or(STATUS_FAILURE)?;
            sign_with(&state.keys, &request)
        }
    }
}

fn reseal(input: &[u8]) -> Result<Vec<u8>, i32> {
    if !input.is_empty() {
        return Err(STATUS_INVALID);
    }
    *pending() = None;
    let state = hello().as_ref().ok_or(STATUS_FAILURE)?;
    seal_record(&state.config, &state.keys)
}

fn make_challenge(
    config: &HelloConfig,
    op: u32,
    sign: Option<&SignRequest>,
) -> Result<AuthChallenge, i32> {
    let identity = current_identity()?;
    let mut nonce = [0u8; 32];
    // SAFETY: nonce is a live VTL1 buffer and the null algorithm handle selects
    // the system preferred RNG as required by BCRYPT_USE_SYSTEM_PREFERRED_RNG.
    if unsafe {
        BCryptGenRandom(
            ptr::null_mut(),
            nonce.as_mut_ptr(),
            nonce.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    } < 0
    {
        return Err(STATUS_FAILURE);
    }
    let (key_id, data_id, data_len) = match sign {
        Some(request) => (
            sha256(&request.public)?,
            sha256(&request.data)?,
            request.data.len() as u64,
        ),
        None => ([0u8; 32], [0u8; 32], 0),
    };
    Ok(AuthChallenge {
        op,
        nonce,
        owner_id: identity.owner_id,
        store_id: config.store_id()?,
        key_id,
        data_id,
        data_len,
    })
}

struct AlgorithmHandle(*mut c_void);
impl Drop for AlgorithmHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: this handle came from BCryptOpenAlgorithmProvider and is
            // closed exactly once; no pseudo-handle is stored in this wrapper.
            unsafe {
                BCryptCloseAlgorithmProvider(self.0, 0);
            }
        }
    }
}

struct KeyHandle(*mut c_void);
impl Drop for KeyHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: this public-only key handle came from BCryptImportKeyPair.
            unsafe {
                BCryptDestroyKey(self.0);
            }
        }
    }
}

fn open_algorithm(identifier: *const u16) -> Result<AlgorithmHandle, i32> {
    let mut handle = ptr::null_mut();
    // SAFETY: identifier is a static NUL-terminated CNG algorithm name and the
    // output points to live storage. No custom implementation is accepted.
    if unsafe { BCryptOpenAlgorithmProvider(&mut handle, identifier, ptr::null(), 0) } < 0 {
        return Err(STATUS_AUTH_FAILED);
    }
    Ok(AlgorithmHandle(handle))
}

fn sha256(data: &[u8]) -> Result<[u8; 32], i32> {
    if data.len() > u32::MAX as usize {
        return Err(STATUS_FAILURE);
    }
    let algorithm = open_algorithm(SHA256_ALGORITHM.as_ptr()).map_err(|_| STATUS_FAILURE)?;
    let mut output = [0u8; 32];
    // SAFETY: all buffers remain live for the synchronous hash operation; the
    // null/zero secret selects an unkeyed SHA-256 hash.
    if unsafe {
        BCryptHash(
            algorithm.0,
            ptr::null_mut(),
            0,
            data.as_ptr() as *mut u8,
            data.len() as u32,
            output.as_mut_ptr(),
            output.len() as u32,
        )
    } < 0
    {
        return Err(STATUS_FAILURE);
    }
    Ok(output)
}

fn validate_rsa_public(blob: &[u8]) -> Option<()> {
    if blob.len() < 24 {
        return None;
    }
    let word = |offset: usize| -> Option<u32> {
        Some(u32::from_le_bytes(
            blob.get(offset..offset + 4)?.try_into().ok()?,
        ))
    };
    let exponent_len = word(8)? as usize;
    let modulus_len = word(12)? as usize;
    if word(0)? != BCRYPT_RSAPUBLIC_MAGIC
        || word(4)? != 2048
        || exponent_len == 0
        || exponent_len > 8
        || modulus_len != RSA_SIGNATURE_LEN
        || word(16)? != 0
        || word(20)? != 0
        || blob.len()
            != 24usize
                .checked_add(exponent_len)?
                .checked_add(modulus_len)?
        || blob.get(24 + exponent_len).copied() == Some(0)
    {
        return None;
    }
    Some(())
}

fn verify_hello(
    config: &HelloConfig,
    challenge: &AuthChallenge,
    signature: &[u8; RSA_SIGNATURE_LEN],
) -> Result<(), i32> {
    validate_rsa_public(&config.hello_public).ok_or(STATUS_AUTH_FAILED)?;
    let algorithm = open_algorithm(RSA_ALGORITHM.as_ptr())?;
    let mut key = ptr::null_mut();
    // SAFETY: the blob was strictly shape-checked above and remains live for
    // the synchronous import. Only BCRYPT_RSAPUBLIC_BLOB is accepted.
    if unsafe {
        BCryptImportKeyPair(
            algorithm.0,
            ptr::null_mut(),
            RSA_PUBLIC_BLOB.as_ptr(),
            &mut key,
            config.hello_public.as_ptr() as *mut u8,
            config.hello_public.len() as u32,
            0,
        )
    } < 0
    {
        return Err(STATUS_AUTH_FAILED);
    }
    let key = KeyHandle(key);
    let transcript = challenge.encode();
    let hash = sha256(&transcript)?;
    let padding = BcryptPssPaddingInfo {
        algorithm: SHA256_ALGORITHM.as_ptr(),
        salt_len: 32,
    };
    // SAFETY: key is a live RSA-2048 public key, all buffers are fixed-size and
    // live, and padding requests RSA-PSS with SHA-256 and a 32-byte salt.
    if unsafe {
        BCryptVerifySignature(
            key.0,
            (&padding as *const BcryptPssPaddingInfo).cast(),
            hash.as_ptr() as *mut u8,
            hash.len() as u32,
            signature.as_ptr() as *mut u8,
            signature.len() as u32,
            BCRYPT_PAD_PSS,
        )
    } < 0
    {
        return Err(STATUS_AUTH_FAILED);
    }
    Ok(())
}

fn seal_record(config: &HelloConfig, store: &[HeldKey]) -> Result<Vec<u8>, i32> {
    if store.len() > MAX_IDENTITIES {
        return Err(STATUS_FAILURE);
    }
    let plain = Zeroizing::new(encode_record(config, store)?);
    let mut needed = 0u32;
    // SAFETY: the first call is the documented size query with a null output.
    if unsafe {
        EnclaveSealData(
            plain.as_ptr().cast(),
            plain.len() as u32,
            ENCLAVE_IDENTITY_POLICY_SEAL_SAME_IMAGE,
            0,
            ptr::null_mut(),
            0,
            &mut needed,
        )
    } < 0
        || needed == 0
        || needed as usize > MAX_ABI_LEN
    {
        return Err(STATUS_FAILURE);
    }
    let mut sealed = alloc::vec![0u8; needed as usize];
    let mut written = 0u32;
    // SAFETY: sealed is VTL1-owned with exactly the queried capacity and the
    // plaintext remains live. Runtime policy zero forbids debug unsealing.
    if unsafe {
        EnclaveSealData(
            plain.as_ptr().cast(),
            plain.len() as u32,
            ENCLAVE_IDENTITY_POLICY_SEAL_SAME_IMAGE,
            0,
            sealed.as_mut_ptr().cast(),
            sealed.len() as u32,
            &mut written,
        )
    } < 0
        || written as usize != sealed.len()
    {
        return Err(STATUS_FAILURE);
    }
    Ok(sealed)
}

fn manifest_id(config: &HelloConfig, store: &[HeldKey]) -> Result<[u8; 32], i32> {
    let owner_id = current_identity()?.owner_id;
    let mut identities = Vec::with_capacity(store.len());
    for key in store {
        identities.push((
            key.public.as_slice(),
            core::str::from_utf8(&key.comment).map_err(|_| STATUS_INVALID)?,
        ));
    }
    let binding = encode_manifest_binding(
        &config.master,
        config.opslimit,
        &owner_id,
        config.name().ok_or(STATUS_INVALID)?,
        &identities,
    )
    .ok_or(STATUS_INVALID)?;
    sha256(&binding)
}

fn encode_record(config: &HelloConfig, store: &[HeldKey]) -> Result<Vec<u8>, i32> {
    let manifest_id = manifest_id(config, store)?;
    let mut length =
        8 + 4 + 32 + 8 + 32 + 4 + config.credential_name.len() + 4 + config.hello_public.len() + 4;
    for key in store {
        length = length
            .checked_add(4 + 32 + 64)
            .and_then(|length| length.checked_add(key.comment.len()))
            .ok_or(STATUS_FAILURE)?;
    }
    if length > MAX_ABI_LEN || length > u32::MAX as usize {
        return Err(STATUS_FAILURE);
    }
    let mut output = Vec::with_capacity(length);
    output.extend_from_slice(SEALED_MAGIC);
    push_u32(&mut output, SEALED_VERSION);
    output.extend_from_slice(&config.master);
    push_u64(&mut output, config.opslimit);
    output.extend_from_slice(&manifest_id);
    push_u32(&mut output, config.credential_name.len() as u32);
    output.extend_from_slice(&config.credential_name);
    push_u32(&mut output, config.hello_public.len() as u32);
    output.extend_from_slice(&config.hello_public);
    push_u32(&mut output, store.len() as u32);
    for key in store {
        push_u32(&mut output, key.comment.len() as u32);
        output.extend_from_slice(&key.public);
        let seed = Zeroizing::new(key.signing.to_bytes());
        output.extend_from_slice(seed.as_ref());
        output.extend_from_slice(&key.public);
        output.extend_from_slice(&key.comment);
    }
    Ok(output)
}

fn unseal_record(
    sealed: &[u8],
    expected_master: [u8; 32],
    expected_opslimit: u64,
    expected_manifest_id: [u8; 32],
) -> Result<(HelloState, Option<Vec<u8>>), i32> {
    if sealed.is_empty() || sealed.len() > MAX_ABI_LEN {
        return Err(STATUS_INVALID);
    }
    let current = current_identity().map_err(|_| STATUS_STALE)?;
    let mut needed = 0u32;
    // SAFETY: the first call is the documented size query. No host output or
    // identity buffer is supplied and no plaintext allocation happens yet.
    if unsafe {
        EnclaveUnsealData(
            sealed.as_ptr().cast(),
            sealed.len() as u32,
            ptr::null_mut(),
            0,
            &mut needed,
            ptr::null_mut(),
            ptr::null_mut(),
        )
    } < 0
    {
        return Err(STATUS_STALE);
    }
    if needed == 0 || needed as usize > MAX_ABI_LEN {
        return Err(STATUS_STALE);
    }
    let mut plain = Zeroizing::new(alloc::vec![0u8; needed as usize]);
    let mut identity = core::mem::MaybeUninit::<EnclaveIdentity>::zeroed();
    let mut flags = 0u32;
    let mut written = 0u32;
    // SAFETY: plaintext output is a bounded VTL1 allocation. Identity and flags
    // are VTL1 stack outputs and remain live for the synchronous call.
    if unsafe {
        EnclaveUnsealData(
            sealed.as_ptr().cast(),
            sealed.len() as u32,
            plain.as_mut_ptr().cast(),
            plain.len() as u32,
            &mut written,
            identity.as_mut_ptr(),
            &mut flags,
        )
    } < 0
        || written as usize != plain.len()
    {
        return Err(STATUS_STALE);
    }
    // SAFETY: successful unseal initialized the complete fixed identity block.
    let identity = unsafe { identity.assume_init() };
    if !unseal_identity_is_current(&sealing_identity(&current), &sealing_identity(&identity)) {
        return Err(STATUS_STALE);
    }
    let state = decode_record(&plain)?;
    if state.config.master != expected_master || state.config.opslimit != expected_opslimit {
        return Err(STATUS_WRONG_STORE);
    }
    if state.manifest_id != expected_manifest_id
        || manifest_id(&state.config, &state.keys)? != state.manifest_id
    {
        return Err(STATUS_MANIFEST);
    }
    let resealed = if flags & ENCLAVE_UNSEAL_FLAG_STALE_KEY != 0 {
        Some(seal_record(&state.config, &state.keys)?)
    } else {
        None
    };
    Ok((state, resealed))
}

struct RecordCursor<'a> {
    input: &'a [u8],
    position: usize,
}

impl<'a> RecordCursor<'a> {
    fn take(&mut self, length: usize) -> Option<&'a [u8]> {
        let end = self.position.checked_add(length)?;
        let output = self.input.get(self.position..end)?;
        self.position = end;
        Some(output)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.array()?))
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.array()?))
    }

    fn finish(&self) -> Option<()> {
        (self.position == self.input.len()).then_some(())
    }
}

fn decode_record(input: &[u8]) -> Result<HelloState, i32> {
    let mut cursor = RecordCursor { input, position: 0 };
    if cursor.take(8) != Some(SEALED_MAGIC.as_slice()) || cursor.u32() != Some(SEALED_VERSION) {
        return Err(STATUS_INVALID);
    }
    let master = cursor.array::<32>().ok_or(STATUS_INVALID)?;
    let opslimit = cursor.u64().ok_or(STATUS_INVALID)?;
    let manifest_id = cursor.array::<32>().ok_or(STATUS_INVALID)?;
    let name_len = cursor.u32().ok_or(STATUS_INVALID)? as usize;
    if name_len == 0 || name_len > MAX_CREDENTIAL_NAME {
        return Err(STATUS_INVALID);
    }
    let name = core::str::from_utf8(cursor.take(name_len).ok_or(STATUS_INVALID)?)
        .map_err(|_| STATUS_INVALID)?;
    let public_len = cursor.u32().ok_or(STATUS_INVALID)? as usize;
    if public_len == 0 || public_len > MAX_HELLO_PUBLIC {
        return Err(STATUS_INVALID);
    }
    let public = cursor.take(public_len).ok_or(STATUS_INVALID)?;
    let config = HelloConfig::new(EnrollmentInput {
        master,
        opslimit,
        credential_name: name,
        hello_public: public,
    })
    .ok_or(STATUS_INVALID)?;
    let count = cursor.u32().ok_or(STATUS_INVALID)? as usize;
    if count > MAX_IDENTITIES {
        return Err(STATUS_INVALID);
    }
    let mut store = Vec::with_capacity(count);
    for _ in 0..count {
        let comment_len = cursor.u32().ok_or(STATUS_INVALID)? as usize;
        let public = cursor.array::<32>().ok_or(STATUS_INVALID)?;
        let private = cursor.take(64).ok_or(STATUS_INVALID)?;
        let comment = core::str::from_utf8(cursor.take(comment_len).ok_or(STATUS_INVALID)?)
            .map_err(|_| STATUS_INVALID)?;
        if store.iter().any(|key: &HeldKey| key.public == public) {
            return Err(STATUS_INVALID);
        }
        store.push(
            HeldKey::new(AddInput {
                public,
                private,
                comment,
            })
            .ok_or(STATUS_INVALID)?,
        );
    }
    cursor.finish().ok_or(STATUS_INVALID)?;
    Ok(HelloState {
        config,
        keys: store,
        manifest_id,
    })
}
