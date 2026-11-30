//! Narrow raw WinRT Windows Hello adapter. No key wrapping or ECDH surface.

#![allow(unsafe_code)]

use core::ffi::c_void;
use core::ptr;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;

use crate::enclave_abi::{MAX_ABI_LEN, RSA_SIGNATURE_LEN};
use crate::error::{Error, Result};

const RO_INIT_MULTITHREADED: u32 = 1;
const RPC_E_CHANGED_MODE: i32 = 0x8001_0106u32 as i32;
const E_NOINTERFACE: i32 = 0x8000_4002u32 as i32;
const ASYNC_STARTED: i32 = 0;
const ASYNC_COMPLETED: i32 = 1;
const ASYNC_CANCELED: i32 = 2;
const ASYNC_ERROR: i32 = 3;
const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 2;

const IID_IASYNC_INFO: Guid = Guid::new(0x00000036, 0, 0, [0xc0, 0, 0, 0, 0, 0, 0, 0x46]);
const IID_MANAGER_STATICS: Guid = Guid::new(
    0x6aac468b,
    0x0ef1,
    0x4ce0,
    [0x82, 0x90, 0x41, 0x06, 0xda, 0x6a, 0x63, 0xb5],
);
const IID_MANAGER_STATICS2: Guid = Guid::new(
    0x6439895d,
    0x68c5,
    0x521b,
    [0x9d, 0xc4, 0x7c, 0x19, 0x97, 0x94, 0xf0, 0xd8],
);
const IID_API_INFORMATION: Guid = Guid::new(
    0x997439fe,
    0xf681,
    0x4a11,
    [0xb4, 0x16, 0xc1, 0x3a, 0x47, 0xe8, 0xba, 0x36],
);
const IID_BUFFER_FACTORY: Guid = Guid::new(
    0x71af914d,
    0xc10f,
    0x484b,
    [0xbc, 0x50, 0x14, 0xbc, 0x62, 0x3b, 0x3a, 0x27],
);
const IID_BUFFER_BYTE_ACCESS: Guid = Guid::new(
    0x905a0fef,
    0xbc53,
    0x11df,
    [0x8c, 0x49, 0x00, 0x1e, 0x4f, 0xc6, 0x86, 0xda],
);

#[repr(C)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

impl Guid {
    const fn new(data1: u32, data2: u16, data3: u16, data4: [u8; 8]) -> Self {
        Self {
            data1,
            data2,
            data3,
            data4,
        }
    }
}

type Hstring = *mut c_void;

/// Invoke a function pointer in an interface vtable with its object as `this`.
/// The caller supplies the live interface and valid argument buffers.
macro_rules! com_call {
    ($object:expr, $vtable:ty, $method:ident $(, $argument:expr)* $(,)?) => {
        ((**($object as *mut *mut $vtable)).$method)($object $(, $argument)*)
    };
}

#[link(name = "onecore")]
extern "system" {
    fn RoInitialize(kind: u32) -> i32;
    fn RoUninitialize();
    fn RoGetActivationFactory(class: Hstring, iid: *const Guid, factory: *mut *mut c_void) -> i32;
    fn WindowsCreateString(source: *const u16, length: u32, string: *mut Hstring) -> i32;
    fn WindowsDeleteString(string: Hstring) -> i32;
}

#[link(name = "bcrypt")]
extern "system" {
    fn BCryptGenRandom(algorithm: *mut c_void, output: *mut u8, len: u32, flags: u32) -> i32;
}

#[repr(C)]
struct IUnknownVtbl {
    query_interface: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
}

#[repr(C)]
struct IInspectableVtbl {
    base: IUnknownVtbl,
    get_iids: usize,
    get_runtime_class_name: usize,
    get_trust_level: usize,
}

#[repr(C)]
struct IAsyncInfoVtbl {
    base: IInspectableVtbl,
    id: usize,
    status: unsafe extern "system" fn(*mut c_void, *mut i32) -> i32,
    error_code: unsafe extern "system" fn(*mut c_void, *mut i32) -> i32,
    cancel: unsafe extern "system" fn(*mut c_void) -> i32,
    close: unsafe extern "system" fn(*mut c_void) -> i32,
}

#[repr(C)]
struct IAsyncOperationVtbl {
    base: IInspectableVtbl,
    set_completed: usize,
    completed: usize,
    get_results: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32,
}

#[repr(C)]
struct IAsyncActionVtbl {
    base: IInspectableVtbl,
    set_completed: usize,
    completed: usize,
    get_results: unsafe extern "system" fn(*mut c_void) -> i32,
}

#[repr(C)]
struct IApiInformationVtbl {
    base: IInspectableVtbl,
    is_type_present: unsafe extern "system" fn(*mut c_void, Hstring, *mut u8) -> i32,
    is_method_present: unsafe extern "system" fn(*mut c_void, Hstring, Hstring, *mut u8) -> i32,
}

#[repr(C)]
struct IBufferFactoryVtbl {
    base: IInspectableVtbl,
    create: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32,
}

#[repr(C)]
struct IBufferVtbl {
    base: IInspectableVtbl,
    capacity: usize,
    length: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32,
    set_length: unsafe extern "system" fn(*mut c_void, u32) -> i32,
}

#[repr(C)]
struct IBufferByteAccessVtbl {
    base: IUnknownVtbl,
    buffer: unsafe extern "system" fn(*mut c_void, *mut *mut u8) -> i32,
}

#[repr(C)]
struct IKeyCredentialManagerStaticsVtbl {
    base: IInspectableVtbl,
    is_supported_async: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32,
    renew_attestation_async: usize,
    request_create_async:
        unsafe extern "system" fn(*mut c_void, Hstring, i32, *mut *mut c_void) -> i32,
    open_async: unsafe extern "system" fn(*mut c_void, Hstring, *mut *mut c_void) -> i32,
    delete_async: unsafe extern "system" fn(*mut c_void, Hstring, *mut *mut c_void) -> i32,
}

#[repr(C)]
struct IKeyCredentialManagerStatics2Vtbl {
    base: IInspectableVtbl,
    request_create_async: usize,
    open_async: usize,
    get_secure_id: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32,
}

#[repr(C)]
struct IKeyCredentialVtbl {
    base: IInspectableVtbl,
    name: usize,
    retrieve_public_default: usize,
    retrieve_public_with_type: unsafe extern "system" fn(*mut c_void, i32, *mut *mut c_void) -> i32,
    request_sign_async:
        unsafe extern "system" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> i32,
    get_attestation_async: usize,
}

#[repr(C)]
struct IKeyCredentialRetrievalResultVtbl {
    base: IInspectableVtbl,
    credential: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32,
    status: unsafe extern "system" fn(*mut c_void, *mut i32) -> i32,
}

#[repr(C)]
struct IKeyCredentialOperationResultVtbl {
    base: IInspectableVtbl,
    result: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32,
    status: unsafe extern "system" fn(*mut c_void, *mut i32) -> i32,
}

struct ComPtr(*mut c_void);

impl ComPtr {
    fn new(pointer: *mut c_void, operation: &'static str) -> Result<Self> {
        if pointer.is_null() {
            Err(Error::HelloFailed {
                operation,
                status: E_NOINTERFACE,
            })
        } else {
            Ok(Self(pointer))
        }
    }

    fn query(&self, iid: &Guid, operation: &'static str) -> Result<Self> {
        let mut output = ptr::null_mut();
        // SAFETY: this live interface starts with IUnknown; iid and output are
        // valid for QueryInterface and success returns an owned reference.
        let status = unsafe { com_call!(self.0, IUnknownVtbl, query_interface, iid, &mut output) };
        check(operation, status)?;
        Self::new(output, operation)
    }
}

impl Drop for ComPtr {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: every ComPtr owns exactly one COM reference and no other
            // owner releases it. COM interface pointers remain valid until Release.
            unsafe {
                com_call!(self.0, IUnknownVtbl, release);
            }
        }
    }
}

struct HString(Hstring);
impl HString {
    fn new(value: &str, operation: &'static str) -> Result<Self> {
        let wide: Vec<u16> = value.encode_utf16().collect();
        let mut string = ptr::null_mut();
        // SAFETY: wide remains live for the call and its explicit UTF-16 length
        // excludes any terminator. The returned HSTRING is owned by this wrapper.
        let status = unsafe { WindowsCreateString(wide.as_ptr(), wide.len() as u32, &mut string) };
        check(operation, status)?;
        if string.is_null() {
            return Err(Error::HelloFailed {
                operation,
                status: E_NOINTERFACE,
            });
        }
        Ok(Self(string))
    }
}

impl Drop for HString {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: this HSTRING was returned by WindowsCreateString and is
            // deleted exactly once.
            unsafe {
                WindowsDeleteString(self.0);
            }
        }
    }
}

struct Apartment;
impl Apartment {
    fn initialize() -> Result<Self> {
        // SAFETY: called once on each dedicated Hello worker thread. S_FALSE is
        // a successful already-initialized MTA and is balanced by RoUninitialize.
        let status = unsafe { RoInitialize(RO_INIT_MULTITHREADED) };
        if status == RPC_E_CHANGED_MODE || status < 0 {
            return Err(Error::HelloFailed {
                operation: "initializing the Windows Hello apartment",
                status,
            });
        }
        Ok(Self)
    }
}

impl Drop for Apartment {
    fn drop(&mut self) {
        // SAFETY: balances the successful RoInitialize on this same worker.
        unsafe { RoUninitialize() }
    }
}

/// Public capability evidence gathered on the actual current OS/user.
#[derive(Debug, Clone, Copy)]
pub(crate) struct HelloCapabilities {
    pub owner_id: [u8; 32],
    pub configured: bool,
}

pub(crate) struct HelloClient {
    manager: ComPtr,
    _manager2: Option<ComPtr>,
    owner_id: Option<[u8; 32]>,
    configured: bool,
    cancel: Arc<AtomicBool>,
    // Fields drop in declaration order: every COM interface must be released
    // before this final field calls RoUninitialize on the worker thread.
    _apartment: Apartment,
}

impl core::fmt::Debug for HelloClient {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HelloClient")
            .field("configured", &self.configured)
            .finish_non_exhaustive()
    }
}

impl HelloClient {
    /// Initialize only the agile manager used for explicit credential deletion.
    pub(crate) fn management(cancel: Arc<AtomicBool>) -> Result<Self> {
        let apartment = Apartment::initialize()?;
        let manager = activation_factory(
            "Windows.Security.Credentials.KeyCredentialManager",
            &IID_MANAGER_STATICS,
            "activating Windows Hello credential management",
        )?;
        Ok(Self {
            _apartment: apartment,
            manager,
            _manager2: None,
            owner_id: None,
            configured: false,
            cancel,
        })
    }

    pub(crate) fn new(cancel: Arc<AtomicBool>) -> Result<Self> {
        let mut client = Self::management(cancel)?;
        if !binding_api_present()? {
            return Err(Error::HelloBindingUnsupported);
        }
        let manager2 = client
            .manager
            .query(
                &IID_MANAGER_STATICS2,
                "detecting KeyCredentialManager.GetSecureId",
            )
            .map_err(|_| Error::HelloBindingUnsupported)?;
        let owner_buffer = unsafe {
            let mut output = ptr::null_mut();
            // SAFETY: manager2 is the detected statics2 interface and output is a
            // live IBuffer out-parameter. No user data is passed to GetSecureId.
            let status = com_call!(
                manager2.0,
                IKeyCredentialManagerStatics2Vtbl,
                get_secure_id,
                &mut output
            );
            check("reading the Windows Hello secure owner ID", status)?;
            ComPtr::new(output, "reading the Windows Hello secure owner ID")?
        };
        let owner = read_buffer(
            &owner_buffer,
            32,
            "reading the Windows Hello secure owner ID",
        )
        .map_err(|error| match error {
            Error::HelloProtocol(_) => Error::HelloBindingUnavailable,
            other => other,
        })?;
        let owner_id: [u8; 32] = owner
            .as_slice()
            .try_into()
            .map_err(|_| Error::HelloBindingUnavailable)?;
        let configured = unsafe {
            let mut operation = ptr::null_mut();
            // SAFETY: manager is the statics interface and operation is a live
            // IAsyncOperation<boolean> out-parameter.
            let status = com_call!(
                client.manager.0,
                IKeyCredentialManagerStaticsVtbl,
                is_supported_async,
                &mut operation
            );
            check("checking Windows Hello provisioning support", status)?;
            let operation = ComPtr::new(operation, "checking Windows Hello provisioning support")?;
            wait_boolean(&operation, &client.cancel)?
        };
        if !configured {
            return Err(Error::HelloNotConfigured);
        }
        client._manager2 = Some(manager2);
        client.owner_id = Some(owner_id);
        client.configured = configured;
        Ok(client)
    }

    pub(crate) fn capabilities(&self) -> HelloCapabilities {
        HelloCapabilities {
            owner_id: self.owner_id.unwrap_or([0; 32]),
            configured: self.configured,
        }
    }

    pub(crate) fn create(&self, name: &str) -> Result<HelloCredential> {
        self.retrieve(name, true)
    }

    pub(crate) fn open(&self, name: &str) -> Result<HelloCredential> {
        self.retrieve(name, false)
    }

    fn retrieve(&self, name: &str, create: bool) -> Result<HelloCredential> {
        let name = HString::new(name, "encoding the agent Hello credential name")?;
        let operation = unsafe {
            let mut operation = ptr::null_mut();
            // SAFETY: manager and name are live. FailIfExists (1) is the only
            // creation option used; replacement is never requested.
            let status = if create {
                com_call!(
                    self.manager.0,
                    IKeyCredentialManagerStaticsVtbl,
                    request_create_async,
                    name.0,
                    1,
                    &mut operation
                )
            } else {
                com_call!(
                    self.manager.0,
                    IKeyCredentialManagerStaticsVtbl,
                    open_async,
                    name.0,
                    &mut operation
                )
            };
            check(
                if create {
                    "creating the agent Hello credential"
                } else {
                    "opening the agent Hello credential"
                },
                status,
            )?;
            ComPtr::new(
                operation,
                if create {
                    "creating the agent Hello credential"
                } else {
                    "opening the agent Hello credential"
                },
            )?
        };
        let retrieval = wait_object(&operation, &self.cancel)?;
        let status = unsafe {
            let mut value = -1;
            // SAFETY: retrieval is the completed result interface and value is a
            // valid KeyCredentialStatus out-parameter.
            let status = com_call!(
                retrieval.0,
                IKeyCredentialRetrievalResultVtbl,
                status,
                &mut value
            );
            check("reading the Windows Hello credential status", status)?;
            value
        };
        if status != 0 {
            return Err(credential_status(status, create));
        }
        let credential = unsafe {
            let mut output = ptr::null_mut();
            // SAFETY: a successful retrieval owns a credential result; output is
            // a valid IKeyCredential out-parameter.
            let status = com_call!(
                retrieval.0,
                IKeyCredentialRetrievalResultVtbl,
                credential,
                &mut output
            );
            check("reading the agent Hello credential", status)?;
            ComPtr::new(output, "reading the agent Hello credential")?
        };
        Ok(HelloCredential {
            credential,
            cancel: self.cancel.clone(),
        })
    }

    pub(crate) fn delete(&self, name: &str) -> Result<()> {
        let name = HString::new(name, "encoding the agent Hello credential name")?;
        let operation = unsafe {
            let mut operation = ptr::null_mut();
            // SAFETY: manager and name are live and operation is an IAsyncAction
            // out-parameter. Only the explicitly named agent credential is deleted.
            let status = com_call!(
                self.manager.0,
                IKeyCredentialManagerStaticsVtbl,
                delete_async,
                name.0,
                &mut operation
            );
            check("deleting the agent Hello credential", status)?;
            ComPtr::new(operation, "deleting the agent Hello credential")?
        };
        wait_action(&operation, &self.cancel)
    }
}

pub(crate) struct HelloCredential {
    credential: ComPtr,
    cancel: Arc<AtomicBool>,
}

impl core::fmt::Debug for HelloCredential {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("HelloCredential(<public operations only>)")
    }
}

impl HelloCredential {
    pub(crate) fn public_key(&self) -> Result<Vec<u8>> {
        let buffer = unsafe {
            let mut output = ptr::null_mut();
            // SAFETY: credential is live and output is an IBuffer out-parameter.
            // Blob type 2 is CryptographicPublicKeyBlobType.BCryptPublicKey.
            let status = com_call!(
                self.credential.0,
                IKeyCredentialVtbl,
                retrieve_public_with_type,
                2,
                &mut output
            );
            check("exporting the agent Hello public key", status)?;
            ComPtr::new(output, "exporting the agent Hello public key")?
        };
        read_buffer(&buffer, 1024, "exporting the agent Hello public key")
    }

    pub(crate) fn sign(&self, challenge: &[u8]) -> Result<[u8; RSA_SIGNATURE_LEN]> {
        let challenge = make_buffer(challenge)?;
        let operation = unsafe {
            let mut output = ptr::null_mut();
            // SAFETY: credential and challenge IBuffer are live for the call.
            // RequestSignAsync is the sole private-key operation in this module.
            let status = com_call!(
                self.credential.0,
                IKeyCredentialVtbl,
                request_sign_async,
                challenge.0,
                &mut output
            );
            check("requesting a Windows Hello authorization signature", status)?;
            ComPtr::new(output, "requesting a Windows Hello authorization signature")?
        };
        let result = wait_object(&operation, &self.cancel)?;
        let status = unsafe {
            let mut value = -1;
            // SAFETY: result is a completed KeyCredentialOperationResult and value
            // is a live KeyCredentialStatus out-parameter.
            let status = com_call!(
                result.0,
                IKeyCredentialOperationResultVtbl,
                status,
                &mut value
            );
            check("reading the Windows Hello signature status", status)?;
            value
        };
        if status != 0 {
            return Err(credential_status(status, false));
        }
        let buffer = unsafe {
            let mut output = ptr::null_mut();
            // SAFETY: successful result owns a signature IBuffer; output is valid.
            let status = com_call!(
                result.0,
                IKeyCredentialOperationResultVtbl,
                result,
                &mut output
            );
            check("reading the Windows Hello signature", status)?;
            ComPtr::new(output, "reading the Windows Hello signature")?
        };
        let signature = read_buffer(
            &buffer,
            RSA_SIGNATURE_LEN,
            "reading the Windows Hello signature",
        )?;
        signature
            .as_slice()
            .try_into()
            .map_err(|_| Error::HelloFailed {
                operation: "validating the RSA-2048 Hello signature length",
                status: E_NOINTERFACE,
            })
    }
}

pub(crate) fn random_candidate_id() -> Result<[u8; 16]> {
    let mut output = [0u8; 16];
    // SAFETY: output is a live fixed-size buffer and the null algorithm handle
    // selects the system preferred RNG.
    let status = unsafe {
        BCryptGenRandom(
            ptr::null_mut(),
            output.as_mut_ptr(),
            output.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    check("generating a unique Hello enrollment candidate", status)?;
    Ok(output)
}

fn binding_api_present() -> Result<bool> {
    let api = activation_factory(
        "Windows.Foundation.Metadata.ApiInformation",
        &IID_API_INFORMATION,
        "activating Windows API capability detection",
    )?;
    let class = HString::new(
        "Windows.Security.Credentials.KeyCredentialManager",
        "encoding the Hello capability class name",
    )?;
    let method = HString::new("GetSecureId", "encoding the secure-ID method name")?;
    unsafe {
        let vtable = &**(api.0 as *mut *mut IApiInformationVtbl);
        let mut present = 0u8;
        // SAFETY: api/class are live and present is a valid WinRT boolean output.
        let status = (vtable.is_type_present)(api.0, class.0, &mut present);
        check("detecting the KeyCredentialManager type", status)?;
        if present == 0 {
            return Ok(false);
        }
        // SAFETY: method/class are live HSTRINGs and present is a valid output.
        let status = (vtable.is_method_present)(api.0, class.0, method.0, &mut present);
        check("detecting KeyCredentialManager.GetSecureId", status)?;
        Ok(present != 0)
    }
}

fn activation_factory(class: &str, iid: &Guid, operation: &'static str) -> Result<ComPtr> {
    let class = HString::new(class, operation)?;
    let mut output = ptr::null_mut();
    // SAFETY: class and iid are live and output is a valid factory out-parameter.
    let status = unsafe { RoGetActivationFactory(class.0, iid, &mut output) };
    check(operation, status)?;
    ComPtr::new(output, operation)
}

fn make_buffer(bytes: &[u8]) -> Result<ComPtr> {
    if bytes.is_empty() || bytes.len() > MAX_ABI_LEN || bytes.len() > u32::MAX as usize {
        return Err(Error::HelloProtocol("invalid Windows Hello buffer length"));
    }
    let factory = activation_factory(
        "Windows.Storage.Streams.Buffer",
        &IID_BUFFER_FACTORY,
        "activating a Windows Hello challenge buffer",
    )?;
    let buffer = unsafe {
        let mut output = ptr::null_mut();
        // SAFETY: factory is live and output is a valid IBuffer out-parameter.
        let status = com_call!(
            factory.0,
            IBufferFactoryVtbl,
            create,
            bytes.len() as u32,
            &mut output
        );
        check("creating a Windows Hello challenge buffer", status)?;
        ComPtr::new(output, "creating a Windows Hello challenge buffer")?
    };
    let bytes_access = buffer.query(
        &IID_BUFFER_BYTE_ACCESS,
        "accessing the Windows Hello challenge buffer",
    )?;
    unsafe {
        let mut output = ptr::null_mut();
        // SAFETY: bytes_access is live and output receives its stable backing
        // pointer, which remains valid while buffer is alive.
        let status = com_call!(bytes_access.0, IBufferByteAccessVtbl, buffer, &mut output);
        check("accessing the Windows Hello challenge bytes", status)?;
        if output.is_null() {
            return Err(Error::HelloProtocol(
                "the WinRT buffer had no backing bytes",
            ));
        }
        // SAFETY: the buffer capacity was created to exactly bytes.len() and is
        // exclusively owned here; source and destination do not overlap.
        ptr::copy_nonoverlapping(bytes.as_ptr(), output, bytes.len());
        // SAFETY: length does not exceed the capacity set above.
        let status = com_call!(buffer.0, IBufferVtbl, set_length, bytes.len() as u32);
        check("setting the Windows Hello challenge length", status)?;
    }
    Ok(buffer)
}

fn read_buffer(buffer: &ComPtr, maximum: usize, operation: &'static str) -> Result<Vec<u8>> {
    let bytes_access = buffer.query(&IID_BUFFER_BYTE_ACCESS, operation)?;
    unsafe {
        let mut length = 0u32;
        // SAFETY: buffer is a live IBuffer and length is a valid out-parameter.
        let status = com_call!(buffer.0, IBufferVtbl, length, &mut length);
        check(operation, status)?;
        if length as usize > maximum {
            return Err(Error::HelloProtocol(
                "a Windows Hello buffer exceeded its bound",
            ));
        }
        let mut pointer = ptr::null_mut();
        // SAFETY: bytes_access is live and pointer receives its backing bytes.
        let status = com_call!(bytes_access.0, IBufferByteAccessVtbl, buffer, &mut pointer);
        check(operation, status)?;
        if length != 0 && pointer.is_null() {
            return Err(Error::HelloProtocol(
                "a Windows Hello buffer had no backing bytes",
            ));
        }
        let mut output = vec![0u8; length as usize];
        if length != 0 {
            // SAFETY: pointer refers to at least length bytes for the lifetime of
            // buffer; output is an exclusive allocation of exactly that size.
            ptr::copy_nonoverlapping(pointer, output.as_mut_ptr(), output.len());
        }
        Ok(output)
    }
}

fn wait_object(operation: &ComPtr, cancel: &AtomicBool) -> Result<ComPtr> {
    wait(operation, cancel)?;
    unsafe {
        let mut output = ptr::null_mut();
        // SAFETY: operation completed successfully and output is the result type's
        // ABI pointer out-parameter (IInspectable-derived object).
        let status = com_call!(
            operation.0,
            IAsyncOperationVtbl,
            get_results,
            (&mut output as *mut *mut c_void).cast()
        );
        check("reading a completed Windows Hello operation", status)?;
        ComPtr::new(output, "reading a completed Windows Hello operation")
    }
}

fn wait_boolean(operation: &ComPtr, cancel: &AtomicBool) -> Result<bool> {
    wait(operation, cancel)?;
    unsafe {
        let mut output = 0u8;
        // SAFETY: operation is IAsyncOperation<boolean> and output has the exact
        // one-byte WinRT boolean ABI representation.
        let status = com_call!(
            operation.0,
            IAsyncOperationVtbl,
            get_results,
            (&mut output as *mut u8).cast()
        );
        check("reading Windows Hello provisioning support", status)?;
        Ok(output != 0)
    }
}

fn wait_action(operation: &ComPtr, cancel: &AtomicBool) -> Result<()> {
    wait(operation, cancel)?;
    // SAFETY: operation is a completed IAsyncAction; GetResults has no value
    // output and propagates any asynchronous failure.
    let status = unsafe { com_call!(operation.0, IAsyncActionVtbl, get_results) };
    check("completing the agent Hello credential deletion", status)
}

fn wait(operation: &ComPtr, cancel: &AtomicBool) -> Result<()> {
    let info = operation.query(&IID_IASYNC_INFO, "observing a Windows Hello operation")?;
    loop {
        if cancel.load(Ordering::Acquire) {
            // SAFETY: info is the live IAsyncInfo associated with this operation.
            unsafe {
                com_call!(info.0, IAsyncInfoVtbl, cancel);
            }
            return Err(Error::HelloCancelled);
        }
        let mut status = -1;
        // SAFETY: info is live and status is a valid AsyncStatus out-parameter.
        let hresult = unsafe { com_call!(info.0, IAsyncInfoVtbl, status, &mut status) };
        check("observing a Windows Hello operation", hresult)?;
        match status {
            ASYNC_STARTED => std::thread::sleep(Duration::from_millis(10)),
            ASYNC_COMPLETED => return Ok(()),
            ASYNC_CANCELED => return Err(Error::HelloCancelled),
            ASYNC_ERROR => {
                let mut error = E_NOINTERFACE;
                // SAFETY: info is live and error is a valid HRESULT out-parameter.
                let hresult = unsafe { com_call!(info.0, IAsyncInfoVtbl, error_code, &mut error) };
                check("reading a failed Windows Hello operation", hresult)?;
                return Err(Error::HelloFailed {
                    operation: "completing a Windows Hello operation",
                    status: error,
                });
            }
            _ => return Err(Error::HelloProtocol("invalid Windows Hello async status")),
        }
    }
}

fn credential_status(status: i32, creating: bool) -> Error {
    match status {
        2 if creating => Error::HelloNotConfigured,
        2 => Error::EnrollmentStale,
        3 => Error::HelloCancelled,
        4 => Error::HelloUserPrefersPassword,
        5 => Error::EnrollmentConflict,
        6 => Error::HelloSecurityDeviceLocked,
        _ => Error::HelloFailed {
            operation: "using the agent Hello credential",
            status,
        },
    }
}

fn check(operation: &'static str, status: i32) -> Result<()> {
    if status >= 0 {
        Ok(())
    } else {
        Err(Error::HelloFailed { operation, status })
    }
}
