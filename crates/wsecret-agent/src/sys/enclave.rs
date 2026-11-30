//! Raw VBS enclave lifecycle. No `windows` crate or host-side key operations.

#![allow(unsafe_code)]

use core::ffi::c_void;
use core::ptr;
use std::fs;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use crate::enclave_abi::{CallHeader, ENCLAVE_SIZE};
use crate::error::{Error, Result};

const ENCLAVE_TYPE_VBS: u32 = 0x10;
const SEM_FAILCRITICALERRORS: u32 = 1;
const ERROR_RETRY: i32 = 1237;

type RawHandle = *mut c_void;
type EnclaveRoutine = unsafe extern "system" fn(*mut c_void) -> *mut c_void;

#[repr(C)]
struct EnclaveCreateInfoVbs {
    flags: u32,
    owner_id: [u8; 32],
}

#[repr(C)]
struct EnclaveInitInfoVbs {
    length: u32,
    thread_count: u32,
}

#[link(name = "onecore")]
extern "system" {
    fn IsEnclaveTypeSupported(enclave_type: u32) -> i32;
    fn CreateEnclave(
        process: RawHandle,
        name: *const c_void,
        size: usize,
        initial_commitment: usize,
        enclave_type: u32,
        enclave_information: *const c_void,
        enclave_information_size: u32,
        enclave_error: *mut u32,
    ) -> *mut c_void;
    fn LoadEnclaveImageW(enclave: *mut c_void, image_path: *const u16) -> i32;
    fn InitializeEnclave(
        process: RawHandle,
        enclave: *mut c_void,
        enclave_information: *const c_void,
        enclave_information_size: u32,
        enclave_error: *mut u32,
    ) -> i32;
    fn CallEnclave(
        routine: EnclaveRoutine,
        parameter: *mut c_void,
        wait_for_all_threads: i32,
        return_value: *mut *mut c_void,
    ) -> i32;
    fn TerminateEnclave(enclave: *mut c_void, wait: i32) -> i32;
    fn DeleteEnclave(enclave: *mut c_void) -> i32;
    fn GetCurrentProcess() -> RawHandle;
    fn GetProcAddress(module: RawHandle, name: *const u8) -> *mut c_void;
    fn SetErrorMode(mode: u32) -> u32;
}

/// Functional device capability, not a registry/DeviceGuard inference.
pub(crate) fn vbs_supported() -> bool {
    // SAFETY: this pure capability query has no pointer preconditions.
    unsafe { IsEnclaveTypeSupported(ENCLAVE_TYPE_VBS) != 0 }
}

/// A loaded primary image and its process-owned VBS address range.
pub(crate) struct VbsEnclave {
    base: *mut c_void,
    routine: Option<EnclaveRoutine>,
    initialized: bool,
}

// SAFETY: VBS enclave addresses are process-wide. Ownership moves exactly once
// to the serialized enclave worker; this type is deliberately not Sync.
unsafe impl Send for VbsEnclave {}

impl core::fmt::Debug for VbsEnclave {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VbsEnclave")
            .field("base", &self.base)
            .field("size", &ENCLAVE_SIZE)
            .field("initialized", &self.initialized)
            .finish()
    }
}

impl VbsEnclave {
    pub(crate) fn load(image: &Path, owner_id: [u8; 32]) -> Result<Self> {
        if !vbs_supported() {
            return Err(Error::VbsUnsupported);
        }
        let image = fs::canonicalize(image)
            .map_err(|error| Error::enclave("resolving the signed enclave image", error))?;
        let mut wide: Vec<u16> = image.as_os_str().encode_wide().collect();
        if wide.contains(&0) {
            return Err(Error::enclave(
                "resolving the signed enclave image",
                io::Error::new(io::ErrorKind::InvalidInput, "image path contains a NUL"),
            ));
        }
        wide.push(0);

        let create = EnclaveCreateInfoVbs { flags: 0, owner_id };
        // SAFETY: all pointers refer to live, correctly sized structures for the
        // duration of the call. Production flags are zero and the requested size
        // exactly matches the primary image's __enclave_config.
        let base = unsafe {
            CreateEnclave(
                GetCurrentProcess(),
                ptr::null(),
                ENCLAVE_SIZE,
                0,
                ENCLAVE_TYPE_VBS,
                (&create as *const EnclaveCreateInfoVbs).cast(),
                core::mem::size_of::<EnclaveCreateInfoVbs>() as u32,
                ptr::null_mut(),
            )
        };
        if base.is_null() {
            return Err(Error::enclave(
                "creating the VBS enclave",
                io::Error::last_os_error(),
            ));
        }
        let mut enclave = Self {
            base,
            routine: None,
            initialized: false,
        };
        enclave.load_image(&wide)?;
        enclave.initialize()?;
        enclave.resolve_routine()?;
        Ok(enclave)
    }

    fn load_image(&mut self, image: &[u16]) -> Result<()> {
        // SAFETY: image is NUL-terminated and remains alive throughout the load.
        // The previous thread error mode is restored immediately on every path.
        let previous = unsafe { SetErrorMode(SEM_FAILCRITICALERRORS) };
        // SAFETY: base is a live, uninitialized VBS enclave owned by this object.
        let loaded = unsafe { LoadEnclaveImageW(self.base, image.as_ptr()) };
        let error = if loaded == 0 {
            Some(io::Error::last_os_error())
        } else {
            None
        };
        // SAFETY: restores the exact mode returned by the preceding call.
        unsafe {
            SetErrorMode(previous);
        }
        if let Some(error) = error {
            return Err(Error::enclave("loading the signed enclave image", error));
        }
        Ok(())
    }

    fn initialize(&mut self) -> Result<()> {
        let init = EnclaveInitInfoVbs {
            length: 8,
            thread_count: 1,
        };
        for attempt in 0..2 {
            // SAFETY: the loaded image and init structure remain valid; ThreadCount
            // matches the image's single-thread configuration.
            let initialized = unsafe {
                InitializeEnclave(
                    GetCurrentProcess(),
                    self.base,
                    (&init as *const EnclaveInitInfoVbs).cast(),
                    8,
                    ptr::null_mut(),
                )
            };
            if initialized != 0 {
                self.initialized = true;
                return Ok(());
            }
            let error = io::Error::last_os_error();
            if attempt != 0 || error.raw_os_error() != Some(ERROR_RETRY) {
                return Err(Error::enclave("initializing the VBS enclave", error));
            }
        }
        Err(Error::WorkerTerminated)
    }

    fn resolve_routine(&mut self) -> Result<()> {
        // SAFETY: GetProcAddress on an initialized primary enclave resolves an
        // enclave routine. The static name is NUL-terminated.
        let address =
            unsafe { GetProcAddress(self.base, c"wsecret_enclave_dispatch".as_ptr().cast::<u8>()) };
        if address.is_null() {
            return Err(Error::enclave(
                "resolving the enclave dispatch export",
                io::Error::last_os_error(),
            ));
        }
        // SAFETY: the enclave ABI exports exactly this LPENCLAVE_ROUTINE signature.
        self.routine =
            Some(unsafe { core::mem::transmute::<*mut c_void, EnclaveRoutine>(address) });
        Ok(())
    }

    pub(crate) fn call(&mut self, call: &mut CallHeader) -> Result<()> {
        let routine = self.routine.ok_or(Error::WorkerTerminated)?;
        let mut return_value = ptr::null_mut();
        // SAFETY: routine belongs to this initialized enclave, call points to a
        // fixed writable VTL0 header, and the worker serializes every invocation.
        let called = unsafe {
            CallEnclave(
                routine,
                (call as *mut CallHeader).cast(),
                1,
                &mut return_value,
            )
        };
        if called == 0 {
            return Err(Error::enclave(
                "calling the VBS enclave",
                io::Error::last_os_error(),
            ));
        }
        Ok(())
    }

    pub(crate) fn region(&self) -> (usize, usize) {
        (self.base as usize, ENCLAVE_SIZE)
    }
}

impl Drop for VbsEnclave {
    fn drop(&mut self) {
        if self.initialized {
            // SAFETY: this object uniquely owns the enclave and no calls remain.
            unsafe {
                TerminateEnclave(self.base, 1);
            }
        }
        // SAFETY: DeleteEnclave, never VirtualFree, releases a VBS enclave after
        // termination (or after a failed load/initialize) exactly once.
        unsafe {
            DeleteEnclave(self.base);
        }
    }
}
