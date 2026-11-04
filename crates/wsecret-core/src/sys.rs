//! Raw Win32 file primitives: exclusive opens and byte-range locks.
//!
//! This is the **only** module in the crate that contains `unsafe` code, and the
//! crate root is `#![forbid(unsafe_code)]` on every non-Windows target, so an
//! accidental `unsafe` anywhere else fails the build rather than review.
//!
//! Everything here mirrors what `docs/WINDOWS-MAPPING.md` §2 asks for:
//!
//! * `CreateFileW` with `dwShareMode = 0` for write access — the store cannot be
//!   opened twice for writing, and a reader cannot open it while a writer holds
//!   it (upstream gets the same effect from `O_RDWR` + advisory locks);
//! * a reader shares `FILE_SHARE_READ` only, so another process can neither write
//!   nor delete/rename the store while it is being scanned (SECURITY-R1 L-04);
//! * `init` creates the file with a **protected DACL that grants the owner,
//!   `SYSTEM` and `Administrators` full control and nobody else anything** — the
//!   `0600` equivalent upstream gets from `open(.., 0600)` (SECURITY-R1 M-03). A
//!   store in a synced or shared folder is otherwise readable by other accounts;
//! * `LockFileEx(EXCLUSIVE | FAIL_IMMEDIATELY, …, 512, 0, OVERLAPPED{Offset})`
//!   covering exactly the one 512-byte block being written, released by a guard
//!   on every path including errors;
//! * no `windows` crate: the three prototypes are declared here, and the
//!   `OVERLAPPED` layout is `#[repr(C)]` with pointer-sized first fields, which
//!   is what Win32 uses on both x64 and aarch64.
//!
//! On non-Windows targets the locking entry point returns
//! [`Error::Unsupported`](crate::Error::Unsupported) — the store is still
//! readable and creatable there, but refusing to write without a lock is better
//! than writing unlocked.

#![cfg_attr(windows, allow(unsafe_code))]

#[cfg(windows)]
mod imp {
    use std::fs::File;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
    use std::path::Path;

    use crate::error::{Error, Result};

    /// Win32 `HANDLE`.
    type Handle = *mut core::ffi::c_void;

    /// Win32 `OVERLAPPED`, `#[repr(C)]` with `ULONG_PTR` fields as `usize`.
    ///
    /// ```c
    /// typedef struct _OVERLAPPED {
    ///   ULONG_PTR Internal, InternalHigh;
    ///   union { struct { DWORD Offset, OffsetHigh; }; PVOID Pointer; };
    ///   HANDLE hEvent;
    /// } OVERLAPPED;
    /// ```
    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        h_event: Handle,
    }

    impl Overlapped {
        /// An OVERLAPPED whose byte offset is `offset` and whose event is unused.
        fn at(offset: u64) -> Self {
            Overlapped {
                internal: 0,
                internal_high: 0,
                offset: offset as u32,
                offset_high: (offset >> 32) as u32,
                h_event: core::ptr::null_mut(),
            }
        }
    }

    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const CREATE_NEW: u32 = 1;
    const OPEN_EXISTING: u32 = 3;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
    const LOCKFILE_FAIL_IMMEDIATELY: u32 = 0x0000_0001;
    const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x0000_0002;
    const INVALID_HANDLE_VALUE: isize = -1;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    const ERROR_LOCK_VIOLATION: i32 = 33;

    /// `SDDL_REVISION_1`.
    const SDDL_REVISION_1: u32 = 1;
    /// `DACL_SECURITY_INFORMATION`.
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;

    /// The store's security descriptor, in SDDL.
    ///
    /// * `D:` DACL, `P` protected — the parent directory's inheritable ACEs are not
    ///   copied in (a shared folder would otherwise hand out access);
    /// * `(A;;FA;;;OW)` the object's owner (whoever ran `init`) gets full control;
    /// * `(A;;FA;;;SY)` `SYSTEM` (backup, indexer) and `(A;;FA;;;BA)`
    ///   `Administrators` keep full control, like every other per-user secret store
    ///   on Windows;
    /// * nothing else — in particular no `WD` (Everyone) and no `BU` (Users).
    const STORE_SDDL: &str = "D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)";

    /// `SECURITY_ATTRIBUTES`, `#[repr(C)]`.
    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut core::ffi::c_void,
        inherit_handle: i32,
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_sd: *const u16,
            revision: u32,
            sd: *mut *mut core::ffi::c_void,
            sd_size: *mut u32,
        ) -> i32;

        fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd: *mut core::ffi::c_void,
            revision: u32,
            information: u32,
            string_sd: *mut *mut u16,
            string_sd_len: *mut u32,
        ) -> i32;

        fn GetFileSecurityW(
            file_name: *const u16,
            information: u32,
            sd: *mut core::ffi::c_void,
            length: u32,
            length_needed: *mut u32,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(mem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
    }

    extern "system" {
        fn CreateFileW(
            file_name: *const u16,
            desired_access: u32,
            share_mode: u32,
            security_attributes: *mut core::ffi::c_void,
            creation_disposition: u32,
            flags_and_attributes: u32,
            template_file: Handle,
        ) -> Handle;

        fn LockFileEx(
            file: Handle,
            flags: u32,
            reserved: u32,
            bytes_low: u32,
            bytes_high: u32,
            overlapped: *mut Overlapped,
        ) -> i32;

        fn UnlockFileEx(
            file: Handle,
            reserved: u32,
            bytes_low: u32,
            bytes_high: u32,
            overlapped: *mut Overlapped,
        ) -> i32;
    }

    /// Turn a path into a NUL-terminated UTF-16 string.
    ///
    /// Absolute paths are prefixed with `\\?\` so that the 260-character
    /// `MAX_PATH` limit does not apply (`WINDOWS-MAPPING.md` §1.4). The prefix is
    /// skipped when the path is already verbatim or contains `..`, because
    /// `\\?\` disables the normalisation of those components.
    fn wide(path: &Path) -> io::Result<Vec<u16>> {
        let absolute = std::path::absolute(path)?;
        let os = absolute.as_os_str();
        let text = os.to_string_lossy();
        let verbatim = text.starts_with(r"\\");
        let has_parent = absolute
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir));
        let mut wide: Vec<u16> = Vec::with_capacity(text.len() + 8);
        if !verbatim && !has_parent {
            wide.extend(r"\\?\".encode_utf16());
        }
        // `/` is a valid separator for Win32 but not inside a verbatim (`\\?\`)
        // path, so normalise it here; it can never be part of a Windows file name.
        wide.extend(os.encode_wide().map(|c| {
            if c == u16::from(b'/') {
                u16::from(b'\\')
            } else {
                c
            }
        }));
        wide.push(0);
        Ok(wide)
    }

    fn call_create(
        path: &Path,
        access: u32,
        share: u32,
        disposition: u32,
        security: *mut core::ffi::c_void,
    ) -> io::Result<File> {
        let name = wide(path)?;
        let mut attributes = SecurityAttributes {
            n_length: core::mem::size_of::<SecurityAttributes>() as u32,
            lp_security_descriptor: security,
            inherit_handle: 0,
        };
        let attributes_ptr = if security.is_null() {
            core::ptr::null_mut()
        } else {
            (&mut attributes) as *mut SecurityAttributes as *mut core::ffi::c_void
        };
        // SAFETY: `name` is a NUL-terminated UTF-16 buffer that outlives the call;
        // `attributes_ptr` is either NULL or points at the live `attributes` above
        // (whose descriptor is kept alive by the caller).
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                access,
                share,
                attributes_ptr,
                disposition,
                FILE_ATTRIBUTE_NORMAL,
                core::ptr::null_mut(),
            )
        };
        if handle as isize == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: CreateFileW returned a valid, owned kernel handle and the
        // `File` becomes its sole owner, so it is closed exactly once on drop.
        Ok(unsafe { File::from_raw_handle(handle as RawHandle) })
    }

    /// Build the store's security descriptor (see [`STORE_SDDL`]).
    ///
    /// Returns the descriptor plus a token that frees it on drop; the caller keeps
    /// it alive for the `CreateFileW` call only.
    fn store_security_descriptor() -> io::Result<OwnedDescriptor> {
        let sddl = wide_utf16(STORE_SDDL);
        let mut descriptor: *mut core::ffi::c_void = core::ptr::null_mut();
        let mut size = 0u32;
        // SAFETY: `sddl` is a NUL-terminated UTF-16 string; both out-parameters are
        // valid for the call. The returned descriptor is owned by us.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                &mut size,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedDescriptor(descriptor))
    }

    /// A security descriptor from `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
    struct OwnedDescriptor(*mut core::ffi::c_void);

    impl Drop for OwnedDescriptor {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: the pointer came from a successful conversion, which
                // allocates with LocalAlloc; LocalFree is its documented release.
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    /// The DACL of `path` as SDDL (used by the tests, and by any future audit path).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn dacl_sddl(path: &Path) -> io::Result<String> {
        let name = wide(path)?;
        let mut needed = 0u32;
        // SAFETY: a NULL buffer with length 0 asks for the required size only.
        unsafe {
            GetFileSecurityW(
                name.as_ptr(),
                DACL_SECURITY_INFORMATION,
                core::ptr::null_mut(),
                0,
                &mut needed,
            );
        }
        if needed == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buffer = vec![0u8; needed as usize];
        // SAFETY: `buffer` is `needed` bytes, exactly what the previous call asked
        // for, and the descriptor is written into it.
        let ok = unsafe {
            GetFileSecurityW(
                name.as_ptr(),
                DACL_SECURITY_INFORMATION,
                buffer.as_mut_ptr().cast::<core::ffi::c_void>(),
                needed,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut text: *mut u16 = core::ptr::null_mut();
        let mut text_len = 0u32;
        // SAFETY: `buffer` holds a valid security descriptor; the two out-params
        // are valid and the returned string is owned by us until LocalFree.
        let ok = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                buffer.as_mut_ptr().cast::<core::ffi::c_void>(),
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut text,
                &mut text_len,
            )
        };
        if ok == 0 || text.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: on success the API returned a NUL-terminated UTF-16 string of
        // `text_len` characters (including the terminator) that we now own; it is
        // freed with `LocalFree` after being copied out.
        let sddl = unsafe {
            let slice = core::slice::from_raw_parts(text, text_len as usize);
            let mut end = slice.len();
            if let Some(position) = slice.iter().position(|&unit| unit == 0) {
                end = position;
            }
            let sddl = String::from_utf16_lossy(&slice[..end]);
            LocalFree(text.cast::<core::ffi::c_void>());
            sddl
        };
        Ok(sddl)
    }

    /// Turn a `&str` into a NUL-terminated UTF-16 buffer (no path handling).
    fn wide_utf16(text: &str) -> Vec<u16> {
        let mut out: Vec<u16> = text.encode_utf16().collect();
        out.push(0);
        out
    }

    /// Create a new file with no sharing: fails if it already exists.
    pub(crate) fn create_new(path: &Path) -> io::Result<File> {
        let descriptor = store_security_descriptor()?;
        call_create(
            path,
            GENERIC_READ | GENERIC_WRITE,
            0,
            CREATE_NEW,
            descriptor.0,
        )
    }

    /// Open an existing file read/write with no sharing (a second writer or a
    /// reader gets `ERROR_SHARING_VIOLATION`).
    pub(crate) fn open_rw(path: &Path) -> io::Result<File> {
        call_create(
            path,
            GENERIC_READ | GENERIC_WRITE,
            0,
            OPEN_EXISTING,
            core::ptr::null_mut(),
        )
    }

    /// Open an existing file read-only. Concurrent readers are fine, but nothing
    /// may write, delete or rename the file while it is being scanned.
    pub(crate) fn open_read(path: &Path) -> io::Result<File> {
        call_create(
            path,
            GENERIC_READ,
            FILE_SHARE_READ,
            OPEN_EXISTING,
            core::ptr::null_mut(),
        )
    }

    /// Wipe a UTF-16 buffer with the same volatile write loop as
    /// [`hydrogen_sys::memzero`] (SECURITY-R4 R4-06: a console passphrase arrives as
    /// UTF-16, and a `String` round trip leaves a second, unwiped heap copy).
    pub(crate) fn memzero_u16(buffer: &mut [u16]) {
        // SAFETY: `&mut [u16]` is a contiguous, exclusive, 2-byte-aligned region of
        // `2 * len` bytes, so viewing it as `&mut [u8]` of that exact length is
        // valid; `memzero` only writes zero bytes, which encode the valid `u16` 0.
        let bytes = unsafe {
            core::slice::from_raw_parts_mut(
                buffer.as_mut_ptr().cast::<u8>(),
                core::mem::size_of_val(buffer),
            )
        };
        hydrogen_sys::memzero(bytes);
    }

    /// Wipe a `u32` buffer (the SHA-1 working words of the TOTP code path) with the
    /// same volatile write loop as [`hydrogen_sys::memzero`].
    ///
    /// SECURITY-R5 CS-3: `sha1`/`compress` keep the padded TOTP seed in `u32`
    /// words, and an elidable `= 0` loop is exactly how that copy survived the
    /// R1 L-03 fix. Live in `sys` because it is the one module allowed to view a
    /// `&mut [u32]` as bytes.
    pub(crate) fn memzero_u32(buffer: &mut [u32]) {
        // SAFETY: `&mut [u32]` is a contiguous, exclusive, 4-byte-aligned region of
        // `4 * len` bytes, so viewing it as `&mut [u8]` of that exact length is
        // valid; `memzero` only writes zero bytes, which encode the valid `u32` 0.
        let bytes = unsafe {
            core::slice::from_raw_parts_mut(
                buffer.as_mut_ptr().cast::<u8>(),
                core::mem::size_of_val(buffer),
            )
        };
        hydrogen_sys::memzero(bytes);
    }

    /// Held for as long as the byte range must stay locked.
    pub(crate) struct RangeLock<'a> {
        file: &'a File,
        offset: u64,
        len: u64,
    }

    impl Drop for RangeLock<'_> {
        fn drop(&mut self) {
            let handle = self.file.as_raw_handle() as Handle;
            let mut overlapped = Overlapped::at(self.offset);
            // SAFETY: same handle and same byte range as the successful
            // LockFileEx below. Failing here can only mean the OS already
            // released the lock (handle closed), so the result is irrelevant.
            let _ = unsafe {
                UnlockFileEx(
                    handle,
                    0,
                    self.len as u32,
                    (self.len >> 32) as u32,
                    &mut overlapped,
                )
            };
        }
    }

    /// Lock exactly `len` bytes at `offset`, exclusively and without blocking.
    ///
    /// The lock is released when the returned guard is dropped, including on the
    /// error path of whatever the caller does while holding it.
    pub(crate) fn lock_range(file: &File, offset: u64, len: u64) -> Result<RangeLock<'_>> {
        let handle = file.as_raw_handle() as Handle;
        let mut overlapped = Overlapped::at(offset);
        // SAFETY: `handle` belongs to `file`, which outlives the guard; the
        // OVERLAPPED lives on this stack frame for the duration of the call and
        // only its offset fields are read (hEvent is NULL, so the call does not
        // wait and never touches it).
        let ok = unsafe {
            LockFileEx(
                handle,
                LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                0,
                len as u32,
                (len >> 32) as u32,
                &mut overlapped,
            )
        };
        if ok == 0 {
            let err = io::Error::last_os_error();
            return Err(match err.raw_os_error() {
                Some(ERROR_LOCK_VIOLATION) | Some(ERROR_SHARING_VIOLATION) => Error::StoreLocked,
                _ => Error::Io(err),
            });
        }
        Ok(RangeLock { file, offset, len })
    }
}

#[cfg(not(windows))]
mod imp {
    use std::fs::File;
    use std::io;
    use std::path::Path;

    use crate::error::{Error, Result};

    /// Placeholder guard: never constructed, because locking is unsupported.
    #[allow(dead_code)]
    pub(crate) struct RangeLock<'a> {
        file: &'a File,
    }

    /// Byte-range locking needs a platform API this crate does not bind.
    pub(crate) fn lock_range(_file: &File, _offset: u64, _len: u64) -> Result<RangeLock<'_>> {
        Err(Error::Unsupported(
            "byte-range locking of the secret store (writes need Windows)",
        ))
    }

    /// Plain `create_new`; the exclusivity of the create is the platform's.
    pub(crate) fn create_new(path: &Path) -> io::Result<File> {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)
    }

    /// Plain read/write open (no sharing enforcement outside Windows).
    pub(crate) fn open_rw(path: &Path) -> io::Result<File> {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
    }

    /// Plain read-only open.
    pub(crate) fn open_read(path: &Path) -> io::Result<File> {
        File::open(path)
    }

    /// Wipe a UTF-16 buffer. There is no `unsafe` on this target (the crate root
    /// forbids it) and no console passphrase path either.
    pub(crate) fn memzero_u16(buffer: &mut [u16]) {
        for value in buffer.iter_mut() {
            *value = 0;
        }
    }

    /// Wipe a `u32` buffer of the SHA-1 path (SECURITY-R5 CS-3). No `unsafe` here:
    /// the crate root forbids it on this target, so the plain loop is the only
    /// option (and it is the one the released target does not use).
    pub(crate) fn memzero_u32(buffer: &mut [u32]) {
        for value in buffer.iter_mut() {
            *value = 0;
        }
    }
}

#[cfg(all(windows, test))]
pub(crate) use imp::dacl_sddl;
pub(crate) use imp::{create_new, lock_range, memzero_u16, memzero_u32, open_read, open_rw};

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use crate::testutil::TestDir;
    #[cfg(windows)]
    use std::path::PathBuf;

    #[test]
    fn exclusive_create_then_rw_open() {
        let dir = TestDir::new("sys-create");
        let path = dir.file("store");

        let created = create_new(&path).expect("create");
        drop(created);

        // Creating again must fail: that is `init`'s "already exists" contract.
        let again = create_new(&path);
        assert!(again.is_err(), "second create_new must fail");
        assert_eq!(
            again.err().map(|e| e.kind()),
            Some(std::io::ErrorKind::AlreadyExists)
        );

        let rw = open_rw(&path).expect("open_rw");
        drop(rw);
        let ro = open_read(&path).expect("open_read");
        drop(ro);
    }

    #[cfg(windows)]
    #[test]
    fn write_open_is_exclusive() {
        let dir = TestDir::new("sys-share");
        let path = dir.file("store");
        drop(create_new(&path).expect("create"));

        let first = open_rw(&path).expect("first writer");
        // A second writer must be refused while the first handle is alive.
        let second = open_rw(&path);
        assert!(second.is_err(), "sharing must be violated");
        assert_eq!(
            second.err().and_then(|e| e.raw_os_error()),
            Some(32),
            "ERROR_SHARING_VIOLATION"
        );
        // So must a reader, because the writer took the file exclusively.
        assert!(open_read(&path).is_err());
        drop(first);
        // Once released, both work again.
        drop(open_rw(&path).expect("writer after release"));
        drop(open_read(&path).expect("reader after release"));
    }

    #[cfg(windows)]
    #[test]
    fn forward_slashes_and_long_paths_work() {
        let dir = TestDir::new("sys-path");
        // Win32 accepts `/` as a separator, but a verbatim (`\\?\`) path does
        // not, so `wide()` normalises them.
        let slashed = PathBuf::from(dir.path().to_string_lossy().replace('\\', "/"));
        let path = slashed.join("store");
        drop(create_new(&path).expect("create through a forward-slash path"));
        assert!(path.exists());
        drop(open_read(&path).expect("read back"));
    }

    #[cfg(windows)]
    #[test]
    fn sec_r1_m03_the_store_is_created_with_an_owner_only_dacl() {
        let dir = TestDir::new("sys-dacl");
        let path = dir.file("store");
        drop(create_new(&path).expect("create"));

        let sddl = dacl_sddl(&path).expect("read the DACL back");
        println!("store DACL: {sddl}");
        assert!(
            sddl.starts_with("D:P"),
            "the DACL must be protected: {sddl}"
        );
        assert!(sddl.contains("OW)"), "the owner must keep access: {sddl}");
        assert!(sddl.contains("SY)"), "SYSTEM must keep access: {sddl}");
        assert!(!sddl.contains(";;;WD)"), "Everyone must be absent: {sddl}");
        assert!(!sddl.contains(";;;BU)"), "Users must be absent: {sddl}");
        assert!(
            !sddl.contains(";;;AU)"),
            "Authenticated Users must be absent: {sddl}"
        );

        // …and the owner can still read and write its own store.
        drop(open_rw(&path).expect("the owner can still write"));
        drop(open_read(&path).expect("the owner can still read"));
    }

    /// SECURITY-R1 L-04: while a scan holds the store read-only, another process
    /// must not be able to open it for writing (a swap mid-scan would chain into
    /// the `opslimit` attack on the next open).
    #[cfg(windows)]
    #[test]
    fn sec_r1_l04_a_reader_blocks_writers_but_not_other_readers() {
        let dir = TestDir::new("sys-read-share");
        let path = dir.file("store");
        drop(create_new(&path).expect("create"));

        let reader = open_read(&path).expect("first reader");
        drop(open_read(&path).expect("a second reader is fine"));
        let writer = open_rw(&path);
        assert!(writer.is_err(), "a writer must not open while reading");
        drop(reader);
        drop(open_rw(&path).expect("the writer gets in once the reader is gone"));
    }

    #[cfg(windows)]
    #[test]
    fn lock_guard_locks_and_releases_the_block() {
        let dir = TestDir::new("sys-lock");
        let path = dir.file("store");
        let mut file = create_new(&path).expect("create");
        std::io::Write::write_all(&mut file, &[0u8; 1024]).expect("write");

        {
            let guard = lock_range(&file, 512, 512).expect("lock the second block");
            // The guard is what keeps the range locked; it must outlive the write
            // it protects. Dropping it here is the explicit release.
            drop(guard);
        }
        // Locking the same range again after the guard is dropped must work.
        drop(lock_range(&file, 512, 512).expect("re-lock after release"));
        // And an adjacent range is independent.
        drop(lock_range(&file, 0, 512).expect("lock the header block"));
    }

    #[cfg(not(windows))]
    #[test]
    fn locking_is_reported_as_unsupported() {
        let dir = TestDir::new("sys-unsupported");
        let path = dir.file("store");
        let file = create_new(&path).expect("create");
        match lock_range(&file, 0, 512) {
            Err(crate::Error::Unsupported(_)) => {}
            other => panic!("expected Unsupported, got {other:?}"),
        }
    }
}
