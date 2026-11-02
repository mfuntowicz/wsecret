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
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const FILE_SHARE_DELETE: u32 = 0x0000_0004;
    const CREATE_NEW: u32 = 1;
    const OPEN_EXISTING: u32 = 3;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
    const LOCKFILE_FAIL_IMMEDIATELY: u32 = 0x0000_0001;
    const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x0000_0002;
    const INVALID_HANDLE_VALUE: isize = -1;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    const ERROR_LOCK_VIOLATION: i32 = 33;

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

    fn call_create(path: &Path, access: u32, share: u32, disposition: u32) -> io::Result<File> {
        let name = wide(path)?;
        // SAFETY: `name` is a NUL-terminated UTF-16 buffer that outlives the call;
        // the remaining arguments are plain integers or NULL (no security
        // descriptor and no template file are wanted).
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                access,
                share,
                core::ptr::null_mut(),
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

    /// Create a new file with no sharing: fails if it already exists.
    pub(crate) fn create_new(path: &Path) -> io::Result<File> {
        call_create(path, GENERIC_READ | GENERIC_WRITE, 0, CREATE_NEW)
    }

    /// Open an existing file read/write with no sharing (a second writer or a
    /// reader gets `ERROR_SHARING_VIOLATION`).
    pub(crate) fn open_rw(path: &Path) -> io::Result<File> {
        call_create(path, GENERIC_READ | GENERIC_WRITE, 0, OPEN_EXISTING)
    }

    /// Open an existing file read-only, sharing read/write/delete like
    /// `std::fs::File::open` (concurrent readers are fine).
    pub(crate) fn open_read(path: &Path) -> io::Result<File> {
        call_create(
            path,
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            OPEN_EXISTING,
        )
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
}

pub(crate) use imp::{create_new, lock_range, open_read, open_rw};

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
