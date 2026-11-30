//! Owner-only, atomically replaced private files for enrollment sidecars.
//!
//! The descriptor matches the reviewed session implementation (`DEVIATIONS.md`
//! D14): owner, SYSTEM and Administrators only, no inherited access from a shared
//! folder. The temporary file is created beside the destination and moved into
//! place with `MOVEFILE_WRITE_THROUGH`.

#[cfg(windows)]
mod platform {
    use core::ffi::c_void;
    use std::io;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
    use std::path::{Path, PathBuf};
    use std::ptr;

    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const CREATE_NEW: u32 = 1;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
    const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
    const SDDL_REVISION_1: u32 = 1;
    const PRIVATE_SDDL: &str = "D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)";
    const INVALID_HANDLE_VALUE: *mut c_void = usize::MAX as *mut c_void;
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 2;
    const ERROR_FILE_EXISTS: i32 = 80;
    const ERROR_ALREADY_EXISTS: i32 = 183;
    const TEMP_ATTEMPTS: usize = 16;
    const OWNER_SECURITY_INFORMATION: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 4;
    const SE_DACL_PRESENT: u16 = 0x0004;
    const SE_DACL_PROTECTED: u16 = 0x1000;
    const ACL_REVISION: u8 = 2;
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const FILE_ALL_ACCESS: u32 = 0x001f_01ff;

    #[repr(C)]
    struct Acl {
        revision: u8,
        sbz1: u8,
        size: u16,
        count: u16,
        sbz2: u16,
    }

    #[repr(C)]
    struct AceHeader {
        kind: u8,
        flags: u8,
        size: u16,
    }

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        descriptor: *const c_void,
        inherit_handle: i32,
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl: *const u16,
            revision: u32,
            descriptor: *mut *mut c_void,
            size: *mut u32,
        ) -> i32;
        fn ConvertStringSidToSidW(sid: *const u16, output: *mut *mut c_void) -> i32;
        fn GetKernelObjectSecurity(
            handle: *mut c_void,
            information: u32,
            descriptor: *mut c_void,
            length: u32,
            needed: *mut u32,
        ) -> i32;
        fn GetSecurityDescriptorOwner(
            descriptor: *mut c_void,
            owner: *mut *mut c_void,
            defaulted: *mut i32,
        ) -> i32;
        fn GetSecurityDescriptorDacl(
            descriptor: *mut c_void,
            present: *mut i32,
            dacl: *mut *mut Acl,
            defaulted: *mut i32,
        ) -> i32;
        fn GetSecurityDescriptorControl(
            descriptor: *mut c_void,
            control: *mut u16,
            revision: *mut u32,
        ) -> i32;
        fn EqualSid(first: *const c_void, second: *const c_void) -> i32;
    }

    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(algorithm: *mut c_void, output: *mut u8, length: u32, flags: u32)
            -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            attributes: *const SecurityAttributes,
            disposition: u32,
            flags: u32,
            template: *mut c_void,
        ) -> *mut c_void;
        fn MoveFileExW(existing: *const u16, new_name: *const u16, flags: u32) -> i32;
        fn LocalFree(memory: *mut c_void) -> *mut c_void;
    }

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(Some(0)).collect()
    }

    struct OwnedSid(*mut c_void);

    impl Drop for OwnedSid {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: ConvertStringSidToSidW returned this LocalAlloc buffer.
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    fn string_sid(value: &str) -> io::Result<OwnedSid> {
        let value = wide(value);
        let mut sid = ptr::null_mut();
        // SAFETY: the input is NUL-terminated UTF-16 and output is a live pointer.
        let ok = unsafe { ConvertStringSidToSidW(value.as_ptr(), &mut sid) };
        if ok == 0 || sid.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(OwnedSid(sid))
        }
    }

    fn insecure(reason: &'static str) -> io::Error {
        io::Error::new(io::ErrorKind::PermissionDenied, reason)
    }

    pub fn verify_private_file(file: &std::fs::File, expected_owner: &str) -> io::Result<()> {
        let handle = file.as_raw_handle().cast::<c_void>();
        let information = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        let mut needed = 0u32;
        // SAFETY: the live file handle is queried with a null/zero size probe.
        unsafe {
            GetKernelObjectSecurity(handle, information, ptr::null_mut(), 0, &mut needed);
        }
        if needed == 0 {
            return Err(io::Error::last_os_error());
        }
        let words = (needed as usize).div_ceil(core::mem::size_of::<usize>());
        let mut storage = vec![0usize; words];
        // SAFETY: usize-aligned storage has at least the requested byte capacity.
        let ok = unsafe {
            GetKernelObjectSecurity(
                handle,
                information,
                storage.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let descriptor = storage.as_mut_ptr().cast::<c_void>();
        let expected_owner = string_sid(expected_owner)?;
        let owner_rights = string_sid("S-1-3-4")?;
        let system = string_sid("S-1-5-18")?;
        let administrators = string_sid("S-1-5-32-544")?;
        let mut owner = ptr::null_mut();
        let mut defaulted = 0;
        // SAFETY: descriptor is a valid self-relative descriptor from the kernel.
        let ok = unsafe { GetSecurityDescriptorOwner(descriptor, &mut owner, &mut defaulted) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: both SIDs belong to live kernel/LocalAlloc allocations.
        if owner.is_null() || unsafe { EqualSid(owner, expected_owner.0) } == 0 {
            return Err(insecure("private file owner is not the current user"));
        }
        let mut control = 0u16;
        let mut revision = 0u32;
        // SAFETY: control and revision are valid out-parameters.
        let ok = unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if control & (SE_DACL_PRESENT | SE_DACL_PROTECTED) != (SE_DACL_PRESENT | SE_DACL_PROTECTED)
        {
            return Err(insecure("private file DACL is absent or inheritable"));
        }
        let mut present = 0;
        let mut dacl = ptr::null_mut();
        // SAFETY: all outputs remain live and descriptor is valid for this call.
        let ok = unsafe {
            GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted)
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if present == 0 || dacl.is_null() {
            return Err(insecure("private file has a null or absent DACL"));
        }
        // SAFETY: the kernel returned a live ACL inside `storage` above.
        let acl = unsafe { &*dacl };
        if acl.revision != ACL_REVISION || acl.count != 3 || acl.size < 8 {
            return Err(insecure(
                "private file DACL does not contain exactly three private ACEs",
            ));
        }
        let allowed = [owner_rights.0, system.0, administrators.0];
        let mut seen = [false; 3];
        let mut offset = core::mem::size_of::<Acl>();
        for _ in 0..acl.count {
            let header_end = offset
                .checked_add(core::mem::size_of::<AceHeader>())
                .ok_or_else(|| insecure("private file ACE length overflow"))?;
            if header_end > acl.size as usize {
                return Err(insecure("private file ACE exceeds its DACL"));
            }
            // SAFETY: the ACE header range was checked against the kernel ACL.
            let header = unsafe { &*(dacl.cast::<u8>().add(offset).cast::<AceHeader>()) };
            let ace_end = offset
                .checked_add(header.size as usize)
                .ok_or_else(|| insecure("private file ACE length overflow"))?;
            if header.kind != ACCESS_ALLOWED_ACE_TYPE
                || header.flags != 0
                || header.size < 12
                || ace_end > acl.size as usize
            {
                return Err(insecure("private file DACL contains a non-private ACE"));
            }
            let ace = unsafe { dacl.cast::<u8>().add(offset) };
            // SAFETY: the fixed mask is inside the checked ACE and may be unaligned.
            let mask = unsafe { ptr::read_unaligned(ace.add(4).cast::<u32>()) };
            if mask != FILE_ALL_ACCESS {
                return Err(insecure(
                    "private file ACE does not grant exactly full access",
                ));
            }
            let sid = unsafe { ace.add(8).cast::<c_void>() };
            let mut matched = false;
            for (index, candidate) in allowed.iter().enumerate() {
                // SAFETY: both SIDs are live and the ACE has its fixed SID prefix.
                if unsafe { EqualSid(sid, *candidate) } != 0 {
                    if seen[index] {
                        return Err(insecure("private file DACL contains a duplicate ACE"));
                    }
                    seen[index] = true;
                    matched = true;
                    break;
                }
            }
            if !matched {
                return Err(insecure(
                    "private file DACL grants access to another principal",
                ));
            }
            offset = ace_end;
        }
        if offset != acl.size as usize || !seen.into_iter().all(|entry| entry) {
            return Err(insecure("private file DACL is incomplete"));
        }
        Ok(())
    }

    struct TempFile {
        path: PathBuf,
        moved: bool,
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            if !self.moved {
                // Only a path returned by our successful CREATE_NEW is ever
                // removed. A pre-existing occupant is never deleted or reused.
                let _ignored = std::fs::remove_file(&self.path);
            }
        }
    }

    fn random_temp(path: &Path) -> io::Result<PathBuf> {
        let mut random = [0u8; 16];
        // SAFETY: a null algorithm handle selects the system preferred RNG and
        // the fixed output buffer is live for the synchronous call.
        let status = unsafe {
            BCryptGenRandom(
                ptr::null_mut(),
                random.as_mut_ptr(),
                random.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status < 0 {
            return Err(io::Error::other(format!(
                "BCryptGenRandom failed with NTSTATUS {status:#010x}"
            )));
        }
        let mut suffix = String::with_capacity(37);
        suffix.push('.');
        for byte in random {
            use std::fmt::Write as _;
            let _ignored = write!(suffix, "{byte:02x}");
        }
        suffix.push_str(".tmp");
        let mut name = path.as_os_str().to_os_string();
        name.push(suffix);
        Ok(PathBuf::from(name))
    }

    fn create_temp(
        path: &Path,
        attributes: &SecurityAttributes,
    ) -> io::Result<(std::fs::File, TempFile)> {
        for _ in 0..TEMP_ATTEMPTS {
            let temp = random_temp(path)?;
            let name = wide(&temp.to_string_lossy());
            // SAFETY: `name` is NUL-terminated and the private descriptor stays
            // live. CREATE_NEW guarantees that no existing object is opened.
            let handle = unsafe {
                CreateFileW(
                    name.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    attributes,
                    CREATE_NEW,
                    FILE_ATTRIBUTE_NORMAL,
                    ptr::null_mut(),
                )
            };
            if handle != INVALID_HANDLE_VALUE {
                // SAFETY: this is a new valid handle with exactly one owner.
                let file = unsafe { std::fs::File::from_raw_handle(handle as RawHandle) };
                return Ok((
                    file,
                    TempFile {
                        path: temp,
                        moved: false,
                    },
                ));
            }
            let error = io::Error::last_os_error();
            if !matches!(
                error.raw_os_error(),
                Some(ERROR_FILE_EXISTS) | Some(ERROR_ALREADY_EXISTS)
            ) {
                return Err(error);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not allocate a unique private temporary file",
        ))
    }

    pub fn write_private_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
        let sddl = wide(PRIVATE_SDDL);
        let mut descriptor: *mut c_void = ptr::null_mut();
        let mut size = 0u32;
        // SAFETY: `sddl` is a live NUL-terminated UTF-16 string and both
        // out-parameters are valid; the returned descriptor is released below.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                &mut size,
            )
        };
        if ok == 0 || descriptor.is_null() {
            return Err(io::Error::last_os_error());
        }
        let attributes = SecurityAttributes {
            n_length: std::mem::size_of::<SecurityAttributes>() as u32,
            descriptor: descriptor.cast(),
            inherit_handle: 0,
        };
        let created = create_temp(path, &attributes);
        // SAFETY: successful conversion returned an owned descriptor and no
        // CreateFileW call retained it after returning.
        unsafe {
            LocalFree(descriptor);
        }
        let (mut file, mut temp) = created?;
        use std::io::Write;
        let written = file.write_all(bytes).and_then(|()| file.sync_all());
        drop(file);
        written?;
        let temp_name = wide(&temp.path.to_string_lossy());
        let destination = wide(&path.to_string_lossy());
        // SAFETY: both names are live NUL-terminated strings. The flags request
        // atomic replacement and completion of the write before returning.
        let moved = unsafe {
            MoveFileExW(
                temp_name.as_ptr(),
                destination.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if moved == 0 {
            return Err(io::Error::last_os_error());
        }
        temp.moved = true;
        Ok(())
    }
}

/// Verify an already-open file still has its expected owner and exactly the
/// protected owner/SYSTEM/Administrators DACL used by [`write_private_file`].
/// Checking the handle rather than the path prevents a check/open swap.
pub fn verify_private_file(file: &std::fs::File, expected_owner: &str) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        platform::verify_private_file(file, expected_owner)
    }
    #[cfg(not(windows))]
    {
        let _ = (file, expected_owner);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "owner-only private files require Windows",
        ))
    }
}

/// Create an owner-only private file and atomically move it into place.
pub fn write_private_file(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        platform::write_private_file(path, bytes)
    }
    #[cfg(not(windows))]
    {
        let _ = (path, bytes);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "owner-only private files require Windows",
        ))
    }
}

#[cfg(all(test, windows))]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    static SEQUENCE: AtomicU64 = AtomicU64::new(0);

    struct TestDir(std::path::PathBuf);

    impl TestDir {
        fn new(label: &str) -> Self {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "wsecret-private-file-{label}-{}-{nonce}-{sequence}",
                std::process::id()
            ));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ignored = std::fs::remove_dir_all(&self.0);
        }
    }

    fn legacy_temp(path: &std::path::Path) -> std::path::PathBuf {
        let mut name = path.as_os_str().to_os_string();
        name.push(".tmp");
        name.into()
    }

    #[test]
    fn occupied_legacy_temp_file_and_directory_are_not_consumed() {
        for directory_occupant in [false, true] {
            let dir = TestDir::new(if directory_occupant {
                "directory"
            } else {
                "file"
            });
            let destination = dir.path().join("enrollment.agent.hello");
            let occupied = legacy_temp(&destination);
            let open_occupant = if directory_occupant {
                std::fs::create_dir(&occupied).unwrap();
                None
            } else {
                Some(std::fs::File::create(&occupied).unwrap())
            };

            write_private_file(&destination, b"fresh private enrollment").unwrap();
            assert_eq!(
                std::fs::read(&destination).unwrap(),
                b"fresh private enrollment"
            );
            assert_eq!(occupied.is_dir(), directory_occupant);
            assert_eq!(occupied.is_file(), !directory_occupant);
            assert_eq!(
                std::fs::read_dir(dir.path()).unwrap().count(),
                2,
                "writer left an extra temporary path"
            );
            drop(open_occupant);
        }
    }

    #[test]
    fn concurrent_writers_use_distinct_temps_and_leave_no_residue() {
        const WRITERS: usize = 8;
        let dir = TestDir::new("race");
        let destination = std::sync::Arc::new(dir.path().join("shared.agent.hello"));
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(WRITERS));
        let mut workers = Vec::new();
        for value in 0..WRITERS {
            let destination = destination.clone();
            let barrier = barrier.clone();
            workers.push(std::thread::spawn(move || {
                barrier.wait();
                write_private_file(&destination, &vec![value as u8; 4096])
            }));
        }
        let mut succeeded = 0;
        for worker in workers {
            match worker.join().unwrap() {
                Ok(()) => succeeded += 1,
                // Windows may briefly lock a destination while another atomic
                // replace completes. That rejection is safe only if this writer's
                // unique temp is cleaned and the winning destination stays whole.
                Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied),
            }
        }
        assert!(succeeded > 0);
        let final_bytes = std::fs::read(destination.as_path()).unwrap();
        assert_eq!(final_bytes.len(), 4096);
        assert!(final_bytes.iter().all(|byte| *byte == final_bytes[0]));
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            1,
            "a racing writer left a temporary file behind"
        );
    }
}
