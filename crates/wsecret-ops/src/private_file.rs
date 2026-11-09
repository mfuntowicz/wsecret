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
    use std::os::windows::io::{FromRawHandle, RawHandle};
    use std::path::Path;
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

    pub fn write_private_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
        let mut temp_name = path.as_os_str().to_os_string();
        temp_name.push(".tmp");
        let temp = std::path::PathBuf::from(temp_name);
        let _ = std::fs::remove_file(&temp);
        let name = wide(&temp.to_string_lossy());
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
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let attributes = SecurityAttributes {
            n_length: std::mem::size_of::<SecurityAttributes>() as u32,
            descriptor: descriptor.cast(),
            inherit_handle: 0,
        };
        // SAFETY: `name` is NUL-terminated and `attributes` and its descriptor
        // remain live for the duration of CreateFileW.
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                &attributes,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            )
        };
        // SAFETY: a successful conversion returned an owned descriptor; it is no
        // longer used and LocalFree is its documented release.
        unsafe {
            LocalFree(descriptor);
        }
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `handle` is a valid owned file handle and `file` becomes its
        // sole owner, so the handle is closed exactly once on drop.
        let mut file = unsafe { std::fs::File::from_raw_handle(handle as RawHandle) };
        use std::io::Write;
        let written = file.write_all(bytes).and_then(|()| file.sync_all());
        drop(file);
        if let Err(error) = written {
            let _ = std::fs::remove_file(&temp);
            return Err(error);
        }
        // SAFETY: both names are live NUL-terminated strings. The flags request
        // atomic replacement and completion of the write before returning.
        let moved = unsafe {
            MoveFileExW(
                wide(&temp.to_string_lossy()).as_ptr(),
                wide(&path.to_string_lossy()).as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if moved == 0 {
            let error = io::Error::last_os_error();
            let _ = std::fs::remove_file(&temp);
            return Err(error);
        }
        Ok(())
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
