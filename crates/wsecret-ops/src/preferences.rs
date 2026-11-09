//! Small per-user string preferences backed by the Windows registry.
//!
//! This is the same protected metadata mechanism used by the session's
//! autostart setting: values live under `HKEY_CURRENT_USER`, not in a plaintext
//! sidecar. Callers are responsible for encoding sensitive values safely.

use std::io;

#[cfg(windows)]
mod platform {
    use super::*;
    use std::ffi::c_void;
    use std::ptr;

    type Handle = *mut c_void;
    const HKEY_CURRENT_USER: Handle = 0x8000_0001u32 as usize as Handle;
    const KEY_QUERY_VALUE: u32 = 0x0001;
    const KEY_SET_VALUE: u32 = 0x0002;
    const REG_SZ: u32 = 1;
    const ERROR_FILE_NOT_FOUND: i32 = 2;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegCreateKeyExW(
            key: Handle,
            sub_key: *const u16,
            reserved: u32,
            class: *const u16,
            options: u32,
            access: u32,
            attributes: *const c_void,
            result: *mut Handle,
            disposition: *mut u32,
        ) -> i32;
        fn RegOpenKeyExW(
            key: Handle,
            sub_key: *const u16,
            options: u32,
            access: u32,
            result: *mut Handle,
        ) -> i32;
        fn RegSetValueExW(
            key: Handle,
            value: *const u16,
            reserved: u32,
            kind: u32,
            data: *const u8,
            length: u32,
        ) -> i32;
        fn RegQueryValueExW(
            key: Handle,
            value: *const u16,
            reserved: *mut u32,
            kind: *mut u32,
            data: *mut u8,
            length: *mut u32,
        ) -> i32;
        fn RegDeleteValueW(key: Handle, value: *const u16) -> i32;
        fn RegCloseKey(key: Handle) -> i32;
    }

    struct RegKey(Handle);
    impl Drop for RegKey {
        fn drop(&mut self) {
            // SAFETY: this handle came from a successful registry open/create
            // and is closed exactly once.
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(Some(0)).collect()
    }

    fn status(what: &str, status: i32) -> io::Error {
        io::Error::other(format!("{what} failed (Windows error {status})"))
    }

    fn create(path: &str) -> io::Result<RegKey> {
        let path = wide(path);
        let mut handle = ptr::null_mut();
        // SAFETY: all strings are NUL-terminated, the out-parameter is valid,
        // and the returned handle is owned by RegKey.
        let result = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                path.as_ptr(),
                0,
                ptr::null(),
                0,
                KEY_QUERY_VALUE | KEY_SET_VALUE,
                ptr::null(),
                &mut handle,
                ptr::null_mut(),
            )
        };
        if result == 0 {
            Ok(RegKey(handle))
        } else {
            Err(status("creating the preference key", result))
        }
    }

    fn open(path: &str) -> io::Result<Option<RegKey>> {
        let path = wide(path);
        let mut handle = ptr::null_mut();
        // SAFETY: all strings are NUL-terminated and the out-parameter is valid.
        let result = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                path.as_ptr(),
                0,
                KEY_QUERY_VALUE | KEY_SET_VALUE,
                &mut handle,
            )
        };
        if result == ERROR_FILE_NOT_FOUND {
            Ok(None)
        } else if result == 0 {
            Ok(Some(RegKey(handle)))
        } else {
            Err(status("opening the preference key", result))
        }
    }

    pub fn read_string(path: &str, name: &str) -> io::Result<Option<String>> {
        let Some(key) = open(path)? else {
            return Ok(None);
        };
        let name = wide(name);
        let mut kind = 0u32;
        let mut bytes = 0u32;
        // SAFETY: a null data buffer with a valid length pointer is the
        // documented size query.
        let result = unsafe {
            RegQueryValueExW(
                key.0,
                name.as_ptr(),
                ptr::null_mut(),
                &mut kind,
                ptr::null_mut(),
                &mut bytes,
            )
        };
        if result == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if result != 0 {
            return Err(status("reading the preference value", result));
        }
        if kind != REG_SZ || !bytes.is_multiple_of(2) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the preference value is not a registry string",
            ));
        }
        let mut data = vec![0u16; bytes as usize / 2];
        // SAFETY: `data` contains `bytes` writable bytes and the other
        // parameters remain live for the duration of the call.
        let result = unsafe {
            RegQueryValueExW(
                key.0,
                name.as_ptr(),
                ptr::null_mut(),
                &mut kind,
                data.as_mut_ptr().cast(),
                &mut bytes,
            )
        };
        if result != 0 {
            return Err(status("reading the preference value", result));
        }
        while data.last() == Some(&0) {
            data.pop();
        }
        String::from_utf16(&data).map(Some).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "the preference value is not UTF-16",
            )
        })
    }

    pub fn write_string(path: &str, name: &str, value: &str) -> io::Result<()> {
        let key = create(path)?;
        let name = wide(name);
        let data = wide(value);
        let length = u32::try_from(data.len().saturating_mul(2)).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "preference value is too long")
        })?;
        // SAFETY: the handle and strings are live and `data` points to exactly
        // `length` bytes including the final NUL.
        let result = unsafe {
            RegSetValueExW(
                key.0,
                name.as_ptr(),
                0,
                REG_SZ,
                data.as_ptr().cast(),
                length,
            )
        };
        if result == 0 {
            Ok(())
        } else {
            Err(status("writing the preference value", result))
        }
    }

    pub fn delete_string(path: &str, name: &str) -> io::Result<()> {
        let Some(key) = open(path)? else {
            return Ok(());
        };
        let name = wide(name);
        // SAFETY: the handle and value name remain live for the call.
        let result = unsafe { RegDeleteValueW(key.0, name.as_ptr()) };
        if result == 0 || result == ERROR_FILE_NOT_FOUND {
            Ok(())
        } else {
            Err(status("deleting the preference value", result))
        }
    }
}

/// Read a UTF-16 string under `HKEY_CURRENT_USER`. Missing keys/values return
/// `Ok(None)`; malformed values and OS failures are reported.
pub fn read_string(path: &str, name: &str) -> io::Result<Option<String>> {
    #[cfg(windows)]
    {
        platform::read_string(path, name)
    }
    #[cfg(not(windows))]
    {
        let _ = (path, name);
        Ok(None)
    }
}

/// Write a UTF-16 string under `HKEY_CURRENT_USER`.
pub fn write_string(path: &str, name: &str, value: &str) -> io::Result<()> {
    #[cfg(windows)]
    {
        platform::write_string(path, name, value)
    }
    #[cfg(not(windows))]
    {
        let _ = (path, name, value);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "registry preferences require Windows",
        ))
    }
}

/// Delete a preference value; deleting a missing value is a no-op.
pub fn delete_string(path: &str, name: &str) -> io::Result<()> {
    #[cfg(windows)]
    {
        platform::delete_string(path, name)
    }
    #[cfg(not(windows))]
    {
        let _ = (path, name);
        Ok(())
    }
}
