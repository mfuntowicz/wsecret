//! The Win32 terminal layer — the only module in this crate that uses `unsafe`.
//!
//! `docs/WINDOWS-MAPPING.md` §3 is the specification this module implements:
//!
//! | spec | here |
//! |---|---|
//! | 3.1 prompt works with piped stdin/stdout | `CONIN$` / `CONOUT$` via `CreateFileW` |
//! | 3.2 `dwShareMode = 0` is the prompt lock | [`Console::open`] retries `ERROR_SHARING_VIOLATION` every 100 ms for ~10 s |
//! | 3.3 no echo, restored in a `Drop` guard | [`EchoGuard`] |
//! | 3.4 `read(…, 128)`, trailing `\n`, no byte `< ' '` | [`crate::term::validate_line`] |
//! | 1.3 Ctrl-C must not kill a prompt | [`CtrlCGuard`] |
//!
//! Everything is declared by hand (`extern "system"`, no crates). Every `unsafe`
//! block carries a `// SAFETY:` comment naming the invariant it relies on. On a
//! non-Windows target the same API exists and reports
//! [`ConsoleError::Unavailable`] so the caller falls back to stdin/stdout instead
//! of failing to compile.
//!
//! # Measured platform note
//!
//! On Windows 11 build 28000 a console device **ignores** `dwShareMode = 0`: two
//! `CreateFileW(L"CONIN$", …)` calls from the same process both succeed (measured
//! with a throw-away probe while this module was written). The retry loop below is
//! the specified mechanism and fires on the systems that do report
//! `ERROR_SHARING_VIOLATION`, but it is not a real lock on this machine; see the
//! crate report. Serialising prompts needs a named mutex, which would be a new
//! deviation and was not invented here.

use std::io;

/// Console input device opened for the duration of one prompt.
pub const CONIN: &str = "CONIN$";

/// Console output device, opened so that the prompt text goes to the console and
/// never into a redirected stdout.
pub const CONOUT: &str = "CONOUT$";

/// How long to wait between attempts when another prompt holds the console.
pub const LOCK_RETRY_INTERVAL_MS: u64 = 100;

/// How many attempts before giving up (~10 s at [`LOCK_RETRY_INTERVAL_MS`]).
pub const LOCK_RETRY_ATTEMPTS: u32 = 100;

/// Why the console could not be used.
#[derive(Debug)]
pub enum ConsoleError {
    /// Another process holds the console (`ERROR_SHARING_VIOLATION`) and the
    /// retry window expired.
    Busy,
    /// No console is attached (mintty/MSYS2, a service, a detached CI runner).
    /// The caller falls back to stdin/stdout with a one-line warning.
    Unavailable(io::Error),
    /// The console exists but an operation on it failed.
    Io {
        /// What we were doing.
        what: &'static str,
        /// The underlying operating-system error.
        source: io::Error,
    },
}

/// Why reading one prompt line failed.
#[derive(Debug)]
pub enum LineError {
    /// The line did not fit into the buffer (upstream `Input too long!`).
    TooLong,
    /// The line contains a byte below `' '` (upstream `Invalid input!`).
    Invalid,
    /// End of input before a newline (upstream `s_exit(0)`).
    Eof,
    /// The device itself failed.
    Io(io::Error),
}

/// `ERROR_SHARING_VIOLATION`: another handle holds the device exclusively.
pub const ERROR_SHARING_VIOLATION: u32 = 32;

/// `ENABLE_ECHO_INPUT` from `wincon.h`.
pub const ENABLE_ECHO_INPUT: u32 = 0x0004;

/// Whether a Win32 error code means "somebody else holds the console".
///
/// Kept as a free function so the retry decision is unit-testable without a
/// console.
pub fn is_console_busy(code: u32) -> bool {
    code == ERROR_SHARING_VIOLATION
}

/// Read standard input **without** `std::io::Stdin`'s internal buffer.
///
/// `std::io::stdin()` is a `BufReader`: the first one-byte read pulls up to 8 KiB of
/// the pipe into a buffer that lives until the process exits and cannot be reached,
/// let alone wiped. SECURITY-R4 R4-06 measured exactly that — a piped passphrase was
/// still in `wsecret pass` 5 ms before it exited, even after the prompt buffer itself
/// had been turned into a `Zeroizing` allocation.
///
/// This hands the caller a `File` view of the *borrowed* standard-input handle, so a
/// read returns exactly what was asked for and nothing is prefetched. The handle is
/// wrapped in `ManuallyDrop` because `File::from_raw_handle` takes ownership; without
/// it the `File`'s `Drop` would close the process's standard input.
#[cfg(windows)]
pub fn with_raw_stdin<T>(f: impl FnOnce(&mut dyn io::Read) -> T) -> T {
    use std::os::windows::io::{AsRawHandle, FromRawHandle};

    let stdin = io::stdin();
    // SAFETY: `stdin` owns the process's standard-input handle for the whole call, so
    // the raw handle stays valid while the `File` borrows it. `from_raw_handle` would
    // take ownership, hence `ManuallyDrop`: this `File` must never close stdin.
    let mut file = std::mem::ManuallyDrop::new(unsafe {
        std::fs::File::from_raw_handle(stdin.as_raw_handle())
    });
    f(&mut *file)
}

/// Non-Windows fallback: the same API, reading through `Stdin` (there is no
/// `from_raw_handle` to borrow safely, and the Windows console path is what R4-06 is
/// about).
#[cfg(not(windows))]
pub fn with_raw_stdin<T>(f: impl FnOnce(&mut dyn io::Read) -> T) -> T {
    let mut stdin = io::stdin();
    f(&mut stdin)
}

#[cfg(windows)]
mod imp {
    use super::{
        ConsoleError, LineError, CONIN, CONOUT, ENABLE_ECHO_INPUT, LOCK_RETRY_ATTEMPTS,
        LOCK_RETRY_INTERVAL_MS,
    };
    use std::ffi::c_void;
    use std::io;
    use std::ptr;
    use std::time::Duration;
    use wsecret_core::Zeroizing;

    type Handle = *mut c_void;

    const INVALID_HANDLE_VALUE: Handle = usize::MAX as Handle;
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const OPEN_EXISTING: u32 = 3;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            attributes: *mut c_void,
            disposition: u32,
            flags: u32,
            template: Handle,
        ) -> Handle;
        fn CloseHandle(handle: Handle) -> i32;
        fn GetConsoleMode(handle: Handle, mode: *mut u32) -> i32;
        fn SetConsoleMode(handle: Handle, mode: u32) -> i32;
        fn ReadConsoleW(
            handle: Handle,
            buffer: *mut c_void,
            length: u32,
            read: *mut u32,
            reserved: *mut c_void,
        ) -> i32;
        fn WriteConsoleW(
            handle: Handle,
            buffer: *const c_void,
            length: u32,
            written: *mut u32,
            reserved: *mut c_void,
        ) -> i32;
        fn SetConsoleCtrlHandler(
            handler: Option<unsafe extern "system" fn(u32) -> i32>,
            add: i32,
        ) -> i32;
        fn GetLastError() -> u32;
    }

    /// An open, exclusively-opened console: input, output and the prompt lock.
    #[derive(Debug)]
    pub struct Console {
        input: Handle,
        output: Handle,
    }

    impl Console {
        /// Open `CONIN$` and `CONOUT$` with `dwShareMode = 0`, retrying while
        /// another prompt holds them.
        pub fn open() -> Result<Console, ConsoleError> {
            let mut attempt = 0u32;
            loop {
                match open_once() {
                    Ok(console) => return Ok(console),
                    Err(ConsoleError::Busy) if attempt + 1 < LOCK_RETRY_ATTEMPTS => {
                        attempt += 1;
                        std::thread::sleep(Duration::from_millis(LOCK_RETRY_INTERVAL_MS));
                    }
                    Err(error) => return Err(error),
                }
            }
        }

        /// Write prompt text to the console (never to a redirected stdout).
        pub fn write(&self, text: &str) -> Result<(), ConsoleError> {
            let units: Vec<u16> = text.encode_utf16().collect();
            let mut done = 0usize;
            while done < units.len() {
                let chunk = &units[done..];
                let mut written = 0u32;
                // SAFETY: `chunk` is a live slice of `units` and `written` is a
                // valid out-parameter; `self.output` came from a successful
                // CreateFileW and is closed only in `Drop`.
                let ok = unsafe {
                    WriteConsoleW(
                        self.output,
                        chunk.as_ptr().cast(),
                        chunk.len() as u32,
                        &mut written,
                        ptr::null_mut(),
                    )
                };
                if ok == 0 {
                    return Err(ConsoleError::Io {
                        what: "writing to the console",
                        source: io::Error::last_os_error(),
                    });
                }
                if written == 0 {
                    return Err(ConsoleError::Io {
                        what: "writing to the console",
                        source: io::Error::other("WriteConsoleW reported zero characters"),
                    });
                }
                done += written as usize;
            }
            Ok(())
        }

        /// Clear `ENABLE_ECHO_INPUT`; the returned guard restores the mode.
        pub fn mute_echo(&self) -> Result<EchoGuard, ConsoleError> {
            let mut mode = 0u32;
            // SAFETY: `self.input` is a live console handle and `mode` is a valid
            // out-parameter.
            let ok = unsafe { GetConsoleMode(self.input, &mut mode) };
            if ok == 0 {
                return Err(ConsoleError::Io {
                    what: "reading the console mode",
                    source: io::Error::last_os_error(),
                });
            }
            // SAFETY: same handle, and `mode` was produced by GetConsoleMode, so
            // clearing one documented bit yields a mode the console accepts.
            let ok = unsafe { SetConsoleMode(self.input, mode & !ENABLE_ECHO_INPUT) };
            if ok == 0 {
                return Err(ConsoleError::Io {
                    what: "disabling console echo",
                    source: io::Error::last_os_error(),
                });
            }
            Ok(EchoGuard {
                handle: self.input,
                mode,
            })
        }

        /// Read one line (at most `max` UTF-16 code units), including its CRLF.
        ///
        /// `ENABLE_LINE_INPUT` is left on, so the console hands back whole lines
        /// exactly like upstream's `ICANON`.
        ///
        /// SECURITY-R4 R4-06: the raw UTF-16 buffer is a `Zeroizing` allocation and
        /// the conversion goes straight to UTF-8 bytes — the previous version built a
        /// `String` (a second heap copy of the passphrase) and left the UTF-16 buffer
        /// unwiped, which the attacker measured at process exit.
        pub fn read_line(&mut self, max: usize) -> Result<Zeroizing<Vec<u8>>, LineError> {
            if max == 0 {
                return Err(LineError::TooLong);
            }
            let mut buffer = Zeroizing::new(vec![0u16; max]);
            let mut read = 0u32;
            // SAFETY: `buffer` is a live `max`-element allocation, `read` is a
            // valid out-parameter and `self.input` is a live console handle.
            let ok = unsafe {
                ReadConsoleW(
                    self.input,
                    buffer.as_mut_ptr().cast(),
                    max as u32,
                    &mut read,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(LineError::Io(io::Error::last_os_error()));
            }
            let read = read as usize;
            if read == 0 {
                return Err(LineError::Eof);
            }
            let units = buffer.get(..read).unwrap_or(&buffer[..]);
            let mut bytes: Zeroizing<Vec<u8>> =
                Zeroizing::new(Vec::with_capacity(read.saturating_add(2)));
            // One UTF-8 character is at most four bytes; the scratch buffer is
            // cleared after every character so a one-character passphrase does not
            // survive on the stack.
            let mut scratch = [0u8; 4];
            for decoded in char::decode_utf16(units.iter().copied()) {
                let character = decoded.map_err(|_| LineError::Invalid)?;
                bytes.extend_from_slice(character.encode_utf8(&mut scratch).as_bytes());
                scratch = [0u8; 4];
            }
            Ok(bytes)
        }
    }

    impl Drop for Console {
        fn drop(&mut self) {
            // SAFETY: both handles came from CreateFileW, are still open, and are
            // not used again: `Drop` runs once.
            unsafe {
                CloseHandle(self.input);
                CloseHandle(self.output);
            }
        }
    }

    fn open_once() -> Result<Console, ConsoleError> {
        let input = open_device(CONIN)?;
        match open_device(CONOUT) {
            Ok(output) => Ok(Console { input, output }),
            Err(error) => {
                // SAFETY: `input` was opened above and is not stored anywhere.
                unsafe {
                    CloseHandle(input);
                }
                Err(error)
            }
        }
    }

    fn open_device(name: &str) -> Result<Handle, ConsoleError> {
        let mut wide: Vec<u16> = name.encode_utf16().collect();
        wide.push(0);
        // SAFETY: `wide` is NUL-terminated and outlives the call; the remaining
        // arguments are the documented ones for opening a console device
        // (`dwShareMode = 0`, `OPEN_EXISTING`, no template).
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                ptr::null_mut(),
                OPEN_EXISTING,
                0,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            // SAFETY: no arguments; GetLastError reads the calling thread's error.
            let code = unsafe { GetLastError() };
            return Err(classify(code));
        }
        Ok(handle)
    }

    fn classify(code: u32) -> ConsoleError {
        if super::is_console_busy(code) {
            ConsoleError::Busy
        } else {
            ConsoleError::Unavailable(io::Error::from_raw_os_error(code as i32))
        }
    }

    /// Restores the console mode it found, on every exit path including a panic.
    #[derive(Debug)]
    pub struct EchoGuard {
        handle: Handle,
        mode: u32,
    }

    impl Drop for EchoGuard {
        fn drop(&mut self) {
            // SAFETY: `handle` is a live console handle for as long as the guard
            // lives (it is borrowed from the `Console` that created it) and
            // `mode` came from GetConsoleMode.
            unsafe {
                SetConsoleMode(self.handle, self.mode);
            }
        }
    }

    /// Ignores Ctrl-C / Ctrl-Break while a prompt is on screen.
    ///
    /// Returning `TRUE` from the handler means "handled": the default handler
    /// (terminate the process) does not run, so an interrupted prompt can never
    /// leave the console in no-echo mode.
    #[derive(Debug)]
    pub struct CtrlCGuard {
        installed: bool,
    }

    unsafe extern "system" fn ignore_control_event(_event: u32) -> i32 {
        1
    }

    impl CtrlCGuard {
        /// Install the handler for the lifetime of the guard.
        pub fn install() -> CtrlCGuard {
            // SAFETY: the handler has the documented `PHANDLER_ROUTINE` signature,
            // is `extern "system"`, does nothing but return TRUE, and stays valid
            // for the whole program (it is a function item, not a closure).
            let ok = unsafe { SetConsoleCtrlHandler(Some(ignore_control_event), 1) };
            CtrlCGuard { installed: ok != 0 }
        }
    }

    impl Drop for CtrlCGuard {
        fn drop(&mut self) {
            if self.installed {
                // SAFETY: mirrors the successful install above with `add = 0`.
                unsafe {
                    SetConsoleCtrlHandler(Some(ignore_control_event), 0);
                }
                self.installed = false;
            }
        }
    }
}

#[cfg(not(windows))]
mod imp {
    //! Non-Windows fallback: the API exists, every call reports `Unavailable`, and
    //! the caller uses stdin/stdout. The crate still compiles and the parity
    //! commands keep working over pipes.

    use super::{ConsoleError, LineError};
    use std::io;
    use wsecret_core::Zeroizing;

    /// Unconstructible on this platform: [`Console::open`] always fails.
    #[derive(Debug)]
    pub struct Console {
        _private: (),
    }

    impl Console {
        /// Always [`ConsoleError::Unavailable`] off Windows.
        pub fn open() -> Result<Console, ConsoleError> {
            Err(ConsoleError::Unavailable(io::Error::new(
                io::ErrorKind::Unsupported,
                "no Win32 console on this platform",
            )))
        }

        /// Always an error off Windows.
        pub fn write(&self, _text: &str) -> Result<(), ConsoleError> {
            Err(unsupported("writing to the console"))
        }

        /// Always an error off Windows.
        pub fn mute_echo(&self) -> Result<EchoGuard, ConsoleError> {
            Err(unsupported("disabling console echo"))
        }

        /// Always an error off Windows.
        pub fn read_line(&mut self, _max: usize) -> Result<Zeroizing<Vec<u8>>, LineError> {
            Err(LineError::Io(io::Error::new(
                io::ErrorKind::Unsupported,
                "no Win32 console on this platform",
            )))
        }
    }

    fn unsupported(what: &'static str) -> ConsoleError {
        ConsoleError::Io {
            what,
            source: io::Error::new(
                io::ErrorKind::Unsupported,
                "no Win32 console on this platform",
            ),
        }
    }

    /// No-op off Windows.
    #[derive(Debug)]
    pub struct EchoGuard;

    /// No-op off Windows: there is no `SetConsoleCtrlHandler`.
    #[derive(Debug)]
    pub struct CtrlCGuard;

    impl CtrlCGuard {
        /// Nothing to install off Windows.
        pub fn install() -> CtrlCGuard {
            CtrlCGuard
        }
    }
}

pub use imp::{Console, CtrlCGuard, EchoGuard};

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn only_a_sharing_violation_counts_as_busy() {
        assert!(is_console_busy(ERROR_SHARING_VIOLATION));
        assert!(is_console_busy(32));
        // ERROR_FILE_NOT_FOUND, ERROR_INVALID_HANDLE, ERROR_ACCESS_DENIED.
        assert!(!is_console_busy(2));
        assert!(!is_console_busy(6));
        assert!(!is_console_busy(5));
        assert!(!is_console_busy(0));
    }

    #[test]
    fn the_retry_window_is_about_ten_seconds() {
        assert_eq!(LOCK_RETRY_INTERVAL_MS, 100);
        assert_eq!(
            LOCK_RETRY_INTERVAL_MS * u64::from(LOCK_RETRY_ATTEMPTS),
            10_000
        );
    }

    #[test]
    fn the_echo_bit_is_the_documented_one() {
        // wincon.h: ENABLE_ECHO_INPUT == 0x0004, and clearing it must not touch
        // ENABLE_LINE_INPUT (0x0002), which upstream keeps (ICANON).
        assert_eq!(ENABLE_ECHO_INPUT, 0x0004);
        assert_eq!(0x0006 & !ENABLE_ECHO_INPUT, 0x0002);
    }

    #[cfg(windows)]
    #[test]
    fn a_console_can_be_opened_and_the_echo_mode_round_trips() {
        // Proves the Win32 declarations and the Drop guard against the real
        // console. Skips (with a reason) on a host without one, e.g. CI.
        let console = match Console::open() {
            Ok(console) => console,
            Err(error) => {
                println!("skipped: no console on this host ({error:?})");
                return;
            }
        };
        let guard = console.mute_echo().expect("console mode must be settable");
        drop(guard);
        let mut second = console;
        // A zero-length read is rejected instead of asking the console for
        // nothing; this does not consume input.
        assert!(matches!(second.read_line(0), Err(LineError::TooLong)));
    }

    #[cfg(not(windows))]
    #[test]
    fn the_non_windows_fallback_reports_unavailable() {
        assert!(matches!(Console::open(), Err(ConsoleError::Unavailable(_))));
        // The guard is a no-op, so installing it must not fail.
        drop(CtrlCGuard::install());
    }
}
