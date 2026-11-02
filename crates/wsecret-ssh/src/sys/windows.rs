//! Win32 implementation: `CreateFileW`/`ReadFile`/`WriteFile`/`CloseHandle`
//! over the OpenSSH agent's named pipe, plus `BCryptGenRandom`.

#![allow(unsafe_code)]

use core::ffi::c_void;
use core::fmt;
use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

use crate::error::{Error, Result};

/// `SC_MANAGER_CONNECT`.
const SC_MANAGER_CONNECT: u32 = 0x0001;
/// `SERVICE_QUERY_STATUS`.
const SERVICE_QUERY_STATUS: u32 = 0x0004;
/// `SERVICE_RUNNING`.
const SERVICE_RUNNING: u32 = 0x0000_0004;
/// The name of the machine-wide OpenSSH agent service.
const AGENT_SERVICE: &str = "ssh-agent";

/// `SERVICE_STATUS`, `#[repr(C)]` (seven `DWORD`s).
#[repr(C)]
struct ServiceStatus {
    service_type: u32,
    current_state: u32,
    controls_accepted: u32,
    win32_exit_code: u32,
    service_specific_exit_code: u32,
    checkpoint: u32,
    wait_hint: u32,
}

#[link(name = "advapi32")]
extern "system" {
    fn OpenSCManagerW(
        machine_name: *const u16,
        database_name: *const u16,
        desired_access: u32,
    ) -> *mut c_void;

    fn OpenServiceW(
        sc_manager: *mut c_void,
        service_name: *const u16,
        desired_access: u32,
    ) -> *mut c_void;

    fn QueryServiceStatus(service: *mut c_void, status: *mut ServiceStatus) -> i32;
}

/// `INVALID_HANDLE_VALUE`, as returned by `CreateFileW` on failure.
const INVALID_HANDLE_VALUE: isize = -1;

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const OPEN_EXISTING: u32 = 3;

const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_PATH_NOT_FOUND: u32 = 3;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_BROKEN_PIPE: u32 = 109;
const ERROR_SEM_TIMEOUT: u32 = 121;
const ERROR_PIPE_BUSY: u32 = 231;
const ERROR_PIPE_NOT_CONNECTED: u32 = 233;
const ERROR_MORE_DATA: u32 = 234;

const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;

#[link(name = "bcrypt")]
extern "system" {
    /// `NTSTATUS BCryptGenRandom(BCRYPT_ALG_HANDLE, PUCHAR, ULONG, ULONG)`.
    fn BCryptGenRandom(algorithm: *mut c_void, buffer: *mut u8, length: u32, flags: u32) -> i32;
}

extern "system" {
    fn CreateFileW(
        file_name: *const u16,
        desired_access: u32,
        share_mode: u32,
        security_attributes: *mut c_void,
        creation_disposition: u32,
        flags_and_attributes: u32,
        template_file: *mut c_void,
    ) -> *mut c_void;

    fn ReadFile(
        file: *mut c_void,
        buffer: *mut u8,
        bytes_to_read: u32,
        bytes_read: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;

    fn WriteFile(
        file: *mut c_void,
        buffer: *const u8,
        bytes_to_write: u32,
        bytes_written: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;

    fn PeekNamedPipe(
        pipe: *mut c_void,
        buffer: *mut c_void,
        buffer_size: u32,
        bytes_read: *mut u32,
        total_bytes_available: *mut u32,
        bytes_left_this_message: *mut u32,
    ) -> i32;

    fn WaitNamedPipeW(pipe_name: *const u16, timeout: u32) -> i32;

    fn CloseHandle(object: *mut c_void) -> i32;

    fn GetLastError() -> u32;
}

/// A connected named-pipe handle.
///
/// Reads are bounded by `deadline`: `ReadFile` on a byte-mode pipe blocks when
/// no data is available, so the read path first polls `PeekNamedPipe` (which
/// never blocks) and only issues `ReadFile` for bytes that are already there.
/// Writes are *not* bounded: `WriteFile` on a byte-mode pipe can block if the
/// server never drains its buffer. That limitation is documented on
/// [`crate::agent::AgentTransport`] and is acceptable because a request frame is
/// at most 1 MiB and a live agent reads it immediately.
pub(crate) struct Pipe {
    handle: *mut c_void,
    deadline: Instant,
}

// SAFETY: a Win32 handle is process-wide and may be used from any thread. The
// wrapper owns the handle exclusively (it is closed exactly once in `Drop`), and
// no `&Pipe` can be used concurrently because `AgentTransport` takes `&mut self`.
unsafe impl Send for Pipe {}

impl fmt::Debug for Pipe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Pipe({:p})", self.handle)
    }
}

impl Pipe {
    /// Open `path` (a named-pipe name such as `\\.\pipe\openssh-ssh-agent`),
    /// retrying while the pipe is busy until `deadline`.
    pub(crate) fn connect(path: &str, deadline: Instant) -> Result<Self> {
        let name = wide(path)?;
        loop {
            // SAFETY: `name` is a NUL-terminated UTF-16 buffer that outlives the
            // call; null security attributes / template handle are documented as
            // acceptable for CreateFileW.
            let handle = unsafe {
                CreateFileW(
                    name.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    core::ptr::null_mut(),
                    OPEN_EXISTING,
                    0,
                    core::ptr::null_mut(),
                )
            };
            if handle as isize != INVALID_HANDLE_VALUE {
                return Ok(Self { handle, deadline });
            }
            // SAFETY: GetLastError has no preconditions and reads thread-local state.
            let code = unsafe { GetLastError() };
            match code {
                ERROR_PIPE_BUSY | ERROR_SEM_TIMEOUT => {
                    let Some(left) = remaining(deadline) else {
                        return Err(Error::Timeout {
                            operation: "connecting to the SSH agent pipe",
                        });
                    };
                    let millis = left.as_millis().min(u128::from(u32::MAX)) as u32;
                    // SAFETY: `name` is NUL-terminated and valid for the call;
                    // WaitNamedPipeW only blocks until the pipe is free or the
                    // timeout elapses.
                    unsafe { WaitNamedPipeW(name.as_ptr(), millis) };
                    // Avoid a hot loop if the wait returns immediately.
                    std::thread::sleep(Duration::from_millis(1));
                }
                ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => {
                    return Err(Error::AgentUnavailable(format!(
                        "no SSH agent pipe at {path}; start the 'OpenSSH Authentication \
                         Agent' service (Get-Service ssh-agent) or check the path"
                    )))
                }
                ERROR_ACCESS_DENIED => {
                    return Err(Error::AgentUnavailable(format!(
                        "access denied opening {path}; the agent pipe ACL does not allow \
                         this account"
                    )))
                }
                other => {
                    return Err(Error::AgentUnavailable(format!(
                        "CreateFileW({path}) failed with Win32 error {other}"
                    )))
                }
            }
        }
    }

    /// Move the read deadline (used once per request by the transport).
    pub(crate) fn set_deadline(&mut self, deadline: Instant) {
        self.deadline = deadline;
    }

    fn remaining(&self) -> Option<Duration> {
        remaining(self.deadline)
    }
}

impl Read for Pipe {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        loop {
            let mut available: u32 = 0;
            // SAFETY: `self.handle` is a live pipe handle owned by this struct;
            // a null buffer with size 0 is documented as "only report the count".
            let ok = unsafe {
                PeekNamedPipe(
                    self.handle,
                    core::ptr::null_mut(),
                    0,
                    core::ptr::null_mut(),
                    &mut available,
                    core::ptr::null_mut(),
                )
            };
            if ok == 0 {
                // SAFETY: GetLastError reads thread-local state.
                let code = unsafe { GetLastError() };
                return Err(win32_error(code, "PeekNamedPipe"));
            }

            if available > 0 {
                let want = buffer.len().min(available as usize).min(u32::MAX as usize) as u32;
                let mut read: u32 = 0;
                // SAFETY: `buffer` is exclusively borrowed for `want <= buffer.len()`
                // bytes; the handle is live for the duration of the struct.
                let ok = unsafe {
                    ReadFile(
                        self.handle,
                        buffer.as_mut_ptr(),
                        want,
                        &mut read,
                        core::ptr::null_mut(),
                    )
                };
                if ok == 0 {
                    // SAFETY: GetLastError reads thread-local state.
                    let code = unsafe { GetLastError() };
                    // Message-mode pipes report a short read this way but do fill
                    // the buffer, so honour whatever was transferred.
                    if code == ERROR_MORE_DATA && read > 0 {
                        return Ok(read as usize);
                    }
                    return Err(win32_error(code, "ReadFile"));
                }
                if read == 0 {
                    // The server closed its end.
                    return Ok(0);
                }
                return Ok(read as usize);
            }

            match self.remaining() {
                Some(_) => std::thread::sleep(Duration::from_millis(1)),
                None => {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "timed out waiting for the SSH agent reply",
                    ))
                }
            }
        }
    }
}

impl Write for Pipe {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let length = buffer.len().min(u32::MAX as usize) as u32;
        let mut written: u32 = 0;
        // SAFETY: `buffer` is valid for `length <= buffer.len()` bytes and the
        // handle is live; no OVERLAPPED structure is used (synchronous handle).
        let ok = unsafe {
            WriteFile(
                self.handle,
                buffer.as_ptr(),
                length,
                &mut written,
                core::ptr::null_mut(),
            )
        };
        if ok == 0 {
            // SAFETY: GetLastError reads thread-local state.
            let code = unsafe { GetLastError() };
            return Err(win32_error(code, "WriteFile"));
        }
        Ok(written as usize)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for Pipe {
    fn drop(&mut self) {
        // SAFETY: `self.handle` came from a successful CreateFileW and is not
        // aliased; this is the only place it is closed.
        unsafe {
            CloseHandle(self.handle);
        }
    }
}

/// Refuse to talk to the default agent pipe unless the `ssh-agent` service is
/// running.
///
/// The pipe name `\.\pipe\openssh-ssh-agent` is only owned while the service
/// runs; a stopped service leaves the name free for **any** process to squat, and
/// the first thing wsecret sends to that pipe is a private key
/// (SECURITY-R1 H-02). Asking the service control manager costs microseconds and
/// removes that window without touching the protocol.
pub(crate) fn require_agent_service() -> Result<()> {
    // SAFETY: NULL machine/database names mean "the local service control
    // manager"; both out-handles are checked before use.
    let manager =
        unsafe { OpenSCManagerW(core::ptr::null(), core::ptr::null(), SC_MANAGER_CONNECT) };
    if manager.is_null() {
        // SAFETY: GetLastError reads thread-local state.
        let code = unsafe { GetLastError() };
        return Err(Error::AgentUnavailable(format!(
            "cannot open the service control manager (Win32 error {code}); refusing to              connect to the default agent pipe because the 'ssh-agent' service state is              unknown"
        )));
    }
    let name = wide(AGENT_SERVICE)?;
    // SAFETY: `manager` is a live handle from OpenSCManagerW and `name` is a
    // NUL-terminated UTF-16 string; SERVICE_QUERY_STATUS is granted to users.
    let service = unsafe { OpenServiceW(manager, name.as_ptr(), SERVICE_QUERY_STATUS) };
    if service.is_null() {
        // SAFETY: `manager` was returned by OpenSCManagerW and is closed once.
        unsafe { CloseHandle(manager) };
        // SAFETY: GetLastError reads thread-local state.
        let code = unsafe { GetLastError() };
        return Err(Error::AgentUnavailable(format!(
            "the 'OpenSSH Authentication Agent' service (ssh-agent) is not installed              (Win32 error {code}); start it with `Get-Service ssh-agent` or install the              OpenSSH client feature"
        )));
    }
    let mut status = ServiceStatus {
        service_type: 0,
        current_state: 0,
        controls_accepted: 0,
        win32_exit_code: 0,
        service_specific_exit_code: 0,
        checkpoint: 0,
        wait_hint: 0,
    };
    // SAFETY: both handles are live and `status` is a valid SERVICE_STATUS.
    let ok = unsafe { QueryServiceStatus(service, &mut status) };
    // SAFETY: both handles were opened above and are each closed exactly once.
    unsafe {
        CloseHandle(service);
        CloseHandle(manager);
    }
    if ok == 0 {
        // SAFETY: GetLastError reads thread-local state.
        let code = unsafe { GetLastError() };
        return Err(Error::AgentUnavailable(format!(
            "cannot query the ssh-agent service (Win32 error {code}); refusing to connect              to the default agent pipe"
        )));
    }
    if status.current_state != SERVICE_RUNNING {
        return Err(Error::AgentUnavailable(format!(
            "the ssh-agent service is not running (state {}); start it with              `Start-Service ssh-agent`. While it is stopped any process could own the              agent pipe and receive your keys",
            status.current_state
        )));
    }
    Ok(())
}

/// Fill `buffer` with cryptographically secure bytes from the OS CSPRNG.
pub(crate) fn fill_random(buffer: &mut [u8]) -> Result<()> {
    let length = u32::try_from(buffer.len()).map_err(|_| Error::Malformed {
        what: "random request",
        reason: "buffer larger than 4 GiB",
    })?;
    // SAFETY: a null algorithm handle with BCRYPT_USE_SYSTEM_PREFERRED_RNG is the
    // documented way to use the system RNG; `buffer` is valid for `length` bytes.
    let status = unsafe {
        BCryptGenRandom(
            core::ptr::null_mut(),
            buffer.as_mut_ptr(),
            length,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status != 0 {
        return Err(Error::Transport {
            context: "generating random bytes",
            kind: io::ErrorKind::Other,
            detail: format!("BCryptGenRandom failed with NTSTATUS {status:#010x}"),
        });
    }
    Ok(())
}

fn wide(path: &str) -> Result<Vec<u16>> {
    if path.contains('\0') {
        return Err(Error::Malformed {
            what: "agent pipe path",
            reason: "contains a NUL character",
        });
    }
    let mut buffer: Vec<u16> = path.encode_utf16().collect();
    buffer.push(0);
    Ok(buffer)
}

fn remaining(deadline: Instant) -> Option<Duration> {
    deadline.checked_duration_since(Instant::now())
}

fn win32_error(code: u32, operation: &'static str) -> io::Error {
    let kind = match code {
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => io::ErrorKind::NotFound,
        ERROR_ACCESS_DENIED => io::ErrorKind::PermissionDenied,
        ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED => io::ErrorKind::BrokenPipe,
        ERROR_SEM_TIMEOUT => io::ErrorKind::TimedOut,
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, format!("{operation} failed with Win32 error {code}"))
}
