//! Raw Win32 named-pipe server, current-user ACL and cancellation events.

#![allow(unsafe_code)]

use core::ffi::c_void;
use core::fmt;
use core::ptr;
use std::io::{self, Read, Write};
use std::sync::{
    atomic::{AtomicBool, AtomicPtr, Ordering},
    Arc,
};
use std::time::Instant;

type RawHandle = *mut c_void;

const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
const PIPE_TYPE_BYTE: u32 = 0;
const PIPE_READMODE_BYTE: u32 = 0;
const PIPE_WAIT: u32 = 0;
const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x0000_0008;
const PIPE_UNLIMITED_INSTANCES: u32 = 255;
const PIPE_BUFFER_SIZE: u32 = 64 * 1024;
const INVALID_HANDLE_VALUE: isize = -1;

const ERROR_BROKEN_PIPE: u32 = 109;
const ERROR_NO_DATA: u32 = 232;
const ERROR_PIPE_NOT_CONNECTED: u32 = 233;
const ERROR_PIPE_CONNECTED: u32 = 535;
const ERROR_IO_PENDING: u32 = 997;

const WAIT_OBJECT_0: u32 = 0;
const WAIT_TIMEOUT: u32 = 258;
const WAIT_FAILED: u32 = 0xffff_ffff;
const INFINITE: u32 = 0xffff_ffff;

const TOKEN_USER: u32 = 1;
const SDDL_REVISION_1: u32 = 1;
#[cfg(test)]
const OWNER_SECURITY_INFORMATION: u32 = 1;
#[cfg(test)]
const DACL_SECURITY_INFORMATION: u32 = 4;

const CTRL_C_EVENT: u32 = 0;
const CTRL_BREAK_EVENT: u32 = 1;
const CTRL_CLOSE_EVENT: u32 = 2;
const CTRL_LOGOFF_EVENT: u32 = 5;
const CTRL_SHUTDOWN_EVENT: u32 = 6;

#[repr(C)]
struct SecurityAttributes {
    length: u32,
    descriptor: *mut c_void,
    inherit_handle: i32,
}

#[repr(C)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    event: RawHandle,
}

impl Overlapped {
    fn for_event(event: RawHandle) -> Self {
        Self {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            event,
        }
    }
}

#[repr(C)]
struct SidAndAttributes {
    sid: *const c_void,
    attributes: u32,
}

extern "system" {
    fn CreateNamedPipeW(
        name: *const u16,
        open_mode: u32,
        pipe_mode: u32,
        max_instances: u32,
        outbound_buffer: u32,
        inbound_buffer: u32,
        default_timeout: u32,
        security_attributes: *mut c_void,
    ) -> RawHandle;
    fn ConnectNamedPipe(pipe: RawHandle, overlapped: *mut c_void) -> i32;
    fn ReadFile(
        file: RawHandle,
        buffer: *mut u8,
        bytes_to_read: u32,
        bytes_read: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
    fn WriteFile(
        file: RawHandle,
        buffer: *const u8,
        bytes_to_write: u32,
        bytes_written: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
    fn GetOverlappedResult(
        file: RawHandle,
        overlapped: *mut c_void,
        transferred: *mut u32,
        wait: i32,
    ) -> i32;
    fn CancelIoEx(file: RawHandle, overlapped: *mut c_void) -> i32;
    fn CreateEventW(
        security_attributes: *mut c_void,
        manual_reset: i32,
        initial_state: i32,
        name: *const u16,
    ) -> RawHandle;
    fn SetEvent(event: RawHandle) -> i32;
    fn ResetEvent(event: RawHandle) -> i32;
    fn WaitForMultipleObjects(
        count: u32,
        handles: *const RawHandle,
        wait_all: i32,
        milliseconds: u32,
    ) -> u32;
    fn WaitForSingleObject(handle: RawHandle, milliseconds: u32) -> u32;
    fn CloseHandle(object: RawHandle) -> i32;
    fn SetConsoleCtrlHandler(
        handler: Option<unsafe extern "system" fn(u32) -> i32>,
        add: i32,
    ) -> i32;
}

#[link(name = "advapi32")]
extern "system" {
    fn GetTokenInformation(
        token: RawHandle,
        class: u32,
        information: *mut c_void,
        length: u32,
        return_length: *mut u32,
    ) -> i32;
    fn ConvertSidToStringSidW(sid: *const c_void, string_sid: *mut *mut u16) -> i32;
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string_sd: *const u16,
        revision: u32,
        sd: *mut *mut c_void,
        sd_size: *mut u32,
    ) -> i32;
    #[cfg(test)]
    fn GetKernelObjectSecurity(
        handle: RawHandle,
        information: u32,
        descriptor: *mut c_void,
        length: u32,
        needed: *mut u32,
    ) -> i32;
    #[cfg(test)]
    fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
        descriptor: *mut c_void,
        revision: u32,
        information: u32,
        string_sd: *mut *mut u16,
        string_sd_len: *mut u32,
    ) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn LocalFree(memory: *mut c_void) -> *mut c_void;
}

struct Handle(RawHandle);

impl Handle {
    fn event() -> io::Result<Self> {
        // SAFETY: null attributes/name create an unnamed, non-inheritable event;
        // manual-reset lets every waiter observe shutdown or I/O completion.
        let raw = unsafe { CreateEventW(ptr::null_mut(), 1, 0, ptr::null()) };
        if raw.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(raw))
        }
    }

    fn raw(&self) -> RawHandle {
        self.0
    }
}

// SAFETY: Windows kernel handles may move between threads. Each owner closes its
// handle exactly once; I/O wrappers otherwise require `&mut self`.
unsafe impl Send for Handle {}
// SAFETY: event handles support concurrent SetEvent/wait operations. The shared
// Handle inside Shutdown is only an event and remains alive until all clones drop.
unsafe impl Sync for Handle {}

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 as isize != INVALID_HANDLE_VALUE {
            // SAFETY: this object uniquely owns a live kernel handle and no other
            // Drop closes it. Windows permits closing handles from any thread.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

struct OwnedLocal(*mut c_void);

impl Drop for OwnedLocal {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the pointer was allocated by a documented LocalAlloc-based
            // conversion API and is released exactly once with LocalFree.
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}

/// Cooperative cancellation shared by the accept loop and every client worker.
#[derive(Clone)]
pub struct Shutdown {
    inner: Arc<ShutdownInner>,
}

struct ShutdownInner {
    event: Handle,
}

impl fmt::Debug for Shutdown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Shutdown")
            .field("requested", &self.is_requested())
            .finish()
    }
}

impl Shutdown {
    /// Create a manual-reset shutdown event.
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            inner: Arc::new(ShutdownInner {
                event: Handle::event()?,
            }),
        })
    }

    /// Wake all accepts, reads and writes. This is idempotent.
    pub fn request(&self) {
        if !self.is_requested() {
            // SAFETY: the Arc keeps this valid manual-reset event alive; SetEvent
            // has no pointer preconditions and is safe from any thread.
            unsafe {
                SetEvent(self.inner.event.raw());
            }
        }
    }

    /// Whether cancellation has been requested.
    pub fn is_requested(&self) -> bool {
        // SAFETY: the event is valid for the Arc's lifetime and a zero-timeout
        // wait only observes its current state without blocking.
        unsafe { WaitForSingleObject(self.inner.event.raw(), 0) == WAIT_OBJECT_0 }
    }
}

/// One named-pipe instance waiting for a client.
pub struct Listener {
    pipe: Option<Handle>,
    event: Handle,
}

impl fmt::Debug for Listener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Listener(<owner-scoped pipe>)")
    }
}

/// Result of waiting for a client connection.
pub enum Accept {
    /// A connected, overlapped byte stream.
    Connected(PipeStream),
    /// The shutdown event interrupted acceptance.
    Shutdown,
}

impl Listener {
    pub(crate) fn bind(path: &str, first: bool) -> io::Result<Self> {
        let name = pipe_name(path)?;
        let descriptor = owner_security_descriptor()?;
        let mut attributes = SecurityAttributes {
            length: core::mem::size_of::<SecurityAttributes>() as u32,
            descriptor: descriptor.0,
            inherit_handle: 0,
        };
        let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
        if first {
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }
        // SAFETY: `name` is NUL-terminated UTF-16 and `attributes` points to a
        // live descriptor owned by `descriptor`; neither is retained after this
        // call. Buffer sizes are fixed and no handle is inherited.
        let raw = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                open_mode,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                PIPE_BUFFER_SIZE,
                PIPE_BUFFER_SIZE,
                0,
                (&mut attributes as *mut SecurityAttributes).cast(),
            )
        };
        if raw as isize == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            pipe: Some(Handle(raw)),
            event: Handle::event()?,
        })
    }

    pub(crate) fn accept(mut self, shutdown: &Shutdown) -> io::Result<Accept> {
        let pipe = self.pipe.take().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "pipe listener already consumed",
            )
        })?;
        let mut overlapped = Overlapped::for_event(self.event.raw());
        // SAFETY: `pipe` is a live overlapped server handle and `overlapped` is
        // valid for the entire pending operation, including cancellation.
        let connected =
            unsafe { ConnectNamedPipe(pipe.raw(), (&mut overlapped as *mut Overlapped).cast()) };
        if connected == 0 {
            let code = io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32;
            match code {
                ERROR_PIPE_CONNECTED => {}
                ERROR_IO_PENDING => match wait_for_io(self.event.raw(), Some(shutdown), None) {
                    Err(error) => {
                        cancel_and_wait(pipe.raw(), self.event.raw(), &mut overlapped);
                        return Err(error);
                    }
                    Ok(IoWait::Completed) => {
                        let mut transferred = 0;
                        // SAFETY: the completion event was observed and both the
                        // pipe and OVERLAPPED remain live for this result query.
                        let ok = unsafe {
                            GetOverlappedResult(
                                pipe.raw(),
                                (&mut overlapped as *mut Overlapped).cast(),
                                &mut transferred,
                                0,
                            )
                        };
                        if ok == 0 {
                            return Err(io::Error::last_os_error());
                        }
                    }
                    Ok(IoWait::Shutdown) => {
                        cancel_and_wait(pipe.raw(), self.event.raw(), &mut overlapped);
                        return Ok(Accept::Shutdown);
                    }
                },
                _ => return Err(io::Error::from_raw_os_error(code as i32)),
            }
        }
        Ok(Accept::Connected(PipeStream::new(pipe, shutdown.clone())?))
    }

    #[cfg(test)]
    fn security_sddl(&self) -> io::Result<String> {
        let pipe = self.pipe.as_ref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "pipe listener already consumed",
            )
        })?;
        let mut needed = 0;
        // SAFETY: a zero-length null buffer asks for the required descriptor size;
        // the handle is a live named-pipe kernel object.
        unsafe {
            GetKernelObjectSecurity(
                pipe.raw(),
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                0,
                &mut needed,
            );
        }
        if needed == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buffer = vec![0u8; needed as usize];
        // SAFETY: `buffer` has exactly the requested size and remains live for
        // the call; `needed` is a valid in/out parameter.
        let ok = unsafe {
            GetKernelObjectSecurity(
                pipe.raw(),
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                buffer.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut text = ptr::null_mut();
        // SAFETY: `buffer` contains a valid self-relative security descriptor;
        // the returned UTF-16 allocation is copied and then freed exactly once.
        let ok = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                buffer.as_mut_ptr().cast(),
                SDDL_REVISION_1,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut text,
                ptr::null_mut(),
            )
        };
        if ok == 0 || text.is_null() {
            return Err(io::Error::last_os_error());
        }
        let owned = OwnedLocal(text.cast());
        // SAFETY: successful conversion returns a NUL-terminated UTF-16 string.
        let converted = unsafe {
            let mut length = 0usize;
            while *text.add(length) != 0 {
                length += 1;
            }
            let units = std::slice::from_raw_parts(text, length);
            String::from_utf16(units)
        };
        drop(owned);
        converted.map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid SDDL UTF-16"))
    }
}

/// An accepted pipe with cancellable, deadline-bounded reads and writes.
pub struct PipeStream {
    pipe: Handle,
    event: Handle,
    shutdown: Shutdown,
    deadline: Option<Instant>,
    final_response: bool,
}

impl fmt::Debug for PipeStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PipeStream(<connected client>)")
    }
}

impl PipeStream {
    fn new(pipe: Handle, shutdown: Shutdown) -> io::Result<Self> {
        Ok(Self {
            pipe,
            event: Handle::event()?,
            shutdown,
            deadline: None,
            final_response: false,
        })
    }

    pub(crate) fn set_deadline(&mut self, deadline: Instant) {
        self.deadline = Some(deadline);
    }

    pub(crate) fn allow_final_response(&mut self) {
        self.final_response = true;
    }

    fn finish_io(&self, overlapped: &mut Overlapped) -> io::Result<u32> {
        let mut transferred = 0;
        // SAFETY: the operation completed (immediately or via its event), and the
        // pipe and OVERLAPPED are still alive. No blocking flag is set.
        let ok = unsafe {
            GetOverlappedResult(
                self.pipe.raw(),
                (overlapped as *mut Overlapped).cast(),
                &mut transferred,
                0,
            )
        };
        if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(transferred)
        }
    }
}

enum IoWait {
    Completed,
    Shutdown,
}

impl Read for PipeStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        // SAFETY: this is a valid event owned by the stream; resetting it before
        // each new overlapped operation prevents observation of a stale signal.
        unsafe {
            ResetEvent(self.event.raw());
        }
        let mut overlapped = Overlapped::for_event(self.event.raw());
        let length = buffer.len().min(u32::MAX as usize) as u32;
        // SAFETY: `buffer` is exclusively borrowed for `length` bytes. The pipe,
        // buffer and OVERLAPPED remain live until completion or cancellation.
        let ok = unsafe {
            ReadFile(
                self.pipe.raw(),
                buffer.as_mut_ptr(),
                length,
                ptr::null_mut(),
                (&mut overlapped as *mut Overlapped).cast(),
            )
        };
        if ok == 0 {
            let code = last_error_code();
            match code {
                ERROR_IO_PENDING => {
                    match wait_for_io(self.event.raw(), Some(&self.shutdown), self.deadline) {
                        Ok(IoWait::Completed) => {}
                        Ok(IoWait::Shutdown) => {
                            cancel_and_wait(self.pipe.raw(), self.event.raw(), &mut overlapped);
                            return Err(io::Error::new(
                                io::ErrorKind::Interrupted,
                                "agent shutdown interrupted a pipe read",
                            ));
                        }
                        Err(error) => {
                            cancel_and_wait(self.pipe.raw(), self.event.raw(), &mut overlapped);
                            return Err(error);
                        }
                    }
                }
                ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_PIPE_NOT_CONNECTED => return Ok(0),
                _ => return Err(io::Error::from_raw_os_error(code as i32)),
            }
        }
        match self.finish_io(&mut overlapped) {
            Ok(read) => Ok(read as usize),
            Err(error) if is_disconnect(&error) => Ok(0),
            Err(error) => Err(error),
        }
    }
}

impl Write for PipeStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        // SAFETY: see the read path; this stream owns the event exclusively.
        unsafe {
            ResetEvent(self.event.raw());
        }
        let mut overlapped = Overlapped::for_event(self.event.raw());
        let length = buffer.len().min(u32::MAX as usize) as u32;
        // SAFETY: `buffer` is borrowed for `length` bytes and remains live until
        // the operation completes or is cancelled; no mutable alias exists.
        let ok = unsafe {
            WriteFile(
                self.pipe.raw(),
                buffer.as_ptr(),
                length,
                ptr::null_mut(),
                (&mut overlapped as *mut Overlapped).cast(),
            )
        };
        if ok == 0 {
            let code = last_error_code();
            match code {
                ERROR_IO_PENDING => {
                    let shutdown = if self.final_response {
                        None
                    } else {
                        Some(&self.shutdown)
                    };
                    match wait_for_io(self.event.raw(), shutdown, self.deadline) {
                        Ok(IoWait::Completed) => {}
                        Ok(IoWait::Shutdown) => {
                            cancel_and_wait(self.pipe.raw(), self.event.raw(), &mut overlapped);
                            return Err(io::Error::new(
                                io::ErrorKind::Interrupted,
                                "agent shutdown interrupted a pipe write",
                            ));
                        }
                        Err(error) => {
                            cancel_and_wait(self.pipe.raw(), self.event.raw(), &mut overlapped);
                            return Err(error);
                        }
                    }
                }
                _ => return Err(io::Error::from_raw_os_error(code as i32)),
            }
        }
        self.finish_io(&mut overlapped)
            .map(|written| written as usize)
    }

    fn flush(&mut self) -> io::Result<()> {
        // FlushFileBuffers would wait for the peer to drain and therefore add an
        // unbounded operation. Named-pipe WriteFile already transferred these
        // bytes to the kernel; the response deadline bounds that write itself.
        Ok(())
    }
}

fn wait_for_io(
    event: RawHandle,
    shutdown: Option<&Shutdown>,
    deadline: Option<Instant>,
) -> io::Result<IoWait> {
    if shutdown.is_some_and(Shutdown::is_requested) {
        return Ok(IoWait::Shutdown);
    }
    let handles = [
        event,
        shutdown.map_or(ptr::null_mut(), |shutdown| shutdown.inner.event.raw()),
    ];
    let count = if shutdown.is_some() { 2 } else { 1 };
    let timeout = deadline.map_or(INFINITE, deadline_millis);
    // SAFETY: every handle in the counted prefix remains live; wait_all=false
    // means I/O completion or (when present) shutdown can wake the thread.
    let result = unsafe { WaitForMultipleObjects(count, handles.as_ptr(), 0, timeout) };
    match result {
        WAIT_OBJECT_0 => Ok(IoWait::Completed),
        value if value == WAIT_OBJECT_0 + 1 => Ok(IoWait::Shutdown),
        WAIT_TIMEOUT => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "named-pipe I/O deadline expired",
        )),
        WAIT_FAILED => Err(io::Error::last_os_error()),
        _ => Err(io::Error::other("unexpected WaitForMultipleObjects result")),
    }
}

fn cancel_and_wait(pipe: RawHandle, event: RawHandle, overlapped: &mut Overlapped) {
    // SAFETY: pipe and OVERLAPPED identify the pending operation. CancelIoEx is
    // supported by named pipes; waiting for the event before releasing the
    // OVERLAPPED is mandatory even when cancellation reports an error because a
    // simultaneous completion is still signaled through the same event.
    unsafe {
        CancelIoEx(pipe, (overlapped as *mut Overlapped).cast());
        WaitForSingleObject(event, INFINITE);
    }
}

fn deadline_millis(deadline: Instant) -> u32 {
    let Some(left) = deadline.checked_duration_since(Instant::now()) else {
        return 0;
    };
    if left.is_zero() {
        return 0;
    }
    let millis = left.as_millis().saturating_add(1);
    millis.min((INFINITE - 1) as u128) as u32
}

fn is_disconnect(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error().map(|code| code as u32),
        Some(ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_PIPE_NOT_CONNECTED)
    )
}

fn last_error_code() -> u32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32
}

fn pipe_name(path: &str) -> io::Result<Vec<u16>> {
    const PREFIX: &str = r"\\.\pipe\";
    if path.len() <= PREFIX.len()
        || !path
            .get(..PREFIX.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(PREFIX))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            r"agent endpoint must be a non-empty \\.\pipe\ name",
        ));
    }
    let mut wide: Vec<u16> = path.encode_utf16().collect();
    if wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "agent endpoint contains a NUL character",
        ));
    }
    wide.push(0);
    Ok(wide)
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(core::iter::once(0)).collect()
}

pub(crate) fn current_user_sid() -> io::Result<String> {
    // GetCurrentProcessToken() is the pseudo-handle (HANDLE)-4 and must not close.
    let token = usize::MAX.wrapping_sub(3) as RawHandle;
    let mut needed = 0u32;
    // SAFETY: the pseudo-handle identifies this process token; a null buffer and
    // zero length are the documented TokenUser size query.
    unsafe {
        GetTokenInformation(token, TOKEN_USER, ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        return Err(io::Error::last_os_error());
    }
    let words = (needed as usize).div_ceil(core::mem::size_of::<usize>());
    let mut storage = vec![0usize; words];
    // SAFETY: storage is usize-aligned, has at least `needed` bytes, and remains
    // live; the pseudo-handle and output length are valid for TokenUser.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TOKEN_USER,
            storage.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful TokenUser starts with SID_AND_ATTRIBUTES and storage
    // supplies its required alignment and lifetime.
    let user = unsafe { &*(storage.as_ptr() as *const SidAndAttributes) };
    let mut text = ptr::null_mut();
    // SAFETY: user.sid belongs to the live token buffer and `text` is a valid
    // output pointer. Successful output is owned by LocalFree.
    let ok = unsafe { ConvertSidToStringSidW(user.sid, &mut text) };
    if ok == 0 || text.is_null() {
        return Err(io::Error::last_os_error());
    }
    let owned = OwnedLocal(text.cast());
    // SAFETY: conversion returns a NUL-terminated UTF-16 SID string; scan and
    // copy only that native allocation before releasing it below.
    let converted = unsafe {
        let mut length = 0usize;
        while *text.add(length) != 0 {
            length += 1;
        }
        String::from_utf16(std::slice::from_raw_parts(text, length))
    };
    drop(owned);
    converted.map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid user SID UTF-16"))
}

fn owner_security_descriptor() -> io::Result<OwnedLocal> {
    let sid = current_user_sid()?;
    // A protected DACL containing only this token's user SID. In particular no
    // Authenticated Users (AU), Everyone (WD), Users (BU), SYSTEM or Administrators
    // ACE is silently inherited. Windows administrators retain OS-level bypass
    // rights, as documented at the crate root.
    let sddl = wide(&format!("D:P(A;;GA;;;{sid})"));
    let mut descriptor = ptr::null_mut();
    // SAFETY: SDDL is NUL-terminated UTF-16, revision 1 is required and both out
    // parameters are valid. The resulting LocalAlloc buffer is owned by us.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            ptr::null_mut(),
        )
    };
    if ok == 0 || descriptor.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(OwnedLocal(descriptor))
}

/// The stable, per-user default endpoint used by the binary.
pub fn default_pipe_path() -> crate::Result<String> {
    let sid = current_user_sid()
        .map_err(|error| crate::Error::io("reading the current user SID", error))?;
    Ok(format!(r"\\.\pipe\wsecret-agent-{sid}"))
}

static CONSOLE_EVENT: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
static CONSOLE_LOCK: AtomicBool = AtomicBool::new(false);

fn lock_console_handler() {
    while CONSOLE_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        std::hint::spin_loop();
    }
}

fn unlock_console_handler() {
    CONSOLE_LOCK.store(false, Ordering::Release);
}

unsafe extern "system" fn console_event(event: u32) -> i32 {
    if !matches!(
        event,
        CTRL_C_EVENT
            | CTRL_BREAK_EVENT
            | CTRL_CLOSE_EVENT
            | CTRL_LOGOFF_EVENT
            | CTRL_SHUTDOWN_EVENT
    ) {
        return 0;
    }
    // The short spinlock makes unregistration wait for any callback that already
    // loaded the event. No callback can still hold a handle when the guard's
    // Shutdown owner is released.
    lock_console_handler();
    let handle = CONSOLE_EVENT.load(Ordering::Relaxed);
    if !handle.is_null() {
        // SAFETY: CONSOLE_LOCK keeps the guard and its Shutdown event alive until
        // after SetEvent returns; SetEvent is non-blocking and takes no pointers.
        unsafe {
            SetEvent(handle);
        }
    }
    unlock_console_handler();
    i32::from(!handle.is_null())
}

/// Routes console Ctrl-C, close, logoff and shutdown to the agent event.
pub struct ConsoleGuard {
    shutdown: Shutdown,
}

impl fmt::Debug for ConsoleGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConsoleGuard(<installed>)")
    }
}

impl ConsoleGuard {
    /// Install the process console handler until this guard drops.
    pub fn install(shutdown: &Shutdown) -> io::Result<Self> {
        let owned = shutdown.clone();
        let raw = owned.inner.event.raw();
        lock_console_handler();
        if !CONSOLE_EVENT.load(Ordering::Relaxed).is_null() {
            unlock_console_handler();
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "a console shutdown handler is already installed",
            ));
        }
        CONSOLE_EVENT.store(raw, Ordering::Relaxed);
        // SAFETY: console_event has the documented PHANDLER_ROUTINE ABI and is a
        // static function; add=1 registers it without owning any captured state.
        let ok = unsafe { SetConsoleCtrlHandler(Some(console_event), 1) };
        if ok == 0 {
            let error = io::Error::last_os_error();
            CONSOLE_EVENT.store(ptr::null_mut(), Ordering::Relaxed);
            unlock_console_handler();
            return Err(error);
        }
        unlock_console_handler();
        Ok(Self { shutdown: owned })
    }
}

impl Drop for ConsoleGuard {
    fn drop(&mut self) {
        lock_console_handler();
        // SAFETY: removes the same static handler previously installed. The lock
        // waits out earlier callbacks and this guard still owns a Shutdown clone.
        unsafe {
            SetConsoleCtrlHandler(Some(console_event), 0);
        }
        CONSOLE_EVENT.store(ptr::null_mut(), Ordering::Relaxed);
        unlock_console_handler();
        // The owner field drops only after every possible callback has finished.
        let _ = &self.shutdown;
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    fn unique_path() -> String {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        format!(r"\\.\pipe\wsecret-agent-acl-{}-{nonce}", std::process::id())
    }

    #[test]
    fn pipe_dacl_is_protected_and_contains_only_the_current_user() {
        let path = unique_path();
        let listener = Listener::bind(&path, true).unwrap();
        let sid = current_user_sid().unwrap();
        let sddl = listener.security_sddl().unwrap();
        assert!(sddl.contains(&sid), "{sddl}");
        assert!(sddl.contains("D:P"), "{sddl}");
        for forbidden in [";;;AU)", ";;;WD)", ";;;BU)", ";;;BA)", ";;;SY)"] {
            assert!(!sddl.contains(forbidden), "forbidden ACE in {sddl}");
        }
    }

    #[test]
    fn first_instance_flag_prevents_a_second_agent_on_one_name() {
        let path = unique_path();
        let _listener = Listener::bind(&path, true).unwrap();
        assert!(Listener::bind(&path, true).is_err());
        // Additional instances for the one server's accept loop are permitted.
        let second = Listener::bind(&path, false).unwrap();
        drop(second);
    }
}
