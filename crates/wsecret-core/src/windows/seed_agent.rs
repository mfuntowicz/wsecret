//! Per-invocation SSH seed-agent transport (plan §5).
//!
//! The endpoint is a local-only, bounded set of overlapped named-pipe
//! instances. A logon-SID DACL is only a namespace/access boundary: it is not
//! authorization to sign. The root is created suspended with an atomic job
//! assignment and `DEBUG_PROCESS`; the debug event stream pins the exact
//! process object for the root and every ordinary descendant before that
//! process can execute. A pipe connection is admitted only when its opener
//! PID belongs to a live pinned object and the pin predates that connection
//! generation. The connection retains the pin generation, so PID reuse can
//! never transfer an old connection to a new process.
//!
//! This is intentionally a disposable/synthetic-signer boundary. It does not
//! open a vault, derive a key, or touch the legacy Microsoft agent. The CLI
//! must call [`SeedAgentControl::revoke_for_session_lock`] on lock/logoff and
//! must not launch while the session is already locked. Revocation is
//! permanent for an invocation; unlocking never re-enables it.

use std::collections::HashMap;
use std::ffi::{OsStr, OsString, c_void};
use std::io;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak, mpsc};
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    CloseHandle, DuplicateHandle, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_NO_DATA,
    ERROR_NOT_FOUND, ERROR_OPERATION_ABORTED, ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING,
    ERROR_PIPE_NOT_CONNECTED, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE,
    SetHandleInformation, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::{
    ACL, ACL_REVISION, AddAccessAllowedAce, CreateWellKnownSid, GetLengthSid, GetTokenInformation,
    InitializeAcl, InitializeSecurityDescriptor, IsValidSid, SE_DACL_PROTECTED,
    SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, SECURITY_MAX_SID_SIZE, SetSecurityDescriptorControl,
    SetSecurityDescriptorDacl, TOKEN_GROUPS, TOKEN_QUERY, TokenLogonSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ALL_ACCESS, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ,
    FILE_GENERIC_WRITE, PIPE_ACCESS_DUPLEX, SYNCHRONIZE,
};
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, GetExitCodeProcess, GetProcessId, INFINITE, IO_COUNTERS,
    OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION, ResetEvent, ResumeThread, SetEvent,
    WaitForMultipleObjects, WaitForSingleObject,
};

use super::agent_bridge::{SeedChildBirth, resolve_executable, spawn_seed_child};
use super::security::{HardenedThread, init_process_protection, spawn_hardened_thread};
use super::seed_agent_protocol::{self, FrameDecision, FrameSigner, MAX_FRAME};

const MAX_CLIENTS: usize = 4;
const MAX_PINS: usize = 256;
const IO_TIMEOUT_MS: u32 = 30_000;
const DEBUG_POLL_MS: u32 = 100;
const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x2000;
const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: i32 = 9;
const DEBUG_PROCESS_KILL_ON_EXIT: i32 = 1;

// WaitForDebugEvent is a process-wide queue with creator-thread affinity.
// Separate CLI invocations have separate queues; two agents embedded in one
// process would be able to consume each other's events, so reject that shape
// rather than risk cross-authorizing a connection.
static ACTIVE_AGENT: AtomicBool = AtomicBool::new(false);

struct AgentRegistration;

impl AgentRegistration {
    fn new() -> io::Result<Self> {
        ACTIVE_AGENT
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| Self)
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "seed agent already active in process",
                )
            })
    }
}

impl Drop for AgentRegistration {
    fn drop(&mut self) {
        ACTIVE_AGENT.store(false, Ordering::Release);
    }
}

const CREATE_PROCESS_DEBUG_EVENT: u32 = 3;
const CREATE_THREAD_DEBUG_EVENT: u32 = 2;
const EXIT_PROCESS_DEBUG_EVENT: u32 = 5;
const LOAD_DLL_DEBUG_EVENT: u32 = 6;
const EXCEPTION_DEBUG_EVENT: u32 = 1;
const DBG_CONTINUE: u32 = 0x0001_0002;
const DBG_EXCEPTION_NOT_HANDLED: u32 = 0x8001_0001;

// windows-sys deliberately keeps JobObjects and Diagnostics.Debug behind
// features which wsecret-core does not otherwise need. These small ABI
// declarations avoid widening the crate's dependency feature surface; all
// other Win32 types/functions come from its generated bindings.
#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateJobObjectW(attributes: *const SECURITY_ATTRIBUTES, name: *const u16) -> HANDLE;
    fn SetInformationJobObject(
        job: HANDLE,
        class: i32,
        information: *const c_void,
        length: u32,
    ) -> i32;
    fn TerminateJobObject(job: HANDLE, exit_code: u32) -> i32;
    fn WaitForDebugEvent(event: *mut DebugEvent, milliseconds: u32) -> i32;
    fn ContinueDebugEvent(process_id: u32, thread_id: u32, status: u32) -> i32;
    fn DebugSetProcessKillOnExit(kill_on_exit: i32) -> i32;
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct JobBasicLimitInformation {
    per_process_user_time_limit: i64,
    per_job_user_time_limit: i64,
    limit_flags: u32,
    minimum_working_set_size: usize,
    maximum_working_set_size: usize,
    active_process_limit: u32,
    affinity: usize,
    priority_class: u32,
    scheduling_class: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct JobExtendedLimitInformation {
    basic: JobBasicLimitInformation,
    io: IO_COUNTERS,
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory_used: usize,
    peak_job_memory_used: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CreateProcessDebugInfo {
    file: HANDLE,
    process: HANDLE,
    thread: HANDLE,
    base_of_image: *mut c_void,
    debug_info_file_offset: u32,
    debug_info_size: u32,
    thread_local_base: *mut c_void,
    start_address: *mut c_void,
    image_name: *mut c_void,
    unicode: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
union DebugEventPayload {
    create_process: CreateProcessDebugInfo,
    // DEBUG_EVENT's largest union member is smaller than this on supported
    // Windows targets. The extra tail only provides storage; the header and
    // CreateProcessDebugInfo layout above are the ABI-relevant portions.
    raw: [u8; 256],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct DebugEvent {
    code: u32,
    process_id: u32,
    thread_id: u32,
    payload: DebugEventPayload,
}

impl Default for DebugEvent {
    fn default() -> Self {
        // SAFETY: the Win32 debug event is a plain C record and zero is a
        // valid initialization for WaitForDebugEvent.
        unsafe { zeroed() }
    }
}

/// The signing boundary consumed by the transport. `sign` returns a complete
/// SSH signature blob (`string(signature type) || string(signature body)`),
/// not a bare algorithm-specific signature. The transport validates and
/// frames that blob but never interprets private key material. `flags` is 0
/// for P-384/hybrids and exactly 2 or 4 for RSA-SHA2-256/512; the signer must
/// reject a flag that is invalid for its selected profile.
pub trait SeedAgentSigner: Send + Sync + 'static {
    fn public_blob(&self) -> &[u8];
    fn sign(&self, data: &[u8], flags: u32) -> io::Result<Vec<u8>>;
}

/// A cloneable revocation/session-notification handle. It is safe to send to
/// a CLI session watcher. Revocation cannot be undone for this invocation.
#[derive(Clone)]
pub struct SeedAgentControl {
    // A session watcher must not keep pipe handles alive after SeedAgent
    // teardown. Weak upgrade failure is itself the revoked state.
    shared: Weak<Shared>,
    endpoint: String,
}

impl SeedAgentControl {
    /// Stops admission and cancels all pending/open pipe I/O. The pipe
    /// handles remain owned until root teardown, reserving the random name.
    pub fn revoke(&self) {
        if let Some(shared) = self.shared.upgrade() {
            shared.request_stop(false);
        }
    }

    /// Ctrl+C/startup/server-failure teardown: revoke admission and terminate
    /// the complete job, rather than leaving the root running as lock/logoff
    /// revocation intentionally does.
    pub fn terminate(&self) {
        if let Some(shared) = self.shared.upgrade() {
            shared.request_stop(true);
        }
    }

    /// Permanent lock/logoff barrier. The caller must not attempt to rearm
    /// this invocation after an unlock; create a new agent after re-unlock.
    pub fn revoke_for_session_lock(&self) {
        self.revoke();
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub fn is_revoked(&self) -> bool {
        self.shared.upgrade().is_none_or(|shared| shared.stopped())
    }
}

/// One running per-invocation agent. Dropping it terminates the job and
/// closes every endpoint handle; normal `wait` propagates the root exit code.
pub struct SeedAgent {
    _registration: AgentRegistration,
    shared: Arc<Shared>,
    root: Option<SeedChildBirth>,
    job: HANDLE,
    // All long-lived transport threads are born through the core's hardened
    // registry and remain owned here until joined during teardown.
    workers: Vec<HardenedThread>,
    debug: Option<HardenedThread>,
    shutdown: bool,
}

impl SeedAgent {
    /// Resolves the trusted executable, creates the endpoint/job, and only
    /// then resumes the root after all pipe workers and the debug barrier are
    /// ready. `argv` follows `agent_bridge`: argv[0] is included in `argv`.
    /// One active agent is allowed per process; concurrent CLI invocations
    /// are independent processes and do not share a debug-event queue.
    pub fn launch(
        application: &OsStr,
        argv: &[&OsStr],
        signer: Arc<dyn SeedAgentSigner>,
    ) -> io::Result<Self> {
        Self::launch_with_hook(application, argv, signer, |_| Ok(()))
    }

    /// Launch variant for the CLI's session/console watchers. The hook runs
    /// after the endpoint, job, root pin, pipe workers and debug barrier are
    /// all ready, but before the root's initial thread is resumed. Returning
    /// an error aborts the launch and tears down the suspended root and job.
    pub fn launch_with_hook<F>(
        application: &OsStr,
        argv: &[&OsStr],
        signer: Arc<dyn SeedAgentSigner>,
        before_resume: F,
    ) -> io::Result<Self>
    where
        F: FnOnce(SeedAgentControl) -> io::Result<()>,
    {
        let registration = AgentRegistration::new()?;
        init_process_protection()
            .map_err(|_| io::Error::other("process protection unavailable"))?;
        let application = resolve_executable(application)?;
        let endpoint = random_endpoint();
        let mut security = PipeSecurity::new().map_err(|error| {
            io::Error::new(error.kind(), format!("pipe security setup: {error}"))
        })?;
        let listeners = create_listeners(&endpoint, &mut security)
            .map_err(|error| io::Error::new(error.kind(), format!("seed pipe setup: {error}")))?;
        let job = create_job()
            .map_err(|error| io::Error::new(error.kind(), format!("seed job setup: {error}")))?;
        let stop = match create_event() {
            Ok(stop) => stop,
            Err(error) => {
                unsafe { CloseHandle(job) };
                return Err(error);
            }
        };
        let shared = Arc::new(Shared::new(endpoint, stop, job, listeners, signer));
        let owned_argv: Vec<OsString> = argv.iter().map(|arg| arg.to_os_string()).collect();
        let mut agent = SeedAgent {
            _registration: registration,
            shared: Arc::clone(&shared),
            root: None,
            job,
            workers: Vec::new(),
            debug: None,
            shutdown: false,
        };
        if let Err(error) = agent.prepare(application, owned_argv, before_resume) {
            agent.shutdown(true);
            return Err(error);
        }
        Ok(agent)
    }

    fn prepare<F>(
        &mut self,
        application: OsString,
        argv: Vec<OsString>,
        before_resume: F,
    ) -> io::Result<()>
    where
        F: FnOnce(SeedAgentControl) -> io::Result<()>,
    {
        let (birth_tx, birth_rx) = mpsc::sync_channel(1);
        let (start_tx, start_rx) = mpsc::sync_channel(1);
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let shared = Arc::clone(&self.shared);
        let endpoint = self.shared.endpoint.clone();
        let job_value = self.job as usize;
        self.debug = Some(
            spawn_hardened_thread(move || {
                let job = job_value as HANDLE;
                let args: Vec<&OsStr> = argv.iter().map(OsString::as_os_str).collect();
                let child = match spawn_seed_child(&application, &args, OsStr::new(&endpoint), job)
                {
                    Ok(child) => child,
                    Err(error) => {
                        let _ = birth_tx.send(Err(io::Error::new(
                            error.kind(),
                            format!("seed child birth: {error}"),
                        )));
                        return;
                    }
                };
                // Only the creator thread may call WaitForDebugEvent. Set
                // kill-on-exit here, after this thread has a live debuggee.
                if unsafe { DebugSetProcessKillOnExit(DEBUG_PROCESS_KILL_ON_EXIT) } == 0 {
                    let error = io::Error::last_os_error();
                    unsafe { TerminateJobObject(job, 1) };
                    drop(child);
                    let _ = birth_tx.send(Err(error));
                    return;
                }
                if birth_tx.send(Ok(child)).is_err() {
                    return;
                }
                // The main thread pins the root and arms every pipe before
                // allowing this creator thread to enter its event loop.
                if start_rx.recv().is_err() {
                    return;
                }
                let _ = ready_tx.send(());
                debug_loop(shared);
            })
            .map_err(|_| io::Error::other("hardened debug worker unavailable"))?,
        );
        let child = match birth_rx.recv_timeout(Duration::from_secs(10)) {
            Ok(Ok(child)) => child,
            Ok(Err(error)) => return Err(error),
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "seed child birth barrier",
                ));
            }
        };
        self.root = Some(child);
        let root = self.root.as_ref().expect("root present during prepare");
        self.shared
            .add_pin(root.process, root.pid)
            .map_err(|error| io::Error::new(error.kind(), format!("root process pin: {error}")))?;
        let (pipe_ready_tx, pipe_ready_rx) = mpsc::sync_channel(MAX_CLIENTS);
        for listener in &self.shared.listeners {
            let shared = Arc::clone(&self.shared);
            let listener = Arc::clone(listener);
            let ready = pipe_ready_tx.clone();
            let worker = spawn_hardened_thread(move || worker_loop(shared, listener, Some(ready)))
                .map_err(|_| io::Error::other("hardened pipe worker unavailable"))?;
            self.workers.push(worker);
        }
        drop(pipe_ready_tx);
        for _ in 0..MAX_CLIENTS {
            pipe_ready_rx
                .recv_timeout(Duration::from_secs(5))
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "pipe barrier not ready"))?;
        }
        start_tx
            .send(())
            .map_err(|_| io::Error::other("debug barrier start failed"))?;
        ready_rx
            .recv_timeout(Duration::from_secs(5))
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "debug barrier not ready"))?;
        before_resume(self.control())?;
        if self.shared.stopped() {
            return Err(io::Error::other("seed agent revoked before root resume"));
        }
        let root = self.root.as_mut().expect("root present during prepare");
        // SAFETY: the initial thread is the suspended thread returned by
        // CreateProcessW and remains owned here until this one resume.
        if unsafe { ResumeThread(root.thread) } == u32::MAX {
            let error = io::Error::last_os_error();
            return Err(io::Error::new(
                error.kind(),
                format!("resume seed root: {error}"),
            ));
        }
        unsafe { CloseHandle(root.thread) };
        root.thread = ptr::null_mut();
        Ok(())
    }

    pub fn control(&self) -> SeedAgentControl {
        SeedAgentControl {
            shared: Arc::downgrade(&self.shared),
            endpoint: self.shared.endpoint.clone(),
        }
    }

    /// Revokes this invocation without killing the root. The job is still
    /// killed and all handles are closed by `wait` or `Drop`.
    pub fn revoke(&self) {
        self.shared.request_stop(false);
    }

    /// Revokes and terminates the root and all job descendants immediately.
    pub fn terminate(&self) {
        self.shared.request_stop(true);
    }

    pub fn endpoint(&self) -> &str {
        &self.shared.endpoint
    }

    pub fn root_id(&self) -> u32 {
        self.root.as_ref().map_or(0, |root| root.pid)
    }

    pub fn is_revoked(&self) -> bool {
        self.shared.stopped()
    }

    /// Waits for the root and then revokes admission, kills any remaining
    /// descendants through the job, joins workers, and closes all handles.
    pub fn wait(mut self) -> io::Result<i32> {
        let process = self
            .root
            .as_ref()
            .map_or(ptr::null_mut(), |root| root.process);
        if process.is_null() {
            self.shutdown(true);
            return Err(io::Error::other("seed root handle missing"));
        }
        // SAFETY: the reduced process handle has SYNCHRONIZE.
        let wait = unsafe { WaitForSingleObject(process, INFINITE) };
        if wait != WAIT_OBJECT_0 {
            let error = io::Error::last_os_error();
            self.shutdown(true);
            return Err(error);
        }
        let mut code = 0u32;
        // SAFETY: the reduced process handle has PROCESS_QUERY_LIMITED_INFORMATION.
        let result = if unsafe { GetExitCodeProcess(process, &mut code) } == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(code as i32)
        };
        self.shared.root_exited.store(true, Ordering::Release);
        self.shared.request_stop(false);
        self.shutdown(true);
        result
    }

    fn shutdown(&mut self, kill: bool) {
        if self.shutdown {
            return;
        }
        self.shutdown = true;
        self.shared.request_stop(kill);
        for listener in &self.shared.listeners {
            unsafe { CancelIoEx(listener.handle, ptr::null()) };
        }
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
        if let Some(debug) = self.debug.take() {
            let _ = debug.join();
        }
        if let Some(root) = self.root.as_mut() {
            if !root.thread.is_null() {
                unsafe { CloseHandle(root.thread) };
                root.thread = ptr::null_mut();
            }
            if !root.process.is_null() {
                unsafe { CloseHandle(root.process) };
                root.process = ptr::null_mut();
            }
        }
        let _job = self
            .shared
            .job_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !self.job.is_null() {
            // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE is the final descendant
            // cleanup barrier, including descendants not observed by debug.
            self.shared.job_closed.store(true, Ordering::Release);
            unsafe { CloseHandle(self.job) };
            self.job = ptr::null_mut();
        }
    }
}

impl Drop for SeedAgent {
    fn drop(&mut self) {
        self.shutdown(true);
    }
}

struct ProcessPin {
    handle: HANDLE,
    generation: u64,
    alive: bool,
    initial_exception_pending: bool,
}

impl Drop for ProcessPin {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe { CloseHandle(self.handle) };
            self.handle = ptr::null_mut();
        }
    }
}

struct AuthState {
    next_generation: u64,
    pins: HashMap<u32, Vec<ProcessPin>>,
    pin_count: usize,
}

struct Listener {
    handle: HANDLE,
    event: HANDLE,
    blocked_through: AtomicU64,
    connected: AtomicBool,
    client_pid: AtomicU64,
    generation: AtomicU64,
}

// Kernel handles may be waited on/queried from any thread. They are closed
// only after worker/debug joins, and the overlapped operations are cancelled
// before that point.
unsafe impl Send for Listener {}
unsafe impl Sync for Listener {}

impl Drop for Listener {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe { CloseHandle(self.handle) };
            self.handle = ptr::null_mut();
        }
        if !self.event.is_null() {
            unsafe { CloseHandle(self.event) };
            self.event = ptr::null_mut();
        }
    }
}

struct Shared {
    endpoint: String,
    stop: HANDLE,
    job: HANDLE,
    stopped: AtomicBool,
    root_exited: AtomicBool,
    root_pid: AtomicU64,
    listeners: Vec<Arc<Listener>>,
    auth: Mutex<AuthState>,
    // Serializes the final authorization check + reply write with revocation.
    // Revocation cancels I/O first, then waits for this gate before returning.
    reply_gate: Mutex<()>,
    // Prevents a weak control from terminating a job handle after the owner
    // has closed it during teardown.
    job_gate: Mutex<()>,
    job_closed: AtomicBool,
    signer: Arc<dyn SeedAgentSigner>,
}

// `stop` and `job` are non-inheritable kernel handles owned by SeedAgent;
// their lifetime exceeds every thread using Shared. `signer` is explicitly
// Send + Sync and AuthState is mutex-protected.
unsafe impl Send for Shared {}
unsafe impl Sync for Shared {}

impl Drop for Shared {
    fn drop(&mut self) {
        if !self.stop.is_null() {
            unsafe { CloseHandle(self.stop) };
            self.stop = ptr::null_mut();
        }
    }
}

impl Shared {
    fn new(
        endpoint: String,
        stop: HANDLE,
        job: HANDLE,
        listeners: Vec<Arc<Listener>>,
        signer: Arc<dyn SeedAgentSigner>,
    ) -> Self {
        Self {
            endpoint,
            stop,
            job,
            stopped: AtomicBool::new(false),
            root_exited: AtomicBool::new(false),
            root_pid: AtomicU64::new(0),
            listeners,
            auth: Mutex::new(AuthState {
                next_generation: 0,
                pins: HashMap::new(),
                pin_count: 0,
            }),
            reply_gate: Mutex::new(()),
            job_gate: Mutex::new(()),
            job_closed: AtomicBool::new(false),
            signer,
        }
    }

    fn stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }

    fn request_stop(&self, kill: bool) {
        self.stopped.store(true, Ordering::Release);
        unsafe {
            SetEvent(self.stop);
            for listener in &self.listeners {
                CancelIoEx(listener.handle, ptr::null());
            }
        }
        if kill {
            let _job = self
                .job_gate
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if !self.job_closed.load(Ordering::Acquire) && !self.job.is_null() {
                unsafe { TerminateJobObject(self.job, 1) };
            }
        }
        // A writer holds this gate across its final generation check and the
        // reply write. Once revocation returns, no older connection can still
        // be inside that reply critical section.
        let _reply = self
            .reply_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
    }

    fn add_pin(&self, process: HANDLE, pid: u32) -> io::Result<u64> {
        if process.is_null() || pid == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid process pin",
            ));
        }
        let mut reduced = ptr::null_mut();
        // SAFETY: process is a live handle supplied by CreateProcessW or the
        // debug event. The duplicate is non-inheritable and wait/query only.
        if unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                process,
                GetCurrentProcess(),
                &mut reduced,
                SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                0,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut auth = match self.auth.lock() {
            Ok(auth) => auth,
            Err(_) => {
                unsafe { CloseHandle(reduced) };
                return Err(io::Error::other("auth lock poisoned"));
            }
        };
        if auth.pin_count >= MAX_PINS {
            unsafe { CloseHandle(reduced) };
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "descendant pin limit exceeded",
            ));
        }
        auth.next_generation = match auth.next_generation.checked_add(1) {
            Some(generation) => generation,
            None => {
                unsafe { CloseHandle(reduced) };
                return Err(io::Error::other("authorization generation exhausted"));
            }
        };
        let generation = auth.next_generation;
        // A process is suspended at its CREATE_PROCESS debug event. Any
        // listener already connected now cannot belong to this new process;
        // mark that generation ineligible rather than upgrading an old
        // connection retroactively. Unknown query errors fail closed too.
        for listener in &self.listeners {
            let mut client_pid = 0u32;
            let connected =
                unsafe { GetNamedPipeClientProcessId(listener.handle, &mut client_pid) } != 0;
            let error = if connected {
                0
            } else {
                io::Error::last_os_error().raw_os_error().unwrap_or(0)
            };
            // Windows reports ERROR_NOT_FOUND before the first Connect,
            // and ERROR_PIPE_LISTENING/NOT_CONNECTED for an armed idle
            // instance; all three are demonstrably unconnected states.
            if connected
                || !matches!(
                    error,
                    x if x == ERROR_PIPE_NOT_CONNECTED as i32
                        || x == ERROR_PIPE_LISTENING as i32
                        || x == ERROR_NOT_FOUND as i32
                )
            {
                listener
                    .blocked_through
                    .fetch_max(generation, Ordering::AcqRel);
            }
        }
        auth.pins.entry(pid).or_default().push(ProcessPin {
            handle: reduced,
            generation,
            alive: true,
            initial_exception_pending: true,
        });
        auth.pin_count += 1;
        if self.root_pid.load(Ordering::Acquire) == 0 {
            self.root_pid.store(pid as u64, Ordering::Release);
        }
        Ok(generation)
    }

    fn mark_exit(&self, pid: u32) {
        let mut exited = Vec::new();
        if let Ok(mut auth) = self.auth.lock() {
            if let Some(pins) = auth.pins.get_mut(&pid) {
                for pin in pins {
                    // The event carries a PID, not a process handle. Check
                    // each retained object so a reused live PID is not
                    // confused with the object that actually exited.
                    if unsafe { WaitForSingleObject(pin.handle, 0) } == WAIT_OBJECT_0 {
                        pin.alive = false;
                        exited.push(pin.generation);
                    }
                }
            }
        }
        for listener in &self.listeners {
            if listener.client_pid.load(Ordering::Acquire) == pid as u64
                && exited.contains(&listener.generation.load(Ordering::Acquire))
            {
                unsafe { CancelIoEx(listener.handle, ptr::null()) };
            }
        }
    }

    fn take_initial_exception(&self, pid: u32) -> bool {
        let Ok(mut auth) = self.auth.lock() else {
            return false;
        };
        let Some(pins) = auth.pins.get_mut(&pid) else {
            return false;
        };
        for pin in pins.iter_mut().rev() {
            if pin.alive
                && pin.initial_exception_pending
                && unsafe { WaitForSingleObject(pin.handle, 0) } == WAIT_TIMEOUT
            {
                pin.initial_exception_pending = false;
                return true;
            }
        }
        false
    }

    fn authorize(&self, listener: &Listener, pid: u32) -> Option<u64> {
        if self.stopped() || pid == 0 {
            return None;
        }
        let auth = self.auth.lock().ok()?;
        let blocked = listener.blocked_through.load(Ordering::Acquire);
        auth.pins.get(&pid)?.iter().find_map(|pin| {
            let object_pid = unsafe { GetProcessId(pin.handle) };
            let wait = unsafe { WaitForSingleObject(pin.handle, 0) };
            if !pin.alive || pin.generation <= blocked {
                return None;
            }
            // No OpenProcess(pid) is used. The held object itself proves the
            // PID cannot have been reused while this pin remains live.
            if object_pid != pid {
                return None;
            }
            match wait {
                WAIT_TIMEOUT => Some(pin.generation),
                _ => None,
            }
        })
    }

    fn still_authorized(&self, _listener: &Listener, pid: u32, generation: u64) -> bool {
        if self.stopped() {
            return false;
        }
        let Ok(auth) = self.auth.lock() else {
            return false;
        };
        let Some(pins) = auth.pins.get(&pid) else {
            return false;
        };
        pins.iter().any(|pin| {
            pin.alive
                && pin.generation == generation
                && unsafe { GetProcessId(pin.handle) } == pid
                && unsafe { WaitForSingleObject(pin.handle, 0) } == WAIT_TIMEOUT
        })
    }
}

impl FrameSigner for Shared {
    fn public_blob(&self) -> &[u8] {
        self.signer.public_blob()
    }

    fn sign(&self, data: &[u8], flags: u32) -> io::Result<Vec<u8>> {
        self.signer.sign(data, flags)
    }
}

fn random_endpoint() -> String {
    let mut nonce = [0u8; 16];
    libhydrogen_sys::random_buf(&mut nonce);
    let mut hex = String::with_capacity(32);
    for byte in nonce {
        use std::fmt::Write;
        let _ = write!(hex, "{byte:02x}");
    }
    format!(r"\\.\pipe\wsecret-ssh-{hex}")
}

fn create_event() -> io::Result<HANDLE> {
    // SAFETY: null security attributes create a non-inheritable event.
    let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    if event.is_null() {
        Err(io::Error::last_os_error())
    } else {
        Ok(event)
    }
}

fn create_job() -> io::Result<HANDLE> {
    // SAFETY: null name and attributes create a private non-inheritable job.
    let job = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    if job.is_null() {
        return Err(io::Error::last_os_error());
    }
    let mut limits = JobExtendedLimitInformation::default();
    limits.basic.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    // SAFETY: the structure has the exact extended-limit ABI layout and is
    // live for the duration of SetInformationJobObject.
    if unsafe {
        SetInformationJobObject(
            job,
            JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            ptr::from_ref(&limits).cast(),
            size_of::<JobExtendedLimitInformation>() as u32,
        )
    } == 0
    {
        let error = io::Error::last_os_error();
        unsafe { CloseHandle(job) };
        return Err(error);
    }
    Ok(job)
}

struct Aligned {
    words: Vec<usize>,
    len: usize,
}

impl Aligned {
    fn new(len: usize) -> Self {
        Self {
            words: vec![0; len.div_ceil(size_of::<usize>())],
            len,
        }
    }

    fn from_bytes(bytes: &[u8]) -> Self {
        let mut value = Self::new(bytes.len());
        // SAFETY: the aligned allocation has at least bytes.len() writable
        // bytes; the source slice is valid for the same length.
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), value.words.as_mut_ptr().cast(), bytes.len())
        };
        value
    }

    fn ptr(&mut self) -> *mut u8 {
        self.words.as_mut_ptr().cast()
    }
}

struct PipeSecurity {
    logon_sid: Aligned,
    system_sid: Aligned,
    acl: Aligned,
    descriptor: SECURITY_DESCRIPTOR,
}

impl PipeSecurity {
    fn new() -> io::Result<Self> {
        let logon = current_logon_sid()?;
        let mut system = Aligned::new(SECURITY_MAX_SID_SIZE as usize);
        let mut system_len = system.len as u32;
        // SAFETY: system points to a maximum-size writable SID buffer.
        if unsafe {
            CreateWellKnownSid(
                WinLocalSystemSid,
                ptr::null_mut(),
                system.ptr().cast(),
                &mut system_len,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        system.len = system_len as usize;
        let acl_len = 8 + 2 * (8 + SECURITY_MAX_SID_SIZE as usize);
        let mut security = PipeSecurity {
            logon_sid: Aligned::from_bytes(&logon),
            system_sid: system,
            acl: Aligned::new(acl_len),
            // SAFETY: SECURITY_DESCRIPTOR is a C POD record.
            descriptor: unsafe { zeroed() },
        };
        // SAFETY: all ACL/SID allocations are aligned and remain at stable
        // heap addresses while the absolute descriptor refers to them.
        if unsafe {
            InitializeAcl(
                security.acl.ptr().cast::<ACL>(),
                acl_len as u32,
                ACL_REVISION,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        // OpenSSH requests GENERIC_READ | GENERIC_WRITE, which includes
        // FILE_CREATE_PIPE_INSTANCE on Windows. This DACL is therefore only
        // an access boundary; the pinned-opener check below is the signer ACL.
        let client_rights = FILE_GENERIC_READ | FILE_GENERIC_WRITE;
        if unsafe {
            AddAccessAllowedAce(
                security.acl.ptr().cast::<ACL>(),
                ACL_REVISION,
                client_rights,
                security.logon_sid.ptr().cast(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if unsafe {
            AddAccessAllowedAce(
                security.acl.ptr().cast::<ACL>(),
                ACL_REVISION,
                FILE_ALL_ACCESS,
                security.system_sid.ptr().cast(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: descriptor is a valid writable SECURITY_DESCRIPTOR.
        if unsafe {
            InitializeSecurityDescriptor(
                &mut security.descriptor as *mut SECURITY_DESCRIPTOR as *mut c_void,
                1,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if unsafe {
            SetSecurityDescriptorDacl(
                &mut security.descriptor as *mut SECURITY_DESCRIPTOR as *mut c_void,
                1,
                security.acl.ptr().cast::<ACL>(),
                0,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if unsafe {
            SetSecurityDescriptorControl(
                &mut security.descriptor as *mut SECURITY_DESCRIPTOR as *mut c_void,
                SE_DACL_PROTECTED,
                SE_DACL_PROTECTED,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(security)
    }

    fn attributes(&mut self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: &mut self.descriptor as *mut SECURITY_DESCRIPTOR as *mut c_void,
            bInheritHandle: 0,
        }
    }
}

fn current_logon_sid() -> io::Result<Vec<u8>> {
    let mut token = ptr::null_mut();
    // SAFETY: pseudo-handle for this process; token is closed below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let result = (|| {
        let mut needed = 0u32;
        unsafe {
            GetTokenInformation(token, TokenLogonSid, ptr::null_mut(), 0, &mut needed);
        }
        if needed == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buffer = vec![0u8; needed as usize];
        if unsafe {
            GetTokenInformation(
                token,
                TokenLogonSid,
                buffer.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: TokenLogonSid returns TOKEN_GROUPS with SID pointers into
        // the returned buffer; the successful length bounds the first group.
        let groups = unsafe { &*(buffer.as_ptr() as *const TOKEN_GROUPS) };
        if groups.GroupCount == 0 {
            return Err(io::Error::other("token has no logon SID"));
        }
        let sid = groups.Groups[0].Sid;
        if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
            return Err(io::Error::other("invalid token logon SID"));
        }
        let length = unsafe { GetLengthSid(sid) } as usize;
        if length == 0 || length > buffer.len() {
            return Err(io::Error::other("invalid logon SID length"));
        }
        Ok(unsafe { std::slice::from_raw_parts(sid.cast::<u8>(), length) }.to_vec())
    })();
    unsafe { CloseHandle(token) };
    result
}

fn create_listeners(endpoint: &str, security: &mut PipeSecurity) -> io::Result<Vec<Arc<Listener>>> {
    let wide: Vec<u16> = OsStr::new(endpoint).encode_wide().chain(Some(0)).collect();
    let mut listeners = Vec::with_capacity(MAX_CLIENTS);
    for index in 0..MAX_CLIENTS {
        let mut attributes = security.attributes();
        let open_mode = PIPE_ACCESS_DUPLEX
            | FILE_FLAG_OVERLAPPED
            | if index == 0 {
                FILE_FLAG_FIRST_PIPE_INSTANCE
            } else {
                0
            };
        // SAFETY: wide is NUL-terminated; attributes remains live for the
        // call and requests no handle inheritance.
        let handle = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                open_mode,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                MAX_CLIENTS as u32,
                (MAX_FRAME + 4) as u32,
                (MAX_FRAME + 4) as u32,
                0,
                &mut attributes,
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let event = match create_event() {
            Ok(event) => event,
            Err(error) => {
                unsafe { CloseHandle(handle) };
                return Err(error);
            }
        };
        // CreateNamedPipeW is non-inheritable with these attributes; set the
        // flag explicitly as a defense against future attribute changes.
        if unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) } == 0 {
            let error = io::Error::last_os_error();
            unsafe {
                CloseHandle(event);
                CloseHandle(handle);
            }
            return Err(error);
        }
        listeners.push(Arc::new(Listener {
            handle,
            event,
            blocked_through: AtomicU64::new(0),
            connected: AtomicBool::new(false),
            client_pid: AtomicU64::new(0),
            generation: AtomicU64::new(0),
        }));
    }
    Ok(listeners)
}

fn wait_for_event(listener: &Listener, shared: &Shared, timeout: u32) -> io::Result<()> {
    let handles = [listener.event, shared.stop];
    // SAFETY: both handles are live until the worker is joined.
    let wait = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, timeout) };
    match wait {
        WAIT_OBJECT_0 => Ok(()),
        x if x == WAIT_OBJECT_0 + 1 => Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "seed agent revoked",
        )),
        WAIT_TIMEOUT => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "seed pipe I/O timeout",
        )),
        WAIT_FAILED => Err(io::Error::last_os_error()),
        _ => Err(io::Error::other("unexpected seed pipe wait result")),
    }
}

fn finish_overlapped(listener: &Listener, overlapped: &OVERLAPPED) -> io::Result<u32> {
    let mut transferred = 0u32;
    // SAFETY: the overlapped operation has completed or was cancelled; the
    // event and pipe handle remain live.
    if unsafe { GetOverlappedResult(listener.handle, overlapped, &mut transferred, 0) } == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(transferred)
    }
}

fn connect(
    listener: &Listener,
    shared: &Shared,
    ready: &mut Option<mpsc::SyncSender<()>>,
) -> io::Result<()> {
    unsafe { ResetEvent(listener.event) };
    let mut overlapped = OVERLAPPED {
        hEvent: listener.event,
        ..Default::default()
    };
    // SAFETY: listener is a duplex overlapped pipe and overlapped is valid.
    let ok = unsafe { ConnectNamedPipe(listener.handle, &mut overlapped) };
    if ok == 0 {
        let error = io::Error::last_os_error();
        match error.raw_os_error().map(|v| v as u32) {
            Some(ERROR_PIPE_CONNECTED) => {
                if let Some(ready) = ready.take() {
                    let _ = ready.send(());
                }
                return Ok(());
            }
            Some(ERROR_IO_PENDING) => {
                // The listener is now armed even though no client has
                // connected; this is the ready-before-resume barrier.
                if let Some(ready) = ready.take() {
                    let _ = ready.send(());
                }
                if let Err(error) = wait_for_event(listener, shared, INFINITE) {
                    unsafe { CancelIoEx(listener.handle, &overlapped) };
                    return Err(error);
                }
                finish_overlapped(listener, &overlapped)?;
            }
            _ => return Err(error),
        }
    } else if let Some(ready) = ready.take() {
        let _ = ready.send(());
    }
    Ok(())
}

fn read_some(listener: &Listener, shared: &Shared, buffer: &mut [u8]) -> io::Result<usize> {
    unsafe { ResetEvent(listener.event) };
    let mut overlapped = OVERLAPPED {
        hEvent: listener.event,
        ..Default::default()
    };
    let length = u32::try_from(buffer.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "read too large"))?;
    // SAFETY: buffer is writable for length bytes and remains live until the
    // overlapped result is collected.
    let ok = unsafe {
        ReadFile(
            listener.handle,
            buffer.as_mut_ptr(),
            length,
            ptr::null_mut(),
            &mut overlapped,
        )
    };
    if ok == 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error().map(|v| v as u32) != Some(ERROR_IO_PENDING) {
            return Err(error);
        }
        if let Err(error) = wait_for_event(listener, shared, IO_TIMEOUT_MS) {
            unsafe { CancelIoEx(listener.handle, &overlapped) };
            return Err(error);
        }
    }
    Ok(finish_overlapped(listener, &overlapped)? as usize)
}

fn write_some(listener: &Listener, shared: &Shared, buffer: &[u8]) -> io::Result<usize> {
    unsafe { ResetEvent(listener.event) };
    let mut overlapped = OVERLAPPED {
        hEvent: listener.event,
        ..Default::default()
    };
    let length = u32::try_from(buffer.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "write too large"))?;
    // SAFETY: buffer is readable for length bytes and remains live until the
    // overlapped result is collected.
    let ok = unsafe {
        WriteFile(
            listener.handle,
            buffer.as_ptr(),
            length,
            ptr::null_mut(),
            &mut overlapped,
        )
    };
    if ok == 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error().map(|v| v as u32) != Some(ERROR_IO_PENDING) {
            return Err(error);
        }
        if let Err(error) = wait_for_event(listener, shared, IO_TIMEOUT_MS) {
            unsafe { CancelIoEx(listener.handle, &overlapped) };
            return Err(error);
        }
    }
    Ok(finish_overlapped(listener, &overlapped)? as usize)
}

fn read_exact(listener: &Listener, shared: &Shared, mut buffer: &mut [u8]) -> io::Result<()> {
    while !buffer.is_empty() {
        let count = read_some(listener, shared, buffer)?;
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "seed pipe closed",
            ));
        }
        buffer = &mut buffer[count..];
    }
    Ok(())
}

fn write_all(listener: &Listener, shared: &Shared, mut buffer: &[u8]) -> io::Result<()> {
    while !buffer.is_empty() {
        let count = write_some(listener, shared, buffer)?;
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "seed pipe write zero",
            ));
        }
        buffer = &buffer[count..];
    }
    Ok(())
}

fn read_frame(listener: &Listener, shared: &Shared) -> io::Result<Option<Vec<u8>>> {
    let mut header = [0u8; 4];
    read_exact(listener, shared, &mut header)?;
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 || length > MAX_FRAME {
        return Ok(None);
    }
    let mut payload = vec![0u8; length];
    read_exact(listener, shared, &mut payload)?;
    Ok(Some(payload))
}

fn disconnect(listener: &Listener) {
    if listener.connected.swap(false, Ordering::AcqRel) {
        unsafe { DisconnectNamedPipe(listener.handle) };
    }
    listener.generation.store(0, Ordering::Release);
    listener.client_pid.store(0, Ordering::Release);
    listener.blocked_through.store(0, Ordering::Release);
}

fn client_disconnect(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error().map(|v| v as u32),
        Some(ERROR_BROKEN_PIPE)
            | Some(ERROR_NO_DATA)
            | Some(ERROR_PIPE_NOT_CONNECTED)
            | Some(ERROR_OPERATION_ABORTED)
    ) || matches!(
        error.kind(),
        io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
    )
}

fn worker_loop(
    shared: Arc<Shared>,
    listener: Arc<Listener>,
    mut ready: Option<mpsc::SyncSender<()>>,
) {
    loop {
        if shared.stopped() {
            disconnect(&listener);
            return;
        }
        if let Err(error) = connect(&listener, &shared, &mut ready) {
            if shared.stopped() || error.kind() == io::ErrorKind::Interrupted {
                disconnect(&listener);
                return;
            }
            // A listener that cannot be re-armed is a server failure, not a
            // reason to silently continue with fewer authorized instances.
            shared.request_stop(true);
            return;
        }
        listener.connected.store(true, Ordering::Release);
        let mut client_pid = 0u32;
        let authorized =
            if unsafe { GetNamedPipeClientProcessId(listener.handle, &mut client_pid) } != 0 {
                shared.authorize(&listener, client_pid)
            } else {
                None
            };
        let Some(generation) = authorized else {
            disconnect(&listener);
            continue;
        };
        listener
            .client_pid
            .store(client_pid as u64, Ordering::Release);
        listener.generation.store(generation, Ordering::Release);
        loop {
            if shared.stopped() || !shared.still_authorized(&listener, client_pid, generation) {
                break;
            }
            let payload = match read_frame(&listener, &shared) {
                Ok(Some(payload)) => payload,
                Ok(None) => break,
                Err(error) => {
                    if !shared.stopped()
                        && !client_disconnect(&error)
                        && error.kind() != io::ErrorKind::TimedOut
                    {
                        shared.request_stop(true);
                    }
                    break;
                }
            };
            if !shared.still_authorized(&listener, client_pid, generation) {
                break;
            }
            let handled = seed_agent_protocol::handle_frame(&*shared, &payload);
            let (decision, response) = match handled {
                Ok(value) => value,
                Err(_) => (
                    FrameDecision::Reply,
                    vec![seed_agent_protocol::SSH_AGENT_FAILURE],
                ),
            };
            if decision == FrameDecision::Close || response.is_empty() {
                break;
            }
            let mut frame = Vec::with_capacity(4 + response.len());
            frame.extend_from_slice(&(response.len() as u32).to_be_bytes());
            frame.extend_from_slice(&response);
            // This gate and the immediately preceding generation/revocation
            // check are one reply critical section. Revocation cancels the
            // overlapped write and waits for this gate before returning.
            let _reply = shared
                .reply_gate
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if !shared.still_authorized(&listener, client_pid, generation) {
                break;
            }
            if let Err(error) = write_all(&listener, &shared, &frame) {
                // request_stop waits for reply_gate; release it before the
                // worker's own server-failure teardown to avoid self-deadlock.
                drop(_reply);
                if !shared.stopped()
                    && !client_disconnect(&error)
                    && error.kind() != io::ErrorKind::TimedOut
                {
                    shared.request_stop(true);
                }
                break;
            }
        }
        disconnect(&listener);
        if shared.stopped() {
            return;
        }
    }
}

fn debug_loop(shared: Arc<Shared>) {
    let mut event = DebugEvent::default();
    loop {
        if shared.root_exited.load(Ordering::Acquire) {
            break;
        }
        // SAFETY: event points to writable DEBUG_EVENT-compatible storage.
        let ok = unsafe { WaitForDebugEvent(&mut event, DEBUG_POLL_MS) };
        if ok == 0 {
            if shared.root_exited.load(Ordering::Acquire) {
                break;
            }
            // Timeout is normal while the root is running. Other errors are
            // fatal: an unobserved descendant must not retain signing access.
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(121) {
                if shared.stopped() {
                    break;
                }
                shared.request_stop(true);
                break;
            }
            continue;
        }
        let mut status = DBG_CONTINUE;
        match event.code {
            CREATE_PROCESS_DEBUG_EVENT => {
                // SAFETY: this event's union discriminator selects the
                // CreateProcessDebugInfo member.
                let info = unsafe { event.payload.create_process };
                if !info.file.is_null() {
                    unsafe { CloseHandle(info.file) };
                }
                let is_root = shared.root_pid.load(Ordering::Acquire) == event.process_id as u64;
                if !is_root {
                    if shared.add_pin(info.process, event.process_id).is_err() {
                        shared.request_stop(true);
                    }
                }
                if !info.process.is_null() {
                    unsafe { CloseHandle(info.process) };
                }
                if !info.thread.is_null() {
                    unsafe { CloseHandle(info.thread) };
                }
            }
            CREATE_THREAD_DEBUG_EVENT | LOAD_DLL_DEBUG_EVENT => {
                // Both records begin with an owned HANDLE (hThread/hFile).
                let handle = unsafe { event.payload.raw.as_ptr().cast::<HANDLE>().read() };
                if !handle.is_null() {
                    unsafe { CloseHandle(handle) };
                }
            }
            EXIT_PROCESS_DEBUG_EVENT => {
                shared.mark_exit(event.process_id);
                if shared.root_pid.load(Ordering::Acquire) == event.process_id as u64 {
                    shared.root_exited.store(true, Ordering::Release);
                    shared.request_stop(false);
                }
            }
            EXCEPTION_DEBUG_EVENT => {
                // The loader's initial breakpoint is the normal debug-entry
                // notification and must be continued. Later exceptions keep
                // ordinary Windows unhandled-exception semantics.
                let code = unsafe { event.payload.raw.as_ptr().cast::<u32>().read() };
                let initial = shared.take_initial_exception(event.process_id);
                status = if initial && code == 0x8000_0003 {
                    DBG_CONTINUE
                } else {
                    DBG_EXCEPTION_NOT_HANDLED
                };
            }
            _ => {}
        }
        // SAFETY: the event IDs came from WaitForDebugEvent and have not been
        // reused; every event is continued exactly once.
        if unsafe { ContinueDebugEvent(event.process_id, event.thread_id, status) } == 0 {
            shared.request_stop(true);
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Threading::GetCurrentProcessId;

    #[test]
    fn endpoint_is_short_local_and_unique() {
        let a = random_endpoint();
        let b = random_endpoint();
        assert_ne!(a, b);
        assert!(a.starts_with(r"\\.\pipe\wsecret-ssh-"));
        assert!(a.len() < 100);
    }

    #[test]
    fn job_layout_matches_windows_abi() {
        assert_eq!(size_of::<JobBasicLimitInformation>(), 64);
        assert_eq!(size_of::<JobExtendedLimitInformation>(), 144);
    }

    #[test]
    fn pipe_security_has_logon_sid() {
        let sid = current_logon_sid().unwrap();
        assert!(!sid.is_empty());
        assert_eq!(sid[0], 1);
    }

    struct TestSigner;
    impl SeedAgentSigner for TestSigner {
        fn public_blob(&self) -> &[u8] {
            b"test-public"
        }
        fn sign(&self, _data: &[u8], _flags: u32) -> io::Result<Vec<u8>> {
            Ok(Vec::new())
        }
    }

    fn auth_fixture() -> Arc<Shared> {
        Arc::new(Shared::new(
            random_endpoint(),
            ptr::null_mut(),
            ptr::null_mut(),
            Vec::new(),
            Arc::new(TestSigner),
        ))
    }

    #[test]
    fn exited_pin_cannot_be_replaced_by_a_reused_pid_generation() {
        let shared = auth_fixture();
        let listener = Listener {
            handle: ptr::null_mut(),
            event: ptr::null_mut(),
            blocked_through: AtomicU64::new(0),
            connected: AtomicBool::new(false),
            client_pid: AtomicU64::new(0),
            generation: AtomicU64::new(0),
        };
        let pid = unsafe { GetCurrentProcessId() };
        let first = shared.add_pin(unsafe { GetCurrentProcess() }, pid).unwrap();
        assert_eq!(shared.authorize(&listener, pid), Some(first));
        shared.auth.lock().unwrap().pins.get_mut(&pid).unwrap()[0].alive = false;
        assert!(!shared.still_authorized(&listener, pid, first));
        let second = shared.add_pin(unsafe { GetCurrentProcess() }, pid).unwrap();
        assert!(second > first);
        assert_eq!(shared.authorize(&listener, pid), Some(second));
        assert!(!shared.still_authorized(&listener, pid, first));
        assert!(shared.still_authorized(&listener, pid, second));
    }

    #[test]
    fn only_the_first_exception_is_loader_breakpoint_eligible() {
        let shared = auth_fixture();
        let pid = unsafe { GetCurrentProcessId() };
        shared.add_pin(unsafe { GetCurrentProcess() }, pid).unwrap();
        assert!(shared.take_initial_exception(pid));
        assert!(!shared.take_initial_exception(pid));
    }

    #[test]
    fn pipe_and_job_handles_are_noninheritable_and_bounded() {
        use windows_sys::Win32::Foundation::GetHandleInformation;
        let endpoint_a = random_endpoint();
        let endpoint_b = random_endpoint();
        let mut security_a = PipeSecurity::new().unwrap();
        let mut security_b = PipeSecurity::new().unwrap();
        let a = create_listeners(&endpoint_a, &mut security_a).unwrap();
        let b = create_listeners(&endpoint_b, &mut security_b).unwrap();
        assert_eq!(a.len(), MAX_CLIENTS);
        assert_eq!(b.len(), MAX_CLIENTS);
        for listener in a.iter().chain(b.iter()) {
            let mut flags = 0;
            assert_ne!(
                unsafe { GetHandleInformation(listener.handle, &mut flags) },
                0
            );
            assert_eq!(flags & HANDLE_FLAG_INHERIT, 0);
            assert_ne!(
                unsafe { GetHandleInformation(listener.event, &mut flags) },
                0
            );
            assert_eq!(flags & HANDLE_FLAG_INHERIT, 0);
        }
        let job = create_job().unwrap();
        let mut flags = 0;
        assert_ne!(unsafe { GetHandleInformation(job, &mut flags) }, 0);
        assert_eq!(flags & HANDLE_FLAG_INHERIT, 0);
        unsafe { CloseHandle(job) };
    }
}
