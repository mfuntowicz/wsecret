//! Native, per-invocation `ssh seed agent` launch and Windows session custody.
//!
//! The child receives only the core [`SeedAgent`] endpoint. No Microsoft
//! ssh-agent lookup, shared-agent fallback, PEM export, or `ssh-add` insertion
//! occurs here. The core permits one active seed agent per process because
//! WaitForDebugEvent uses a process-wide queue; separate CLI processes are
//! independent.
//!
//! Startup resolves the trusted executable and proves the current session is
//! active and unlocked before the caller opens the vault. A message-only HWND
//! on a hardened thread then registers for this session's WTS notifications
//! before the suspended root is resumed. Lock/disconnect permanently erases
//! the identity and revokes admission without killing the child. Logoff,
//! console cancellation, watcher failure, and core security poison terminate
//! the job. Unlock/connect notifications never re-enable signing.

use std::ffi::{OsStr, OsString};
use std::io;
use std::mem::size_of;
use std::ptr;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, HANDLE, HWND, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Console::{
    CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT,
    SetConsoleCtrlHandler,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::RemoteDesktop::{
    NOTIFY_FOR_THIS_SESSION, ProcessIdToSessionId, WTS_CURRENT_SERVER_HANDLE,
    WTS_SESSIONSTATE_UNLOCK, WTSActive, WTSFreeMemory, WTSINFOEXW, WTSQuerySessionInformationW,
    WTSRegisterSessionNotification, WTSSessionInfoEx, WTSUnRegisterSessionNotification,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcessId, SetEvent, WaitForMultipleObjects,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GWLP_USERDATA, GetMessageW,
    GetWindowLongPtrW, HWND_MESSAGE, MSG, PostThreadMessageW, RegisterClassW, SetWindowLongPtrW,
    TranslateMessage, WM_QUIT, WM_WTSSESSION_CHANGE, WNDCLASSW, WTS_CONSOLE_DISCONNECT,
    WTS_REMOTE_DISCONNECT, WTS_SESSION_LOCK, WTS_SESSION_LOGOFF,
};
use wsecret_core::ssh_seed::SeedIdentity;
use wsecret_core::windows::agent_bridge::{
    ENV_SSH_AUTH_SOCK, resolve_executable, spawn_seed_descendant,
};
use wsecret_core::windows::security::{HardenedThread, process_is_poisoned, spawn_hardened_thread};
use wsecret_core::windows::seed_agent::{SeedAgent, SeedAgentControl, SeedAgentSigner};

const WINDOW_CLASS_ALREADY_EXISTS: u32 = 1410;
const WATCHER_START_TIMEOUT: Duration = Duration::from_secs(10);
const POISON_POLL_MS: u32 = 50;

/// Failures produced before or during the native agent launch.
#[derive(Debug)]
pub enum SeedAgentError {
    MissingShell,
    Exec { name: String, error: io::Error },
    Session(io::Error),
    Launch(io::Error),
}

impl SeedAgentError {
    pub fn message(&self) -> String {
        match self {
            Self::MissingShell => "Missing env SHELL, nothing to exec!".to_owned(),
            Self::Exec { name, error } => format!("{name}: {error}"),
            Self::Session(error) => format!(
                "Cannot start ssh seed agent while the Windows session is locked, disconnected, or unavailable: {error}"
            ),
            Self::Launch(error) => format!("ssh seed agent: {error}"),
        }
    }
}

/// Trusted application plus the child's original argv. `argv[0]` remains the
/// user-supplied spelling; only `application` is replaced by the resolved
/// fully qualified path used for `CreateProcessW`.
pub struct PreparedCommand {
    application: OsString,
    argv: Vec<OsString>,
}

fn selected_argv(
    command: &[OsString],
    shell: Option<OsString>,
    comspec: Option<OsString>,
) -> Result<Vec<OsString>, SeedAgentError> {
    if !command.is_empty() {
        return Ok(command.to_vec());
    }
    let shell = shell
        .filter(|value| !value.is_empty())
        .or_else(|| comspec.filter(|value| !value.is_empty()))
        .ok_or(SeedAgentError::MissingShell)?;
    Ok(vec![shell])
}

/// Validates the child selection, resolves the executable, and checks the
/// current session. The caller invokes this before its only unlock prompt.
pub fn prepare(command: &[OsString]) -> Result<PreparedCommand, SeedAgentError> {
    let argv = selected_argv(
        command,
        std::env::var_os("SHELL"),
        std::env::var_os("ComSpec"),
    )?;
    let program = &argv[0];
    let application = resolve_executable(program).map_err(|error| SeedAgentError::Exec {
        name: program.to_string_lossy().into_owned(),
        error,
    })?;
    ensure_current_session_active().map_err(SeedAgentError::Session)?;
    Ok(PreparedCommand { application, argv })
}

const AGENT_CHILD_COMMAND: &str = "agent-child";

/// Handles the private launcher handoff after process-protection init but
/// before the ordinary CLI resolves a store or invokes its parser. The root
/// supplies the resolved application separately, followed by the COMPLETE
/// original argv (including its original argv[0]). This process remains only
/// the birth-hardened wsecret launcher; the process it creates with default
/// security is the requested OpenSSH/shell command. No store, passphrase,
/// parser, or service is touched.
pub fn agent_child_entry(arguments: &[OsString]) -> Option<Result<i32, SeedAgentError>> {
    if !(arguments.get(1).is_some_and(|word| word == "ssh")
        && arguments.get(2).is_some_and(|word| word == "seed")
        && arguments
            .get(3)
            .is_some_and(|word| word == AGENT_CHILD_COMMAND))
    {
        return None;
    }
    Some(run_agent_child(arguments))
}

fn run_agent_child(arguments: &[OsString]) -> Result<i32, SeedAgentError> {
    if arguments.get(4).is_none_or(|word| word != "--") || arguments.len() < 7 {
        return Err(SeedAgentError::Launch(io::Error::new(
            io::ErrorKind::InvalidInput,
            "internal agent-child requires -- APPLICATION ARGV0 [ARG ...]",
        )));
    }
    let requested = &arguments[5];
    let application = resolve_executable(requested).map_err(|error| SeedAgentError::Exec {
        name: requested.to_string_lossy().into_owned(),
        error,
    })?;
    let endpoint = std::env::var_os(ENV_SSH_AUTH_SOCK)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            SeedAgentError::Launch(io::Error::other(
                "internal agent-child requires SSH_AUTH_SOCK",
            ))
        })?;
    let argv: Vec<&OsStr> = arguments[6..].iter().map(OsString::as_os_str).collect();
    let child =
        spawn_seed_descendant(&application, &argv, &endpoint).map_err(SeedAgentError::Launch)?;
    child
        .wait_for_exit()
        .map_err(|error| SeedAgentError::Launch(io::Error::other(error)))
}

/// Observable watcher decision, exposed so synthetic session events can be
/// tested without generating a real workstation lock or logoff.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionEventAction {
    None,
    Revoke,
    Terminate,
}

/// Applies one WTS session event to the actual identity and transport.
/// Revocation is one-way; unlock and connect events deliberately do nothing.
pub fn apply_session_event(
    identity: &SeedIdentity,
    control: &SeedAgentControl,
    event: u32,
) -> SessionEventAction {
    match event {
        WTS_SESSION_LOCK | WTS_CONSOLE_DISCONNECT | WTS_REMOTE_DISCONNECT => {
            identity.revoke();
            control.revoke_for_session_lock();
            SessionEventAction::Revoke
        }
        WTS_SESSION_LOGOFF => {
            identity.revoke();
            control.terminate();
            SessionEventAction::Terminate
        }
        _ => SessionEventAction::None,
    }
}

fn classify_session(
    queried_session: u32,
    level: u32,
    reported_session: u32,
    state: i32,
    flags: i32,
) -> io::Result<()> {
    if level != 1 || queried_session != reported_session {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "WTSINFOEX returned a different session or level",
        ));
    }
    if state != WTSActive {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("current session connection state is {state}"),
        ));
    }
    if flags != WTS_SESSIONSTATE_UNLOCK as i32 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("current session lock state is {flags:#x}"),
        ));
    }
    Ok(())
}

struct WtsBuffer(*mut core::ffi::c_void);

impl Drop for WtsBuffer {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: this is exactly the allocation returned by
            // WTSQuerySessionInformationW and it is freed once.
            unsafe { WTSFreeMemory(self.0) };
        }
    }
}

/// Uses ProcessIdToSessionId for the calling process and WTSSessionInfoEx for
/// that exact session. WTS_CURRENT_SESSION is intentionally not used: the
/// explicit ID lets us reject a malformed/mismatched WTSINFOEX response.
/// Only WTSActive + WTS_SESSIONSTATE_UNLOCK is admitted; every query,
/// structure, connection, lock, or unknown-state result fails closed.
pub fn ensure_current_session_active() -> io::Result<()> {
    let mut session_id = 0u32;
    // SAFETY: session_id is a valid out-pointer for the current PID.
    if unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session_id) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut raw = ptr::null_mut::<u16>();
    let mut bytes = 0u32;
    // SAFETY: raw and bytes are valid out-pointers. The returned allocation
    // is immediately placed in WtsBuffer on every path.
    let ok = unsafe {
        WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            session_id,
            WTSSessionInfoEx,
            &mut raw,
            &mut bytes,
        )
    };
    let buffer = WtsBuffer(raw.cast());
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if buffer.0.is_null() || (bytes as usize) < size_of::<WTSINFOEXW>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "WTSINFOEX response is missing or truncated",
        ));
    }
    // SAFETY: the successful API returned at least a complete WTSINFOEXW.
    // Copy the three fields needed before WtsBuffer frees the allocation.
    let (level, reported, state, flags) = unsafe {
        let info = &*(buffer.0 as *const WTSINFOEXW);
        let data = info.Data.WTSInfoExLevel1;
        (
            info.Level,
            data.SessionId,
            data.SessionState,
            data.SessionFlags,
        )
    };
    classify_session(session_id, level, reported, state, flags)
}

struct SessionCallback {
    identity: Arc<SeedIdentity>,
    control: SeedAgentControl,
    session_id: u32,
}

unsafe extern "system" fn session_window_proc(
    hwnd: HWND,
    message: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    if message == WM_WTSSESSION_CHANGE {
        // SAFETY: GWLP_USERDATA is set before WTS registration and cleared
        // only after unregistration on this same window thread.
        let callback = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *mut SessionCallback;
        if !callback.is_null() {
            let callback = unsafe { &*callback };
            if callback.session_id == lparam as u32 {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    apply_session_event(&callback.identity, &callback.control, wparam as u32)
                }));
                if result.is_err() {
                    callback.identity.revoke();
                    callback.control.terminate();
                }
            }
        }
        return 0;
    }
    // SAFETY: ordinary window messages use the system default procedure.
    unsafe { DefWindowProcW(hwnd, message, wparam, lparam) }
}

struct SessionWatcher {
    thread: Option<HardenedThread>,
    tid: u32,
}

impl SessionWatcher {
    fn start(control: SeedAgentControl, identity: Arc<SeedIdentity>) -> io::Result<Self> {
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let thread = spawn_hardened_thread(move || {
            let mut hwnd = ptr::null_mut();
            let mut registered = false;
            let mut callback = ptr::null_mut();
            let result = (|| -> io::Result<()> {
                let class: Vec<u16> = "wsecret-seed-agent-session\0".encode_utf16().collect();
                // SAFETY: a null module name queries this executable.
                let module = unsafe { GetModuleHandleW(ptr::null()) };
                if module.is_null() {
                    return Err(io::Error::last_os_error());
                }
                let wndclass = WNDCLASSW {
                    lpfnWndProc: Some(session_window_proc),
                    hInstance: module,
                    lpszClassName: class.as_ptr(),
                    ..Default::default()
                };
                // SAFETY: class and wndclass remain live for registration.
                if unsafe { RegisterClassW(&wndclass) } == 0
                    && unsafe { GetLastError() } != WINDOW_CLASS_ALREADY_EXISTS
                {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: this creates a message-only window on the current
                // hardened thread; no visible UI or user configuration is used.
                hwnd = unsafe {
                    CreateWindowExW(
                        0,
                        class.as_ptr(),
                        class.as_ptr(),
                        0,
                        0,
                        0,
                        0,
                        0,
                        HWND_MESSAGE,
                        ptr::null_mut(),
                        module,
                        ptr::null(),
                    )
                };
                if hwnd.is_null() {
                    return Err(io::Error::last_os_error());
                }
                let boxed = Box::new(SessionCallback {
                    identity,
                    control,
                    session_id: {
                        let mut id = 0u32;
                        if unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut id) } == 0 {
                            return Err(io::Error::last_os_error());
                        }
                        id
                    },
                });
                callback = Box::into_raw(boxed);
                unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, callback as isize) };
                if unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } != callback as isize {
                    return Err(io::Error::other("cannot bind session window callback"));
                }
                if unsafe { WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION) } == 0 {
                    return Err(io::Error::last_os_error());
                }
                registered = true;
                // Close the startup race: registration happened first, and
                // the root is still suspended while the state is rechecked.
                ensure_current_session_active()
            })();
            if let Err(error) = result {
                let _ = ready_tx.send(Err(error));
            } else if ready_tx.send(Ok(())).is_ok() {
                let mut message = MSG::default();
                loop {
                    // SAFETY: message is writable and this thread owns hwnd.
                    let status = unsafe { GetMessageW(&mut message, ptr::null_mut(), 0, 0) };
                    if status == 0 {
                        break;
                    }
                    if status == -1 {
                        if let Some(callback) = unsafe { callback.as_ref() } {
                            callback.identity.revoke();
                            callback.control.terminate();
                        }
                        break;
                    }
                    // SAFETY: normal message-loop dispatch for this thread.
                    unsafe {
                        TranslateMessage(&message);
                        DispatchMessageW(&message);
                    }
                }
            }
            if registered {
                unsafe { WTSUnRegisterSessionNotification(hwnd) };
            }
            if !hwnd.is_null() {
                unsafe { DestroyWindow(hwnd) };
            }
            if !callback.is_null() {
                // SAFETY: the window is destroyed and unregistered, so no
                // later callback can retain this pointer.
                unsafe { drop(Box::from_raw(callback)) };
            }
        })
        .map_err(|_| io::Error::other("hardened session watcher unavailable"))?;
        let tid = thread.id();
        match ready_rx.recv_timeout(WATCHER_START_TIMEOUT) {
            Ok(Ok(())) => Ok(Self {
                thread: Some(thread),
                tid,
            }),
            Ok(Err(error)) => {
                let _ = thread.join();
                Err(error)
            }
            Err(_) => {
                drop(ready_rx);
                unsafe { PostThreadMessageW(tid, WM_QUIT, 0, 0) };
                let _ = thread.join();
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "session watcher startup barrier",
                ))
            }
        }
    }

    fn stop(&mut self) {
        if let Some(thread) = self.thread.take() {
            unsafe { PostThreadMessageW(self.tid, WM_QUIT, 0, 0) };
            let _ = thread.join();
        }
    }
}

impl Drop for SessionWatcher {
    fn drop(&mut self) {
        self.stop();
    }
}

static CONSOLE_EVENT: Mutex<Option<usize>> = Mutex::new(None);

unsafe extern "system" fn console_ctrl(event: u32) -> i32 {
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
    // The OS-owned handler thread only signals a handle. A hardened watcher
    // performs all identity and job operations.
    let guard = CONSOLE_EVENT
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(event) = *guard {
        unsafe { SetEvent(event as HANDLE) };
    }
    1
}

struct Event(HANDLE);

impl Event {
    fn new() -> io::Result<Self> {
        // SAFETY: default security, manual-reset, initially nonsignaled.
        let handle = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if handle.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(handle))
        }
    }
}

impl Drop for Event {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

struct ConsoleWatcher {
    thread: Option<HardenedThread>,
    stop: Event,
    _console: Event,
}

impl ConsoleWatcher {
    fn start(control: SeedAgentControl, identity: Arc<SeedIdentity>) -> io::Result<Self> {
        let stop = Event::new()?;
        let console = Event::new()?;
        {
            let mut guard = CONSOLE_EVENT
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if guard.is_some() {
                return Err(io::Error::other("console watcher already active"));
            }
            *guard = Some(console.0 as usize);
        }
        if unsafe { SetConsoleCtrlHandler(Some(console_ctrl), 1) } == 0 {
            CONSOLE_EVENT
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take();
            return Err(io::Error::last_os_error());
        }
        let stop_handle = stop.0 as usize;
        let console_handle = console.0 as usize;
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let thread = match spawn_hardened_thread(move || {
            let _ = ready_tx.send(());
            let handles = [stop_handle as HANDLE, console_handle as HANDLE];
            loop {
                // The timeout is solely for core poison polling; it is not a
                // substitute for Windows lock/logoff notifications.
                let wait =
                    unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, POISON_POLL_MS) };
                match wait {
                    WAIT_OBJECT_0 => break,
                    value if value == WAIT_OBJECT_0 + 1 => {
                        identity.revoke();
                        control.terminate();
                        break;
                    }
                    WAIT_TIMEOUT => {
                        if process_is_poisoned() {
                            identity.revoke();
                            control.terminate();
                            break;
                        }
                    }
                    _ => {
                        identity.revoke();
                        control.terminate();
                        break;
                    }
                }
            }
        }) {
            Ok(thread) => thread,
            Err(_) => {
                unsafe { SetConsoleCtrlHandler(Some(console_ctrl), 0) };
                CONSOLE_EVENT
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .take();
                return Err(io::Error::other("hardened console watcher unavailable"));
            }
        };
        if ready_rx.recv_timeout(WATCHER_START_TIMEOUT).is_err() {
            unsafe {
                SetConsoleCtrlHandler(Some(console_ctrl), 0);
                SetEvent(stop.0);
            }
            CONSOLE_EVENT
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take();
            let _ = thread.join();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "console watcher startup barrier",
            ));
        }
        Ok(Self {
            thread: Some(thread),
            stop,
            _console: console,
        })
    }

    fn stop(&mut self) {
        if self.thread.is_none() {
            return;
        }
        unsafe {
            SetConsoleCtrlHandler(Some(console_ctrl), 0);
            SetEvent(self.stop.0);
        }
        CONSOLE_EVENT
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for ConsoleWatcher {
    fn drop(&mut self) {
        self.stop();
    }
}

struct Watchers {
    session: SessionWatcher,
    console: ConsoleWatcher,
}

impl Watchers {
    fn start(control: SeedAgentControl, identity: Arc<SeedIdentity>) -> io::Result<Self> {
        if process_is_poisoned() {
            return Err(io::Error::other("core security state is poisoned"));
        }
        let session = SessionWatcher::start(control.clone(), Arc::clone(&identity))?;
        let console = ConsoleWatcher::start(control, identity)?;
        Ok(Self { session, console })
    }

    fn stop(mut self) {
        self.console.stop();
        self.session.stop();
    }
}

/// Launches exactly one activated identity and propagates the requested
/// command's exit code through the hardened launcher root. The caller has
/// already dropped the store/session and master seed.
pub fn launch(
    command: PreparedCommand,
    identity: Arc<SeedIdentity>,
) -> Result<i32, SeedAgentError> {
    let launcher = std::env::current_exe()
        .map_err(SeedAgentError::Launch)?
        .into_os_string();
    let PreparedCommand {
        application,
        argv: requested_argv,
    } = command;
    // The resolved application is transport for the private handoff, NOT the
    // requested argv[0]. Keep the user's complete original argv after it.
    let mut root_argv = Vec::with_capacity(requested_argv.len() + 6);
    root_argv.push(launcher.clone());
    root_argv.extend([
        OsString::from("ssh"),
        OsString::from("seed"),
        OsString::from(AGENT_CHILD_COMMAND),
        OsString::from("--"),
        application,
    ]);
    root_argv.extend(requested_argv);
    let argv: Vec<&OsStr> = root_argv.iter().map(OsString::as_os_str).collect();
    let signer: Arc<dyn SeedAgentSigner> = identity.clone();
    let mut watchers = None;
    let launched = SeedAgent::launch_with_hook(&launcher, &argv, signer, |control| {
        let started = Watchers::start(control, Arc::clone(&identity))?;
        watchers = Some(started);
        Ok(())
    });
    let agent = match launched {
        Ok(agent) => agent,
        Err(error) => {
            identity.revoke();
            if let Some(watchers) = watchers.take() {
                watchers.stop();
            }
            return Err(SeedAgentError::Launch(error));
        }
    };
    let result = agent.wait();
    identity.revoke();
    if let Some(watchers) = watchers.take() {
        watchers.stop();
    }
    result.map_err(SeedAgentError::Launch)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_selection_prefers_shell_then_comspec() {
        let explicit = vec![
            OsString::from("child.exe"),
            OsString::new(),
            OsString::from("help"),
        ];
        assert_eq!(
            selected_argv(&explicit, Some(OsString::from("shell")), None).unwrap(),
            explicit
        );
        assert_eq!(
            selected_argv(
                &[],
                Some(OsString::from("shell")),
                Some(OsString::from("cmd"))
            )
            .unwrap(),
            vec![OsString::from("shell")]
        );
        assert_eq!(
            selected_argv(&[], Some(OsString::new()), Some(OsString::from("cmd"))).unwrap(),
            vec![OsString::from("cmd")]
        );
        assert!(matches!(
            selected_argv(&[], None, None),
            Err(SeedAgentError::MissingShell)
        ));
    }

    #[test]
    fn startup_session_classification_fails_closed() {
        classify_session(7, 1, 7, WTSActive, WTS_SESSIONSTATE_UNLOCK as i32).unwrap();
        for (level, reported, state, flags) in [
            (0, 7, WTSActive, 1),
            (1, 8, WTSActive, 1),
            (1, 7, 4, 1),
            (1, 7, WTSActive, 0),
            (1, 7, WTSActive, -1),
        ] {
            assert!(classify_session(7, level, reported, state, flags).is_err());
        }
    }
}
