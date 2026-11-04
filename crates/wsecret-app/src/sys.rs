//! Raw Win32 entry points that the WinUI bindings do not expose.
//!
//! This module and [`crate::tray`] are the only ones in the crate that contain
//! `unsafe`; the crate root is `#![deny(unsafe_code)]` and each `#[allow(unsafe_code)]`
//! sits on the module declaration in `main.rs`, so any `unsafe` anywhere else is a
//! build error rather than a review finding (`PROJECT.md` §3.5, `DEVIATIONS.md` D26).
//!
//! There is deliberately **no `windows` crate**: it would pull `windows-core`
//! 0.62 alongside the 0.100 family that `windows-reactor` needs
//! (`docs/UI-STACK.md` §2.2). Everything here is a hand-written
//! `extern "system"` declaration plus a `// SAFETY:` comment.
//!
//! | group | why it is here |
//! |---|---|
//! | window lookup | `windows-reactor` 0.100 exposes no `HWND`; the window is found by owning process + class name |
//! | capture exclusion | `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` is the whole screenshot protection (`docs/UI-STACK.md` §2.3) |
//! | clipboard | copy-to-clipboard with a verified 30-second auto-clear |
//!
//! `Hwnd` is an `isize`, not a raw pointer, so a window handle stays `Send` and a
//! background task can check the foreground window without any further `unsafe`
//! at the call site.

use core::ffi::c_void;

/// A Win32 window handle, as an integer so it is `Send` and comparable.
pub type Hwnd = isize;

/// `NULL` window handle.
pub const NO_HWND: Hwnd = 0;

/// `WDA_EXCLUDEFROMCAPTURE`.
const WDA_EXCLUDEFROMCAPTURE: u32 = 0x0000_0011;

/// `MAX_PATH`-ish bound for `GetWindowTextW`; WinUI titles are far shorter.
const TITLE_MAX: usize = 256;

type WndEnumProc = unsafe extern "system" fn(hwnd: *mut c_void, lparam: isize) -> i32;

#[link(name = "user32")]
extern "system" {
    fn EnumWindows(callback: Option<WndEnumProc>, lparam: isize) -> i32;
    fn GetWindowThreadProcessId(hwnd: *mut c_void, pid: *mut u32) -> u32;
    fn GetWindowTextW(hwnd: *mut c_void, buffer: *mut u16, max: i32) -> i32;
    fn IsWindowVisible(hwnd: *mut c_void) -> i32;
    fn GetForegroundWindow() -> *mut c_void;
    fn SetForegroundWindow(hwnd: *mut c_void) -> i32;
    fn SetWindowDisplayAffinity(hwnd: *mut c_void, affinity: u32) -> i32;
    fn GetWindowDisplayAffinity(hwnd: *mut c_void, affinity: *mut u32) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcessId() -> u32;
}

/// One top-level window this process owns, as seen by `EnumWindows`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowInfo {
    /// The window handle.
    pub hwnd: Hwnd,
    /// Its current title (empty when it has none).
    pub title: String,
    /// Whether the system considers it visible.
    pub visible: bool,
}

/// State shared with [`enum_proc`] for one `EnumWindows` call.
struct FindContext {
    pid: u32,
    windows: Vec<WindowInfo>,
}

/// `EnumWindows` callback: collect every top-level window of `pid`.
extern "system" fn enum_proc(hwnd: *mut c_void, lparam: isize) -> i32 {
    // SAFETY: `lparam` is the `&mut FindContext` that `own_windows` passed to
    // `EnumWindows`; it outlives the call and is not aliased while the callback
    // runs (the enum is synchronous).
    let context = unsafe { &mut *(lparam as *mut FindContext) };
    let mut pid = 0u32;
    // SAFETY: `hwnd` is a live handle supplied by the system; `&mut pid` is a valid
    // out-parameter for the duration of the call.
    unsafe {
        GetWindowThreadProcessId(hwnd, &mut pid);
    }
    if pid != context.pid {
        return 1;
    }
    let mut buffer = [0u16; TITLE_MAX];
    // SAFETY: `buffer` is a writable array of `TITLE_MAX` u16 and we pass its true
    // length, which is what `GetWindowTextW` requires.
    let length = unsafe { GetWindowTextW(hwnd, buffer.as_mut_ptr(), TITLE_MAX as i32) };
    let length = usize::try_from(length).unwrap_or(0).min(TITLE_MAX);
    let title = String::from_utf16_lossy(buffer.get(..length).unwrap_or_default());
    // SAFETY: `hwnd` is live, as above.
    let visible = unsafe { IsWindowVisible(hwnd) } != 0;
    context.windows.push(WindowInfo {
        hwnd: hwnd as Hwnd,
        title,
        visible,
    });
    1
}

/// Every top-level window this process owns.
///
/// `windows-reactor` 0.100 exposes no `HWND`, and `FindWindowW` by class name alone
/// would happily return *another* WinUI app's window (two are running on the
/// machine this was measured on), so the search is filtered by the owning process
/// id and done here, in one place.
pub fn own_windows() -> Vec<WindowInfo> {
    let mut context = FindContext {
        // SAFETY: no arguments, always safe to call.
        pid: unsafe { GetCurrentProcessId() },
        windows: Vec::new(),
    };
    // SAFETY: `enum_proc` matches the `WNDENUMPROC` shape and `&mut context` is
    // passed as `lparam`, which is exactly the pointer `enum_proc` reads back. The
    // call is synchronous, so `context` outlives every callback invocation.
    unsafe {
        EnumWindows(Some(enum_proc), &mut context as *mut FindContext as isize);
    }
    context.windows
}

/// Find this process's own visible window, optionally by exact title.
///
/// Returns [`NO_HWND`] when no visible window matches yet.
pub fn find_own_window(title: Option<&str>) -> Hwnd {
    own_windows()
        .into_iter()
        .find(|window| window.visible && title.is_none_or(|expected| window.title == expected))
        .map(|window| window.hwnd)
        .unwrap_or(NO_HWND)
}

/// A one-line description of this process's windows, for a diagnostic message.
pub fn describe_own_windows() -> String {
    let windows = own_windows();
    if windows.is_empty() {
        return "no top-level window of ours exists".to_string();
    }
    windows
        .iter()
        .map(|window| {
            format!(
                "0x{:X} visible={} title={:?}",
                window.hwnd, window.visible, window.title
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// The window that currently has keyboard focus, or [`NO_HWND`].
pub fn foreground_window() -> Hwnd {
    // SAFETY: no arguments; the returned handle is only compared, never used.
    unsafe { GetForegroundWindow() as Hwnd }
}

/// Try to bring `hwnd` to the foreground.
///
/// Windows only honours this for a process that is already in the foreground, which
/// is exactly the reveal case: the user just clicked a button in our window.
pub fn set_foreground(hwnd: Hwnd) -> bool {
    if hwnd == NO_HWND {
        return false;
    }
    // SAFETY: `hwnd` came from `find_own_window` for this process.
    unsafe { SetForegroundWindow(hwnd as *mut c_void) != 0 }
}

/// Whether `hwnd` is a live, visible window.
pub fn is_visible(hwnd: Hwnd) -> bool {
    if hwnd == NO_HWND {
        return false;
    }
    // SAFETY: the caller only passes handles this process obtained from
    // `find_own_window`; a stale handle makes the call fail, not misbehave.
    unsafe { IsWindowVisible(hwnd as *mut c_void) != 0 }
}

/// Apply `WDA_EXCLUDEFROMCAPTURE` and return the affinity the compositor read back.
///
/// This is the entire screenshot protection: with it set the window is absent from
/// screen captures and `PrintWindow` yields black (`docs/UI-STACK.md` §2.3).
pub fn exclude_from_capture(hwnd: Hwnd) -> Result<u32, String> {
    if hwnd == NO_HWND {
        return Err("no window handle to protect".to_string());
    }
    let mut current = 0u32;
    // SAFETY: `hwnd` came from `find_own_window` for this process; both out- and
    // in-parameters are the documented types.
    unsafe {
        if SetWindowDisplayAffinity(hwnd as *mut c_void, WDA_EXCLUDEFROMCAPTURE) == 0 {
            return Err("SetWindowDisplayAffinity was refused".to_string());
        }
        if GetWindowDisplayAffinity(hwnd as *mut c_void, &mut current) == 0 {
            return Err("GetWindowDisplayAffinity was refused".to_string());
        }
    }
    if current != WDA_EXCLUDEFROMCAPTURE {
        return Err(format!(
            "capture exclusion read back as 0x{current:04X}, not 0x{WDA_EXCLUDEFROMCAPTURE:04X}"
        ));
    }
    Ok(current)
}

/// Console plumbing for the GUI-subsystem binary.
///
/// `wsecret-app` is linked with `#![windows_subsystem = "windows"]` (the crate
/// root), so Windows never allocates a console for it — no black `conhost`
/// window behind the WinUI app. That also means `print!`/`eprintln!` only reach
/// a terminal through the standard handles the launcher left behind, and
/// `cmd.exe` deliberately leaves **none** for a GUI child of a real console
/// (measured on Windows 11 build 28000: with redirected pipes/files the child
/// inherits them; with a plain console it gets `NULL` handles and no console).
///
/// [`attach_parent`] is the measured recipe (probe report, V-console work
/// order): attach to the parent's console **and** put the standard handles back
/// afterwards. The restore matters because `AttachConsole` replaces the
/// standard handles with console handles even when they were valid pipes —
/// which would silently kill every redirected `--help`/`--smoke` output.
pub mod console {
    /// Attach to the launching terminal and make `print!`/`eprintln!` reach it.
    ///
    /// Call this before the first write to stdout or stderr: Rust reads
    /// `GetStdHandle` lazily at the first write and caches the handle, so the
    /// handles must be final by then. When there is no console anywhere
    /// (Explorer, double-click) this fails silently in microseconds:
    /// `AttachConsole` never *creates* a console, so the GUI path stays clean.
    ///
    /// Returns whether a console is attached afterwards.
    pub fn attach_parent() -> bool {
        imp::attach_parent()
    }

    #[cfg(windows)]
    mod imp {
        /// An opaque Win32 `HANDLE`.
        type Handle = *mut core::ffi::c_void;

        const STD_INPUT_HANDLE: u32 = 0xFFFF_FFF6; // (DWORD)-10
        const STD_OUTPUT_HANDLE: u32 = 0xFFFF_FFF5; // (DWORD)-11
        const STD_ERROR_HANDLE: u32 = 0xFFFF_FFF4; // (DWORD)-12
        /// `((DWORD)-1)`: the console of the parent process.
        const ATTACH_PARENT_PROCESS: u32 = 0xFFFF_FFFF;
        /// `ERROR_ACCESS_DENIED`: `AttachConsole` sets it when this process
        /// already has a console, which counts as success here.
        const ERROR_ACCESS_DENIED: u32 = 5;

        const GENERIC_READ: u32 = 0x8000_0000;
        const GENERIC_WRITE: u32 = 0x4000_0000;
        const FILE_SHARE_READ: u32 = 0x1;
        const FILE_SHARE_WRITE: u32 = 0x2;
        const OPEN_EXISTING: u32 = 3;
        const NULL: Handle = core::ptr::null_mut();
        const INVALID_HANDLE_VALUE: Handle = usize::MAX as Handle;

        #[link(name = "kernel32")]
        extern "system" {
            fn AttachConsole(process_id: u32) -> i32;
            fn GetStdHandle(which: u32) -> Handle;
            fn SetStdHandle(which: u32, handle: Handle) -> i32;
            fn CreateFileW(
                name: *const u16,
                access: u32,
                share: u32,
                security: *mut core::ffi::c_void,
                disposition: u32,
                flags: u32,
                template: Handle,
            ) -> Handle;
            fn GetLastError() -> u32;
        }

        fn wide(text: &str) -> Vec<u16> {
            text.encode_utf16().chain(core::iter::once(0)).collect()
        }

        fn valid(handle: Handle) -> bool {
            !handle.is_null() && handle != INVALID_HANDLE_VALUE
        }

        pub(super) fn attach_parent() -> bool {
            // SAFETY: all calls below are argument-only Win32 calls with the
            // documented shapes; the handles they return are process-owned
            // standard/console handles and are never closed here (the filled
            // handles deliberately live for the process lifetime).
            unsafe {
                // Save whatever the launcher left us before attaching: the
                // attach replaces the standard handles (measured), and a pipe
                // or file handed over by `cmd /c`, a test harness or a script
                // must keep working.
                let saved_in = GetStdHandle(STD_INPUT_HANDLE);
                let saved_out = GetStdHandle(STD_OUTPUT_HANDLE);
                let saved_err = GetStdHandle(STD_ERROR_HANDLE);
                let attached = AttachConsole(ATTACH_PARENT_PROCESS) != 0
                    || GetLastError() == ERROR_ACCESS_DENIED;
                restore_or_fill(STD_INPUT_HANDLE, saved_in, "CONIN$", attached);
                restore_or_fill(STD_OUTPUT_HANDLE, saved_out, "CONOUT$", attached);
                restore_or_fill(STD_ERROR_HANDLE, saved_err, "CONOUT$", attached);
                attached
            }
        }

        /// Put `saved` back if the launcher gave the stream one; otherwise point
        /// the stream at the attached console's device so `print!`/`eprintln!`
        /// have somewhere to go. Both are no-ops without an attached console.
        fn restore_or_fill(which: u32, saved: Handle, device: &str, attached: bool) {
            // SAFETY: `which` is one of the three standard-handle ids,
            // `device` outlives the call and the handles are process-owned.
            unsafe {
                if valid(saved) {
                    SetStdHandle(which, saved);
                } else if attached {
                    let name = wide(device);
                    // A sharing handle on purpose: the passphrase prompt opens
                    // `CONIN$` exclusively (`wsecret-session`'s `sys::Console`),
                    // and a held exclusive share here would make every prompt
                    // report "another prompt holds the console".
                    let opened = CreateFileW(
                        name.as_ptr(),
                        GENERIC_READ | GENERIC_WRITE,
                        FILE_SHARE_READ | FILE_SHARE_WRITE,
                        NULL,
                        OPEN_EXISTING,
                        0,
                        NULL,
                    );
                    if valid(opened) {
                        SetStdHandle(which, opened);
                    }
                }
            }
        }
    }

    #[cfg(not(windows))]
    mod imp {
        pub(super) fn attach_parent() -> bool {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn no_window_handle_is_never_visible() {
        assert!(!is_visible(NO_HWND));
        assert!(exclude_from_capture(NO_HWND).is_err());
    }
}
