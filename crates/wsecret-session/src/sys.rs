//! The Win32 layer — the only module in this crate that uses `unsafe`.
//!
//! `docs/DEVIATIONS.md` D9 allows `unsafe` here and nowhere else: the crate root is
//! `#![deny(unsafe_code)]` and this module carries the single `#[allow(unsafe_code)]`.
//! Every `unsafe` block has a `// SAFETY:` comment naming the invariant it relies
//! on, and every declaration is hand-written (`extern "system"`, no `windows`
//! crate — `PROJECT.md` §2.1 / D8).
//!
//! | what | why it cannot be `std` |
//! |---|---|
//! | `CryptProtectData` / `CryptUnprotectData` | the DPAPI unlock tier |
//! | `CreateFileW` + a security descriptor | the owner-only DACL on the unlock blob (D14) |
//! | `CONIN$` / `GetConsoleMode` / `ReadConsoleW` | the passphrase prompt with echo off |
//! | `CreateMutexW` | single instance |
//! | `CreateWindowExW` + `WTSRegisterSessionNotification` | session lock/logoff/disconnect |
//! | `Shell_NotifyIconW` + `TrackPopupMenu` | the tray icon and its menu |
//! | `RegSetValueExW` | the `HKCU\…\Run` autostart value |
//! | `GetLastInputInfo` | the idle timeout |
//!
//! Off Windows the same API exists and reports
//! [`Error::Unsupported`](crate::Error::Unsupported), so the crate still compiles
//! and the pure modules stay testable (`PROJECT.md` §6).

use std::path::Path;
use std::time::Duration;

use wsecret_core::{Zeroize, Zeroizing};

use crate::error::Result;
use crate::machine::Event;
use crate::tray::TrayStatus;

/// What the tray window tells the helper.
///
/// Implemented by [`crate::helper::TrayApp`]; the window procedure owns a
/// `Box<dyn WindowEvents>` and calls these. None of them return a `Result`: a
/// window procedure has nowhere to put an error, so implementations log instead.
pub trait WindowEvents: std::fmt::Debug {
    /// Called once, immediately after the window exists, with its raw handle.
    ///
    /// The helper uses it to build the [`TrayNotifier`] it will later talk to.
    fn attach(&mut self, hwnd: isize);

    /// The state to show in the tooltip and the menu's status line.
    fn status(&self) -> TrayStatus;

    /// Whether the autostart value is currently installed.
    fn autostart(&self) -> bool;

    /// A `WM_WTSSESSION_CHANGE` we understand.
    fn on_session_event(&mut self, event: Event);

    /// A menu command (one of the `MENU_*` ids).
    fn on_command(&mut self, id: u32);

    /// The idle-check timer fired.
    fn on_timer(&mut self);

    /// Something the user should know that is not a state change (a tray icon
    /// that could not be added, say). Never a secret.
    fn on_warning(&mut self, text: &str);

    /// The window is going away: evict and stop.
    fn on_destroy(&mut self);

    /// Fill the flyout: state + the entry names it lists (never secrets).
    ///
    /// Called when the panel is about to be shown and, for a **visible** panel,
    /// again whenever the helper reports a state change (SECURITY-R5 SA-9: a
    /// hidden panel is not refreshed — it was already reset by `hide_panel`, and
    /// re-reading the store for it would unlock the store on every status post).
    /// The default is a locked, empty panel, so a `WindowEvents` implementation
    /// that has no store (a test double) still paints.
    fn on_panel_open(&mut self) -> crate::panel::PanelModel {
        crate::panel::PanelModel::locked()
    }

    /// The flyout is about to be shown (a deliberate open, not a status refresh).
    ///
    /// SECURITY-R5 SA-9: an implementation that caches [`Self::on_panel_open`]'s
    /// result must drop it here, so an entry written since the last open shows up
    /// and a deliberate open always reads the store.
    fn on_panel_shown(&mut self) {}

    /// The flyout was hidden: forget the names.
    ///
    /// SECURITY-R5 SA-1/W-2 requires that no name survives a hide, so a cache
    /// behind [`Self::on_panel_open`] has to be dropped here as well.
    fn on_panel_hidden(&mut self) {}

    /// The user activated `name` in the flyout: copy it. Returns the footer note
    /// (`✓ copied` or a short, non-secret error).
    fn on_panel_copy(&mut self, _name: &str) -> String {
        "unlock from the tray menu".to_string()
    }

    /// The clipboard-clear timer fired ([`crate::clipboard::CLEAR_AFTER_MS`]).
    fn on_clipboard_timer(&mut self) {}
}

#[cfg(windows)]
mod imp {
    use super::{
        decode_console_units, startup_warnings, status_refreshes_panel, Duration, Event, Path,
        Result, TrayStatus, WindowEvents, Zeroizing,
    };
    use crate::error::Error;
    use crate::machine::{
        self, WTS_SESSION_DISCONNECT, WTS_SESSION_LOCK, WTS_SESSION_LOGOFF, WTS_SESSION_UNLOCK,
    };
    use crate::notifier::Notifier;
    use crate::tray::{
        menu_items, MenuItem, IDLE_TICK_MS, TIMER_IDLE, TRAY_ICON_ID, WM_APP_STATUS, WM_APP_TRAY,
        WM_TIMER, WM_WTSSESSION_CHANGE,
    };
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::io::{FromRawHandle, RawHandle};
    use std::path::PathBuf;
    use std::ptr;

    /// An opaque Win32 handle (`HWND`, `HANDLE`, `HKEY`, `HICON`, `HMENU`).
    type Handle = *mut c_void;

    const NULL: Handle = ptr::null_mut();
    const INVALID_HANDLE_VALUE: Handle = usize::MAX as Handle;

    // ---- constants (from the Windows SDK headers) --------------------------

    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FILE_SHARE_READ: u32 = 0x1;
    const FILE_SHARE_WRITE: u32 = 0x2;
    const OPEN_EXISTING: u32 = 3;
    const CREATE_NEW: u32 = 1;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
    /// `MOVEFILE_REPLACE_EXISTING`: `MoveFileExW` overwrites the destination.
    const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
    /// `MOVEFILE_WRITE_THROUGH`: the move does not return until it is on disk.
    const MOVEFILE_WRITE_THROUGH: u32 = 0x8;

    const ENABLE_ECHO_INPUT: u32 = 0x0004;

    const ERROR_SHARING_VIOLATION: u32 = 32;
    const ERROR_ALREADY_EXISTS: u32 = 183;
    /// `ERROR_FILE_NOT_FOUND` as the `LSTATUS` (i32) the registry functions return.
    const ERROR_FILE_NOT_FOUND_STATUS: i32 = 2;

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;

    const SDDL_REVISION_1: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;

    /// `D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)` — the owner-only descriptor from
    /// `docs/DEVIATIONS.md` D14: the creating user, `SYSTEM` and `Administrators`,
    /// and no inheritance from a shared or synced directory.
    const PRIVATE_SDDL: &str = "D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)";

    const GWLP_USERDATA: i32 = -21;
    const HWND_MESSAGE: Handle = -3isize as Handle;

    /// `WTS_CURRENT_SESSION`.
    const WTS_CURRENT_SESSION: u32 = 0xFFFF_FFFF;
    /// `WTSSessionInfoEx` (`WTS_INFO_CLASS`).
    const WTS_SESSION_INFO_EX: u32 = 25;
    /// `WTS_SESSIONSTATE_LOCK` / `WTS_SESSIONSTATE_UNLOCK` (`SessionFlags`).
    const WTS_SESSIONSTATE_LOCK: i32 = 0;
    const WTS_SESSIONSTATE_UNLOCK: i32 = 1;

    const WM_DESTROY: u32 = 0x0002;
    const WM_NCDESTROY: u32 = 0x0082;
    const WM_CLOSE: u32 = 0x0010;

    /// `CTRL_C_EVENT` / `CTRL_BREAK_EVENT` / `CTRL_CLOSE_EVENT`.
    const CTRL_C_EVENT: u32 = 0;
    const CTRL_BREAK_EVENT: u32 = 1;
    const CTRL_CLOSE_EVENT: u32 = 2;
    const WM_NULL: u32 = 0x0000;
    const WM_LBUTTONUP: u32 = 0x0202;
    const WM_LBUTTONDBLCLK: u32 = 0x0203;
    const WM_RBUTTONUP: u32 = 0x0205;

    const MF_STRING: u32 = 0x0000;
    const MF_SEPARATOR: u32 = 0x0800;
    const MF_GRAYED: u32 = 0x0001;
    const MF_CHECKED: u32 = 0x0008;
    const TPM_RIGHTBUTTON: u32 = 0x0002;
    const TPM_RETURNCMD: u32 = 0x0100;

    const NIM_ADD: u32 = 0;
    const NIM_MODIFY: u32 = 1;
    const NIM_DELETE: u32 = 2;
    const NIF_MESSAGE: u32 = 0x1;
    const NIF_ICON: u32 = 0x2;
    const NIF_TIP: u32 = 0x4;

    const NOTIFY_FOR_THIS_SESSION: u32 = 0;

    const HKEY_CURRENT_USER: Handle = 0x8000_0001u32 as usize as Handle;
    const KEY_QUERY_VALUE: u32 = 0x0001;
    const KEY_SET_VALUE: u32 = 0x0002;
    const REG_SZ: u32 = 1;

    const SW_SHOWNORMAL: i32 = 1;

    // ---- imports -----------------------------------------------------------

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            attributes: *const SecurityAttributes,
            disposition: u32,
            flags: u32,
            template: Handle,
        ) -> Handle;
        fn CloseHandle(handle: Handle) -> i32;
        fn GetLastError() -> u32;
        fn AttachConsole(process_id: u32) -> i32;
        fn GetStdHandle(which: u32) -> Handle;
        fn SetStdHandle(which: u32, handle: Handle) -> i32;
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
        fn CreateMutexW(attributes: *const c_void, owner: i32, name: *const u16) -> Handle;
        fn GetModuleHandleW(name: *const u16) -> Handle;
        fn GetTickCount64() -> u64;
    }

    #[link(name = "user32")]
    extern "system" {
        fn RegisterClassW(class: *const WndClassW) -> u16;
        fn CreateWindowExW(
            ex_style: u32,
            class_name: *const u16,
            window_name: *const u16,
            style: u32,
            x: i32,
            y: i32,
            width: i32,
            height: i32,
            parent: Handle,
            menu: Handle,
            instance: Handle,
            param: *mut c_void,
        ) -> Handle;
        fn DestroyWindow(hwnd: Handle) -> i32;
        fn DefWindowProcW(hwnd: Handle, msg: u32, wparam: usize, lparam: isize) -> isize;
        fn GetMessageW(msg: *mut Msg, hwnd: Handle, min: u32, max: u32) -> i32;
        fn TranslateMessage(msg: *const Msg) -> i32;
        fn DispatchMessageW(msg: *const Msg) -> isize;
        fn PostQuitMessage(code: i32);
        fn PostMessageW(hwnd: Handle, msg: u32, wparam: usize, lparam: isize) -> i32;
        fn SetTimer(hwnd: Handle, id: usize, timeout: u32, callback: *const c_void) -> usize;
        fn KillTimer(hwnd: Handle, id: usize) -> i32;
        fn LoadIconW(instance: Handle, name: *const u16) -> Handle;
        fn CreatePopupMenu() -> Handle;
        fn AppendMenuW(menu: Handle, flags: u32, item: usize, text: *const u16) -> i32;
        fn DestroyMenu(menu: Handle) -> i32;
        fn TrackPopupMenu(
            menu: Handle,
            flags: u32,
            x: i32,
            y: i32,
            reserved: i32,
            hwnd: Handle,
            rect: *const c_void,
        ) -> i32;
        fn SetForegroundWindow(hwnd: Handle) -> i32;
        fn GetCursorPos(point: *mut Point) -> i32;
        fn GetLastInputInfo(info: *mut LastInputInfo) -> i32;
    }

    #[link(name = "user32")]
    extern "system" {
        fn FindWindowExW(
            parent: Handle,
            after: Handle,
            class: *const u16,
            title: *const u16,
        ) -> Handle;
    }

    #[cfg(target_pointer_width = "64")]
    #[link(name = "user32")]
    extern "system" {
        fn SetWindowLongPtrW(hwnd: Handle, index: i32, value: isize) -> isize;
        fn GetWindowLongPtrW(hwnd: Handle, index: i32) -> isize;
    }

    #[cfg(target_pointer_width = "32")]
    #[link(name = "user32")]
    extern "system" {
        fn SetWindowLongW(hwnd: Handle, index: i32, value: i32) -> i32;
        fn GetWindowLongW(hwnd: Handle, index: i32) -> i32;
    }

    #[link(name = "shell32")]
    extern "system" {
        fn Shell_NotifyIconW(message: u32, data: *const NotifyIconDataW) -> i32;
        fn ShellExecuteW(
            hwnd: Handle,
            operation: *const u16,
            file: *const u16,
            parameters: *const u16,
            directory: *const u16,
            show: i32,
        ) -> isize;
    }

    #[link(name = "crypt32")]
    extern "system" {
        fn CryptProtectData(
            data_in: *const DataBlob,
            description: *const u16,
            entropy: *const DataBlob,
            reserved: *mut c_void,
            prompt: *mut c_void,
            flags: u32,
            data_out: *mut DataBlob,
        ) -> i32;
        fn CryptUnprotectData(
            data_in: *const DataBlob,
            description: *mut *mut u16,
            entropy: *const DataBlob,
            reserved: *mut c_void,
            prompt: *mut c_void,
            flags: u32,
            data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl: *const u16,
            revision: u32,
            descriptor: *mut *mut c_void,
            size: *mut u32,
        ) -> i32;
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
        fn GetFileSecurityW(
            file_name: *const u16,
            information: u32,
            descriptor: *mut c_void,
            length: u32,
            length_needed: *mut u32,
        ) -> i32;
        fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor: *mut c_void,
            revision: u32,
            information: u32,
            text: *mut *mut u16,
            text_length: *mut u32,
        ) -> i32;
    }

    #[link(name = "wtsapi32")]
    extern "system" {
        fn WTSRegisterSessionNotification(hwnd: Handle, flags: u32) -> i32;
        fn WTSUnRegisterSessionNotification(hwnd: Handle) -> i32;
        fn WTSQuerySessionInformationW(
            server: Handle,
            session: u32,
            info_class: u32,
            buffer: *mut *mut u16,
            bytes: *mut u32,
        ) -> i32;
        fn WTSFreeMemory(memory: *mut c_void);
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(memory: *mut c_void) -> *mut c_void;
        fn GetCurrentProcessId() -> u32;
        fn ProcessIdToSessionId(process: u32, session: *mut u32) -> i32;
        fn MoveFileExW(existing: *const u16, new_name: *const u16, flags: u32) -> i32;
    }

    // ---- structures --------------------------------------------------------

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        descriptor: *const c_void,
        inherit_handle: i32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct Point {
        x: i32,
        y: i32,
    }

    #[repr(C)]
    struct Msg {
        hwnd: Handle,
        message: u32,
        w_param: usize,
        l_param: isize,
        time: u32,
        point: Point,
    }

    #[repr(C)]
    struct WndClassW {
        style: u32,
        window_proc: Option<unsafe extern "system" fn(Handle, u32, usize, isize) -> isize>,
        class_extra: i32,
        window_extra: i32,
        instance: Handle,
        icon: Handle,
        cursor: Handle,
        background: Handle,
        menu_name: *const u16,
        class_name: *const u16,
    }

    #[repr(C)]
    struct LastInputInfo {
        cb_size: u32,
        dw_time: u32,
    }

    /// `NOTIFYICONDATAW` (Vista+ layout). `cb_size` is set to
    /// `size_of::<NotifyIconDataW>()`, which is what `Shell_NotifyIconW` expects.
    #[repr(C)]
    struct NotifyIconDataW {
        cb_size: u32,
        hwnd: Handle,
        id: u32,
        flags: u32,
        callback_message: u32,
        icon: Handle,
        tip: [u16; 128],
        state: u32,
        state_mask: u32,
        info: [u16; 256],
        timeout_or_version: u32,
        info_title: [u16; 64],
        info_flags: u32,
        guid: [u8; 16],
        balloon_icon: Handle,
    }

    impl NotifyIconDataW {
        fn new(hwnd: Handle) -> NotifyIconDataW {
            NotifyIconDataW {
                cb_size: std::mem::size_of::<NotifyIconDataW>() as u32,
                hwnd,
                id: TRAY_ICON_ID,
                flags: 0,
                callback_message: WM_APP_TRAY,
                icon: NULL,
                tip: [0; 128],
                state: 0,
                state_mask: 0,
                info: [0; 256],
                timeout_or_version: 0,
                info_title: [0; 64],
                info_flags: 0,
                guid: [0; 16],
                balloon_icon: NULL,
            }
        }

        fn set_tip(&mut self, text: &str) {
            let units: Vec<u16> = text.encode_utf16().take(self.tip.len() - 1).collect();
            self.tip = [0; 128];
            self.tip[..units.len()].copy_from_slice(&units);
        }
    }

    // ---- helpers -----------------------------------------------------------

    fn wide(text: &str) -> Vec<u16> {
        let mut out: Vec<u16> = text.encode_utf16().collect();
        out.push(0);
        out
    }

    fn last_error(what: &'static str) -> Error {
        Error::io(what, io::Error::last_os_error())
    }

    // ---- idle time ---------------------------------------------------------

    /// How long the session has been idle, from `GetLastInputInfo`.
    ///
    /// `dwTime` is a 32-bit tick count that wraps every ~49.7 days, so the
    /// difference is taken modulo 2^32 against the 64-bit tick counter.
    pub fn session_idle() -> Option<Duration> {
        let mut info = LastInputInfo {
            cb_size: std::mem::size_of::<LastInputInfo>() as u32,
            dw_time: 0,
        };
        // SAFETY: `info` is a live, fully initialised LASTINPUTINFO whose `cb_size`
        // field is set to its own size, which is what the API requires.
        if unsafe { GetLastInputInfo(&mut info) } == 0 {
            return None;
        }
        // SAFETY: no arguments; GetTickCount64 reads the system tick counter.
        let ticks = unsafe { GetTickCount64() };
        let elapsed = ticks.wrapping_sub(u64::from(info.dw_time)) & 0xFFFF_FFFF;
        Some(Duration::from_millis(elapsed))
    }

    // ---- DPAPI -------------------------------------------------------------

    /// Wrap `plain` with `CryptProtectData` for the current user.
    ///
    /// No `CRYPTPROTECT_LOCAL_MACHINE`: the blob must be unreadable by other
    /// accounts, which is the whole point of the tier. `CRYPTPROTECT_UI_FORBIDDEN`
    /// keeps a logon helper from ever showing a dialog.
    pub fn dpapi_protect(plain: &[u8]) -> Result<Vec<u8>> {
        let length = u32::try_from(plain.len())
            .map_err(|_| Error::io("wrapping the store key", io::Error::other("too long")))?;
        let input = DataBlob {
            cb_data: length,
            pb_data: plain.as_ptr().cast_mut(),
        };
        let mut output = DataBlob::default();
        // SAFETY: `input` describes the live `plain` slice for the duration of the
        // call; `output` is a valid out-parameter that DPAPI fills with a buffer it
        // allocated with LocalAlloc, which we copy out and LocalFree below.
        let ok = unsafe {
            CryptProtectData(
                &input,
                ptr::null(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if ok == 0 {
            return Err(last_error("wrapping the store key with DPAPI"));
        }
        // SAFETY: on success DPAPI returned a buffer of `output.cb_data` bytes that
        // we own; it is copied into a Vec and then released with LocalFree, which
        // is the documented owner of that allocation.
        let bytes = unsafe {
            let bytes = if output.pb_data.is_null() || output.cb_data == 0 {
                Vec::new()
            } else {
                std::slice::from_raw_parts(output.pb_data, output.cb_data as usize).to_vec()
            };
            LocalFree(output.pb_data.cast());
            bytes
        };
        Ok(bytes)
    }

    /// Unwrap a blob produced by [`dpapi_protect`]; the plaintext is wiped on drop.
    pub fn dpapi_unprotect(cipher: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let length = u32::try_from(cipher.len())
            .map_err(|_| Error::io("unwrapping the store key", io::Error::other("too long")))?;
        let input = DataBlob {
            cb_data: length,
            pb_data: cipher.as_ptr().cast_mut(),
        };
        let mut output = DataBlob::default();
        let mut description: *mut u16 = ptr::null_mut();
        // SAFETY: `input` describes the live `cipher` slice; `output` and
        // `description` are valid out-parameters. DPAPI allocates both with
        // LocalAlloc; both are released below.
        let ok = unsafe {
            CryptUnprotectData(
                &input,
                &mut description,
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if ok == 0 {
            return Err(last_error("unwrapping the store key with DPAPI"));
        }
        // SAFETY: on success both out-parameters are either NULL or point at
        // LocalAlloc'd buffers we own. The data is copied into a `Zeroizing` Vec
        // and both allocations are released exactly once.
        let plain = unsafe {
            let plain = if output.pb_data.is_null() || output.cb_data == 0 {
                Zeroizing::new(Vec::new())
            } else {
                Zeroizing::new(
                    std::slice::from_raw_parts(output.pb_data, output.cb_data as usize).to_vec(),
                )
            };
            // REVIEW-R3 R3-4 / SECURITY-R3 R3-L-01: the plaintext contains the
            // 32-byte store key. Wiping the `Zeroizing` copy is not enough — DPAPI's
            // own allocation is about to be freed with the key still in it, and it
            // stays in the heap until the allocator reuses the block (pagefile and
            // hibernation exposure). Zero it first, through a volatile write.
            if !output.pb_data.is_null() {
                for offset in 0..output.cb_data as usize {
                    core::ptr::write_volatile(output.pb_data.add(offset), 0);
                }
            }
            LocalFree(output.pb_data.cast());
            if !description.is_null() {
                LocalFree(description.cast());
            }
            plain
        };
        Ok(plain)
    }

    // ---- private file ------------------------------------------------------

    /// Create `path` with the owner-only DACL and write `bytes` into it.
    ///
    /// The file is created next to the target and moved into place
    /// (`MoveFileExW(.., MOVEFILE_REPLACE_EXISTING)`), so a crash can never leave a
    /// truncated blob at the final path and a re-enrol can never destroy the
    /// previous enrolment before the new one exists (REVIEW-R3 R3-7).
    ///
    /// The temp file is created with `CREATE_NEW` so the owner-only DACL really
    /// applies: a security descriptor passed to `CreateFileW` is only used when the
    /// file is created, so an existing file could keep a looser DACL.
    pub fn write_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
        let mut temp_name = path.as_os_str().to_os_string();
        temp_name.push(".tmp");
        let temp = std::path::PathBuf::from(temp_name);
        let _ = std::fs::remove_file(&temp);
        let name = wide(&temp.to_string_lossy());
        let sddl = wide(PRIVATE_SDDL);
        let mut descriptor: *mut c_void = ptr::null_mut();
        let mut size = 0u32;
        // SAFETY: `sddl` is a NUL-terminated UTF-16 string and both out-parameters
        // are valid; the returned descriptor is ours and released with LocalFree.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                &mut size,
            )
        };
        if ok == 0 {
            return Err(last_error("building the owner-only DACL"));
        }
        let attributes = SecurityAttributes {
            n_length: std::mem::size_of::<SecurityAttributes>() as u32,
            descriptor: descriptor.cast(),
            inherit_handle: 0,
        };
        // SAFETY: `name` is NUL-terminated and outlives the call; `attributes`
        // lives on the stack for the call and its descriptor is valid until it is
        // freed below.
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                &attributes,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                NULL,
            )
        };
        // SAFETY: the descriptor came from a successful conversion and is not used
        // again; LocalFree is its documented release.
        unsafe {
            LocalFree(descriptor);
        }
        if handle == INVALID_HANDLE_VALUE {
            return Err(last_error("creating the DPAPI unlock blob"));
        }
        // SAFETY: `handle` is a valid, owned kernel handle and the `File` becomes
        // its sole owner, so it is closed exactly once when `file` drops.
        let mut file = unsafe { std::fs::File::from_raw_handle(handle as RawHandle) };
        use std::io::Write;
        let written = file
            .write_all(bytes)
            .map_err(|error| Error::io("writing the DPAPI unlock blob", error))
            .and_then(|()| {
                file.sync_all()
                    .map_err(|error| Error::io("flushing the DPAPI unlock blob", error))
            });
        drop(file);
        if let Err(error) = written {
            let _ = std::fs::remove_file(&temp);
            return Err(error);
        }
        // SAFETY: both names are NUL-terminated and outlive the call; the flag is
        // the documented "replace an existing file" one.
        let moved = unsafe {
            MoveFileExW(
                wide(&temp.to_string_lossy()).as_ptr(),
                wide(&path.to_string_lossy()).as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if moved == 0 {
            let error = last_error("moving the DPAPI unlock blob into place");
            let _ = std::fs::remove_file(&temp);
            return Err(error);
        }
        Ok(())
    }

    /// The DACL of `path` as SDDL.
    ///
    /// Used by the tests to prove that [`write_private_file`] really applied the
    /// owner-only descriptor, and by any future audit path (`docs/DEVIATIONS.md`
    /// D14).
    pub fn file_dacl_sddl(path: &Path) -> Result<String> {
        let name = wide(&path.to_string_lossy());
        let mut needed = 0u32;
        // SAFETY: a NULL buffer with length 0 asks for the required size only.
        unsafe {
            GetFileSecurityW(
                name.as_ptr(),
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                0,
                &mut needed,
            );
        }
        if needed == 0 {
            return Err(last_error("reading the file's DACL"));
        }
        let mut buffer = vec![0u8; needed as usize];
        // SAFETY: `buffer` is `needed` bytes, exactly what the previous call asked
        // for, and the descriptor is written into it.
        let ok = unsafe {
            GetFileSecurityW(
                name.as_ptr(),
                DACL_SECURITY_INFORMATION,
                buffer.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err(last_error("reading the file's DACL"));
        }
        let mut text: *mut u16 = ptr::null_mut();
        let mut text_len = 0u32;
        // SAFETY: `buffer` holds a valid security descriptor; both out-parameters
        // are valid and the returned string is owned by us until LocalFree.
        let ok = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                buffer.as_mut_ptr().cast(),
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut text,
                &mut text_len,
            )
        };
        if ok == 0 || text.is_null() {
            return Err(last_error("rendering the file's DACL"));
        }
        // SAFETY: on success the API returned a NUL-terminated UTF-16 string of
        // `text_len` characters (terminator included) that we now own; it is copied
        // out and then released with LocalFree.
        let sddl = unsafe {
            let slice = std::slice::from_raw_parts(text, text_len as usize);
            let end = slice
                .iter()
                .position(|&unit| unit == 0)
                .unwrap_or(slice.len());
            let sddl = String::from_utf16_lossy(&slice[..end]);
            LocalFree(text.cast());
            sddl
        };
        Ok(sddl)
    }

    // ---- single instance ---------------------------------------------------

    /// The single-instance mutex, held for the lifetime of the process.
    #[derive(Debug)]
    pub struct SingleInstance {
        handle: Handle,
    }

    impl SingleInstance {
        /// Create (and hold) the named mutex; [`Error::AlreadyRunning`] if another
        /// process already holds it.
        ///
        /// The mutex is not *owned* (`bInitialOwner = FALSE`): holding the handle is
        /// enough to keep the name alive, and a mutex we never wait on cannot be
        /// abandoned.
        pub fn acquire(name: &str) -> Result<SingleInstance> {
            let wide_name = wide(name);
            // SAFETY: `wide_name` is NUL-terminated and outlives the call; the
            // remaining arguments are the documented ones for an unnamed-DACL
            // mutex that we do not own.
            let handle = unsafe { CreateMutexW(ptr::null(), 0, wide_name.as_ptr()) };
            if handle == NULL {
                return Err(last_error("creating the single-instance mutex"));
            }
            // SAFETY: no arguments; GetLastError reads this thread's last error,
            // which CreateMutexW just set.
            let error = unsafe { GetLastError() };
            if error == ERROR_ALREADY_EXISTS {
                // SAFETY: `handle` is a valid handle we own and will not use again.
                unsafe {
                    CloseHandle(handle);
                }
                return Err(Error::AlreadyRunning);
            }
            Ok(SingleInstance { handle })
        }
    }

    impl Drop for SingleInstance {
        fn drop(&mut self) {
            // SAFETY: `handle` came from CreateMutexW, is still open, and is not
            // used again: Drop runs once.
            unsafe {
                CloseHandle(self.handle);
            }
        }
    }

    // ---- console -----------------------------------------------------------

    const STD_INPUT_HANDLE: u32 = 0xFFFF_FFF6; // (DWORD)-10
    const STD_OUTPUT_HANDLE: u32 = 0xFFFF_FFF5; // (DWORD)-11
    const STD_ERROR_HANDLE: u32 = 0xFFFF_FFF4; // (DWORD)-12
    /// `((DWORD)-1)`: the console of the parent process.
    const ATTACH_PARENT_PROCESS: u32 = 0xFFFF_FFFF;
    /// `ERROR_ACCESS_DENIED`: `AttachConsole` sets it when this process already
    /// has a console, which counts as success for [`attach_parent`].
    const ERROR_ACCESS_DENIED: u32 = 5;

    /// Attach to the launching terminal and make `print!`/`eprintln!` reach it
    /// (the implementation of [`super::console::attach_parent`], which the GUI
    /// binaries call before their first write).
    ///
    /// The save/restore is not decoration: `AttachConsole` *replaces* the
    /// standard handles with console handles even when they were valid pipes
    /// (measured on Windows 11 build 28000), which would silently kill every
    /// redirected `--help`/`--once` output.
    pub fn attach_parent() -> bool {
        // SAFETY: argument-only Win32 calls with the documented shapes; the
        // handles they return are process-owned standard/console handles and
        // are deliberately kept for the process lifetime (the filled handles
        // *are* the standard handles afterwards).
        unsafe {
            // Save whatever the launcher left us before attaching: a pipe or
            // file handed over by `cmd /c`, a test harness or a script must
            // keep working after the attach.
            let saved_in = GetStdHandle(STD_INPUT_HANDLE);
            let saved_out = GetStdHandle(STD_OUTPUT_HANDLE);
            let saved_err = GetStdHandle(STD_ERROR_HANDLE);
            let attached =
                AttachConsole(ATTACH_PARENT_PROCESS) != 0 || GetLastError() == ERROR_ACCESS_DENIED;
            restore_or_fill(STD_INPUT_HANDLE, saved_in, CONIN, attached);
            restore_or_fill(STD_OUTPUT_HANDLE, saved_out, CONOUT, attached);
            restore_or_fill(STD_ERROR_HANDLE, saved_err, CONOUT, attached);
            attached
        }
    }

    /// Put `saved` back if the launcher gave the stream one; otherwise point the
    /// stream at the attached console's device so `print!`/`eprintln!` have
    /// somewhere to go. Both branches are no-ops without an attached console.
    fn restore_or_fill(which: u32, saved: Handle, device: &str, attached: bool) {
        // SAFETY: `which` is one of the three standard-handle ids, `device`
        // outlives the call, and the handles are process-owned.
        unsafe {
            if saved != NULL && saved != INVALID_HANDLE_VALUE {
                SetStdHandle(which, saved);
            } else if attached {
                let name = wide(device);
                // A sharing open on purpose: the passphrase prompt opens
                // `CONIN$` exclusively (`Console::open`), and a held exclusive
                // share here would make every prompt report "another prompt
                // holds the console".
                let opened = open_device_shared(&name);
                if opened != NULL && opened != INVALID_HANDLE_VALUE {
                    SetStdHandle(which, opened);
                }
            }
        }
    }

    /// `CreateFileW` with sharing on a console device (see [`restore_or_fill`]).
    fn open_device_shared(name: &[u16]) -> Handle {
        // SAFETY: `name` is NUL-terminated and outlives the call; the rest are
        // the documented arguments for opening a console device with sharing.
        unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                ptr::null(),
                OPEN_EXISTING,
                0,
                NULL,
            )
        }
    }

    /// An open console: `CONIN$` for input, `CONOUT$` for the prompt text.
    ///
    /// `dwShareMode = 0` is the documented prompt lock (`docs/WINDOWS-MAPPING.md`
    /// §3.2); on Windows 11 build 28000 the console device ignores it (measured by
    /// the CLI crate), so the retry loop is a best-effort serialisation, not a
    /// guarantee.
    #[derive(Debug)]
    pub struct Console {
        input: Handle,
        output: Handle,
    }

    const CONIN: &str = "CONIN$";
    const CONOUT: &str = "CONOUT$";
    const LOCK_RETRY_INTERVAL_MS: u64 = 100;
    const LOCK_RETRY_ATTEMPTS: u32 = 100;

    impl Console {
        /// Open the console, retrying while another prompt holds it.
        pub fn open() -> Result<Console> {
            let mut attempt = 0u32;
            loop {
                match open_console_once() {
                    Ok(console) => return Ok(console),
                    Err(Error::Io { source, .. })
                        if source.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32)
                            && attempt + 1 < LOCK_RETRY_ATTEMPTS =>
                    {
                        attempt += 1;
                        std::thread::sleep(Duration::from_millis(LOCK_RETRY_INTERVAL_MS));
                    }
                    Err(Error::Io { source, .. })
                        if source.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32) =>
                    {
                        return Err(Error::Console("another prompt holds the console"));
                    }
                    Err(other) => return Err(other),
                }
            }
        }

        /// Write prompt text to the console (never to a redirected stdout).
        pub fn write(&self, text: &str) -> Result<()> {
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
                    return Err(last_error("writing to the console"));
                }
                if written == 0 {
                    return Err(Error::io(
                        "writing to the console",
                        io::Error::other("WriteConsoleW reported zero characters"),
                    ));
                }
                done += written as usize;
            }
            Ok(())
        }

        /// Clear `ENABLE_ECHO_INPUT`; the returned guard restores the mode.
        pub fn mute_echo(&self) -> Result<EchoGuard> {
            let mut mode = 0u32;
            // SAFETY: `self.input` is a live console handle and `mode` is a valid
            // out-parameter.
            if unsafe { GetConsoleMode(self.input, &mut mode) } == 0 {
                return Err(last_error("reading the console mode"));
            }
            // SAFETY: same handle, and `mode` came from GetConsoleMode, so clearing
            // one documented bit yields a mode the console accepts.
            if unsafe { SetConsoleMode(self.input, mode & !ENABLE_ECHO_INPUT) } == 0 {
                return Err(last_error("disabling console echo"));
            }
            Ok(EchoGuard {
                handle: self.input,
                mode,
            })
        }

        /// Read one line (at most `max` UTF-16 units), including its CRLF.
        ///
        /// SECURITY-R5 W-5: the UTF-16 read buffer, the UTF-8 result and the
        /// per-character scratch are all `Zeroizing`, so no passphrase copy is
        /// left on the heap or the stack (the R4-06 class, this time in the
        /// key-holding process).
        pub fn read_line(&mut self, max: usize) -> Result<Zeroizing<Vec<u8>>> {
            if max == 0 {
                return Err(Error::InputTooLong);
            }
            let mut buffer: Zeroizing<Vec<u16>> = Zeroizing::new(vec![0u16; max]);
            let mut read = 0u32;
            // SAFETY: `buffer` is a live `max`-element allocation, `read` is a valid
            // out-parameter and `self.input` is a live console handle.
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
                return Err(last_error("reading from the console"));
            }
            let read = read as usize;
            if read == 0 {
                return Err(Error::InputClosed);
            }
            decode_console_units(&mut buffer, read)
        }
    }

    impl Drop for Console {
        fn drop(&mut self) {
            // SAFETY: both handles came from CreateFileW, are still open, and are
            // not used again: Drop runs once.
            unsafe {
                CloseHandle(self.input);
                CloseHandle(self.output);
            }
        }
    }

    fn open_console_once() -> Result<Console> {
        let input = open_device(CONIN)?;
        match open_device(CONOUT) {
            Ok(output) => Ok(Console { input, output }),
            Err(error) => {
                // SAFETY: `input` was opened just above and is not stored anywhere.
                unsafe {
                    CloseHandle(input);
                }
                Err(error)
            }
        }
    }

    fn open_device(name: &str) -> Result<Handle> {
        let wide_name = wide(name);
        // SAFETY: `wide_name` is NUL-terminated and outlives the call; the rest are
        // the documented arguments for opening a console device (`dwShareMode = 0`,
        // `OPEN_EXISTING`, no template, no security attributes).
        let handle = unsafe {
            CreateFileW(
                wide_name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                ptr::null(),
                OPEN_EXISTING,
                0,
                NULL,
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            // SAFETY: no arguments; GetLastError reads this thread's error, which
            // CreateFileW just set.
            let code = unsafe { GetLastError() };
            if code == ERROR_SHARING_VIOLATION {
                return Err(Error::io(
                    "opening the console",
                    io::Error::from_raw_os_error(code as i32),
                ));
            }
            return Err(Error::Console("no console is attached to this process"));
        }
        Ok(handle)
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
            // lives (it is borrowed from the `Console` that created it) and `mode`
            // came from GetConsoleMode.
            unsafe {
                SetConsoleMode(self.handle, self.mode);
            }
        }
    }

    /// Ignores Ctrl-C / Ctrl-Break while a prompt is on screen, so an interrupted
    /// prompt can never leave the console in no-echo mode.
    #[derive(Debug)]
    pub struct CtrlCGuard {
        installed: bool,
    }

    // SAFETY: this is the `PHANDLER_ROUTINE` the CRT/console will call from a
    // system thread. It reads no state, calls nothing, and returns 1 ("handled"),
    // so it is re-entrant and cannot fault whatever the console is doing.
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

    // ---- tray window -------------------------------------------------------

    const WINDOW_CLASS: &str = "wsecret-session-tray";

    /// Everything the window procedure needs, stored in `GWLP_USERDATA`.
    struct WindowContext {
        events: Box<dyn WindowEvents>,
        with_tray: bool,
        /// What the flyout is showing (names only — never a secret).
        panel: crate::panel::PanelModel,
        /// The flyout window, created on first use.
        panel_hwnd: Handle,
        /// Whether a WTS-**verified** lock was observed (SECURITY-R3 R3-H-01 for the
        /// existence of the check, SECURITY-R4 R4-02 for the "verified" part: a
        /// posted lock message must not arm this latch, or a posted lock+unlock pair
        /// re-pushes the keys).
        saw_lock: bool,
        /// Whether the forged-notification warning was already logged, so a
        /// message flood cannot turn into a balloon-notification flood.
        warned_forgery: bool,
    }

    // SAFETY: this is the `WNDPROC` registered for `WINDOW_CLASS` on this thread.
    // Every argument comes from the message being dispatched; the only state it
    // touches is the `WindowContext` in `GWLP_USERDATA`, which `run_window` keeps
    // alive for exactly as long as the window exists (single-threaded, so the
    // `&mut` borrow is exclusive).
    unsafe extern "system" fn window_proc(
        hwnd: Handle,
        msg: u32,
        wparam: usize,
        lparam: isize,
    ) -> isize {
        // SAFETY: `hwnd` is the window this procedure was registered for. The
        // pointer was stored by `run_window` and is cleared (by destroying the
        // window) before the box is freed, so a non-null value is a live
        // `WindowContext` for as long as the message loop runs.
        let context = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *mut WindowContext;
        if context.is_null() {
            // Messages that arrive before `run_window` stored the context.
            // SAFETY: forwarding to the default handler with the arguments we were
            // given is always valid.
            return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
        }
        // SAFETY: see above — the pointer is live and uniquely borrowed by the
        // message loop (single-threaded), so a `&mut` is exclusive.
        let context = unsafe { &mut *context };
        match msg {
            WM_WTSSESSION_CHANGE => {
                // SECURITY-R3 R3-H-01 / SECURITY-R4 R4-02: Win32 has no message
                // authentication, so any same-user process can post this message. A
                // forged `WTS_SESSION_UNLOCK` used to push the keys with no user
                // gesture, and a forged LOCK+UNLOCK *pair* still did after R3,
                // because the forged LOCK armed the "a lock was seen" latch. Three
                // checks now stand in the way:
                //
                //   1. the notification must name *our* session (`lParam`);
                //   2. an unlock is only acted on when the OS says the session is
                //      really unlocked, and a lock was observed first;
                //   3. that latch is only armed by a lock the OS confirms
                //      (`machine::arms_lock_latch`), so the forged pair fails.
                //
                // Evictions are always accepted: removing keys is the safe
                // direction, and refusing a real lock would be the worse failure.
                if let Some(event) = Event::from_wts(wparam as u32) {
                    let message_session = lparam as u32;
                    // SECURITY-R5 SA-8: **not** `unwrap_or(0)`. A failed query used to
                    // read as "our session is 0", which a forged `lParam = 0` matched
                    // exactly; the `Option` makes the notification unconfirmable
                    // instead (refused for an unlock, still taken for an eviction).
                    let own_session = own_session_id();
                    // Asked for both directions: an unlock needs it to accept, a lock
                    // needs it to arm the latch.
                    let locked_now = match event {
                        Event::SessionUnlocked | Event::Lock => session_is_locked(),
                        _ => None,
                    };
                    if machine::accept_session_notification(
                        event,
                        message_session,
                        own_session,
                        locked_now,
                        context.saw_lock,
                    ) {
                        if event.is_eviction() {
                            // SECURITY-R4 R4-02: a WTS-verified lock, and only that.
                            context.saw_lock = machine::arms_lock_latch(event, locked_now);
                        }
                        context.events.on_session_event(event);
                    } else if !context.warned_forgery {
                        context.warned_forgery = true;
                        context.events.on_warning(
                            "ignored a session notification that does not match this session's \
                             real state (another process can post window messages; see \
                             docs/RUNBOOK.md §7)",
                        );
                    }
                }
                0
            }
            WM_TIMER => {
                if wparam == TIMER_IDLE {
                    context.events.on_timer();
                } else if wparam == TIMER_CLIPBOARD {
                    context.events.on_clipboard_timer();
                }
                0
            }
            WM_APP_STATUS => {
                refresh_tooltip(hwnd, context);
                // SECURITY-R5 SA-9: only a *visible* flyout is re-filled. A hidden
                // one was already reset by `hide_panel`, and refreshing it would
                // open and unlock the store on every status post (and race a
                // running `wsecret set` for the file).
                if status_refreshes_panel(context.panel_hwnd != NULL, is_panel_visible(context)) {
                    refresh_panel(context);
                }
                0
            }
            WM_APP_TRAY => {
                // Legacy (pre-version-4) notification: lParam is the mouse message.
                match (lparam as u32) & 0xFFFF {
                    // Left click toggles the flyout (the owner's "tray app"), the
                    // right click keeps the classic context menu.
                    WM_LBUTTONUP => toggle_panel(hwnd, context),
                    WM_RBUTTONUP => {
                        let command = show_menu(hwnd, context);
                        if command != 0 {
                            context.events.on_command(command);
                        }
                    }
                    // SECURITY-R3 R3-L-05: a double-click used to launch
                    // `wsecret-app.exe` directly, which any same-user process could
                    // trigger with one `PostMessage`. The menu already offers
                    // "Open app", so the shortcut is not worth the remote control.
                    WM_LBUTTONDBLCLK => {
                        let command = show_menu(hwnd, context);
                        if command != 0 {
                            context.events.on_command(command);
                        }
                    }
                    _ => {}
                }
                0
            }
            WM_DESTROY => {
                if context.panel_hwnd != NULL {
                    // SAFETY: the panel is our window and is not used after this.
                    unsafe {
                        DestroyWindow(context.panel_hwnd);
                    }
                    context.panel_hwnd = NULL;
                }
                context.events.on_destroy();
                // REVIEW-R3 R3-17: delete the icon *before* the window handle
                // dies. `NIM_DELETE` is keyed on the (hwnd, id) pair, so doing it
                // after `DestroyWindow` relies on Explorer's own cleanup.
                if context.with_tray {
                    let mut data = NotifyIconDataW::new(hwnd);
                    data.flags = 0;
                    // SAFETY: `data` names the icon that was added for this
                    // (hwnd, id) and the handle is still live here.
                    unsafe {
                        Shell_NotifyIconW(NIM_DELETE, &data);
                    }
                }
                // SAFETY: no arguments; ends the message loop started by
                // `run_window`.
                unsafe {
                    PostQuitMessage(0);
                }
                0
            }
            // SAFETY: forwarding any message we do not handle to the default
            // handler with the arguments we were given is always valid.
            _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        }
    }

    fn refresh_tooltip(hwnd: Handle, context: &WindowContext) {
        if !context.with_tray {
            return;
        }
        let status = context.events.status();
        let mut data = NotifyIconDataW::new(hwnd);
        data.flags = NIF_TIP;
        data.set_tip(&status.tooltip());
        // SAFETY: `data` is a fully initialised NOTIFYICONDATAW whose `cb_size` is
        // its own size and whose `hwnd` is the live window; NIM_MODIFY updates the
        // icon that was added for this (hwnd, id) pair.
        unsafe {
            Shell_NotifyIconW(NIM_MODIFY, &data);
        }
    }

    /// Build the context menu from the model and run it; returns the chosen id.
    fn show_menu(hwnd: Handle, context: &WindowContext) -> u32 {
        let items = menu_items(&context.events.status(), context.events.autostart());
        // SAFETY: no arguments; CreatePopupMenu returns a menu we own.
        let menu = unsafe { CreatePopupMenu() };
        if menu == NULL {
            return 0;
        }
        for item in &items {
            append_menu_item(menu, item);
        }
        let mut point = Point::default();
        // SAFETY: `point` is a valid out-parameter for GetCursorPos.
        unsafe {
            GetCursorPos(&mut point);
            // Required by the shell: without it the menu stays on screen when the
            // user clicks elsewhere.
            SetForegroundWindow(hwnd);
        }
        // SAFETY: `menu` is a live popup menu; TPM_RETURNCMD makes the call return
        // the selected command id instead of posting WM_COMMAND, so no message is
        // sent to a window that does not handle it.
        let command = unsafe {
            TrackPopupMenu(
                menu,
                TPM_RIGHTBUTTON | TPM_RETURNCMD,
                point.x,
                point.y,
                0,
                hwnd,
                ptr::null(),
            )
        };
        // SAFETY: `menu` came from CreatePopupMenu and is not used again.
        unsafe {
            DestroyMenu(menu);
            PostMessageW(hwnd, WM_NULL, 0, 0);
        }
        u32::try_from(command).unwrap_or(0)
    }

    fn append_menu_item(menu: Handle, item: &MenuItem) {
        if item.is_separator() {
            // SAFETY: `menu` is a live popup menu; a separator takes no text.
            unsafe {
                AppendMenuW(menu, MF_SEPARATOR, 0, ptr::null());
            }
            return;
        }
        let mut flags = MF_STRING;
        if !item.enabled {
            flags |= MF_GRAYED;
        }
        if item.checked {
            flags |= MF_CHECKED;
        }
        let label = wide(&item.label);
        // SAFETY: `menu` is live and `label` is a NUL-terminated UTF-16 string that
        // outlives the call.
        unsafe {
            AppendMenuW(menu, flags, item.id as usize, label.as_ptr());
        }
    }

    // -----------------------------------------------------------------------
    // The tray panel: a narrow, tall flyout with the entry names.
    //
    // Owner request (and `docs/DEVIATIONS.md` D24): bottom-right, above the
    // taskbar, taller than wide — 300 x 460 DIP. Raw Win32 + GDI, like the rest
    // of this process: the logon helper must not link a UI toolkit.
    // -----------------------------------------------------------------------

    /// The flyout's window class.
    const PANEL_CLASS: &str = "wsecret-session-panel";

    const WM_PAINT: u32 = 0x000F;
    const WM_MOUSEMOVE: u32 = 0x0200;
    const WM_MOUSEWHEEL: u32 = 0x020A;
    const WM_KEYDOWN: u32 = 0x0100;
    const WM_ACTIVATE: u32 = 0x0006;
    const WA_INACTIVE: usize = 0;
    const VK_UP: usize = 0x26;
    const VK_DOWN: usize = 0x28;
    const VK_RETURN: usize = 0x0D;
    const VK_ESCAPE: usize = 0x1B;
    const SPI_GETWORKAREA: u32 = 0x0030;
    const SW_HIDE: i32 = 0;
    const SW_SHOW: i32 = 5;
    const WS_POPUP: u32 = 0x8000_0000;
    const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
    const WS_EX_TOPMOST: u32 = 0x0000_0008;
    const DT_LEFT: u32 = 0x0000;
    const DT_RIGHT: u32 = 0x0002;
    const DT_SINGLELINE: u32 = 0x0020;
    const DT_VCENTER: u32 = 0x0004;
    const DT_END_ELLIPSIS: u32 = 0x8000;
    /// `DT_CALCRECT`: measure the text instead of drawing it.
    const DT_CALCRECT: u32 = 0x0400;
    const DEFAULT_CHARSET: u32 = 1;
    const CLEARTYPE_QUALITY: u32 = 5;

    /// Identifier of the clipboard-clear timer.
    const TIMER_CLIPBOARD: usize = 2;

    #[repr(C)]
    struct Rect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    impl Rect {
        fn empty() -> Rect {
            Rect {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            }
        }
    }

    #[repr(C)]
    struct PaintStruct {
        hdc: Handle,
        erase: i32,
        paint: Rect,
        restore: i32,
        inc_update: i32,
        reserved: [u8; 32],
    }

    impl PaintStruct {
        fn zeroed() -> PaintStruct {
            PaintStruct {
                hdc: NULL,
                erase: 0,
                paint: Rect::empty(),
                restore: 0,
                inc_update: 0,
                reserved: [0; 32],
            }
        }
    }

    #[link(name = "user32")]
    extern "system" {
        fn GetClientRect(hwnd: Handle, rect: *mut Rect) -> i32;
        fn InvalidateRect(hwnd: Handle, rect: *const Rect, erase: i32) -> i32;
        fn ShowWindow(hwnd: Handle, command: i32) -> i32;
        fn IsWindow(hwnd: Handle) -> i32;
        fn IsWindowVisible(hwnd: Handle) -> i32;
        fn GetForegroundWindow() -> Handle;
        fn GetFocus() -> Handle;
        fn ScreenToClient(hwnd: Handle, point: *mut Point) -> i32;
        fn SetFocus(hwnd: Handle) -> Handle;
        fn SetWindowPos(
            hwnd: Handle,
            after: Handle,
            x: i32,
            y: i32,
            width: i32,
            height: i32,
            flags: u32,
        ) -> i32;
        fn BeginPaint(hwnd: Handle, paint: *mut PaintStruct) -> Handle;
        fn EndPaint(hwnd: Handle, paint: *const PaintStruct) -> i32;
        fn GetDpiForWindow(hwnd: Handle) -> u32;
        fn SystemParametersInfoW(action: u32, param: u32, data: *mut c_void, winini: u32) -> i32;
        fn LoadCursorW(instance: Handle, name: *const u16) -> Handle;
        fn SetProcessDpiAwarenessContext(value: Handle) -> i32;
        fn FillRect(dc: Handle, rect: *const Rect, brush: Handle) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {}

    // The window's own corner. `dwmapi` is part of the OS, so this adds no
    // dependency — the same call `wsecret-app`'s tray makes, copied verbatim so
    // both surfaces round the same way (`docs/UI-CRITIQUE-R6.md` §2 item 3).
    #[link(name = "dwmapi")]
    extern "system" {
        fn DwmSetWindowAttribute(
            hwnd: Handle,
            attribute: u32,
            value: *const c_void,
            size: u32,
        ) -> i32;
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn CreateSolidBrush(color: u32) -> Handle;
        fn DeleteObject(object: Handle) -> i32;
        fn GetStockObject(index: i32) -> Handle;
        fn RoundRect(
            dc: Handle,
            left: i32,
            top: i32,
            right: i32,
            bottom: i32,
            width: i32,
            height: i32,
        ) -> i32;
        fn CreateFontW(
            height: i32,
            width: i32,
            escapement: i32,
            orientation: i32,
            weight: i32,
            italic: u32,
            underline: u32,
            strike_out: u32,
            charset: u32,
            out_precision: u32,
            clip_precision: u32,
            quality: u32,
            pitch: u32,
            face: *const u16,
        ) -> Handle;
        fn SelectObject(dc: Handle, object: Handle) -> Handle;
        fn SetTextColor(dc: Handle, color: u32) -> u32;
        fn SetBkMode(dc: Handle, mode: i32) -> i32;
        fn DrawTextW(dc: Handle, text: *const u16, count: i32, rect: *mut Rect, format: u32)
            -> i32;
    }

    const HWND_TOPMOST: Handle = -1isize as Handle;
    /// `NULL_PEN`: a `RoundRect` fill without an outline.
    const NULL_PEN: i32 = 8;
    /// `DWMWA_WINDOW_CORNER_PREFERENCE`.
    const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
    /// `DWMWCP_ROUND`.
    const DWMWCP_ROUND: i32 = 2;
    /// The radius of a row band and of the window corner, in DIP: the app's
    /// `R_CONTROL` (4). One family, two surfaces (`docs/UI-CRITIQUE-R6.md` §2
    /// item 3).
    const PANEL_RADIUS: i32 = 4;

    /// Arm the clipboard-clear timer ([`wsecret_ops::clipboard::CLEAR_AFTER_MS`]).
    ///
    /// The clipboard policy itself is shared (`wsecret-ops`); the timer belongs to
    /// the window that owns the message loop. A failure is returned, never ignored
    /// (SECURITY-R5 W-6/SA-4): without the timer no 30 s clear would ever run, and
    /// the caller clears the pending copy immediately instead.
    pub fn arm_clipboard_timer(hwnd: isize) -> Result<()> {
        // SAFETY: `hwnd` is the live tray window, and a timer on it is cancelled by
        // the window's destruction. `SetTimer` replaces an existing timer with the
        // same id.
        let timer = unsafe {
            SetTimer(
                hwnd as Handle,
                TIMER_CLIPBOARD,
                wsecret_ops::clipboard::CLEAR_AFTER_MS,
                ptr::null(),
            )
        };
        if timer == 0 {
            return Err(last_error("arming the clipboard clear timer"));
        }
        Ok(())
    }

    /// The panel's scale factor (DIP -> device pixels).
    fn panel_scale(hwnd: Handle) -> i32 {
        // SAFETY: any handle is accepted; 0 means "use the system DPI".
        let dpi = unsafe { GetDpiForWindow(hwnd) };
        if dpi == 0 {
            1
        } else {
            (dpi as i32 / 96).max(1)
        }
    }

    /// Dark or light, following the personalisation setting.
    fn panel_light_theme() -> bool {
        matches!(
            registry_get_dword(
                "Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
                "AppsUseLightTheme"
            ),
            Ok(Some(1))
        )
    }

    struct Theme {
        background: u32,
        text: u32,
        muted: u32,
        hover: u32,
        selected: u32,
        border: u32,
    }

    fn panel_theme() -> Theme {
        if panel_light_theme() {
            Theme {
                background: 0x00F3_F3F3,
                text: 0x001B_1B1B,
                muted: 0x0060_6060,
                hover: 0x00E9_E9E9,
                selected: 0x00DC_DCDC,
                border: 0x00C9_C9C9,
            }
        } else {
            Theme {
                background: 0x0020_2020,
                text: 0x00F2_F2F2,
                muted: 0x009A_9A9A,
                hover: 0x002A_2A2A,
                selected: 0x0036_3636,
                border: 0x003A_3A3A,
            }
        }
    }

    fn create_font(scale: i32, size: i32, weight: i32) -> Handle {
        let face = wide("Segoe UI");
        // SAFETY: the face name is NUL-terminated and outlives the call.
        unsafe {
            CreateFontW(
                -size * scale,
                0,
                0,
                0,
                weight,
                0,
                0,
                0,
                DEFAULT_CHARSET,
                0,
                0,
                CLEARTYPE_QUALITY,
                0,
                face.as_ptr(),
            )
        }
    }

    fn fill_rect(dc: Handle, left: i32, top: i32, right: i32, bottom: i32, colour: u32) {
        // SAFETY: `dc` is a live device context; the brush is created, used and
        // deleted here.
        unsafe {
            let brush = CreateSolidBrush(colour);
            if brush != NULL {
                let rect = Rect {
                    left,
                    top,
                    right,
                    bottom,
                };
                FillRect(dc, &rect, brush);
                DeleteObject(brush);
            }
        }
    }

    /// Fill a rectangle with `PANEL_RADIUS` rounded corners — the row bands.
    ///
    /// `RoundRect` draws with the DC's current pen *and* brush, so the pen is
    /// switched to `NULL_PEN` for this fill and both originals are restored.
    fn fill_round_rect(
        dc: Handle,
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
        radius: i32,
        colour: u32,
    ) {
        // SAFETY: `dc` is a live device context; the brush and the pen are
        // selected and restored here, and the brush is deleted after use.
        unsafe {
            let brush = CreateSolidBrush(colour);
            let pen = GetStockObject(NULL_PEN);
            if brush != NULL && pen != NULL {
                let previous_brush = SelectObject(dc, brush);
                let previous_pen = SelectObject(dc, pen);
                // The last two arguments are the corner ellipse's width/height:
                // the diameter of the radius, so `PANEL_RADIUS` is the visible r4.
                RoundRect(dc, left, top, right, bottom, radius * 2, radius * 2);
                SelectObject(dc, previous_pen);
                SelectObject(dc, previous_brush);
            }
            if brush != NULL {
                DeleteObject(brush);
            }
        }
    }

    /// `DWMWA_WINDOW_CORNER_PREFERENCE = ROUND`, exactly as
    /// `crates/wsecret-app/src/tray.rs` does it.
    ///
    /// Best effort: on a build without the attribute the call fails and the flyout
    /// keeps the corner it had, which is cosmetic — nothing in the copy path or the
    /// session watch depends on it.
    fn round_panel_corner(hwnd: Handle) {
        if hwnd == NULL {
            return;
        }
        let preference = DWMWCP_ROUND;
        // SAFETY: `hwnd` is the panel this process just created; the attribute takes
        // a 4-byte integer and the size passed is exactly that.
        unsafe {
            DwmSetWindowAttribute(
                hwnd,
                DWMWA_WINDOW_CORNER_PREFERENCE,
                &preference as *const i32 as *const c_void,
                std::mem::size_of::<i32>() as u32,
            );
        }
    }

    fn draw_text(dc: Handle, text: &str, rect: &mut Rect, colour: u32) {
        draw_text_aligned(dc, text, rect, colour, DT_LEFT);
    }

    /// Draw `text` in `rect` with `align` (`DT_LEFT`/`DT_RIGHT`) added to the
    /// one-line/ellipsis format every flyout text uses.
    fn draw_text_aligned(dc: Handle, text: &str, rect: &mut Rect, colour: u32, align: u32) {
        let units = wide(text);
        // SAFETY: `dc` is live, `units` is NUL-terminated and outlives the call,
        // `rect` is writable.
        unsafe {
            SetTextColor(dc, colour);
            DrawTextW(
                dc,
                units.as_ptr(),
                (units.len() - 1) as i32,
                rect,
                align | DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS,
            );
        }
    }

    /// How wide `text` renders in the DC's current font, in physical pixels.
    ///
    /// `DrawTextW` with `DT_CALCRECT` is the only measurement GDI offers without
    /// creating a second font; it writes the box into the rect it is given.
    fn text_width(dc: Handle, text: &str) -> i32 {
        let units = wide(text);
        let mut rect = Rect {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        // SAFETY: `dc` is live, `units` is NUL-terminated, and `rect` is a writable
        // out-parameter for `DT_CALCRECT`.
        unsafe {
            DrawTextW(
                dc,
                units.as_ptr(),
                (units.len() - 1) as i32,
                &mut rect,
                DT_CALCRECT | DT_SINGLELINE,
            );
        }
        rect.right.saturating_sub(rect.left)
    }

    /// Paint one frame of the flyout from [`WindowContext::panel`].
    fn paint_panel(hwnd: Handle, context: &WindowContext) {
        let mut paint = PaintStruct::zeroed();
        // SAFETY: `paint` is a writable PAINTSTRUCT and `hwnd` is live.
        let dc = unsafe { BeginPaint(hwnd, &mut paint) };
        if dc == NULL {
            return;
        }
        // SAFETY: `dc` is live; transparent text has no background box.
        unsafe {
            SetBkMode(dc, 1);
        }
        let mut client = Rect::empty();
        // SAFETY: `client` is writable, `hwnd` is live.
        unsafe { GetClientRect(hwnd, &mut client) };
        let scale = panel_scale(hwnd);
        let theme = panel_theme();
        let panel = &context.panel;
        fill_rect(dc, 0, 0, client.right, client.bottom, theme.background);
        let pad = crate::panel::PAD * scale;

        // The app's ramp, not a second one: `BodyStrong` 14/600 for the title,
        // `Caption` 12 for the state line and the footer, `Body` 14 for the names.
        // The flyout used GDI 16/12/14, i.e. a type scale the product does not own
        // (`docs/UI-CRITIQUE-R6.md` §2 item 3).
        let title_font = create_font(scale, 14, 600);
        let small_font = create_font(scale, 12, 400);
        let body_font = create_font(scale, 14, 400);
        let radius = PANEL_RADIUS * scale;
        // SAFETY: fonts and DC are live; the original object is restored below.
        let previous = unsafe { SelectObject(dc, title_font) };
        let mut rect = Rect {
            left: pad,
            top: 12 * scale,
            right: client.right - pad,
            bottom: 20 * scale + 12 * scale,
        };
        draw_text(dc, "wsecret", &mut rect, theme.text);
        // SAFETY: the small font replaces the previous selection on the live DC.
        unsafe {
            SelectObject(dc, small_font);
        }
        let mut state_rect = Rect {
            left: pad,
            top: 34 * scale,
            right: client.right - pad,
            bottom: 34 * scale + 18 * scale,
        };
        draw_text(dc, &panel.state_line(), &mut state_rect, theme.muted);

        // Rows: 4 DIP rounded bands (the app's `R_CONTROL`), inset 2 DIP inside the
        // 36 DIP pitch, so a hover/selection band reads as a plate and not as a
        // square strip across the flyout.
        unsafe {
            SelectObject(dc, body_font);
        }
        // The row reads like the window's row (`docs/DEVIATIONS.md` D38): the label
        // (name without its vault, `· TOTP` when it is one) on the left and the vault
        // as a **muted trailing caption** on the right. Only the rendering changes —
        // `panel.names` keeps the full store name for the copy path.
        let gap = 8 * scale;
        for index in panel.first..panel.first + crate::panel::VISIBLE_ROWS as usize {
            let Some(label) = panel.row_label(index) else {
                break;
            };
            let Some(caption) = panel.vault_caption(index) else {
                break;
            };
            let Some((top, bottom)) = panel.row_band(index) else {
                continue;
            };
            let (top, bottom) = (top * scale, bottom * scale);
            let colour = if panel.selected == Some(index) {
                Some(theme.selected)
            } else if panel.hover == Some(index) {
                Some(theme.hover)
            } else {
                None
            };
            if let Some(colour) = colour {
                fill_round_rect(
                    dc,
                    pad / 2,
                    top + 2 * scale,
                    client.right - pad / 2,
                    bottom - 2 * scale,
                    radius,
                    colour,
                );
            }
            // The caption is `Caption 12` (the app's trailing vault), the name stays
            // `Body 14`; both are measured in their own font.
            unsafe {
                SelectObject(dc, small_font);
            }
            let caption_width = text_width(dc, &caption);
            let mut caption_rect = Rect {
                left: client.right - pad - caption_width,
                top,
                right: client.right - pad,
                bottom,
            };
            draw_text_aligned(
                dc,
                &caption,
                &mut caption_rect,
                theme.muted,
                DT_RIGHT | DT_SINGLELINE | DT_VCENTER,
            );
            unsafe {
                SelectObject(dc, body_font);
            }
            let mut rect = Rect {
                left: pad,
                top,
                // Never run under the caption: the label ellipsises inside its own cell.
                right: (client.right - pad - caption_width - gap).max(pad + 1),
                bottom,
            };
            draw_text(dc, &label, &mut rect, theme.text);
        }

        // Footer.
        unsafe {
            SelectObject(dc, small_font);
        }
        let mut footer = Rect {
            left: pad,
            top: client.bottom - crate::panel::FOOTER_H * scale,
            right: client.right - pad,
            bottom: client.bottom,
        };
        draw_text(dc, &panel.footer(), &mut footer, theme.muted);

        // A hairline frame on all four sides (the popup has no system border, so
        // the flyout still reads as a surface against the desktop).
        let hair = scale.max(1);
        fill_rect(dc, 0, 0, client.right, hair, theme.border);
        fill_rect(
            dc,
            0,
            client.bottom - hair,
            client.right,
            client.bottom,
            theme.border,
        );
        fill_rect(dc, 0, 0, hair, client.bottom, theme.border);
        fill_rect(
            dc,
            client.right - hair,
            0,
            client.right,
            client.bottom,
            theme.border,
        );

        // SAFETY: restoring the original object and deleting what we created keeps
        // the DC's object table consistent; `EndPaint` releases the DC.
        unsafe {
            SelectObject(dc, previous);
            DeleteObject(title_font);
            DeleteObject(small_font);
            DeleteObject(body_font);
            EndPaint(hwnd, &paint);
        }
    }

    /// Refresh the model from the helper, then repaint.
    fn refresh_panel(context: &mut WindowContext) {
        context.panel = context.events.on_panel_open();
        if context.panel_hwnd != NULL {
            // SAFETY: the handle is live; a null rect repaints everything.
            unsafe {
                InvalidateRect(context.panel_hwnd, ptr::null(), 1);
            }
        }
    }

    /// Whether the flyout is currently on screen (SECURITY-R5 SA-9).
    ///
    /// False when it has not been created yet (nothing to refresh) and false after
    /// `hide_panel`, which is the case the status path must not refresh.
    fn is_panel_visible(context: &WindowContext) -> bool {
        if context.panel_hwnd == NULL {
            return false;
        }
        // SAFETY: `IsWindowVisible` accepts any handle; it returns 0 for a handle
        // that is no longer a window, which reads as "not visible" — the safe side.
        unsafe { IsWindowVisible(context.panel_hwnd) != 0 }
    }

    /// Hide the flyout and forget the names it was showing (SECURITY-R5 SA-1).
    fn hide_panel(hwnd: Handle, context: &mut WindowContext) {
        // SAFETY: `hwnd` is the live panel; hiding a visible or hidden window is
        // valid.
        unsafe {
            ShowWindow(hwnd, SW_HIDE);
        }
        context.panel = crate::panel::PanelModel::locked();
        // SECURITY-R5 SA-9: whatever the helper cached for the flyout goes with the
        // names (SA-1/W-2: nothing may survive a hide).
        context.events.on_panel_hidden();
    }

    /// Show or hide the flyout. On show it is anchored to the bottom-right of the
    /// work area (above the taskbar) and refreshed from the helper.
    fn toggle_panel(hwnd: Handle, context: &mut WindowContext) {
        if context.panel_hwnd != NULL {
            // SECURITY-R5 W-3: a posted `WM_CLOSE` destroys the panel without the
            // tray knowing. Revalidate before use so a recycled handle is never
            // driven, and re-create below when it is gone.
            // SAFETY: any handle is accepted; 0 means it is no longer a window.
            if unsafe { IsWindow(context.panel_hwnd) } == 0 {
                context.panel_hwnd = NULL;
            }
        }
        if context.panel_hwnd == NULL {
            let class = wide(PANEL_CLASS);
            // SAFETY: no arguments; the module handle is this process's.
            let instance = unsafe { GetModuleHandleW(ptr::null()) };
            // SAFETY: `LoadCursorW(NULL, IDC_ARROW)` is the documented arrow cursor.
            let cursor = unsafe { LoadCursorW(NULL, 32512 as *const u16) };
            let wc = WndClassW {
                style: 0,
                window_proc: Some(panel_proc),
                class_extra: 0,
                window_extra: 0,
                instance,
                icon: NULL,
                cursor,
                background: NULL,
                menu_name: ptr::null(),
                class_name: class.as_ptr(),
            };
            // SAFETY: `wc` is fully initialised and `class` outlives the call.
            unsafe {
                RegisterClassW(&wc);
            }
            let title = wide("wsecret");
            // SAFETY: both strings are NUL-terminated and outlive the call; the
            // panel is a tool window (no taskbar button), topmost so it sits over
            // the taskbar area, and borderless (GDI paints the frame).
            let panel = unsafe {
                CreateWindowExW(
                    WS_EX_TOOLWINDOW | WS_EX_TOPMOST,
                    class.as_ptr(),
                    title.as_ptr(),
                    WS_POPUP,
                    0,
                    0,
                    1,
                    1,
                    NULL,
                    NULL,
                    instance,
                    ptr::null_mut(),
                )
            };
            if panel == NULL {
                context
                    .events
                    .on_warning("the tray panel could not be created");
                return;
            }
            // SAFETY: the panel is live and `context` outlives it (the tray window
            // owns the same context and destroys the panel first).
            unsafe {
                SetWindowLongPtrW(panel, GWLP_USERDATA, context as *mut WindowContext as isize);
            }
            // The window's own corner, exactly like the app's tray bar: a rounded
            // OS frame over our own 4 DIP radii (`docs/UI-CRITIQUE-R6.md` §2 item
            // 3). Cosmetic only — a build without the attribute ignores it.
            round_panel_corner(panel);
            context.panel_hwnd = panel;
        }
        let panel = context.panel_hwnd;
        // SAFETY: `panel` is live (revalidated above).
        let visible = unsafe { IsWindowVisible(panel) } != 0;
        if visible {
            hide_panel(panel, context);
            return;
        }
        // SECURITY-R5 SA-9: this is a deliberate open, so the helper must re-read
        // the store instead of serving its cached list.
        context.events.on_panel_shown();
        refresh_panel(context);
        let scale = panel_scale(panel);
        // Content-sized: the list is 300 × 460 DIP, the locked plate is only as
        // tall as its header, one line and its footer — the state used to be a
        // 460 DIP void with one sentence at the bottom (`docs/UI-CRITIQUE-R6.md`
        // §2 item 3).
        let (panel_w, panel_h) = crate::panel::panel_size(context.panel.state);
        let width = panel_w * scale;
        let height = panel_h * scale;
        let mut work = Rect::empty();
        // SAFETY: `work` is writable and the query needs no privileges.
        let got = unsafe {
            SystemParametersInfoW(SPI_GETWORKAREA, 0, &mut work as *mut Rect as *mut c_void, 0)
        };
        let (right, bottom) = if got != 0 {
            (work.right, work.bottom)
        } else {
            (1280, 720)
        };
        let x = (right - width - 8 * scale).max(0);
        let y = (bottom - height - 8 * scale).max(0);
        // SAFETY: `panel` is live; the placement and show are the documented way
        // to move and reveal a topmost popup.
        unsafe {
            SetWindowPos(panel, HWND_TOPMOST, x, y, width, height, 0);
            ShowWindow(panel, SW_SHOW);
            SetForegroundWindow(panel);
            SetFocus(panel);
            InvalidateRect(panel, ptr::null(), 1);
        }
        let _ = hwnd;
    }

    /// Whether `msg` destroys the flyout's window, so `panel_hwnd` must be
    /// forgotten (SECURITY-R5 W-3). One posted `WM_CLOSE` used to leave a
    /// dangling handle and kill the flyout for the rest of the process.
    pub fn panel_message_destroys_handle(msg: u32) -> bool {
        msg == WM_DESTROY || msg == WM_NCDESTROY
    }

    /// The flyout's window procedure.
    ///
    /// SAFETY: registered for `PANEL_CLASS` on the tray thread; every argument is
    /// the message's, and the only state is the `WindowContext` in
    /// `GWLP_USERDATA` (live, uniquely borrowed by the single-threaded loop).
    unsafe extern "system" fn panel_proc(
        hwnd: Handle,
        msg: u32,
        wparam: usize,
        lparam: isize,
    ) -> isize {
        // SAFETY: see the doc comment; a null context means a pre-create message.
        let context = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *mut WindowContext;
        if context.is_null() {
            // SAFETY: forwarding to the default handler is always valid.
            return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
        }
        // SAFETY: the pointer is live and uniquely borrowed by the message loop.
        let context = unsafe { &mut *context };
        if panel_message_destroys_handle(msg) {
            // SECURITY-R5 W-3: the handle is about to be invalid. Forget it (the
            // next toggle re-creates the panel) and detach the context so no
            // later message on a dying window dereferences it.
            context.panel_hwnd = NULL;
            // SAFETY: `hwnd` is being destroyed; clearing its user data is valid
            // and prevents a stale pointer from being used again.
            unsafe {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            }
            // SAFETY: forwarding a destruction message with the arguments we were
            // given is always valid.
            return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
        }
        let scale = panel_scale(hwnd);
        match msg {
            WM_PAINT => {
                paint_panel(hwnd, context);
                0
            }
            WM_MOUSEMOVE => {
                let y = ((lparam as u32) >> 16) as i16 as i32;
                let hover = context.panel.row_at(y / scale);
                if context.panel.hover != hover {
                    context.panel.hover = hover;
                    // SAFETY: `hwnd` is live.
                    unsafe {
                        InvalidateRect(hwnd, ptr::null(), 1);
                    }
                }
                0
            }
            WM_LBUTTONUP => {
                // SECURITY-R5 SA-1 = W-2: never trust `lParam` — a posted message
                // carries any coordinates and moves no pointer. Hit-test the real
                // cursor, and only copy when the panel is visible and foreground.
                let mut point = Point::default();
                // SAFETY: `point` is a valid out-parameter.
                let got = unsafe { GetCursorPos(&mut point) };
                let row = if got != 0 {
                    // SAFETY: `hwnd` is live and `point` is a valid in/out point.
                    let _ = unsafe { ScreenToClient(hwnd, &mut point) };
                    context.panel.row_at(point.y / scale)
                } else {
                    None
                };
                // SAFETY: query only.
                let visible = unsafe { IsWindowVisible(hwnd) } != 0;
                // SAFETY: no arguments; returns the foreground window or NULL.
                let foreground = unsafe { GetForegroundWindow() } == hwnd;
                if crate::panel::should_copy(visible, foreground, row.is_some()) {
                    if let Some(index) = row {
                        context.panel.selected = Some(index);
                        let name = context.panel.names.get(index).cloned().unwrap_or_default();
                        let note = context.events.on_panel_copy(&name);
                        context.panel.note = Some(note);
                        // SAFETY: `hwnd` is live.
                        unsafe {
                            InvalidateRect(hwnd, ptr::null(), 1);
                        }
                    }
                }
                0
            }
            WM_MOUSEWHEEL => {
                let delta = ((wparam >> 16) as u16 as i16) as i32 / 120;
                context.panel.scroll(-delta);
                // SAFETY: `hwnd` is live.
                unsafe {
                    InvalidateRect(hwnd, ptr::null(), 1);
                }
                0
            }
            WM_KEYDOWN => {
                // SECURITY-R5 SA-1 = W-2: a posted key must not activate a copy.
                // The panel must be visible, foreground and focused.
                // SAFETY: query only.
                let visible = unsafe { IsWindowVisible(hwnd) } != 0;
                // SAFETY: no arguments; returns the foreground window or NULL.
                let foreground = unsafe { GetForegroundWindow() } == hwnd;
                // SAFETY: no arguments; returns the focus window of this thread.
                let focused = unsafe { GetFocus() } == hwnd;
                let active = visible && foreground && focused;
                if active {
                    match wparam {
                        VK_UP => context.panel.move_selection(-1),
                        VK_DOWN => context.panel.move_selection(1),
                        VK_RETURN => {
                            let name = context.panel.activated().map(str::to_string);
                            if crate::panel::should_copy(visible, foreground, name.is_some()) {
                                if let Some(name) = name {
                                    let note = context.events.on_panel_copy(&name);
                                    context.panel.note = Some(note);
                                }
                            }
                        }
                        _ => {}
                    }
                }
                if wparam == VK_ESCAPE {
                    // Hiding is the safe direction: accept it even without focus.
                    hide_panel(hwnd, context);
                    return 0;
                }
                if active {
                    // SAFETY: `hwnd` is live.
                    unsafe {
                        InvalidateRect(hwnd, ptr::null(), 1);
                    }
                }
                0
            }
            WM_ACTIVATE => {
                if wparam == WA_INACTIVE {
                    // Clicking anywhere else dismisses the flyout.
                    hide_panel(hwnd, context);
                }
                0
            }
            _ => {
                // SAFETY: the default handler for everything else.
                unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
            }
        }
    }

    /// Create the (message-only) window, optionally add the tray icon, register for
    /// session notifications and run the message loop until `WM_QUIT`.
    pub fn run_window(events: Box<dyn WindowEvents>, with_tray: bool) -> Result<()> {
        // The flyout is sized in DIP; without per-monitor awareness Windows would
        // virtualise the window and the 200 % display would render it at half size.
        // SAFETY: called before any window exists; -4 is
        // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 and a failure (older Windows)
        // keeps the default, which only affects crispness.
        unsafe {
            let _ = SetProcessDpiAwarenessContext(-4isize as Handle);
        }
        let context = Box::into_raw(Box::new(WindowContext {
            events,
            with_tray,
            panel: crate::panel::PanelModel::locked(),
            panel_hwnd: NULL,
            saw_lock: false,
            warned_forgery: false,
        }));
        let instance_name = wide(WINDOW_CLASS);
        // SAFETY: no arguments; a NULL module name returns this process's module.
        let instance = unsafe { GetModuleHandleW(ptr::null()) };
        let class = WndClassW {
            style: 0,
            window_proc: Some(window_proc),
            class_extra: 0,
            window_extra: 0,
            instance,
            icon: NULL,
            cursor: NULL,
            background: NULL,
            menu_name: ptr::null(),
            class_name: instance_name.as_ptr(),
        };
        // SAFETY: `class` is fully initialised and `class_name` points into
        // `instance_name`, which outlives the call.
        let atom = unsafe { RegisterClassW(&class) };
        if atom == 0 {
            // SAFETY: `context` came from `Box::into_raw` just above and was never
            // shared; reclaiming it here keeps the allocation from leaking.
            drop(unsafe { Box::from_raw(context) });
            return Err(last_error("registering the tray window class"));
        }
        let title = wide("wsecret");
        // SAFETY: both strings are NUL-terminated and outlive the call; a
        // message-only window (HWND_MESSAGE) is what a tray helper wants: no taskbar
        // button, no z-order, but it still receives the messages sent directly to
        // it (session notifications, timers, tray callbacks).
        let hwnd = unsafe {
            CreateWindowExW(
                0,
                instance_name.as_ptr(),
                title.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                NULL,
                instance,
                ptr::null_mut(),
            )
        };
        if hwnd == NULL {
            // SAFETY: as above — reclaim the context we just leaked.
            drop(unsafe { Box::from_raw(context) });
            return Err(last_error("creating the tray window"));
        }
        // SAFETY: `hwnd` is live and `context` is a live box we own until the loop
        // ends; storing the pointer in GWLP_USERDATA is how the window procedure
        // finds it. It is cleared before the box is freed.
        unsafe {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, context as isize);
        }
        // SECURITY-R5 SA-3: register for lock/logoff/disconnect **before** the
        // startup unlock. The old order unlocked and pushed first, so a real lock
        // during the store scan/KDF/push produced no notification at all.
        // SAFETY: `hwnd` is live; NOTIFY_FOR_THIS_SESSION asks for the notifications
        // of the session this process runs in.
        let registered =
            unsafe { WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION) } != 0;
        // SAFETY: `context` is live and uniquely borrowed by the message loop.
        unsafe { &mut *context }.events.attach(hwnd as isize);
        // A Ctrl-C must evict the keys instead of leaving them behind.
        install_close_on_console_event(hwnd as isize);

        let mut tray_added = false;
        if with_tray {
            // SAFETY: `context` is live and not borrowed elsewhere at this point.
            tray_added = add_tray_icon(hwnd, unsafe { &*context });
            if !tray_added {
                // The session watcher is the important part, so keep running — but
                // say so instead of silently having no icon.
                // SAFETY: same live box; the shared borrow above has ended.
                unsafe { &mut *context }
                    .events
                    .on_warning("the notification-area icon could not be added");
            }
        }
        // Evidence hook (documented in docs/UI-DESIGN-IMPL.md §9): show the flyout
        // as soon as the tray exists, so it can be photographed by automation.
        // Like the app's `--smoke`, it changes nothing but the initial visibility.
        if std::env::var("WSECRET_SESSION_PANEL").is_ok() {
            // SAFETY: `context` is live and uniquely borrowed by the loop.
            toggle_panel(hwnd, unsafe { &mut *context });
        }
        // SAFETY: `hwnd` is live and the timer id is ours; a NULL callback means the
        // window receives WM_TIMER. The return value is 0 on failure, which
        // SECURITY-R5 SA-6 reports below instead of running with no idle eviction.
        let idle_timer = unsafe { SetTimer(hwnd, TIMER_IDLE, IDLE_TICK_MS, ptr::null()) };
        // SAFETY: `context` is live and not borrowed elsewhere at this point (the
        // startup unlock inside `attach` has returned).
        for warning in startup_warnings(registered, idle_timer) {
            unsafe { &mut *context }.events.on_warning(warning);
        }

        let mut message = Msg {
            hwnd: NULL,
            message: 0,
            w_param: 0,
            l_param: 0,
            time: 0,
            point: Point::default(),
        };
        loop {
            // SAFETY: `message` is a valid out-parameter and a NULL window filter
            // means "all messages for this thread".
            let result = unsafe { GetMessageW(&mut message, NULL, 0, 0) };
            if result <= 0 {
                // 0 is WM_QUIT, -1 is an error: both end the loop.
                break;
            }
            // SAFETY: `message` was filled in by GetMessageW above.
            unsafe {
                TranslateMessage(&message);
                DispatchMessageW(&message);
            }
        }

        // Teardown: the window is going away, so nothing may reference the context
        // afterwards.
        if registered {
            // SAFETY: `hwnd` is still live here (it is destroyed below).
            unsafe {
                WTSUnRegisterSessionNotification(hwnd);
            }
        }
        // SAFETY: `hwnd` is live and the timer id is the one we set.
        unsafe {
            KillTimer(hwnd, TIMER_IDLE);
        }
        if tray_added {
            let mut data = NotifyIconDataW::new(hwnd);
            data.flags = 0;
            // SAFETY: `data` names the icon that was added for this (hwnd, id).
            unsafe {
                Shell_NotifyIconW(NIM_DELETE, &data);
            }
        }
        // SAFETY: `hwnd` was created above. It is usually already destroyed (the
        // loop ends on the `WM_QUIT` that `WM_DESTROY` posted), in which case this
        // call simply fails; if the loop ended on a `GetMessageW` error instead, it
        // destroys the window now and the resulting `WM_DESTROY` still finds a live
        // context because the box is freed on the next line.
        unsafe {
            DestroyWindow(hwnd);
        }
        // SAFETY: the pointer came from `Box::into_raw` above, the window is gone
        // and the message loop has ended, so this is the only owner.
        drop(unsafe { Box::from_raw(context) });
        Ok(())
    }

    /// The session id this process runs in, or `None` when it cannot be read.
    pub fn own_session_id() -> Option<u32> {
        let mut session = 0u32;
        // SAFETY: `session` is a valid out-parameter and the process id comes from
        // the kernel.
        let ok = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) };
        if ok == 0 {
            return None;
        }
        Some(session)
    }

    /// Whether the OS says this session is locked, or `None` when it cannot tell.
    ///
    /// `WTSSessionInfoEx` returns `WTSINFOEXW`: a `DWORD Level` followed by an
    /// 8-byte-aligned union. For `Level == 1` the union is `WTSINFOEX_LEVEL1_W`,
    /// whose first three `DWORD`s are `SessionId`, `SessionState` and
    /// `SessionFlags` — so `SessionFlags` sits at offset 16. The layout is checked
    /// (`Level == 1`, `SessionId` == ours, flag in {0, 1}) and anything unexpected
    /// answers `None`, which the caller treats as "cannot verify" (fail closed for
    /// an unlock, irrelevant for an eviction).
    pub fn session_is_locked() -> Option<bool> {
        let mut buffer: *mut u16 = ptr::null_mut();
        let mut bytes = 0u32;
        // SAFETY: a NULL server means the local machine, the session id is this
        // process's, and both out-parameters are valid. WTS allocates the buffer
        // with WTSAllocMemory; it is released with WTSFreeMemory below.
        let ok = unsafe {
            WTSQuerySessionInformationW(
                NULL,
                WTS_CURRENT_SESSION,
                WTS_SESSION_INFO_EX,
                &mut buffer,
                &mut bytes,
            )
        };
        if ok == 0 || buffer.is_null() || bytes < 20 {
            if !buffer.is_null() {
                // SAFETY: `buffer` came from the call above and is not used again.
                unsafe { WTSFreeMemory(buffer.cast()) };
            }
            return None;
        }
        // SAFETY: `buffer` holds at least 20 bytes (checked above), so the three
        // `u32`/`i32` reads below are in bounds.
        let (level, session_id, flags) = unsafe {
            let base = buffer as *const u8;
            (
                core::ptr::read_unaligned(base as *const u32),
                core::ptr::read_unaligned(base.add(8) as *const i32),
                core::ptr::read_unaligned(base.add(16) as *const i32),
            )
        };
        // SAFETY: `buffer` came from the call above and is not used again.
        unsafe { WTSFreeMemory(buffer.cast()) };
        if level != 1 {
            return None;
        }
        if own_session_id().is_some_and(|own| own != session_id as u32) {
            return None;
        }
        match flags {
            WTS_SESSIONSTATE_LOCK => Some(true),
            WTS_SESSIONSTATE_UNLOCK => Some(false),
            _ => None,
        }
    }

    /// Whether a `wsecret-session-tray` window exists in this session.
    ///
    /// Used to tell "a second helper is already running" (fine, exit 0) from
    /// "somebody squatted the single-instance mutex" (SECURITY-R3 R3-L-04: a
    /// silent availability kill that looks like success).
    pub fn tray_window_exists() -> bool {
        let class = wide(WINDOW_CLASS);
        // SAFETY: `class` is a NUL-terminated UTF-16 string that outlives the call;
        // a message-only window is searched with HWND_MESSAGE as the parent.
        let hwnd = unsafe { FindWindowExW(HWND_MESSAGE, NULL, class.as_ptr(), ptr::null()) };
        hwnd != NULL
    }

    /// The tray `HICON`, from the shared raster (`wsecret-ops`, D25). Falls back to
    /// the stock icon if the shell refuses the bits.
    fn tray_icon() -> Handle {
        let icon = wsecret_ops::tray_icon::hicon(wsecret_ops::tray_icon::system_taskbar());
        if icon != 0 {
            return icon as Handle;
        }
        // SAFETY: the stock icon needs no resources and is never destroyed.
        unsafe { LoadIconW(NULL, 32512 as *const u16) }
    }

    fn add_tray_icon(hwnd: Handle, context: &WindowContext) -> bool {
        let icon = tray_icon();
        let mut data = NotifyIconDataW::new(hwnd);
        data.flags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        data.icon = icon;
        data.set_tip(&context.events.status().tooltip());
        // SAFETY: `data` is a fully initialised NOTIFYICONDATAW whose `cb_size` is
        // its own size; NIM_ADD registers the icon for this (hwnd, id).
        unsafe { Shell_NotifyIconW(NIM_ADD, &data) != 0 }
    }

    // ---- notifier ----------------------------------------------------------

    /// The tray as a [`Notifier`]: it posts a message so the window refreshes its
    /// tooltip on the message loop's thread (the helper may be called from the
    /// window procedure itself, where a direct update would be re-entrant).
    #[derive(Debug, Clone, Copy)]
    pub struct TrayNotifier {
        hwnd: isize,
    }

    impl TrayNotifier {
        /// A notifier for the window with this handle.
        pub fn new(hwnd: isize) -> TrayNotifier {
            TrayNotifier { hwnd }
        }
    }

    impl Notifier for TrayNotifier {
        fn status(&mut self, _status: &TrayStatus) {
            // SAFETY: `hwnd` is the live tray window (the notifier is only handed
            // out from `WindowEvents::attach`); PostMessageW never blocks and
            // ignores a window that has gone away.
            unsafe {
                PostMessageW(self.hwnd as Handle, WM_APP_STATUS, 0, 0);
            }
        }

        fn message(&mut self, _text: &str) {
            // A tray balloon would need a second icon update and a user-visible
            // notification we do not want for routine events; the log carries the
            // line instead.
        }
    }

    // ---- shell -------------------------------------------------------------

    /// The window a console control event should close, if any.
    static CLOSE_TARGET: std::sync::atomic::AtomicIsize = std::sync::atomic::AtomicIsize::new(0);

    /// Turns Ctrl-C / Ctrl-Break / console-close into a clean shutdown.
    ///
    /// Without this, killing the helper with Ctrl-C would leave the keys in the
    /// agent until the next lock or logoff. The handler only posts `WM_CLOSE`, so
    /// the eviction runs on the message-loop thread exactly like the tray's "Quit".
    // SAFETY: this is the `PHANDLER_ROUTINE` installed by
    // `install_close_on_console_event`. It runs on a system thread, so it only
    // reads an atomic and calls `PostMessageW` (which never blocks); it never
    // touches the helper's state directly.
    unsafe extern "system" fn close_on_console_event(event: u32) -> i32 {
        if !matches!(event, CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT) {
            return 0;
        }
        let hwnd = CLOSE_TARGET.load(std::sync::atomic::Ordering::Relaxed);
        if hwnd == 0 {
            return 0;
        }
        // SAFETY: `hwnd` was stored by `install_close_on_console_event` for a live
        // window; PostMessageW never blocks and ignores a window that has already
        // gone away, so a race with shutdown cannot fault.
        unsafe {
            PostMessageW(hwnd as Handle, WM_CLOSE, 0, 0);
        }
        1
    }

    /// Route Ctrl-C / Ctrl-Break / console-close to `WM_CLOSE` on `hwnd`.
    pub fn install_close_on_console_event(hwnd: isize) {
        CLOSE_TARGET.store(hwnd, std::sync::atomic::Ordering::Relaxed);
        // SAFETY: the handler has the documented `PHANDLER_ROUTINE` signature, is
        // `extern "system"`, and stays valid for the whole program (it is a
        // function item, not a closure).
        unsafe {
            SetConsoleCtrlHandler(Some(close_on_console_event), 1);
        }
    }

    /// Ask the tray window to close (`WM_CLOSE`), which ends the message loop via
    /// `WM_DESTROY`. Used by the tray's "Quit" item after the keys were evicted.
    pub fn post_close(hwnd: isize) {
        if hwnd == 0 {
            return;
        }
        // SAFETY: `hwnd` is the live tray window (0 is refused above);
        // PostMessageW never blocks and ignores a window that has already gone
        // away, so a race with shutdown cannot fault.
        unsafe {
            PostMessageW(hwnd as Handle, WM_CLOSE, 0, 0);
        }
    }

    /// Open `path` with its default handler (`ShellExecuteW`).
    pub fn shell_open(path: &Path) -> Result<()> {
        let operation = wide("open");
        let file = wide(&path.to_string_lossy());
        // SAFETY: all three strings are NUL-terminated and outlive the call; the
        // remaining arguments are documented as optional/NULL.
        let result = unsafe {
            ShellExecuteW(
                NULL,
                operation.as_ptr(),
                file.as_ptr(),
                ptr::null(),
                ptr::null(),
                SW_SHOWNORMAL,
            )
        } as isize;
        if result <= 32 {
            return Err(Error::io(
                "starting wsecret-app",
                io::Error::other(format!("ShellExecuteW returned {result}")),
            ));
        }
        Ok(())
    }

    // ---- registry ----------------------------------------------------------

    /// Write a `REG_SZ` value under `HKEY_CURRENT_USER\<key>`.
    pub fn registry_set_string(key: &str, value: &str, data: &str) -> Result<()> {
        let sub_key = wide(key);
        let value_name = wide(value);
        let mut handle = NULL;
        // SAFETY: `sub_key` is NUL-terminated and outlives the call; `handle` is a
        // valid out-parameter. HKCU is the per-user hive, so no elevation is ever
        // needed.
        let status = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                sub_key.as_ptr(),
                0,
                ptr::null(),
                0,
                KEY_SET_VALUE | KEY_QUERY_VALUE,
                ptr::null(),
                &mut handle,
                ptr::null_mut(),
            )
        };
        if status != 0 {
            return Err(Error::io(
                "opening the autostart registry key",
                io::Error::from_raw_os_error(status),
            ));
        }
        let mut bytes: Vec<u8> = data.encode_utf16().flat_map(u16::to_le_bytes).collect();
        bytes.extend_from_slice(&[0, 0]);
        let length = u32::try_from(bytes.len())
            .map_err(|_| Error::io("writing the autostart value", io::Error::other("too long")))?;
        // SAFETY: `handle` is open, `value_name` is NUL-terminated, and `bytes` is a
        // live buffer of `length` bytes that the API only reads.
        let status = unsafe {
            RegSetValueExW(
                handle,
                value_name.as_ptr(),
                0,
                REG_SZ,
                bytes.as_ptr(),
                length,
            )
        };
        // SAFETY: `handle` came from RegCreateKeyExW and is not used again.
        unsafe {
            RegCloseKey(handle);
        }
        if status != 0 {
            return Err(Error::io(
                "writing the autostart value",
                io::Error::from_raw_os_error(status),
            ));
        }
        Ok(())
    }

    /// Read a `REG_DWORD` value; `Ok(None)` when the key or the value is absent.
    pub fn registry_get_dword(key: &str, value: &str) -> Result<Option<u32>> {
        let sub_key = wide(key);
        let value_name = wide(value);
        let mut handle = NULL;
        // SAFETY: `sub_key` is NUL-terminated and outlives the call; `handle` is a
        // valid out-parameter.
        let status = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                sub_key.as_ptr(),
                0,
                KEY_QUERY_VALUE,
                &mut handle,
            )
        };
        if status == ERROR_FILE_NOT_FOUND_STATUS {
            return Ok(None);
        }
        if status != 0 {
            return Err(Error::io(
                "opening a registry key",
                io::Error::from_raw_os_error(status),
            ));
        }
        let mut data = 0u32;
        let mut length = 4u32;
        let mut kind = 0u32;
        // SAFETY: `handle` is open, `value_name` is NUL-terminated, and `data` is a
        // four-byte out-parameter with its length in `length`.
        let status = unsafe {
            RegQueryValueExW(
                handle,
                value_name.as_ptr(),
                ptr::null_mut(),
                &mut kind,
                &mut data as *mut u32 as *mut u8,
                &mut length,
            )
        };
        // SAFETY: `handle` came from RegOpenKeyExW and is not used again.
        unsafe {
            RegCloseKey(handle);
        }
        if status != 0 {
            return Ok(None);
        }
        Ok(Some(data))
    }

    /// Read a `REG_SZ` value; `Ok(None)` when the key or the value is absent.
    pub fn registry_get_string(key: &str, value: &str) -> Result<Option<String>> {
        let sub_key = wide(key);
        let value_name = wide(value);
        let mut handle = NULL;
        // SAFETY: `sub_key` is NUL-terminated and outlives the call; `handle` is a
        // valid out-parameter.
        let status = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                sub_key.as_ptr(),
                0,
                KEY_QUERY_VALUE,
                &mut handle,
            )
        };
        if status == ERROR_FILE_NOT_FOUND_STATUS {
            return Ok(None);
        }
        if status != 0 {
            return Err(Error::io(
                "opening the autostart registry key",
                io::Error::from_raw_os_error(status),
            ));
        }
        let mut length = 0u32;
        let mut kind = 0u32;
        // SAFETY: `handle` is open, `value_name` is NUL-terminated, and a NULL data
        // pointer with a zero length asks for the required size only.
        let status = unsafe {
            RegQueryValueExW(
                handle,
                value_name.as_ptr(),
                ptr::null_mut(),
                &mut kind,
                ptr::null_mut(),
                &mut length,
            )
        };
        if status == ERROR_FILE_NOT_FOUND_STATUS {
            // SAFETY: `handle` came from RegOpenKeyExW and is not used again.
            unsafe {
                RegCloseKey(handle);
            }
            return Ok(None);
        }
        if status != 0 || length == 0 {
            // SAFETY: as above.
            unsafe {
                RegCloseKey(handle);
            }
            return Err(Error::io(
                "reading the autostart value",
                io::Error::from_raw_os_error(status),
            ));
        }
        let mut bytes = vec![0u8; length as usize];
        let mut kind_out = 0u32;
        // SAFETY: `bytes` is a live buffer of exactly `length` bytes, which is what
        // the previous call asked for; the API writes at most that many.
        let status = unsafe {
            RegQueryValueExW(
                handle,
                value_name.as_ptr(),
                ptr::null_mut(),
                &mut kind_out,
                bytes.as_mut_ptr(),
                &mut length,
            )
        };
        // SAFETY: `handle` came from RegOpenKeyExW and is not used again.
        unsafe {
            RegCloseKey(handle);
        }
        if status != 0 {
            return Err(Error::io(
                "reading the autostart value",
                io::Error::from_raw_os_error(status),
            ));
        }
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .take_while(|&unit| unit != 0)
            .collect();
        Ok(Some(String::from_utf16_lossy(&units)))
    }

    /// Delete a value; `Ok(true)` when it existed.
    pub fn registry_delete_value(key: &str, value: &str) -> Result<bool> {
        let sub_key = wide(key);
        let value_name = wide(value);
        let mut handle = NULL;
        // SAFETY: `sub_key` is NUL-terminated and outlives the call; `handle` is a
        // valid out-parameter.
        let status = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                sub_key.as_ptr(),
                0,
                KEY_SET_VALUE,
                &mut handle,
            )
        };
        if status == ERROR_FILE_NOT_FOUND_STATUS {
            return Ok(false);
        }
        if status != 0 {
            return Err(Error::io(
                "opening the autostart registry key",
                io::Error::from_raw_os_error(status),
            ));
        }
        // SAFETY: `handle` is open and `value_name` is NUL-terminated.
        let status = unsafe { RegDeleteValueW(handle, value_name.as_ptr()) };
        // SAFETY: `handle` came from RegOpenKeyExW and is not used again.
        unsafe {
            RegCloseKey(handle);
        }
        match status {
            0 => Ok(true),
            // Already absent: the caller asked for "not installed", which holds.
            ERROR_FILE_NOT_FOUND_STATUS => Ok(false),
            other => Err(Error::io(
                "removing the autostart value",
                io::Error::from_raw_os_error(other),
            )),
        }
    }

    /// The path of `wsecret-app.exe` next to this executable, if it exists.
    pub fn app_path() -> Option<PathBuf> {
        let exe = std::env::current_exe().ok()?;
        let candidate = exe.with_file_name("wsecret-app.exe");
        candidate.is_file().then_some(candidate)
    }

    /// The WTS notification codes this module forwards, re-exported so a test can
    /// assert the ABI values without importing `machine`.
    pub const WTS_CODES: [u32; 4] = [
        WTS_SESSION_LOCK,
        WTS_SESSION_UNLOCK,
        WTS_SESSION_LOGOFF,
        WTS_SESSION_DISCONNECT,
    ];
}

#[cfg(not(windows))]
mod imp {
    //! Non-Windows fallback: the same API, every call reports `Unsupported`.
    //!
    //! `PROJECT.md` §6: keep the crate compiling everywhere and fail with a clear
    //! error instead of a compile error. The pure modules (state machine, push
    //! engine, tray model, autostart command line) stay fully testable.

    use super::{Duration, Path, Result, TrayStatus, WindowEvents, Zeroizing};
    use crate::error::Error;
    use crate::notifier::Notifier;

    fn unsupported<T>(what: &'static str) -> Result<T> {
        Err(Error::Unsupported(what))
    }

    /// No console plumbing off Windows: the binaries are console binaries there.
    pub fn attach_parent() -> bool {
        false
    }

    /// No session idle time off Windows.
    pub fn session_idle() -> Option<Duration> {
        None
    }

    /// Always [`Error::Unsupported`].
    pub fn dpapi_protect(_plain: &[u8]) -> Result<Vec<u8>> {
        unsupported("DPAPI")
    }

    /// Always [`Error::Unsupported`].
    pub fn dpapi_unprotect(_cipher: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        unsupported("DPAPI")
    }

    /// Always [`Error::Unsupported`].
    pub fn write_private_file(_path: &Path, _bytes: &[u8]) -> Result<()> {
        unsupported("writing a file with an owner-only DACL")
    }

    /// Always [`Error::Unsupported`].
    pub fn file_dacl_sddl(_path: &Path) -> Result<String> {
        unsupported("reading a file's DACL")
    }

    /// Unconstructible off Windows.
    #[derive(Debug)]
    pub struct SingleInstance {
        _private: (),
    }

    impl SingleInstance {
        /// Always [`Error::Unsupported`].
        pub fn acquire(_name: &str) -> Result<SingleInstance> {
            unsupported("the single-instance mutex")
        }
    }

    /// Unconstructible off Windows.
    #[derive(Debug)]
    pub struct Console {
        _private: (),
    }

    impl Console {
        /// Always [`Error::Unsupported`].
        pub fn open() -> Result<Console> {
            unsupported("the Win32 console")
        }

        /// Always [`Error::Unsupported`].
        pub fn write(&self, _text: &str) -> Result<()> {
            unsupported("the Win32 console")
        }

        /// Always [`Error::Unsupported`].
        pub fn mute_echo(&self) -> Result<EchoGuard> {
            unsupported("the Win32 console")
        }

        /// Always [`Error::Unsupported`].
        pub fn read_line(&mut self, _max: usize) -> Result<Zeroizing<Vec<u8>>> {
            unsupported("the Win32 console")
        }
    }

    /// No-op off Windows.
    #[derive(Debug)]
    pub struct EchoGuard;

    /// No-op off Windows.
    #[derive(Debug)]
    pub struct CtrlCGuard;

    impl CtrlCGuard {
        /// Nothing to install off Windows.
        pub fn install() -> CtrlCGuard {
            CtrlCGuard
        }
    }

    /// Always [`Error::Unsupported`].
    pub fn run_window(_events: Box<dyn WindowEvents>, _with_tray: bool) -> Result<()> {
        unsupported("the tray window")
    }

    /// Nothing to close off Windows.
    pub fn post_close(_hwnd: isize) {}

    /// Nothing to install off Windows.
    pub fn install_close_on_console_event(_hwnd: isize) {}

    /// A notifier that does nothing off Windows.
    #[derive(Debug, Clone, Copy)]
    pub struct TrayNotifier;

    impl TrayNotifier {
        /// Nothing to attach to.
        pub fn new(_hwnd: isize) -> TrayNotifier {
            TrayNotifier
        }
    }

    impl Notifier for TrayNotifier {
        fn status(&mut self, _status: &TrayStatus) {}

        fn message(&mut self, _text: &str) {}
    }

    /// Always [`Error::Unsupported`].
    pub fn shell_open(_path: &Path) -> Result<()> {
        unsupported("ShellExecuteW")
    }

    /// Always [`Error::Unsupported`].
    pub fn registry_set_string(_key: &str, _value: &str, _data: &str) -> Result<()> {
        unsupported("the Windows registry")
    }

    /// Always [`Error::Unsupported`].
    pub fn registry_get_dword(_key: &str, _value: &str) -> Result<Option<u32>> {
        unsupported("the Windows registry")
    }

    /// Always [`Error::Unsupported`].
    pub fn registry_get_string(_key: &str, _value: &str) -> Result<Option<String>> {
        unsupported("the Windows registry")
    }

    /// Always [`Error::Unsupported`].
    pub fn registry_delete_value(_key: &str, _value: &str) -> Result<bool> {
        unsupported("the Windows registry")
    }

    /// No `wsecret-app.exe` next to a non-Windows build.
    pub fn app_path() -> Option<std::path::PathBuf> {
        None
    }

    /// No Windows session id off Windows.
    pub fn own_session_id() -> Option<u32> {
        None
    }

    /// No `WTSSessionInfoEx` off Windows, so the caller cannot verify anything.
    pub fn session_is_locked() -> Option<bool> {
        None
    }

    /// No tray window off Windows.
    pub fn tray_window_exists() -> bool {
        false
    }

    /// No WTS notifications off Windows.
    pub const WTS_CODES: [u32; 4] = [0; 4];
}

pub use imp::*;

/// Console plumbing for the GUI-subsystem binary.
///
/// `wsecret-session` is linked with `#![windows_subsystem = "windows"]` (the
/// crate root), so Windows never allocates a console for it — no black
/// `conhost` window behind the tray app. That also means `print!`/`eprintln!`
/// only reach a terminal through the standard handles the launcher left behind,
/// and `cmd.exe` deliberately leaves **none** for a GUI child of a real console
/// (measured on Windows 11 build 28000: with redirected pipes/files the child
/// inherits them; with a plain console it gets `NULL` handles and no console).
///
/// [`attach_parent`] is the measured recipe (probe report, V-console work
/// order): attach to the parent's console **and** put the standard handles back
/// afterwards. The restore matters because `AttachConsole` replaces the
/// standard handles with console handles even when they were valid pipes —
/// which would silently kill every redirected `--help`/`--once` output.
pub mod console {
    /// Attach to the launching terminal and make `print!`/`eprintln!` reach it.
    ///
    /// Call this before the first write to stdout or stderr: Rust reads
    /// `GetStdHandle` lazily at the first write and caches the handle, so the
    /// handles must be final by then. When there is no console anywhere
    /// (Explorer, autostart, a service) this fails silently in microseconds:
    /// `AttachConsole` never *creates* a console, so the GUI path stays clean.
    ///
    /// Returns whether a console is attached afterwards.
    pub fn attach_parent() -> bool {
        super::imp::attach_parent()
    }
}

/// Whether a helper status change should re-fill the flyout (SECURITY-R5 SA-9).
///
/// Only a flyout that **exists and is on screen** is refreshed. A hidden flyout was
/// already reset by `hide_panel` (state locked, no names, and the helper's cache is
/// dropped with it), so refreshing it would open, unwrap and scan the store for a
/// window nobody can see — once per status post, racing a running `wsecret set` for
/// the file. This is the pure half of the `WM_APP_STATUS` gate, so the rule is
/// testable without a window.
pub fn status_refreshes_panel(panel_exists: bool, panel_visible: bool) -> bool {
    panel_exists && panel_visible
}

/// The startup diagnostics the resident helper must report instead of running
/// silently degraded (SECURITY-R5 SA-6).
///
/// Two Win32 registrations can fail without stopping the helper: the session
/// notifications (lock/logoff/disconnect) and the idle timer. Neither is fatal —
/// turning a permissions or OS quirk into "no logon helper at all" would be worse
/// than a helper with a weaker eviction trigger — but both leave the tray saying
/// "unlocked" while nothing evicts, so each failure gets one line naming its
/// consequence. `registered` is `WTSRegisterSessionNotification`'s result and
/// `idle_timer` is `SetTimer`'s return value (0 = failure); the return value is a
/// list so the caller can pipe each line through [`WindowEvents::on_warning`].
pub fn startup_warnings(registered: bool, idle_timer: usize) -> Vec<&'static str> {
    let mut warnings = Vec::new();
    if !registered {
        warnings.push(
            "the Windows session notifications could not be registered: a lock, logoff or \
             disconnect will not evict the keys (only the inactivity timeout will); the helper \
             keeps running — restart it to retry the registration",
        );
    }
    if idle_timer == 0 {
        warnings.push(
            "the inactivity timer could not be armed: the idle timeout will not evict the keys \
             (lock, logoff and disconnect still do); the helper keeps running",
        );
    }
    warnings
}

/// Upstream `s_input`'s post-read validation, shared by the console and the stdin
/// paths so both behave identically (`crates/wsecret-cli/src/term.rs`).
///
/// ```c
/// len = ret - 1;
/// if (buf[len] != '\n') { if (ret == size) fatal("Input too long!"); exit(0); }
/// for (i < len) if (buf[i] < ' ') fatal("Invalid input!");
/// ```
pub fn validate_line(raw: &[u8], max: usize) -> Result<Zeroizing<Vec<u8>>> {
    let Some((&last, rest)) = raw.split_last() else {
        return Err(crate::error::Error::InputClosed);
    };
    if last != b'\n' {
        if raw.len() >= max {
            return Err(crate::error::Error::InputTooLong);
        }
        return Err(crate::error::Error::InputClosed);
    }
    // A Windows console hands back CRLF where upstream's `ICRNL` termios gives a
    // bare LF; strip it so the same passphrase hashes identically on both.
    let line = match rest.split_last() {
        Some((b'\r', body)) => body,
        _ => rest,
    };
    // Upstream `read(fd, buf, size)` accepts at most `size - 1` characters: the
    // newline has to fit inside the same buffer. A line of exactly `max` bytes is
    // therefore `Input too long!` on both paths (REVIEW-R2 R2-6 / R3-1).
    if line.len() >= max {
        return Err(crate::error::Error::InputTooLong);
    }
    if line.iter().any(|&byte| byte < b' ') {
        return Err(crate::error::Error::InvalidInput);
    }
    Ok(Zeroizing::new(line.to_vec()))
}

/// Decode the UTF-16 units a console read produced into a zeroizing UTF-8 buffer.
///
/// SECURITY-R5 W-5: `String::from_utf16` followed by `into_bytes()` used to leave
/// two unwiped passphrase copies behind (the UTF-16 buffer and the `Vec<u8>`).
/// The conversion now writes straight into a [`Zeroizing`] buffer through a
/// [`Zeroizing`] four-byte scratch that is re-zeroed after every character, and
/// the source buffer is wiped before returning.
pub fn decode_console_units(
    buffer: &mut Zeroizing<Vec<u16>>,
    read: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    let units = buffer.get(..read).unwrap_or(&buffer[..]);
    let mut bytes: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(read.saturating_add(2)));
    let mut scratch: Zeroizing<[u8; 4]> = Zeroizing::new([0u8; 4]);
    for decoded in char::decode_utf16(units.iter().copied()) {
        let character = decoded.map_err(|_| crate::error::Error::InvalidInput)?;
        bytes.extend_from_slice(character.encode_utf8(&mut scratch[..]).as_bytes());
        // One character is at most four bytes; wiping after each one keeps a
        // one-character passphrase from surviving on the stack.
        *scratch = [0u8; 4];
    }
    // The UTF-16 copy is not needed any more: wipe it now, not only on drop.
    buffer.zeroize();
    Ok(bytes)
}

/// Read one line from stdin, byte by byte so the rest of stdin stays available for
/// a following read (the CLI's `read_line_from_stdin`).
pub fn read_line_from_stdin(max: usize) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut stdin = std::io::stdin();
    let mut raw = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        if raw.len() > max {
            return Ok(raw);
        }
        match stdin.read(&mut byte) {
            Ok(0) => return Ok(raw),
            Ok(_) => {
                raw.push(byte[0]);
                if byte[0] == b'\n' {
                    return Ok(raw);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => {
                return Err(crate::error::Error::io("reading stdin", error));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn a_normal_line_is_returned_without_its_ending() {
        assert_eq!(
            &*validate_line(b"passphrase\n", 128).unwrap(),
            b"passphrase"
        );
        assert_eq!(
            &*validate_line(b"passphrase\r\n", 128).unwrap(),
            b"passphrase"
        );
        assert_eq!(&*validate_line(b"\n", 128).unwrap(), b"");
    }

    #[test]
    fn a_full_buffer_without_a_newline_is_input_too_long() {
        let full = vec![b'a'; 128];
        assert!(matches!(
            validate_line(&full, 128),
            Err(crate::error::Error::InputTooLong)
        ));
        let short = vec![b'a'; 127];
        assert!(matches!(
            validate_line(&short, 128),
            Err(crate::error::Error::InputClosed)
        ));
        let mut exact = vec![b'a'; 127];
        exact.push(b'\n');
        assert_eq!(validate_line(&exact, 128).unwrap().len(), 127);
    }

    #[test]
    fn control_bytes_below_space_are_invalid() {
        assert!(matches!(
            validate_line(b"pa\tss\n", 128),
            Err(crate::error::Error::InvalidInput)
        ));
        assert_eq!(&*validate_line(b"a b~\xff\n", 128).unwrap(), b"a b~\xff");
        assert!(matches!(
            validate_line(b"", 128),
            Err(crate::error::Error::InputClosed)
        ));
    }

    #[test]
    fn the_console_units_decode_into_a_wiped_zeroizing_buffer() {
        // SECURITY-R5 W-5: the UTF-16 read buffer, the UTF-8 result and the scratch
        // must all be wiped; the UTF-16 copy is gone before this returns.
        let mut buffer: Zeroizing<Vec<u16>> =
            Zeroizing::new(vec![b'p' as u16, b'w' as u16, 0x0D, 0x0A, 0, 0]);
        let bytes = decode_console_units(&mut buffer, 4).unwrap();
        assert_eq!(&*bytes, b"pw\r\n");
        assert!(
            buffer.iter().all(|&unit| unit == 0),
            "the UTF-16 copy must be wiped, not left for the allocator"
        );

        // A lone surrogate is refused rather than replaced.
        let mut invalid: Zeroizing<Vec<u16>> = Zeroizing::new(vec![0xD800]);
        assert!(matches!(
            decode_console_units(&mut invalid, 1),
            Err(crate::error::Error::InvalidInput)
        ));
    }

    #[cfg(windows)]
    #[test]
    fn r5_w3_destroy_messages_forget_the_panel_handle() {
        const WM_DESTROY: u32 = 0x0002;
        const WM_NCDESTROY: u32 = 0x0082;
        const WM_CLOSE: u32 = 0x0010;
        const WM_LBUTTONUP: u32 = 0x0202;
        assert!(panel_message_destroys_handle(WM_DESTROY));
        assert!(panel_message_destroys_handle(WM_NCDESTROY));
        // `WM_CLOSE` is only a request: the default handler turns it into
        // `WM_DESTROY`, which is where the handle is forgotten.
        assert!(!panel_message_destroys_handle(WM_CLOSE));
        assert!(!panel_message_destroys_handle(WM_LBUTTONUP));
    }

    #[cfg(windows)]
    #[test]
    fn the_wts_codes_match_the_machine_module() {
        use crate::machine;
        assert_eq!(
            WTS_CODES,
            [
                machine::WTS_SESSION_LOCK,
                machine::WTS_SESSION_UNLOCK,
                machine::WTS_SESSION_LOGOFF,
                machine::WTS_SESSION_DISCONNECT,
            ]
        );
    }

    /// SECURITY-R5 SA-9: a helper status change re-fills the flyout only while it is
    /// on screen. A hidden flyout is already reset (`hide_panel`), so refreshing it
    /// would unlock and scan the store for a window nobody can see — once per status
    /// post, racing a running `wsecret set` for the file.
    #[test]
    fn r5_sa9_only_a_visible_flyout_is_refreshed_by_a_status_change() {
        // Never created: nothing to refresh.
        assert!(!status_refreshes_panel(false, false));
        // Created and hidden (the "even while hidden" case the audit measured).
        assert!(!status_refreshes_panel(true, false));
        // The one case that may re-read the store.
        assert!(status_refreshes_panel(true, true));
        // Visible without a handle is not a state the window code can produce, but
        // the rule is "both", never "either".
        assert!(!status_refreshes_panel(false, true));
    }

    /// SECURITY-R5 SA-6: a failed session-notification registration (and a failed
    /// idle timer) used to be completely silent, so the helper ran with no
    /// lock/logoff eviction and nothing said so. Each failure now produces one line
    /// that names its consequence, and neither is fatal.
    #[test]
    fn r5_sa6_a_failed_registration_and_timer_are_reported() {
        assert!(
            startup_warnings(true, 1).is_empty(),
            "a healthy start must not warn"
        );

        let registration = startup_warnings(false, 1);
        assert_eq!(registration.len(), 1);
        let text = registration[0];
        assert!(text.contains("session notifications"), "{text}");
        assert!(
            text.contains("lock, logoff or"),
            "names what is lost: {text}"
        );
        assert!(text.contains("keeps running"), "non-fatal: {text}");

        let timer = startup_warnings(true, 0);
        assert_eq!(timer.len(), 1);
        let text = timer[0];
        assert!(text.contains("inactivity timer"), "{text}");
        assert!(text.contains("idle timeout"), "names what is lost: {text}");
        assert!(text.contains("keeps running"), "non-fatal: {text}");

        // Both at once: two lines, and neither replaces the other.
        let both = startup_warnings(false, 0);
        assert_eq!(both.len(), 2);
        assert_ne!(both[0], both[1]);
        // No secret, no path, no key name can ever appear here.
        for line in both {
            assert!(!line.contains('\\'), "{line}");
            assert!(!line.to_ascii_lowercase().contains("passphrase"), "{line}");
        }
    }
}
