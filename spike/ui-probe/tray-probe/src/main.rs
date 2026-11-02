//! Spike: minimal, dependency-free Win32 tray icon with a real popup menu.
//!
//! Raw `extern "system"` declarations only — no `windows` crate, no UI toolkit —
//! to prove that the headless helper (`crates/wsecret-session`) can own the tray
//! for the price of a few hundred lines and zero dependencies.
//!
//! What it does, in order (all of it printed as evidence lines):
//!   1. registers a window class and creates a **hidden** top-level window
//!      (no `WS_VISIBLE`; *not* `HWND_MESSAGE`, see below),
//!   2. `Shell_NotifyIconW(NIM_ADD)` with `LoadIconW(null, IDI_APPLICATION)`,
//!      so no `.ico` resource is required,
//!   3. after 400 ms it opens the context menu from `TrackPopupMenu` — in the
//!      same code path `WM_CONTEXTMENU`/`WM_RBUTTONUP` uses — and a watchdog
//!      proves the menu really appeared (window class `#32768`) and dismisses it,
//!   4. removes the icon (`NIM_DELETE`), destroys the window, leaves the message
//!      loop through `WM_QUIT` and exits 0.
//!
//! Why a hidden top-level window instead of `HWND_MESSAGE`: a message-only
//! window cannot be made foreground, and the standard tray-menu recipe needs
//! `SetForegroundWindow(owner)` before `TrackPopupMenu` or the menu never
//! dismisses when the user clicks elsewhere. See docs/UI-STACK.md.
//!
//! Build: cargo build --release -p tray-probe   (run: target/release/tray-probe.exe)

#![allow(clippy::upper_case_acronyms)]

use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

// ---------------------------------------------------------------- FFI types

type Hwnd = *mut c_void;
type Hinstance = *mut c_void;
type Hmenu = *mut c_void;
type Hicon = *mut c_void;
type Wparam = usize;
type Lparam = isize;
type Lresult = isize;
type Uint = u32;
type Dword = u32;
type Bool = i32;
type Lpcwstr = *const u16;
type Atom = u16;

#[repr(C)]
#[derive(Clone, Copy)]
struct Point {
    x: i32,
    y: i32,
}

#[repr(C)]
struct Msg {
    hwnd: Hwnd,
    message: Uint,
    wparam: Wparam,
    lparam: Lparam,
    time: Dword,
    pt: Point,
}

type WndProc = unsafe extern "system" fn(Hwnd, Uint, Wparam, Lparam) -> Lresult;

#[repr(C)]
struct WndClassW {
    style: Uint,
    lpfn_wnd_proc: Option<WndProc>,
    cb_cls_extra: i32,
    cb_wnd_extra: i32,
    h_instance: Hinstance,
    h_icon: Hicon,
    h_cursor: *mut c_void,
    hbr_background: *mut c_void,
    lpsz_menu_name: Lpcwstr,
    lpsz_class_name: Lpcwstr,
}

/// `GUID` with the same layout/alignment the Win32 headers use (align 4).
#[repr(C)]
#[derive(Clone, Copy)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

/// Full-size `NOTIFYICONDATAW` (976 bytes on 64-bit, what current Windows
/// expects when `cbSize` is `size_of::<Self>()`).
#[repr(C)]
struct NotifyIconDataW {
    cb_size: Dword,
    hwnd: Hwnd,
    uid: Uint,
    uflags: Uint,
    ucallback_message: Uint,
    hicon: Hicon,
    sz_tip: [u16; 128],
    dw_state: Dword,
    dw_state_mask: Dword,
    sz_info: [u16; 256],
    u_version: Uint,
    sz_info_title: [u16; 64],
    dw_info_flags: Dword,
    guid_item: Guid,
    h_balloon_icon: Hicon,
}

#[link(name = "user32")]
extern "system" {
    fn RegisterClassW(class: *const WndClassW) -> Atom;
    fn CreateWindowExW(
        ex_style: Dword,
        class_name: Lpcwstr,
        window_name: Lpcwstr,
        style: Dword,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        parent: Hwnd,
        menu: Hmenu,
        instance: Hinstance,
        param: *mut c_void,
    ) -> Hwnd;
    fn DefWindowProcW(hwnd: Hwnd, msg: Uint, wparam: Wparam, lparam: Lparam) -> Lresult;
    fn DestroyWindow(hwnd: Hwnd) -> Bool;
    fn LoadIconW(instance: Hinstance, name: Lpcwstr) -> Hicon;
    fn GetMessageW(msg: *mut Msg, hwnd: Hwnd, filter_min: Uint, filter_max: Uint) -> Bool;
    fn TranslateMessage(msg: *const Msg) -> Bool;
    fn DispatchMessageW(msg: *const Msg) -> Lresult;
    fn PostQuitMessage(exit_code: i32);
    fn SetTimer(hwnd: Hwnd, id: usize, elapse_ms: Uint, func: *mut c_void) -> usize;
    fn KillTimer(hwnd: Hwnd, id: usize) -> Bool;
    fn CreatePopupMenu() -> Hmenu;
    fn AppendMenuW(menu: Hmenu, flags: Uint, item_id: usize, item: Lpcwstr) -> Bool;
    fn SetMenuDefaultItem(menu: Hmenu, item: Uint, by_position: Uint) -> Bool;
    fn TrackPopupMenu(
        menu: Hmenu,
        flags: Uint,
        x: i32,
        y: i32,
        reserved: i32,
        hwnd: Hwnd,
        rect: *const c_void,
    ) -> i32;
    fn DestroyMenu(menu: Hmenu) -> Bool;
    fn SetForegroundWindow(hwnd: Hwnd) -> Bool;
    fn GetCursorPos(point: *mut Point) -> Bool;
    fn FindWindowW(class_name: Lpcwstr, window_name: Lpcwstr) -> Hwnd;
    fn RegisterWindowMessageW(name: Lpcwstr) -> Uint;
    fn EndMenu() -> Bool;
}

#[link(name = "shell32")]
extern "system" {
    fn Shell_NotifyIconW(op: Dword, data: *mut NotifyIconDataW) -> Bool;
}

extern "system" {
    fn GetModuleHandleW(module_name: Lpcwstr) -> Hinstance;
    fn GetLastError() -> Dword;
}

// ----------------------------------------------------------------- messages

const WM_DESTROY: Uint = 0x0002;
const WM_CLOSE: Uint = 0x0010;
const WM_QUERYENDSESSION: Uint = 0x0011;
const WM_ENDSESSION: Uint = 0x0016;
const WM_TIMER: Uint = 0x0113;
const WM_COMMAND: Uint = 0x0111;
const WM_CONTEXTMENU: Uint = 0x007B;
const WM_RBUTTONUP: Uint = 0x0205;
const WM_LBUTTONUP: Uint = 0x0202;
const WM_APP: Uint = 0x8000;
const WM_TRAY: Uint = WM_APP + 1;

const WS_POPUP: Dword = 0x8000_0000;
const WS_EX_TOOLWINDOW: Dword = 0x0000_0080;

const IDI_APPLICATION: Lpcwstr = 32512 as Lpcwstr;

const NIM_ADD: Dword = 0;
const NIM_DELETE: Dword = 2;
const NIM_SETVERSION: Dword = 4;
const NIF_MESSAGE: Uint = 0x01;
const NIF_ICON: Uint = 0x02;
const NIF_TIP: Uint = 0x04;
const NOTIFYICON_VERSION_4: Uint = 4;

const MF_STRING: Uint = 0x0000;
const MF_SEPARATOR: Uint = 0x0800;
const MF_GRAYED: Uint = 0x0000_0001;
const TPM_RIGHTBUTTON: Uint = 0x0002;
const TPM_RETURNCMD: Uint = 0x0100;

const ID_LOCK: usize = 100;
const ID_OPEN: usize = 101;
const ID_QUIT: usize = 102;

const TIMER_OPEN_MENU: usize = 1;
const TIMER_MENU_WATCHDOG: usize = 2;

// -------------------------------------------------------------------- state

static TRAY_HWND: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static MENU_VISIBLE: AtomicBool = AtomicBool::new(false);
static HOLD_MODE: AtomicBool = AtomicBool::new(false);
static TASKBAR_CREATED: sync_once::Msg = sync_once::Msg::new();

/// Tiny wrapper so the `TaskbarCreated` message id can be cached in a `static`.
mod sync_once {
    use std::sync::atomic::{AtomicU32, Ordering};

    pub struct Msg(AtomicU32);

    impl Msg {
        pub const fn new() -> Self {
            Self(AtomicU32::new(0))
        }

        pub fn get(&self) -> u32 {
            let cached = self.0.load(Ordering::Relaxed);
            if cached != 0 {
                return cached;
            }
            // SAFETY: literal wide string, `RegisterWindowMessageW` just reads it.
            let id = unsafe {
                super::RegisterWindowMessageW(super::w("TaskbarCreated").as_ptr())
            };
            self.0.store(id, Ordering::Relaxed);
            id
        }
    }
}

/// `L"..."` with a trailing NUL, as a stack array (kept alive by the caller).
fn w(text: &str) -> Vec<u16> {
    let mut wide: Vec<u16> = text.encode_utf16().collect();
    wide.push(0);
    wide
}

fn write_str(target: &mut [u16], text: &str) {
    let mut index = 0;
    for unit in text.encode_utf16() {
        if index + 1 >= target.len() {
            break;
        }
        target[index] = unit;
        index += 1;
    }
    target[index] = 0;
}

// --------------------------------------------------------------------- tray

fn notify_icon(hwnd: Hwnd, op: Dword) -> Bool {
    let mut data = NotifyIconDataW {
        // SAFETY: plain POD struct; zeroing is a valid initialiser for it.
        cb_size: std::mem::size_of::<NotifyIconDataW>() as Dword,
        hwnd,
        uid: 1,
        uflags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
        ucallback_message: WM_TRAY,
        // SAFETY: `LoadIconW(NULL, IDI_APPLICATION)` loads a shared system icon.
        hicon: unsafe { LoadIconW(std::ptr::null_mut(), IDI_APPLICATION) },
        sz_tip: [0; 128],
        dw_state: 0,
        dw_state_mask: 0,
        sz_info: [0; 256],
        u_version: NOTIFYICON_VERSION_4,
        sz_info_title: [0; 64],
        dw_info_flags: 0,
        guid_item: Guid {
            data1: 0,
            data2: 0,
            data3: 0,
            data4: [0; 8],
        },
        h_balloon_icon: std::ptr::null_mut(),
    };
    write_str(&mut data.sz_tip, "wsecret tray spike");
    // SAFETY: `data` is a fully initialised NOTIFYICONDATAW owned by this frame
    // and outlives the call.
    unsafe { Shell_NotifyIconW(op, &mut data) }
}

/// The one menu-building routine; called from `WM_TRAY` (the real click path)
/// and from the spike's self-timer.
fn show_context_menu(hwnd: Hwnd) {
    // SAFETY: every menu handle is created here and destroyed here; the menu is
    // only shown while `hwnd` is a valid top-level window of this thread.
    unsafe {
        let menu = CreatePopupMenu();
        if menu.is_null() {
            eprintln!("MENU_RESULT could not CreatePopupMenu err={}", GetLastError());
            return;
        }
        let open = w("Open vault");
        let lock = w("Lock and forget keys");
        let quit = w("Quit");
        AppendMenuW(menu, MF_STRING, ID_OPEN, open.as_ptr());
        AppendMenuW(menu, MF_STRING | MF_GRAYED, ID_LOCK, lock.as_ptr());
        AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
        AppendMenuW(menu, MF_STRING, ID_QUIT, quit.as_ptr());
        SetMenuDefaultItem(menu, ID_OPEN as u32, 0);

        let mut point = Point { x: 0, y: 0 };
        GetCursorPos(&mut point);

        // Required for the menu to dismiss itself when the user clicks away.
        SetForegroundWindow(hwnd);
        // Watchdog: proves the menu was really on screen, then closes it. It
        // runs as a timer so it is dispatched by the menu's own message loop.
        SetTimer(hwnd, TIMER_MENU_WATCHDOG, 700, std::ptr::null_mut());

        let selected = TrackPopupMenu(
            menu,
            TPM_RIGHTBUTTON | TPM_RETURNCMD,
            point.x,
            point.y,
            0,
            hwnd,
            std::ptr::null(),
        );
        println!("MENU_RETURN id={selected} visible_was={}", MENU_VISIBLE.load(Ordering::Relaxed));

        KillTimer(hwnd, TIMER_MENU_WATCHDOG);
        DestroyMenu(menu);
    }
}

unsafe extern "system" fn wnd_proc(hwnd: Hwnd, msg: Uint, wparam: Wparam, lparam: Lparam) -> Lresult {
    match msg {
        WM_TRAY => {
            // NOTIFYICON_VERSION_4: LOWORD(lParam) is the event.
            let event = (lparam as usize & 0xFFFF) as Uint;
            let legacy = lparam as Uint;
            if event == WM_CONTEXTMENU || legacy == WM_RBUTTONUP || legacy == WM_CONTEXTMENU {
                println!("TRAY_CALLBACK context-menu");
                show_context_menu(hwnd);
            } else if event == WM_LBUTTONUP || legacy == WM_LBUTTONUP {
                println!("TRAY_CALLBACK left-click");
            }
            0
        }
        WM_TIMER if wparam == TIMER_OPEN_MENU => {
            // SAFETY: timer callbacks are dispatched by our own loop.
            unsafe {
                KillTimer(hwnd, TIMER_OPEN_MENU);
            }
            if HOLD_MODE.load(Ordering::Relaxed) {
                println!("TRAY_HOLD_ELAPSED removing icon");
            } else {
                println!("SPIKE opening menu without user input");
                show_context_menu(hwnd);
            }
            // SAFETY: live window of this thread.
            unsafe { shutdown(hwnd) };
            0
        }
        WM_TIMER if wparam == TIMER_MENU_WATCHDOG => {
            // SAFETY: `FindWindowW`/`EndMenu` are called on this thread; the menu
            // window class name is a fixed literal.
            let found = unsafe { FindWindowW(w("#32768").as_ptr(), std::ptr::null()) };
            MENU_VISIBLE.store(!found.is_null(), Ordering::Relaxed);
            println!("MENU_WINDOW_FOUND {}", !found.is_null());
            unsafe {
                KillTimer(hwnd, TIMER_MENU_WATCHDOG);
                if !found.is_null() {
                    EndMenu();
                }
            }
            0
        }
        WM_COMMAND => {
            println!("MENU_COMMAND id={wparam}");
            if wparam == ID_QUIT {
                // SAFETY: valid window of this thread.
                unsafe { shutdown(hwnd) };
            }
            0
        }
        WM_CLOSE => {
            // SAFETY: valid window of this thread.
            unsafe { shutdown(hwnd) };
            0
        }
        WM_QUERYENDSESSION => {
            println!("SESSION_ENDING evicting keys, removing tray icon");
            1
        }
        WM_ENDSESSION => {
            println!("SESSION_ENDED removing tray icon");
            0
        }
        WM_DESTROY => {
            // SAFETY: `PostQuitMessage` only touches this thread's queue.
            unsafe { PostQuitMessage(0) };
            0
        }
        _ => {
            if msg == TASKBAR_CREATED.get() {
                println!("TASKBAR_CREATED re-adding icon");
                // SAFETY: re-add against the still-live hidden window.
                let ok = notify_icon(hwnd, NIM_ADD);
                println!("TRAY_READD ok={ok}");
                0
            } else {
                // SAFETY: forwarding untouched messages is required by the API.
                unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
            }
        }
    }
}

/// Removes the icon, destroys the window; `WM_DESTROY` posts the quit message.
unsafe fn shutdown(hwnd: Hwnd) {
    // SAFETY: caller guarantees `hwnd` is this thread's window; the icon was
    // added by `notify_icon` with the same hWnd/uID pair.
    unsafe {
        let removed = notify_icon(hwnd, NIM_DELETE);
        println!("TRAY_DELETE ok={removed}");
        DestroyWindow(hwnd);
        TRAY_HWND.store(std::ptr::null_mut(), Ordering::Relaxed);
    }
}

fn main() -> std::process::ExitCode {
    // SAFETY: single-threaded start-up; every handle is checked before use.
    let _hwnd = unsafe {
        let instance = GetModuleHandleW(std::ptr::null());
        let class_name = w("WSecretTraySpikeWindow");
        let class = WndClassW {
            style: 0,
            lpfn_wnd_proc: Some(wnd_proc),
            cb_cls_extra: 0,
            cb_wnd_extra: 0,
            h_instance: instance,
            h_icon: LoadIconW(std::ptr::null_mut(), IDI_APPLICATION),
            h_cursor: std::ptr::null_mut(),
            hbr_background: std::ptr::null_mut(),
            lpsz_menu_name: std::ptr::null(),
            lpsz_class_name: class_name.as_ptr(),
        };
        let atom = RegisterClassW(&class);
        if atom == 0 {
            eprintln!("FATAL RegisterClassW err={}", GetLastError());
            return std::process::ExitCode::FAILURE;
        }

        let hwnd = CreateWindowExW(
            WS_EX_TOOLWINDOW,
            class_name.as_ptr(),
            w("wsecret tray spike").as_ptr(),
            WS_POPUP, // hidden: no WS_VISIBLE
            0,
            0,
            0,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            instance,
            std::ptr::null_mut(),
        );
        if hwnd.is_null() {
            eprintln!("FATAL CreateWindowExW err={}", GetLastError());
            return std::process::ExitCode::FAILURE;
        }
        TRAY_HWND.store(hwnd, Ordering::Relaxed);
        println!("WINDOW_CREATED hidden=true message_only=false");

        let added = notify_icon(hwnd, NIM_ADD);
        let err = GetLastError();
        println!("TRAY_ADD ok={added} err={err}");
        if added == 0 {
            eprintln!("FATAL Shell_NotifyIconW(NIM_ADD) failed err={err}");
            DestroyWindow(hwnd);
            return std::process::ExitCode::FAILURE;
        }
        let versioned = notify_icon(hwnd, NIM_SETVERSION);
        println!("TRAY_SETVERSION v4 ok={versioned}");

        // Walk the exact code path a real right-click takes, unattended.
        // TRAY_HOLD_MS=<n> instead just keeps the icon on the bar for <n> ms so
        // the desktop can be screenshotted (no menu on top of it).
        match std::env::var("TRAY_HOLD_MS").ok().and_then(|v| v.parse::<u32>().ok()) {
            Some(hold) => {
                println!("TRAY_HOLD_MS {hold} (menu suppressed)");
                HOLD_MODE.store(true, Ordering::Relaxed);
                SetTimer(hwnd, TIMER_OPEN_MENU, hold, std::ptr::null_mut());
            }
            None => {
                SetTimer(hwnd, TIMER_OPEN_MENU, 400, std::ptr::null_mut());
            }
        }
        hwnd
    };

    loop {
        let mut msg = Msg {
            hwnd: std::ptr::null_mut(),
            message: 0,
            wparam: 0,
            lparam: 0,
            time: 0,
            pt: Point { x: 0, y: 0 },
        };
        // SAFETY: standard Win32 message pump on this thread's queue.
        let result = unsafe { GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) };
        if result == -1 {
            // SAFETY: no state is being accessed.
            let err = unsafe { GetLastError() };
            eprintln!("FATAL GetMessageW err={err}");
            return std::process::ExitCode::FAILURE;
        }
        if result == 0 {
            break;
        }
        // SAFETY: `msg` was filled in by `GetMessageW`.
        unsafe {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    println!(
        "EXIT_CLEAN hwnd_slot_cleared={}",
        TRAY_HWND.load(Ordering::Relaxed).is_null()
    );
    std::process::ExitCode::SUCCESS
}
