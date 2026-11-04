//! The app as a tray bar: bottom-right of the work area, tall, and an icon that
//! toggles it.
//!
//! Shape (owner request): **much taller than wide** — [`crate::ui::tokens::WINDOW_WIDTH`]
//! DIP wide and [`crate::ui::tokens::WINDOW_HEIGHT_FRACTION`] of the work area's
//! height, anchored to its bottom-right corner above the taskbar, like a
//! notification-area flyout.
//!
//! The tray icon is raw Win32 on its own thread (a message-only window with its own
//! message loop), because `windows-reactor` exposes no tray and no window handle.
//! Left click shows/hides the window, right click opens a two-item menu
//! (`Show`/`Hide`, `Quit`). The icon is the shared padlock raster
//! (`wsecret_ops::tray_icon`), so the app and the session look like the same
//! product. No new dependency: these are hand-declared Win32 calls, like
//! `docs/DEVIATIONS.md` D8/D9.

#![cfg(windows)]

use std::ffi::c_void;

use crate::ui::tokens as t;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};

type Handle = *mut c_void;

/// `WM_APP` message the tray icon sends for mouse events.
const WM_APP_TRAY: u32 = 0x8000;
const WM_DESTROY: u32 = 0x0002;
const WM_CLOSE: u32 = 0x0010;
const WM_LBUTTONUP: u32 = 0x0202;
const WM_RBUTTONUP: u32 = 0x0205;

const NIM_ADD: u32 = 0;
const NIM_DELETE: u32 = 2;
const NIF_MESSAGE: u32 = 0x1;
const NIF_ICON: u32 = 0x2;
const NIF_TIP: u32 = 0x4;

const MF_STRING: u32 = 0x0;
const TPM_RETURNCMD: u32 = 0x0100;
const TPM_RIGHTBUTTON: u32 = 0x0002;

const SW_HIDE: i32 = 0;
const SW_SHOW: i32 = 5;
const SWP_NOZORDER: u32 = 0x0004;
const SWP_NOACTIVATE: u32 = 0x0010;
const SPI_GETWORKAREA: u32 = 0x0030;
/// `HWND_MESSAGE` — the tray thread's window is message-only.
const HWND_MESSAGE: Handle = -3isize as Handle;
const IDC_ARROW: usize = 32512;
const TRAY_ICON_ID: u32 = 1;

const MENU_TOGGLE: u32 = 1;
const MENU_QUIT: u32 = 2;

/// `GWL_STYLE` / `GWL_EXSTYLE`: the window's own style bits, which
/// `AdjustWindowRectExForDpi` needs to compute the frame it draws.
const GWL_STYLE: i32 = -16;
const GWL_EXSTYLE: i32 = -20;

#[repr(C)]
struct Point {
    x: i32,
    y: i32,
}

#[repr(C)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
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
    fn DefWindowProcW(hwnd: Handle, msg: u32, wparam: usize, lparam: isize) -> isize;
    fn DestroyWindow(hwnd: Handle) -> i32;
    fn GetMessageW(msg: *mut Msg, hwnd: Handle, min: u32, max: u32) -> i32;
    fn TranslateMessage(msg: *const Msg) -> i32;
    fn DispatchMessageW(msg: *const Msg) -> isize;
    fn PostQuitMessage(code: i32);
    fn PostMessageW(hwnd: Handle, msg: u32, wparam: usize, lparam: isize) -> i32;
    fn LoadCursorW(instance: Handle, name: *const u16) -> Handle;
    fn ShowWindow(hwnd: Handle, command: i32) -> i32;
    fn IsWindowVisible(hwnd: Handle) -> i32;
    fn SetForegroundWindow(hwnd: Handle) -> i32;
    fn SetWindowPos(
        hwnd: Handle,
        after: Handle,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        flags: u32,
    ) -> i32;
    fn GetDpiForWindow(hwnd: Handle) -> u32;
    fn GetDpiForSystem() -> u32;
    fn GetWindowLongW(hwnd: Handle, index: i32) -> i32;
    fn AdjustWindowRectExForDpi(
        rect: *mut Rect,
        style: u32,
        menu: i32,
        ex_style: u32,
        dpi: u32,
    ) -> i32;
    fn GetWindowRect(hwnd: Handle, rect: *mut Rect) -> i32;
    fn GetClientRect(hwnd: Handle, rect: *mut Rect) -> i32;
    fn SystemParametersInfoW(action: u32, param: u32, data: *mut c_void, winini: u32) -> i32;
    fn CreatePopupMenu() -> Handle;
    fn AppendMenuW(menu: Handle, flags: u32, item: usize, text: *const u16) -> i32;
    fn TrackPopupMenu(
        menu: Handle,
        flags: u32,
        x: i32,
        y: i32,
        reserved: i32,
        hwnd: Handle,
        rect: *const c_void,
    ) -> i32;
    fn DestroyMenu(menu: Handle) -> i32;
    fn GetCursorPos(point: *mut Point) -> i32;
    fn SendMessageW(hwnd: Handle, msg: u32, wparam: usize, lparam: isize) -> isize;
    fn GetModuleHandleW(name: *const u16) -> Handle;
    fn LoadIconW(instance: Handle, name: *const u16) -> Handle;
    fn DestroyIcon(icon: Handle) -> i32;
}

#[link(name = "shell32")]
extern "system" {
    fn Shell_NotifyIconW(message: u32, data: *const NotifyIconDataW) -> i32;
}

const WM_SETICON: u32 = 0x0080;
/// `WM_NULL`: posted to the menu owner after `TrackPopupMenu` so the popup closes
/// cleanly (the documented `TrackPopupMenu` requirement, SECURITY-R5 W-9).
const WM_NULL: u32 = 0x0000;
const ICON_SMALL: usize = 0;
const ICON_BIG: usize = 1;

/// `DWMWA_WINDOW_CORNER_PREFERENCE` — the window's own corner, which is why the
/// largest radius *inside* the window is 4/8 and not 12 (`UI-DESIGN` S6).
const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
/// `DWMWCP_ROUND`.
const DWMWCP_ROUND: i32 = 2;
/// The radius the rounded corner corresponds to, asserted equal to
/// [`crate::ui::tokens::R_SURFACE`] by the token tests so the two cannot drift.
#[allow(dead_code)]
pub const WINDOW_CORNER_RADIUS: f64 = 8.0;

#[link(name = "dwmapi")]
extern "system" {
    fn DwmSetWindowAttribute(hwnd: Handle, attribute: u32, value: *const c_void, size: u32) -> i32;
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Anchor the window to the bottom-right corner of the work area, 8 DIP from the
/// edges (above the taskbar). Safe to call more than once.
///
/// The size is a **client** size: [`t::WINDOW_WIDTH`] DIP of content, which is what
/// `docs/UI-REDESIGN.md` §3 pins ("Screens at 420 DIP (content = 388 after 16 DIP
/// gutters)"). `SetWindowPos` takes the *outer* rect, so the DPI-aware frame
/// (`AdjustWindowRectExForDpi`, queried from this window's own style) is added to
/// the target — otherwise the OS chrome eats 13 DIP of the column
/// (`docs/UI-QA-R5.md` D-2b, `DEVIATIONS.md` D34).
pub fn place_bottom_right(window: isize) {
    let hwnd = window as Handle;
    if hwnd.is_null() {
        return;
    }
    // SAFETY: any handle is accepted; 0 means "unknown".
    let dpi = unsafe { GetDpiForWindow(hwnd) };
    let scale = if dpi == 0 {
        system_scale()
    } else {
        dpi as f64 / 96.0
    };
    let Some(work) = work_area() else {
        return;
    };
    // The frame this window actually draws, in physical pixels. A window whose
    // frame cannot be queried still gets placed, just without the correction.
    let frame = frame_size(hwnd, dpi).unwrap_or((0, 0));
    let (outer_w, outer_h) = target_size(&work, scale, frame);
    // The client the target asks for, and what the loop below defends.
    let client_target = (outer_w - frame.0, outer_h - frame.1);
    let margin = (t::WINDOW_EDGE_MARGIN * scale).round() as i32;
    let mut width = outer_w;
    let mut height = outer_h;
    // `SetWindowPos` takes the outer rect, so the client it leaves behind is the
    // authority: measure it and correct once if it is off. The frame can change
    // after the first paint (DWM rounds the corners), and pinning `WINDOW_WIDTH`
    // DIP of *client* is the whole point (`docs/UI-QA-R5.md` D-2b).
    for _ in 0..2 {
        let x = (work.right - width - margin).max(work.left);
        let y = (work.bottom - height - margin).max(work.top);
        // SAFETY: `hwnd` is live; the z-order and activation are untouched, so this
        // only moves and sizes the window.
        unsafe {
            SetWindowPos(
                hwnd,
                std::ptr::null_mut(),
                x,
                y,
                width,
                height,
                SWP_NOZORDER | SWP_NOACTIVATE,
            );
        }
        let Some((_, client)) = client_and_outer_size(hwnd) else {
            break;
        };
        let (dx, dy) = (client_target.0 - client.0, client_target.1 - client.1);
        if dx == 0 && dy == 0 {
            break;
        }
        width = (width + dx).max(1);
        height = (height + dy).max(1);
    }
}

/// The client height to create the window with, before there is a handle to query.
/// `place_bottom_right` then sets the authoritative rect; this only keeps the first
/// frame close to it, so the window does not visibly jump.
///
/// It is a **client** height, like [`place_bottom_right`]'s target, so the first
/// frame and the placed frame agree (`docs/UI-QA-R5.md` D-2b).
pub fn initial_client_height() -> f64 {
    let scale = system_scale();
    let height = match work_area() {
        Some(work) => target_size(&work, scale, (0, 0)).1 as f64 / scale,
        None => t::WINDOW_HEIGHT_FALLBACK,
    };
    height.max(t::WINDOW_MIN_HEIGHT)
}

/// The window's non-client frame in physical pixels: `AdjustWindowRectExForDpi` is
/// asked to grow a zero-sized client rect, so the answer is exactly the caption plus
/// the resize border this DPI draws for this style. `None` when the frame cannot be
/// measured (an old Windows build, or a window whose style cannot be read).
fn frame_size(hwnd: Handle, dpi: u32) -> Option<(i32, i32)> {
    // SAFETY: `hwnd` is this process's window; the style queries need no privileges
    // and `rect` is a writable RECT for the whole call.
    unsafe {
        let style = GetWindowLongW(hwnd, GWL_STYLE) as u32;
        let ex_style = GetWindowLongW(hwnd, GWL_EXSTYLE) as u32;
        let mut rect = Rect {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        let dpi = if dpi == 0 { 96 } else { dpi };
        let ok = AdjustWindowRectExForDpi(&mut rect, style, 0, ex_style, dpi);
        if ok == 0 {
            return None;
        }
        Some((
            (rect.right - rect.left).max(0),
            (rect.bottom - rect.top).max(0),
        ))
    }
}

/// The window's realised sizes in physical pixels, `(outer, client)`.
///
/// `place_bottom_right` uses it to verify its own work — `SetWindowPos` takes the
/// outer rect, and the client it leaves behind is the number the spec pins. The
/// smoke output does **not** grow a line for it (`docs/APP-UX.md` §5.2); the
/// geometry is also measured from outside the process
/// (`spike/ui-probe/clientsize.ps1`).
fn client_and_outer_size(hwnd: Handle) -> Option<((i32, i32), (i32, i32))> {
    if hwnd.is_null() {
        return None;
    }
    let mut outer = Rect {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    let mut client = Rect {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: both RECTs are writable and the queries only read window geometry.
    let (got_outer, got_client) = unsafe {
        (
            GetWindowRect(hwnd, &mut outer),
            GetClientRect(hwnd, &mut client),
        )
    };
    if got_outer == 0 || got_client == 0 {
        return None;
    }
    Some((
        (outer.right - outer.left, outer.bottom - outer.top),
        (client.right - client.left, client.bottom - client.top),
    ))
}

/// The work area (screen minus taskbar), in physical pixels.
fn work_area() -> Option<Rect> {
    let mut work = Rect {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: `work` is a writable RECT and the query needs no privileges.
    let got = unsafe {
        SystemParametersInfoW(SPI_GETWORKAREA, 0, &mut work as *mut Rect as *mut c_void, 0)
    };
    (got != 0).then_some(work)
}

/// The system DPI as a scale factor; `1.0` when the query is unavailable.
fn system_scale() -> f64 {
    // SAFETY: no arguments, no state.
    let dpi = unsafe { GetDpiForSystem() };
    if dpi == 0 {
        1.0
    } else {
        dpi as f64 / 96.0
    }
}

/// **Outer** window size in physical pixels, for a client target of
/// [`t::WINDOW_WIDTH`] DIP wide and [`t::WINDOW_HEIGHT_FRACTION`] of the work area
/// tall: `frame` (from [`frame_size`]) is added on both axes, and the height is
/// clamped so the outer rect still fits between the two 8 DIP margins and never
/// drops below [`t::WINDOW_MIN_HEIGHT`] of client. `frame` is `(0, 0)` for the
/// pre-handle estimate ([`initial_client_height`]).
fn target_size(work: &Rect, scale: f64, frame: (i32, i32)) -> (i32, i32) {
    let (frame_w, frame_h) = frame;
    let margin = (t::WINDOW_EDGE_MARGIN * scale).round() as i32;
    // The band the outer rect has to fit into.
    let available = (work.bottom - work.top - 2 * margin).max(1);
    let max_client = (available - frame_h).max(1);
    let wanted = ((work.bottom - work.top) as f64 * t::WINDOW_HEIGHT_FRACTION).round() as i32;
    let floor = ((t::WINDOW_MIN_HEIGHT * scale).round() as i32).min(max_client);
    let width = (t::WINDOW_WIDTH * scale).round() as i32;
    (width + frame_w, wanted.clamp(floor, max_client) + frame_h)
}

/// Ask DWM for the Win11 rounded window corner (S6 of `docs/UI-REDESIGN.md`).
///
/// Best effort: on a Windows build without `DWMWA_WINDOW_CORNER_PREFERENCE` the
/// call fails and the window keeps the corner it had, which is cosmetic — nothing
/// in the capture-exclusion or unlock path depends on it.
pub fn round_window_corner(window: isize) {
    let hwnd = window as Handle;
    if hwnd.is_null() {
        return;
    }
    let preference = DWMWCP_ROUND;
    // SAFETY: `hwnd` is this process's main window; the attribute takes a 4-byte
    // integer and the size passed is exactly that.
    unsafe {
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            &preference as *const i32 as *const c_void,
            std::mem::size_of::<i32>() as u32,
        );
    }
}

/// Hide the window without closing it — the click-away dismissal
/// (`docs/UI-REDESIGN.md` §1 decision 16). The session stays open: hiding is not
/// locking, and the tray icon shows the same window again.
pub fn hide_window(window: isize) {
    let hwnd = window as Handle;
    if hwnd.is_null() {
        return;
    }
    // SAFETY: `hwnd` is this process's main window; `SW_HIDE` only changes its
    // visibility, never its lifetime.
    unsafe {
        ShowWindow(hwnd, SW_HIDE);
    }
}

/// Put the shared padlock on the window's caption too (the exe has no icon
/// resource, so the default would be the generic Windows application glyph).
///
/// SECURITY-R5 W-9: the `HICON` is created once and kept for the process lifetime —
/// `WM_SETICON` stores the handle, it does not copy it, so destroying it here would
/// blank the caption. Repeat calls reuse the cached handle instead of leaking a new
/// icon per call.
pub fn set_window_icon(window: isize) {
    let hwnd = window as Handle;
    if hwnd.is_null() {
        return;
    }
    let cached = CAPTION_ICON.load(Ordering::Relaxed);
    let icon = if cached != 0 {
        cached
    } else {
        let created = wsecret_ops::tray_icon::hicon(wsecret_ops::tray_icon::system_taskbar());
        if created == 0 {
            return;
        }
        // Two callers can race here (`probe_window` runs on a worker, the
        // `WindowReady` handler on the UI thread): the first one wins and the loser
        // destroys its own icon instead of leaking it.
        match CAPTION_ICON.compare_exchange(0, created, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => created,
            Err(existing) => {
                // SAFETY: `created` came from `hicon` for this process and is not the
                // handle any window is showing.
                unsafe {
                    DestroyIcon(created as Handle);
                }
                existing
            }
        }
    };
    // SAFETY: `hwnd` is the live main window and `icon` is a live HICON owned by this
    // process (it is never destroyed, because `WM_SETICON` stores the handle rather
    // than copying it and the window outlives every caller).
    unsafe {
        SendMessageW(hwnd, WM_SETICON, ICON_SMALL, icon);
        SendMessageW(hwnd, WM_SETICON, ICON_BIG, icon);
    }
}

/// Start the tray icon thread (once). Left click toggles the window; right click
/// opens `Show`/`Hide` and `Quit`.
pub fn start(window: isize) {
    static STARTED: AtomicBool = AtomicBool::new(false);
    if STARTED.swap(true, Ordering::SeqCst) {
        return;
    }
    std::thread::spawn(move || {
        if !run(window) {
            // No tray in this session: the window still works, so this is a
            // diagnostic, not a failure — and there is no console to print to.
            STARTED.store(false, Ordering::SeqCst);
        }
    });
}

/// The tray thread: register, create the message-only window, add the icon, pump.
fn run(window: isize) -> bool {
    let class_name = wide("wsecret-app-tray");
    // SAFETY: no arguments; this process's module handle.
    let instance = unsafe { GetModuleHandleW(std::ptr::null()) };
    // SAFETY: `IDC_ARROW` is a resource id, not a pointer.
    let cursor = unsafe { LoadCursorW(std::ptr::null_mut(), IDC_ARROW as *const u16) };
    let class = WndClassW {
        style: 0,
        window_proc: Some(tray_proc),
        class_extra: 0,
        window_extra: 0,
        instance,
        icon: std::ptr::null_mut(),
        cursor,
        background: std::ptr::null_mut(),
        menu_name: std::ptr::null(),
        class_name: class_name.as_ptr(),
    };
    // SAFETY: `class` is fully initialised and `class_name` outlives the call.
    let atom = unsafe { RegisterClassW(&class) };
    if atom == 0 {
        return false;
    }
    let title = wide("wsecret tray");
    // SAFETY: both strings are NUL-terminated and outlive the call; a message-only
    // window receives the tray callbacks without a taskbar button.
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class_name.as_ptr(),
            title.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            std::ptr::null_mut(),
            instance,
            std::ptr::null_mut(),
        )
    };
    if hwnd.is_null() {
        return false;
    }
    // SAFETY: `window` is this process's main window (found by `probe_window`).
    unsafe {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, window);
    }
    if !add_icon(hwnd) {
        // SAFETY: `hwnd` is ours and unused from here on.
        unsafe {
            DestroyWindow(hwnd);
        }
        return false;
    }
    let mut message = Msg {
        hwnd: std::ptr::null_mut(),
        message: 0,
        w_param: 0,
        l_param: 0,
        time: 0,
        point: Point { x: 0, y: 0 },
    };
    // SAFETY: `message` is writable; GetMessageW returns 0 on WM_QUIT and -1 on
    // error, both of which end the loop.
    loop {
        let result = unsafe { GetMessageW(&mut message, std::ptr::null_mut(), 0, 0) };
        if result <= 0 {
            break;
        }
        // SAFETY: `message` came from GetMessageW and is fully initialised.
        unsafe {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }
    true
}

/// The main window the tray thread was started for.
fn main_window(hwnd: Handle) -> Handle {
    // SAFETY: `hwnd` is the tray thread's window; the value was stored at creation.
    unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) as Handle }
}

/// Add the tray icon (the shared padlock).
fn add_icon(hwnd: Handle) -> bool {
    let icon = wsecret_ops::tray_icon::hicon(wsecret_ops::tray_icon::system_taskbar());
    // SAFETY: 0 means the icon could not be built; the icon handle is owned by us.
    let icon = if icon != 0 {
        // SECURITY-R5 W-9: the tray owns this `HICON` until `WM_DESTROY` deletes the
        // icon and destroys it; a second call would replace it, so the old one is
        // released first instead of being leaked.
        let previous = TRAY_ICON.swap(icon, Ordering::SeqCst);
        if previous != 0 && previous != icon {
            // SAFETY: `previous` was created by `hicon` for this process and has just
            // been replaced as the icon the shell shows.
            unsafe {
                DestroyIcon(previous as Handle);
            }
        }
        icon as Handle
    } else {
        // SAFETY: the stock icon needs no resources.
        unsafe { LoadIconW(std::ptr::null_mut(), IDC_ARROW as *const u16) }
    };
    let mut tip = [0u16; 128];
    for (slot, unit) in tip.iter_mut().zip("wsecret".encode_utf16()) {
        *slot = unit;
    }
    let data = NotifyIconDataW {
        cb_size: std::mem::size_of::<NotifyIconDataW>() as u32,
        hwnd,
        id: TRAY_ICON_ID,
        flags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
        callback_message: WM_APP_TRAY,
        icon,
        tip,
        state: 0,
        state_mask: 0,
        info: [0; 256],
        timeout_or_version: 0,
        info_title: [0; 64],
        info_flags: 0,
        guid: [0; 16],
        balloon_icon: std::ptr::null_mut(),
    };
    // SAFETY: `data` is a fully initialised NOTIFYICONDATAW whose cbSize is its own
    // size; NIM_ADD registers this (hwnd, id) pair.
    unsafe { Shell_NotifyIconW(NIM_ADD, &data) != 0 }
}

/// Show or hide the main window.
fn toggle(window: Handle) {
    if window.is_null() {
        return;
    }
    // SAFETY: `window` is the live main window (or null, checked).
    let visible = unsafe { IsWindowVisible(window) } != 0;
    unsafe {
        if visible {
            ShowWindow(window, SW_HIDE);
        } else {
            ShowWindow(window, SW_SHOW);
            SetForegroundWindow(window);
        }
    }
}

/// The right-click menu: toggle + quit.
///
/// SECURITY-R5 W-9: the popup is owned by the **main window**, not by the tray
/// thread's message-only window. `TrackPopupMenu` only dismisses itself on a
/// click-away while its owner is the foreground window, and `HWND_MESSAGE` can never
/// hold the foreground — so `SetForegroundWindow` failed silently and the menu stayed
/// on screen until an item was picked. `WM_NULL` is posted afterwards because that is
/// the documented way to let the popup close cleanly.
fn show_menu(owner: Handle, window: Handle) {
    // SAFETY: the menu is created, populated, shown and destroyed here.
    unsafe {
        let menu = CreatePopupMenu();
        if menu.is_null() {
            return;
        }
        let visible = !window.is_null() && IsWindowVisible(window) != 0;
        let toggle_label = wide(if visible {
            "Hide wsecret"
        } else {
            "Show wsecret"
        });
        let quit_label = wide("Quit wsecret");
        AppendMenuW(menu, MF_STRING, MENU_TOGGLE as usize, toggle_label.as_ptr());
        AppendMenuW(menu, MF_STRING, MENU_QUIT as usize, quit_label.as_ptr());
        let mut point = Point { x: 0, y: 0 };
        GetCursorPos(&mut point);
        let menu_owner = menu_owner(owner, window);
        SetForegroundWindow(menu_owner);
        let command = TrackPopupMenu(
            menu,
            TPM_RETURNCMD | TPM_RIGHTBUTTON,
            point.x,
            point.y,
            0,
            menu_owner,
            std::ptr::null(),
        );
        PostMessageW(menu_owner, WM_NULL, 0, 0);
        DestroyMenu(menu);
        match u32::try_from(command).unwrap_or(0) {
            MENU_TOGGLE => toggle(window),
            MENU_QUIT if !window.is_null() => {
                PostMessageW(window, WM_CLOSE, 0, 0);
            }
            _ => {}
        }
    }
}

/// Which window owns the right-click popup: the main window when it exists, the
/// tray's message-only window only as a fallback (SECURITY-R5 W-9).
fn menu_owner(tray: Handle, window: Handle) -> Handle {
    if window.is_null() {
        tray
    } else {
        window
    }
}

/// The tray thread's window procedure.
///
/// SAFETY: registered for the class this thread created; every argument is the
/// message's, and the only state is the main-window handle in `GWLP_USERDATA`.
unsafe extern "system" fn tray_proc(hwnd: Handle, msg: u32, wparam: usize, lparam: isize) -> isize {
    match msg {
        WM_APP_TRAY => {
            let window = main_window(hwnd);
            match (lparam as u32) & 0xFFFF {
                WM_LBUTTONUP => toggle(window),
                WM_RBUTTONUP => show_menu(hwnd, window),
                _ => {}
            }
            0
        }
        WM_DESTROY => {
            let data = NotifyIconDataW {
                cb_size: std::mem::size_of::<NotifyIconDataW>() as u32,
                hwnd,
                id: TRAY_ICON_ID,
                flags: 0,
                callback_message: 0,
                icon: std::ptr::null_mut(),
                tip: [0; 128],
                state: 0,
                state_mask: 0,
                info: [0; 256],
                timeout_or_version: 0,
                info_title: [0; 64],
                info_flags: 0,
                guid: [0; 16],
                balloon_icon: std::ptr::null_mut(),
            };
            // SAFETY: `data` names the icon added for this (hwnd, id).
            unsafe {
                Shell_NotifyIconW(NIM_DELETE, &data);
                // SECURITY-R5 W-9: the shell no longer shows the icon, so the
                // `HICON` `add_icon` created is destroyed here — it used to leak
                // with the process. A handle the shell borrowed (the stock arrow) is
                // never stored, so only our own icon can be here.
                let icon = TRAY_ICON.swap(0, Ordering::SeqCst);
                if icon != 0 {
                    DestroyIcon(icon as Handle);
                }
                PostQuitMessage(0);
            }
            0
        }
        _ => {
            // SAFETY: the default handler for everything else.
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
    }
}

#[cfg(target_pointer_width = "64")]
#[link(name = "user32")]
extern "system" {
    fn SetWindowLongPtrW(hwnd: Handle, index: i32, value: isize) -> isize;
    fn GetWindowLongPtrW(hwnd: Handle, index: i32) -> isize;
}

const GWLP_USERDATA: i32 = -21;

/// Held for as long as the shell shows it: the `HICON` `add_icon` created.
static TRAY_ICON: AtomicIsize = AtomicIsize::new(0);

/// The caption icon (`WM_SETICON`), created once per process (SECURITY-R5 W-9).
static CAPTION_ICON: AtomicIsize = AtomicIsize::new(0);

/// 32-bit Windows has no `SetWindowLongPtrW`/`GetWindowLongPtrW` **export**: the
/// SDK defines those names as macros over the `…LongW` pair, because a `LONG_PTR`
/// and a `LONG` are both 32 bits there.
///
/// SECURITY-R5 W-13: the stubs these replace ignored their arguments and returned 0,
/// so `GWLP_USERDATA` always read back as 0 and every left click on the tray icon
/// silently did nothing on a 32-bit build. `hwnd` is a pointer in a 32-bit process,
/// so the cast cannot lose it. `GetWindowLongW` is already declared above (the 64-bit
/// path reads `GWL_STYLE` with it), so only the setter is new here.
#[cfg(not(target_pointer_width = "64"))]
#[link(name = "user32")]
extern "system" {
    fn SetWindowLongW(hwnd: Handle, index: i32, value: i32) -> i32;
}

/// The 32-bit spelling of `SetWindowLongPtrW` (see above).
#[cfg(not(target_pointer_width = "64"))]
unsafe fn SetWindowLongPtrW(hwnd: Handle, index: i32, value: isize) -> isize {
    // SAFETY: the caller guarantees `hwnd` is live; on 32-bit Windows a `LONG_PTR`
    // is 32 bits wide, so `value as i32` keeps the whole handle (and the whole
    // stored `GWLP_USERDATA` value).
    let previous = unsafe { SetWindowLongW(hwnd, index, value as i32) };
    previous as usize as isize
}

/// The 32-bit spelling of `GetWindowLongPtrW` (see above).
#[cfg(not(target_pointer_width = "64"))]
unsafe fn GetWindowLongPtrW(hwnd: Handle, index: i32) -> isize {
    // SAFETY: the caller guarantees `hwnd` is live; the sign extension is undone by
    // the `as usize as isize`-style round trip at the call site, where the value is
    // a window handle.
    let value = unsafe { GetWindowLongW(hwnd, index) };
    value as usize as isize
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    fn work_area(width: i32, height: i32) -> Rect {
        Rect {
            left: 0,
            top: 0,
            right: width,
            bottom: height,
        }
    }

    /// The frame the window draws is **added** to the target, so the *client* is
    /// [`t::WINDOW_WIDTH`] DIP wide — the whole point of `docs/UI-QA-R5.md` D-2b.
    /// Measured frame on this host at 200 %: 32 physical px wide, 62 tall.
    #[test]
    fn the_target_is_a_client_size_with_the_frame_added() {
        let scale = 2.0;
        let work = work_area(3840, 2084);
        let frame = (32, 62);
        let (outer_w, outer_h) = target_size(&work, scale, frame);
        let client_w = outer_w - frame.0;
        let client_h = outer_h - frame.1;
        assert_eq!(client_w, (t::WINDOW_WIDTH * scale) as i32);
        // The client width in DIP is exactly the spec's 420.
        assert_eq!(f64::from(client_w) / scale, t::WINDOW_WIDTH);
        // 60 % of the work area, not 60 % minus the frame.
        assert_eq!(
            client_h,
            (f64::from(work.bottom - work.top) * t::WINDOW_HEIGHT_FRACTION).round() as i32
        );
        // The outer rect still fits between the two 8 DIP margins.
        let margin = (t::WINDOW_EDGE_MARGIN * scale).round() as i32;
        assert!(outer_h + 2 * margin <= work.bottom - work.top);
    }

    /// A short screen clamps the *outer* rect into the band, and the client never
    /// drops below [`t::WINDOW_MIN_HEIGHT`] while there is room for it.
    #[test]
    fn a_short_screen_clamps_the_outer_rect_and_keeps_the_floor() {
        let scale = 1.0;
        let frame = (16, 40);
        let short = work_area(1920, 700);
        let (_, outer_h) = target_size(&short, scale, frame);
        let margin = (t::WINDOW_EDGE_MARGIN * scale).round() as i32;
        assert!(outer_h + 2 * margin <= 700, "outer {outer_h} overflows");
        assert!(
            (outer_h - frame.1) as f64 >= t::WINDOW_MIN_HEIGHT,
            "the client fell under the 560 DIP floor"
        );
        // A tiny screen cannot honour the floor: it fills the band instead.
        let tiny = work_area(1920, 500);
        let (_, outer_h) = target_size(&tiny, scale, frame);
        assert!(outer_h + 2 * margin <= 500, "outer {outer_h} overflows");
        assert!(outer_h > frame.1);
    }

    /// SECURITY-R5 W-9: the right-click popup is owned by the real main window when
    /// there is one, because `TrackPopupMenu` only dismisses itself on a click-away
    /// while its owner is the foreground window and a message-only window
    /// (`HWND_MESSAGE`) never is. The tray window is the fallback, not the default.
    #[test]
    fn the_menu_is_owned_by_the_real_window_and_only_falls_back_to_the_tray() {
        let main = 0x1234usize as *mut c_void;
        let tray = -3isize as Handle; // HWND_MESSAGE
        assert_eq!(menu_owner(tray, main), main);
        // No main window yet: the popup still has to have an owner.
        assert_eq!(menu_owner(tray, std::ptr::null_mut()), tray);
    }

    /// Without a frame the answer is the client itself, which is what
    /// [`initial_client_height`] builds the first frame from.
    #[test]
    fn the_pre_handle_estimate_is_the_client_height() {
        let scale = 2.0;
        let work = work_area(3840, 2084);
        let (outer_w, outer_h) = target_size(&work, scale, (0, 0));
        assert_eq!(outer_w, (t::WINDOW_WIDTH * scale) as i32);
        assert_eq!(
            outer_h,
            (f64::from(work.bottom - work.top) * t::WINDOW_HEIGHT_FRACTION).round() as i32
        );
    }
}
