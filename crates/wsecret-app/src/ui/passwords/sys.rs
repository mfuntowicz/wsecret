//! Read-only Windows accessibility preferences and locale-aware date formatting.
//!
//! Microsoft documents these queries in the Win32 "High contrast parameter",
//! "Client area animation parameter", and date/time API guidance. No setting is written.

use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PlatformPreferences {
    pub high_contrast: bool,
    pub reduced_motion: bool,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct WindowPlacement {
    left: i32,
    top: i32,
    width: i32,
    height: i32,
}

fn centered_palette_placement(
    work: Rect,
    dpi: u32,
    locked: bool,
    frame_width: i32,
    frame_height: i32,
) -> WindowPlacement {
    let available_width = (i64::from(work.right) - i64::from(work.left)).max(0);
    let available_height = (i64::from(work.bottom) - i64::from(work.top)).max(0);
    let scale = f64::from(if dpi == 0 { 96 } else { dpi }) / 96.0;
    let (width, height) = if locked {
        (520.0, 400.0)
    } else {
        (
            super::quick_search::QUICK_WINDOW_WIDTH,
            super::quick_search::QUICK_WINDOW_HEIGHT,
        )
    };
    let width = ((width * scale).round() as i64 + i64::from(frame_width)).min(available_width);
    let height = ((height * scale).round() as i64 + i64::from(frame_height)).min(available_height);
    let width = i32::try_from(width).unwrap_or(i32::MAX);
    let height = i32::try_from(height).unwrap_or(i32::MAX);
    WindowPlacement {
        left: work.left + ((available_width - i64::from(width)) / 2) as i32,
        top: work.top + ((available_height - i64::from(height)) / 2) as i32,
        width,
        height,
    }
}

fn quick_key_for_virtual_key(
    key: u32,
    control: bool,
    shift_or_alt: bool,
) -> Option<super::quick_search::QuickKey> {
    use super::quick_search::{Navigation, QuickAction, QuickKey};
    match (key, control) {
        (0x1B, false) => Some(QuickKey::Close),
        (0x0D, false) => Some(QuickKey::Action(QuickAction::CopyPassword)),
        (0x0D, true) => Some(QuickKey::Action(QuickAction::CopyCode)),
        (0x4F, true) if !shift_or_alt => Some(QuickKey::Action(QuickAction::OpenWebsite)),
        (0x26, false) => Some(QuickKey::Navigate(Navigation::Previous)),
        (0x28, false) => Some(QuickKey::Navigate(Navigation::Next)),
        (0x21, false) => Some(QuickKey::Navigate(Navigation::PagePrevious)),
        (0x22, false) => Some(QuickKey::Navigate(Navigation::PageNext)),
        (0x24, false) => Some(QuickKey::Navigate(Navigation::First)),
        (0x23, false) => Some(QuickKey::Navigate(Navigation::Last)),
        _ => None,
    }
}

const QUICK_KEY_QUEUE_CAPACITY: usize = 64;

/// Allocation-free FIFO for the UI-thread keyboard hook. A single atomic slot
/// used to coalesce rapid arrow presses; retaining order makes navigation match
/// the user's actual key count without any unbounded queue growth.
struct QuickKeyQueue {
    values: [u8; QUICK_KEY_QUEUE_CAPACITY],
    head: usize,
    len: usize,
}

impl QuickKeyQueue {
    const fn new() -> Self {
        Self {
            values: [0; QUICK_KEY_QUEUE_CAPACITY],
            head: 0,
            len: 0,
        }
    }

    fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
    }

    fn push(&mut self, value: u8) {
        let tail = (self.head + self.len) % QUICK_KEY_QUEUE_CAPACITY;
        self.values[tail] = value;
        if self.len < QUICK_KEY_QUEUE_CAPACITY {
            self.len += 1;
        } else {
            // Preserve the most recent 64 commands under sustained key repeat.
            self.head = (self.head + 1) % QUICK_KEY_QUEUE_CAPACITY;
        }
    }

    fn pop(&mut self) -> Option<u8> {
        if self.len == 0 {
            return None;
        }
        let value = self.values[self.head];
        self.head = (self.head + 1) % QUICK_KEY_QUEUE_CAPACITY;
        self.len -= 1;
        Some(value)
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct NativeFileTime {
    low: u32,
    high: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct NativeSystemTime {
    year: u16,
    month: u16,
    day_of_week: u16,
    day: u16,
    hour: u16,
    minute: u16,
    second: u16,
    milliseconds: u16,
}

fn file_time(timestamp: SystemTime) -> Option<NativeFileTime> {
    let elapsed = timestamp.duration_since(UNIX_EPOCH).ok()?;
    let seconds = i64::try_from(elapsed.as_secs()).ok()?;
    let ticks = seconds
        .checked_mul(10_000_000)?
        .checked_add(i64::from(elapsed.subsec_nanos() / 100))?
        // FILETIME is measured from 1601-01-01, not the Unix epoch.
        .checked_add(116_444_736_000_000_000)?;
    Some(NativeFileTime {
        low: ticks as u32,
        high: (ticks >> 32) as u32,
    })
}

#[cfg(windows)]
mod platform {
    use core::ffi::c_void;
    use std::cell::RefCell;
    use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
    use std::time::SystemTime;

    type KeyboardHookProc = unsafe extern "system" fn(i32, usize, isize) -> isize;

    static QUICK_KEYBOARD_HOOK: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
    static QUICK_KEYBOARD_ACTIVE: AtomicBool = AtomicBool::new(false);
    thread_local! {
        static QUICK_KEYS: RefCell<super::QuickKeyQueue> =
            const { RefCell::new(super::QuickKeyQueue::new()) };
    }

    const WH_KEYBOARD: i32 = 2;
    const HC_ACTION: i32 = 0;
    const VK_SHIFT: i32 = 0x10;
    const VK_CONTROL: i32 = 0x11;
    const VK_MENU: i32 = 0x12;
    const SPI_GETHIGHCONTRAST: u32 = 0x0042;
    const SPI_GETCLIENTAREAANIMATION: u32 = 0x1042;
    const MONITOR_DEFAULTTONEAREST: u32 = 2;
    const SWP_NOZORDER: u32 = 0x0004;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const HCF_HIGHCONTRASTON: u32 = 0x0001;
    #[link(name = "user32")]
    extern "system" {
        fn GetDpiForWindow(window: *mut c_void) -> u32;
        fn GetClientRect(window: *mut c_void, rect: *mut super::Rect) -> i32;
        fn GetWindowRect(window: *mut c_void, rect: *mut super::Rect) -> i32;
        fn GetMonitorInfoW(monitor: *mut c_void, info: *mut MonitorInfo) -> i32;
        fn MonitorFromWindow(window: *mut c_void, flags: u32) -> *mut c_void;
        fn IsIconic(window: *mut c_void) -> i32;
        fn IsZoomed(window: *mut c_void) -> i32;
        fn SetWindowsHookExW(
            id_hook: i32,
            hook: Option<KeyboardHookProc>,
            module: *mut c_void,
            thread_id: u32,
        ) -> *mut c_void;
        fn UnhookWindowsHookEx(hook: *mut c_void) -> i32;
        fn CallNextHookEx(hook: *mut c_void, code: i32, wparam: usize, lparam: isize) -> isize;
        fn GetAsyncKeyState(key: i32) -> i16;
        fn GetForegroundWindow() -> *mut c_void;
        fn GetWindowThreadProcessId(window: *mut c_void, pid: *mut u32) -> u32;
        fn FileTimeToSystemTime(
            file_time: *const super::NativeFileTime,
            system_time: *mut super::NativeSystemTime,
        ) -> i32;
        fn GetDateFormatW(
            locale: u32,
            flags: u32,
            date: *const super::NativeSystemTime,
            format: *const u16,
            buffer: *mut u16,
            length: i32,
        ) -> i32;
        fn SetWindowPos(
            window: *mut c_void,
            insert_after: *mut c_void,
            x: i32,
            y: i32,
            width: i32,
            height: i32,
            flags: u32,
        ) -> i32;
        fn SystemParametersInfoW(
            action: u32,
            parameter: u32,
            value: *mut c_void,
            update: u32,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentThreadId() -> u32;
        fn GetCurrentProcessId() -> u32;
    }

    #[repr(C)]
    struct HighContrast {
        size: u32,
        flags: u32,
        default_scheme: *mut u16,
    }

    #[repr(C)]
    struct MonitorInfo {
        size: u32,
        monitor: super::Rect,
        work: super::Rect,
        flags: u32,
    }

    pub fn high_contrast() -> bool {
        let mut value = HighContrast {
            size: u32::try_from(core::mem::size_of::<HighContrast>()).unwrap_or(u32::MAX),
            flags: 0,
            default_scheme: core::ptr::null_mut(),
        };
        // SAFETY: `value` is a live HIGHCONTRASTW with its required cbSize set.
        // The call only reads the current process's preference and writes within
        // that structure. `update` is zero, so no setting or profile is changed.
        unsafe {
            SystemParametersInfoW(
                SPI_GETHIGHCONTRAST,
                value.size,
                &mut value as *mut HighContrast as *mut c_void,
                0,
            ) != 0
                && value.flags & HCF_HIGHCONTRASTON != 0
        }
    }

    pub fn client_area_animations_enabled() -> bool {
        let mut enabled: i32 = 1;
        // SAFETY: `enabled` is a valid writable BOOL for the duration of the
        // query. SPI_GETCLIENTAREAANIMATION writes only this BOOL; no setting is
        // changed. On an API failure the initialized value keeps normal motion.
        unsafe {
            SystemParametersInfoW(
                SPI_GETCLIENTAREAANIMATION,
                0,
                &mut enabled as *mut i32 as *mut c_void,
                0,
            ) != 0
                && enabled != 0
        }
    }

    fn work_area(window: *mut c_void) -> Option<super::Rect> {
        let mut info = MonitorInfo {
            size: core::mem::size_of::<MonitorInfo>() as u32,
            monitor: super::Rect::default(),
            work: super::Rect::default(),
            flags: 0,
        };
        // SAFETY: the live HWND selects its own monitor, and `info` is a
        // writable MONITORINFO with cbSize set for this synchronous query.
        unsafe {
            let monitor = MonitorFromWindow(window, MONITOR_DEFAULTTONEAREST);
            (!monitor.is_null() && GetMonitorInfoW(monitor, &mut info) != 0).then_some(info.work)
        }
    }

    pub fn position_palette(locked: bool) -> bool {
        let window = crate::sys::find_own_window(Some("Passwords"));
        if window == crate::sys::NO_HWND {
            return false;
        }
        let window = window as *mut c_void;
        // SAFETY: these queries only inspect the live window's show state.
        if unsafe { IsIconic(window) != 0 || IsZoomed(window) != 0 } {
            return true;
        }
        let Some(work) = work_area(window) else {
            return false;
        };
        // SAFETY: the two RECTs are writable and the window belongs to this process.
        let mut client = super::Rect::default();
        let mut outer = super::Rect::default();
        if unsafe {
            GetClientRect(window, &mut client) == 0 || GetWindowRect(window, &mut outer) == 0
        } {
            return false;
        }
        // Size the client in DIPs, then center the whole outer frame within
        // the work area, including its nonclient pixels in the fit calculation.
        let frame_width = (outer.right - outer.left - (client.right - client.left)).max(0);
        let frame_height = (outer.bottom - outer.top - (client.bottom - client.top)).max(0);
        // SAFETY: this is the live HWND whose client will be sized in physical pixels.
        let placement = super::centered_palette_placement(
            work,
            unsafe { GetDpiForWindow(window) },
            locked,
            frame_width,
            frame_height,
        );
        if placement.width <= 0 || placement.height <= 0 {
            return false;
        }
        // SAFETY: a null insert-after HWND with SWP_NOZORDER leaves Z-order alone.
        unsafe {
            SetWindowPos(
                window,
                core::ptr::null_mut(),
                placement.left,
                placement.top,
                placement.width,
                placement.height,
                SWP_NOZORDER | SWP_NOACTIVATE,
            ) != 0
        }
    }

    fn next_quick_hook(code: i32, wparam: usize, lparam: isize) -> isize {
        let hook = QUICK_KEYBOARD_HOOK.load(Ordering::Relaxed);
        // SAFETY: this forwards the original callback arguments to the next
        // hook in the current UI thread's chain; a null HHOOK is documented for
        // CallNextHookEx and the handle itself is never dereferenced.
        unsafe { CallNextHookEx(hook, code, wparam, lparam) }
    }

    fn quick_window_owns_foreground() -> bool {
        // SAFETY: the returned foreground handle is only queried, never retained.
        let window = unsafe { GetForegroundWindow() };
        if window.is_null() {
            return false;
        }
        let mut pid = 0;
        // SAFETY: `pid` is a valid writable out-parameter for this synchronous
        // query of the live foreground HWND.
        unsafe { GetWindowThreadProcessId(window, &mut pid) };
        // SAFETY: no arguments or writable memory are involved.
        pid == unsafe { GetCurrentProcessId() }
    }

    fn queue_quick_key(key: super::super::quick_search::QuickKey) {
        use super::super::quick_search::{Navigation, QuickAction, QuickKey};
        let code = match key {
            QuickKey::Close => 1,
            QuickKey::Action(QuickAction::CopyPassword) => 2,
            QuickKey::Action(QuickAction::CopyCode) => 3,
            QuickKey::Action(QuickAction::OpenWebsite) => 4,
            QuickKey::Navigate(Navigation::Previous) => 5,
            QuickKey::Navigate(Navigation::Next) => 6,
            QuickKey::Navigate(Navigation::PagePrevious) => 7,
            QuickKey::Navigate(Navigation::PageNext) => 8,
            QuickKey::Navigate(Navigation::First) => 9,
            QuickKey::Navigate(Navigation::Last) => 10,
        };
        QUICK_KEYS.with(|queue| queue.borrow_mut().push(code));
    }

    fn clear_quick_keys() {
        QUICK_KEYS.with(|queue| queue.borrow_mut().clear());
    }

    unsafe extern "system" fn quick_keyboard_hook(
        code: i32,
        wparam: usize,
        lparam: isize,
    ) -> isize {
        if code != HC_ACTION
            || !QUICK_KEYBOARD_ACTIVE.load(Ordering::Relaxed)
            || !quick_window_owns_foreground()
        {
            return next_quick_hook(code, wparam, lparam);
        }
        // SAFETY: GetAsyncKeyState only reads the specified virtual-key state.
        let is_down = |key| (unsafe { GetAsyncKeyState(key) } as u16 & 0x8000) != 0;
        let control = is_down(VK_CONTROL);
        let key = wparam as u32;
        let shift_or_alt =
            key == u32::from(b'O') && control && (is_down(VK_SHIFT) || is_down(VK_MENU));
        let Some(key) = super::quick_key_for_virtual_key(key, control, shift_or_alt) else {
            return next_quick_hook(code, wparam, lparam);
        };
        let key_up = (lparam & (1isize << 31)) != 0;
        let repeated = (lparam & 0x4000_0000) != 0;
        let action = matches!(
            key,
            super::super::quick_search::QuickKey::Close
                | super::super::quick_search::QuickKey::Action(_)
        );
        if !key_up && !(repeated && action) {
            queue_quick_key(key);
        }
        // Consume both key messages so TextBox and WinUI accelerators cannot
        // also invoke the same action or move the caret instead of results.
        1
    }

    pub fn set_quick_search_active(active: bool) -> bool {
        if !active {
            QUICK_KEYBOARD_ACTIVE.store(false, Ordering::Relaxed);
            clear_quick_keys();
            let hook = QUICK_KEYBOARD_HOOK.swap(core::ptr::null_mut(), Ordering::Relaxed);
            if !hook.is_null() {
                // SAFETY: `hook` was returned by SetWindowsHookExW and is
                // unhooked once, on the same UI thread that installed it.
                unsafe { UnhookWindowsHookEx(hook) };
            }
            return true;
        }
        clear_quick_keys();
        if !QUICK_KEYBOARD_HOOK.load(Ordering::Relaxed).is_null() {
            QUICK_KEYBOARD_ACTIVE.store(true, Ordering::Relaxed);
            return true;
        }
        QUICK_KEYBOARD_ACTIVE.store(true, Ordering::Relaxed);
        // SAFETY: WH_KEYBOARD is scoped to this process's current UI thread;
        // no global hook DLL or cross-process callback is involved.
        let hook = unsafe {
            SetWindowsHookExW(
                WH_KEYBOARD,
                Some(quick_keyboard_hook),
                core::ptr::null_mut(),
                GetCurrentThreadId(),
            )
        };
        if hook.is_null() {
            QUICK_KEYBOARD_ACTIVE.store(false, Ordering::Relaxed);
            return false;
        }
        QUICK_KEYBOARD_HOOK.store(hook, Ordering::Relaxed);
        true
    }

    pub fn take_quick_key() -> Option<super::super::quick_search::QuickKey> {
        use super::super::quick_search::{Navigation, QuickAction, QuickKey};
        let code = QUICK_KEYS.with(|queue| queue.borrow_mut().pop());
        match code {
            Some(1) => Some(QuickKey::Close),
            Some(2) => Some(QuickKey::Action(QuickAction::CopyPassword)),
            Some(3) => Some(QuickKey::Action(QuickAction::CopyCode)),
            Some(4) => Some(QuickKey::Action(QuickAction::OpenWebsite)),
            Some(5) => Some(QuickKey::Navigate(Navigation::Previous)),
            Some(6) => Some(QuickKey::Navigate(Navigation::Next)),
            Some(7) => Some(QuickKey::Navigate(Navigation::PagePrevious)),
            Some(8) => Some(QuickKey::Navigate(Navigation::PageNext)),
            Some(9) => Some(QuickKey::Navigate(Navigation::First)),
            Some(10) => Some(QuickKey::Navigate(Navigation::Last)),
            _ => None,
        }
    }

    pub fn format_local_date(timestamp: SystemTime) -> Option<String> {
        const LOCALE_USER_DEFAULT: u32 = 0x0000_0400;
        let file_time = super::file_time(timestamp)?;
        let mut native = super::NativeSystemTime::default();
        // SAFETY: both pointers refer to live, correctly sized Win32 structures.
        if unsafe { FileTimeToSystemTime(&file_time, &mut native) } == 0 {
            return None;
        }
        let mut buffer = [0u16; 128];
        // SAFETY: `native` is initialized, `format` is null for the locale's
        // default short date, and `buffer` is writable for `buffer.len()` chars.
        let length = unsafe {
            GetDateFormatW(
                LOCALE_USER_DEFAULT,
                0,
                &native,
                core::ptr::null(),
                buffer.as_mut_ptr(),
                i32::try_from(buffer.len()).ok()?,
            )
        };
        if length <= 1 {
            return None;
        }
        String::from_utf16(&buffer[..length as usize - 1]).ok()
    }
}

/// Center the native palette for the current lock state, unless it is minimized
/// or maximized. Returns false if the window or its geometry is not ready.
pub fn position_palette(locked: bool) -> bool {
    #[cfg(windows)]
    {
        platform::position_palette(locked)
    }
    #[cfg(not(windows))]
    {
        let _ = locked;
        false
    }
}

/// Install or remove the UI-thread keyboard hook for the palette's native
/// shortcuts. Reactor's accelerator enum does not expose Escape or the arrows.
pub fn set_quick_search_active(active: bool) -> bool {
    #[cfg(windows)]
    {
        platform::set_quick_search_active(active)
    }
    #[cfg(not(windows))]
    {
        active
    }
}

/// Take the next key captured by the palette's UI-thread hook.
pub fn take_quick_key() -> Option<super::quick_search::QuickKey> {
    #[cfg(windows)]
    {
        platform::take_quick_key()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Format a timestamp with the current Windows user's short-date convention.
/// Returns `None` for pre-epoch values or unavailable platform conversion.
pub fn format_local_date(timestamp: SystemTime) -> Option<String> {
    #[cfg(windows)]
    {
        platform::format_local_date(timestamp)
    }
    #[cfg(not(windows))]
    {
        let _ = timestamp;
        None
    }
}

pub fn current() -> PlatformPreferences {
    #[cfg(windows)]
    {
        PlatformPreferences {
            high_contrast: platform::high_contrast(),
            reduced_motion: !platform::client_area_animations_enabled(),
        }
    }
    #[cfg(not(windows))]
    {
        PlatformPreferences::default()
    }
}

/// Register the app search shortcut on an owned message-loop thread.
#[cfg(windows)]
pub fn search_hotkey(
    callback: impl Fn(bool) + Send + 'static,
) -> std::sync::Arc<std::sync::atomic::AtomicBool> {
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };
    let stop = Arc::new(AtomicBool::new(false));
    let signal = stop.clone();
    std::thread::spawn(move || {
        #[repr(C)]
        struct Message {
            hwnd: *mut core::ffi::c_void,
            message: u32,
            wparam: usize,
            lparam: isize,
            time: u32,
            x: i32,
            y: i32,
            private: u32,
        }
        #[link(name = "user32")]
        extern "system" {
            fn RegisterHotKey(
                hwnd: *mut core::ffi::c_void,
                id: i32,
                modifiers: u32,
                key: u32,
            ) -> i32;
            fn UnregisterHotKey(hwnd: *mut core::ffi::c_void, id: i32) -> i32;
            fn PeekMessageW(
                msg: *mut Message,
                hwnd: *mut core::ffi::c_void,
                min: u32,
                max: u32,
                remove: u32,
            ) -> i32;
        }
        // SAFETY: null HWND binds to this thread; MOD_NOREPEAT | ALT | SHIFT and P are valid.
        if unsafe { RegisterHotKey(core::ptr::null_mut(), 1, 0x4005, 0x50) } == 0 {
            callback(false);
            return;
        }
        while !signal.load(Ordering::Relaxed) {
            let mut message = Message {
                hwnd: core::ptr::null_mut(),
                message: 0,
                wparam: 0,
                lparam: 0,
                time: 0,
                x: 0,
                y: 0,
                private: 0,
            };
            // SAFETY: writable MSG-compatible storage; remove only this thread's WM_HOTKEY messages.
            if unsafe { PeekMessageW(&mut message, core::ptr::null_mut(), 0x312, 0x312, 1) } != 0 {
                callback(true);
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        // SAFETY: unregister from the same thread that owns the registration.
        unsafe {
            UnregisterHotKey(core::ptr::null_mut(), 1);
        }
    });
    stop
}

#[cfg(not(windows))]
pub fn search_hotkey(
    _callback: impl Fn(bool) + Send + 'static,
) -> std::sync::Arc<std::sync::atomic::AtomicBool> {
    std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false))
}

/// Open a validated HTTP(S) target using its default handler.
#[cfg(windows)]
pub(super) fn shell_open(prefix: &str, address: &str) -> bool {
    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteW(
            hwnd: *mut core::ffi::c_void,
            operation: *const u16,
            file: *const u16,
            parameters: *const u16,
            directory: *const u16,
            show: i32,
        ) -> isize;
    }

    let mut uri =
        wsecret_core::Zeroizing::new(Vec::with_capacity(prefix.len() + address.len() + 1));
    uri.extend(prefix.encode_utf16());
    uri.extend(address.encode_utf16());
    uri.push(0);
    // SAFETY: the target has a NUL-terminated buffer and is passed as one URI,
    // without shell arguments or interpolation. All other pointers are optional.
    let result = unsafe {
        ShellExecuteW(
            core::ptr::null_mut(),
            core::ptr::null(),
            uri.as_ptr(),
            core::ptr::null(),
            core::ptr::null(),
            1, // SW_SHOWNORMAL
        )
    };
    result > 32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_time_uses_windows_100_nanosecond_ticks() {
        fn ticks(value: NativeFileTime) -> u64 {
            (u64::from(value.high) << 32) | u64::from(value.low)
        }
        let epoch = file_time(UNIX_EPOCH).expect("epoch converts");
        assert_eq!(ticks(epoch), 116_444_736_000_000_000);
        let later = file_time(UNIX_EPOCH + std::time::Duration::new(2, 500))
            .expect("fractional timestamp converts");
        assert_eq!(ticks(later), 116_444_736_000_000_000 + 20_000_005);
    }

    #[cfg(windows)]
    #[test]
    fn locale_date_format_is_available_for_real_timestamps() {
        let formatted = format_local_date(UNIX_EPOCH).expect("locale date format");
        assert!(!formatted.is_empty());
    }

    #[test]
    fn quick_key_queue_preserves_rapid_sequences_and_bounded_wraparound() {
        let mut queue = QuickKeyQueue::new();
        queue.push(6);
        queue.push(6);
        queue.push(2);
        assert_eq!(queue.pop(), Some(6));
        assert_eq!(queue.pop(), Some(6));
        assert_eq!(queue.pop(), Some(2));
        assert_eq!(queue.pop(), None);

        for value in 0..80 {
            queue.push(value);
        }
        for expected in 16..80 {
            assert_eq!(queue.pop(), Some(expected));
        }
        assert_eq!(queue.pop(), None);
        queue.push(9);
        queue.clear();
        assert_eq!(queue.pop(), None);
    }

    #[test]
    fn quick_bounds_are_compact_centered_and_dpi_scaled() {
        let work = Rect {
            left: -1000,
            top: 100,
            right: 1000,
            bottom: 1100,
        };
        assert_eq!(
            centered_palette_placement(work, 96, false, 0, 0),
            WindowPlacement {
                left: -310,
                top: 390,
                width: 620,
                height: 420,
            }
        );
        assert_eq!(
            centered_palette_placement(work, 120, false, 0, 0),
            WindowPlacement {
                left: -388,
                top: 337,
                width: 775,
                height: 525,
            }
        );
        let small = centered_palette_placement(
            Rect {
                left: 0,
                top: 0,
                right: 560,
                bottom: 380,
            },
            96,
            false,
            0,
            0,
        );
        assert_eq!((small.width, small.height), (560, 380));
        assert_eq!((small.left, small.top), (0, 0));
    }

    #[test]
    fn locked_palette_scales_and_fits_its_outer_frame_on_the_current_monitor() {
        let work = Rect {
            left: -1600,
            top: 40,
            right: 0,
            bottom: 940,
        };
        assert_eq!(
            centered_palette_placement(work, 144, true, 24, 16),
            WindowPlacement {
                left: -1202,
                top: 182,
                width: 804,
                height: 616,
            }
        );
        assert_eq!(
            centered_palette_placement(
                Rect {
                    left: -600,
                    top: 40,
                    right: 0,
                    bottom: 640,
                },
                144,
                true,
                24,
                16,
            ),
            WindowPlacement {
                left: -600,
                top: 40,
                width: 600,
                height: 600,
            }
        );
    }

    #[test]
    fn palette_keys_map_to_actions_and_result_navigation() {
        use super::super::quick_search::{Navigation, QuickAction, QuickKey};
        assert_eq!(
            quick_key_for_virtual_key(0x1B, false, false),
            Some(QuickKey::Close)
        );
        assert_eq!(
            quick_key_for_virtual_key(0x0D, false, false),
            Some(QuickKey::Action(QuickAction::CopyPassword))
        );
        assert_eq!(
            quick_key_for_virtual_key(0x0D, true, false),
            Some(QuickKey::Action(QuickAction::CopyCode))
        );
        assert_eq!(
            quick_key_for_virtual_key(u32::from(b'O'), true, false),
            Some(QuickKey::Action(QuickAction::OpenWebsite))
        );
        assert_eq!(
            quick_key_for_virtual_key(u32::from(b'O'), false, false),
            None
        );
        assert_eq!(quick_key_for_virtual_key(u32::from(b'O'), true, true), None);
        for (key, expected) in [
            (0x26, Navigation::Previous),
            (0x28, Navigation::Next),
            (0x21, Navigation::PagePrevious),
            (0x22, Navigation::PageNext),
            (0x24, Navigation::First),
            (0x23, Navigation::Last),
        ] {
            assert_eq!(
                quick_key_for_virtual_key(key, false, false),
                Some(QuickKey::Navigate(expected))
            );
            assert_eq!(quick_key_for_virtual_key(key, true, false), None);
        }
        assert_eq!(
            quick_key_for_virtual_key(u32::from(b'A'), false, false),
            None
        );
    }
}
