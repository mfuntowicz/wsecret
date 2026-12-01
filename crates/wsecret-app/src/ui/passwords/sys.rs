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

fn quick_centered_placement(work: Rect, dpi: u32) -> WindowPlacement {
    let available_width = i64::from(work.right - work.left).max(0);
    let available_height = i64::from(work.bottom - work.top).max(0);
    let scale = f64::from(dpi.max(96)) / 96.0;
    let width = (super::quick_search::QUICK_WINDOW_WIDTH * scale).round() as i64;
    let height = (super::quick_search::QUICK_WINDOW_HEIGHT * scale).round() as i64;
    let width = width.min(available_width);
    let height = height.min(available_height);
    WindowPlacement {
        left: work.left + ((available_width - width) / 2) as i32,
        top: work.top + ((available_height - height) / 2) as i32,
        width: width as i32,
        height: height as i32,
    }
}

fn quick_key_for_virtual_key(key: u32, control: bool) -> Option<super::quick_search::QuickKey> {
    use super::quick_search::{Navigation, QuickAction, QuickKey};
    match (key, control) {
        (0x1B, false) => Some(QuickKey::Close),
        (0x0D, false) => Some(QuickKey::Action(QuickAction::CopyPassword)),
        (0x0D, true) => Some(QuickKey::Action(QuickAction::CopyCode)),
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
    const VK_CONTROL: i32 = 0x11;
    const SW_RESTORE: i32 = 9;
    const SPI_GETHIGHCONTRAST: u32 = 0x0042;
    const SPI_GETCLIENTAREAANIMATION: u32 = 0x1042;
    const SPI_GETWORKAREA: u32 = 0x0030;
    const SWP_NOMOVE: u32 = 0x0001;
    const SWP_NOSIZE: u32 = 0x0002;
    const SWP_NOZORDER: u32 = 0x0004;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const SWP_FRAMECHANGED: u32 = 0x0020;
    const GWL_STYLE: i32 = -16;
    const WS_THICKFRAME: isize = 0x0004_0000;
    const WS_SYSMENU: isize = 0x0008_0000;
    const SW_MINIMIZE: i32 = 6;
    const SW_MAXIMIZE: i32 = 3;
    const HCF_HIGHCONTRASTON: u32 = 0x0001;
    const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
    const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
    const DWMWA_BORDER_COLOR: u32 = 34;
    const DWMWA_CAPTION_COLOR: u32 = 35;
    const DWMWA_TEXT_COLOR: u32 = 36;
    #[link(name = "user32")]
    extern "system" {
        fn GetDpiForWindow(window: *mut c_void) -> u32;
        fn GetClientRect(window: *mut c_void, rect: *mut super::Rect) -> i32;
        fn GetWindowRect(window: *mut c_void, rect: *mut super::Rect) -> i32;
        fn GetWindowLongPtrW(window: *mut c_void, index: i32) -> isize;
        fn SetWindowLongPtrW(window: *mut c_void, index: i32, value: isize) -> isize;
        fn ShowWindow(window: *mut c_void, command: i32) -> i32;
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

    #[link(name = "dwmapi")]
    extern "system" {
        fn DwmSetWindowAttribute(
            window: *mut c_void,
            attribute: u32,
            value: *const c_void,
            size: u32,
        ) -> i32;
    }

    #[repr(C)]
    struct HighContrast {
        size: u32,
        flags: u32,
        default_scheme: *mut u16,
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

    fn work_area() -> Option<super::Rect> {
        let mut work = super::Rect::default();
        // SAFETY: `work` is a live RECT for the duration of this synchronous
        // read; no setting is changed because the final argument is zero.
        (unsafe {
            SystemParametersInfoW(
                SPI_GETWORKAREA,
                0,
                &mut work as *mut super::Rect as *mut c_void,
                0,
            )
        } != 0)
            .then_some(work)
    }

    fn apply_quick_window_frame(window: *mut c_void) -> bool {
        let preference = 2u32;
        // SAFETY: this process owns the HWND. The palette has real WinUI
        // caption controls, so suppress the duplicate nonclient caption.
        let previous = unsafe { GetWindowLongPtrW(window, GWL_STYLE) };
        let desired = previous & !(WS_THICKFRAME | WS_SYSMENU);
        if desired != previous {
            unsafe {
                SetWindowLongPtrW(window, GWL_STYLE, desired);
                SetWindowPos(
                    window,
                    core::ptr::null_mut(),
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
                );
            }
        }
        // SAFETY: DWM reads the live u32 corner preference synchronously.
        unsafe {
            DwmSetWindowAttribute(
                window,
                DWMWA_WINDOW_CORNER_PREFERENCE,
                &preference as *const u32 as *const c_void,
                u32::try_from(core::mem::size_of::<u32>()).unwrap_or(4),
            ) == 0
        }
    }

    pub fn minimize_quick_window() -> bool {
        let window = crate::sys::find_own_window(Some("Passwords"));
        if window == crate::sys::NO_HWND {
            return false;
        }
        // SAFETY: this is this process's live Passwords HWND; SW_MINIMIZE has
        // no pointers or writable buffers. ShowWindow's return is prior state.
        unsafe { ShowWindow(window as *mut c_void, SW_MINIMIZE) };
        true
    }

    pub fn toggle_quick_maximize() -> bool {
        let window = crate::sys::find_own_window(Some("Passwords"));
        if window == crate::sys::NO_HWND {
            return false;
        }
        // SAFETY: IsZoomed only reads this process's live HWND. ShowWindow then
        // selects the inverse native state without synthesizing a visual mockup.
        let command = if unsafe { IsZoomed(window as *mut c_void) } != 0 {
            SW_RESTORE
        } else {
            SW_MAXIMIZE
        };
        unsafe { ShowWindow(window as *mut c_void, command) };
        true
    }

    pub fn position_quick_search() -> bool {
        let window = crate::sys::find_own_window(Some("Passwords"));
        if window == crate::sys::NO_HWND {
            return false;
        }
        let window = window as *mut c_void;
        let Some(work) = work_area() else {
            return false;
        };
        let _ = apply_quick_window_frame(window);
        // SAFETY: the two RECTs are writable and the window belongs to this process.
        let mut client = super::Rect::default();
        let mut outer = super::Rect::default();
        if unsafe {
            GetClientRect(window, &mut client) == 0 || GetWindowRect(window, &mut outer) == 0
        } {
            return false;
        }
        let frame_width = (outer.right - outer.left) - (client.right - client.left);
        let frame_height = (outer.bottom - outer.top) - (client.bottom - client.top);
        // SAFETY: this is the live HWND whose client will be sized in physical pixels.
        let placement = super::quick_centered_placement(work, unsafe { GetDpiForWindow(window) });
        if placement.width <= 0 || placement.height <= 0 {
            return false;
        }
        // SAFETY: a null insert-after HWND with SWP_NOZORDER leaves Z-order alone.
        unsafe {
            SetWindowPos(
                window,
                core::ptr::null_mut(),
                placement.left - frame_width / 2,
                placement.top - frame_height / 2,
                placement.width + frame_width,
                placement.height + frame_height,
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
        let control = (unsafe { GetAsyncKeyState(VK_CONTROL) } as u16 & 0x8000) != 0;
        let Some(key) = super::quick_key_for_virtual_key(wparam as u32, control) else {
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
        // also invoke the same copy action or move the caret instead of results.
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

    pub fn apply_title_colors(
        contrast: bool,
        theme: crate::ui::passwords::design::ThemePreference,
    ) -> bool {
        let window = crate::sys::find_own_window(Some("Passwords"));
        if window == crate::sys::NO_HWND {
            return false;
        }
        let window = window as *mut c_void;
        fn set(window: *mut c_void, attribute: u32, value: u32) -> bool {
            // SAFETY: `window` is this process's visible HWND, `value` is a live
            // u32/COLORREF for this synchronous call, and its exact size is given.
            unsafe {
                DwmSetWindowAttribute(
                    window,
                    attribute,
                    &value as *const u32 as *const c_void,
                    u32::try_from(core::mem::size_of::<u32>()).unwrap_or(4),
                ) == 0
            }
        }
        let (dark_mode, caption, text, border) = if contrast {
            (0, 0x00FF_FFFF, 0x0000_0000, 0x0000_0000)
        } else {
            match theme {
                crate::ui::passwords::design::ThemePreference::Light => {
                    // COLORREF is 0x00BBGGRR: content, primary text, subtle border.
                    (0, 0x00F5_F7F8, 0x001F_1B1B, 0x00E4_DDDC)
                }
                crate::ui::passwords::design::ThemePreference::System
                | crate::ui::passwords::design::ThemePreference::Dark => {
                    (1, 0x0024_1F1C, 0x00F5_F2F0, 0x0046_3F3B)
                }
            }
        };
        set(window, DWMWA_USE_IMMERSIVE_DARK_MODE, dark_mode)
            & set(window, DWMWA_CAPTION_COLOR, caption)
            & set(window, DWMWA_TEXT_COLOR, text)
            & set(window, DWMWA_BORDER_COLOR, border)
    }
}

/// Applies documented DWM frame colors after a backdrop/theme publication.
/// Returns false only when the window or an attribute cannot be updated.
pub fn apply_title_colors(
    contrast: bool,
    theme: crate::ui::passwords::design::ThemePreference,
) -> bool {
    #[cfg(windows)]
    {
        platform::apply_title_colors(contrast, theme)
    }
    #[cfg(not(windows))]
    {
        let _ = (contrast, theme);
        true
    }
}

/// Minimize the actual palette window using the native window manager.
pub fn minimize_quick_window() -> bool {
    #[cfg(windows)]
    {
        platform::minimize_quick_window()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Toggle the actual palette window between maximized and restored states.
pub fn toggle_quick_maximize() -> bool {
    #[cfg(windows)]
    {
        platform::toggle_quick_maximize()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Center the real native window at the reference palette dimensions.
pub fn position_quick_search() -> bool {
    #[cfg(windows)]
    {
        platform::position_quick_search()
    }
    #[cfg(not(windows))]
    {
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
            quick_centered_placement(work, 96),
            WindowPlacement {
                left: -429,
                top: 310,
                width: 858,
                height: 580,
            }
        );
        assert_eq!(
            quick_centered_placement(work, 120),
            WindowPlacement {
                left: -537,
                top: 237,
                width: 1073,
                height: 725,
            }
        );
        let small = quick_centered_placement(
            Rect {
                left: 0,
                top: 0,
                right: 800,
                bottom: 500,
            },
            96,
        );
        assert_eq!((small.width, small.height), (800, 500));
        assert_eq!((small.left, small.top), (0, 0));
    }

    #[test]
    fn palette_keys_map_to_actions_and_result_navigation() {
        use super::super::quick_search::{Navigation, QuickAction, QuickKey};
        assert_eq!(
            quick_key_for_virtual_key(0x1B, false),
            Some(QuickKey::Close)
        );
        assert_eq!(
            quick_key_for_virtual_key(0x0D, false),
            Some(QuickKey::Action(QuickAction::CopyPassword))
        );
        assert_eq!(
            quick_key_for_virtual_key(0x0D, true),
            Some(QuickKey::Action(QuickAction::CopyCode))
        );
        assert_eq!(quick_key_for_virtual_key(0x4F, true), None);
        for (key, expected) in [
            (0x26, Navigation::Previous),
            (0x28, Navigation::Next),
            (0x21, Navigation::PagePrevious),
            (0x22, Navigation::PageNext),
            (0x24, Navigation::First),
            (0x23, Navigation::Last),
        ] {
            assert_eq!(
                quick_key_for_virtual_key(key, false),
                Some(QuickKey::Navigate(expected))
            );
            assert_eq!(quick_key_for_virtual_key(key, true), None);
        }
        assert_eq!(quick_key_for_virtual_key(u32::from(b'A'), false), None);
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
