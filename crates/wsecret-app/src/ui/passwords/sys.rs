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

fn centered_placement(work: Rect) -> WindowPlacement {
    let available_width = i64::from(work.right - work.left).max(0);
    let available_height = i64::from(work.bottom - work.top).max(0);
    let width = (available_width * 80 + 50) / 100;
    let height = (available_height * 80 + 50) / 100;
    WindowPlacement {
        left: work.left + ((available_width - width) / 2) as i32,
        top: work.top + ((available_height - height) / 2) as i32,
        width: width as i32,
        height: height as i32,
    }
}

#[cfg(windows)]
mod platform {
    use core::ffi::c_void;
    use std::time::SystemTime;

    const SPI_GETHIGHCONTRAST: u32 = 0x0042;
    const SPI_GETCLIENTAREAANIMATION: u32 = 0x1042;
    const SPI_GETWORKAREA: u32 = 0x0030;
    const SWP_NOZORDER: u32 = 0x0004;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const HCF_HIGHCONTRASTON: u32 = 0x0001;
    const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
    const DWMWA_BORDER_COLOR: u32 = 34;
    const DWMWA_CAPTION_COLOR: u32 = 35;
    const DWMWA_TEXT_COLOR: u32 = 36;
    #[link(name = "user32")]
    extern "system" {
        fn GetDpiForSystem() -> u32;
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

    pub fn default_client_size() -> Option<(f64, f64)> {
        let placement = super::centered_placement(work_area()?);
        if placement.width <= 0 || placement.height <= 0 {
            return None;
        }
        // SAFETY: no arguments or writable memory; the value is a system DPI.
        let dpi = (unsafe { GetDpiForSystem() }).max(96);
        Some((
            placement.width as f64 * 96.0 / f64::from(dpi),
            placement.height as f64 * 96.0 / f64::from(dpi),
        ))
    }

    pub fn center_window() -> bool {
        let window = crate::sys::find_own_window(Some("Passwords"));
        if window == crate::sys::NO_HWND {
            return false;
        }
        let window = window as *mut c_void;
        let Some(work) = work_area() else {
            return false;
        };
        let placement = super::centered_placement(work);
        // SAFETY: `window` is this process's live Passwords HWND. A null
        // insert-after handle with SWP_NOZORDER leaves Z-order unchanged.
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
                    (1, 0x0024_1F1C, 0x00F5_F2F0, 0x004E_4640)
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

/// Initial client dimensions approximating 80% by 80% of the primary work area.
pub fn default_client_size() -> Option<(f64, f64)> {
    #[cfg(windows)]
    {
        platform::default_client_size()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Resize and center the actual outer window on the primary work area.
pub fn center_window() -> bool {
    #[cfg(windows)]
    {
        platform::center_window()
    }
    #[cfg(not(windows))]
    {
        false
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
    fn launch_bounds_are_eighty_by_eighty_and_centered() {
        assert_eq!(
            centered_placement(Rect {
                left: 0,
                top: 0,
                right: 2000,
                bottom: 1000,
            }),
            WindowPlacement {
                left: 200,
                top: 100,
                width: 1600,
                height: 800,
            }
        );
        assert_eq!(
            centered_placement(Rect {
                left: -1000,
                top: 100,
                right: 1000,
                bottom: 1100,
            }),
            WindowPlacement {
                left: -800,
                top: 200,
                width: 1600,
                height: 800,
            }
        );
    }
}

/// Register the app search shortcut on an owned message-loop thread.
#[cfg(windows)]
pub fn search_hotkey(callback: impl Fn(bool) + Send + 'static) -> std::sync::Arc<std::sync::atomic::AtomicBool> {
    use std::sync::{Arc, atomic::{AtomicBool, Ordering}};
    let stop = Arc::new(AtomicBool::new(false));
    let signal = stop.clone();
    std::thread::spawn(move || {
        #[repr(C)]
        struct Message { hwnd: *mut core::ffi::c_void, message: u32, wparam: usize, lparam: isize, time: u32, x: i32, y: i32, private: u32 }
        #[link(name = "user32")]
        extern "system" {
            fn RegisterHotKey(hwnd: *mut core::ffi::c_void, id: i32, modifiers: u32, key: u32) -> i32;
            fn UnregisterHotKey(hwnd: *mut core::ffi::c_void, id: i32) -> i32;
            fn PeekMessageW(msg: *mut Message, hwnd: *mut core::ffi::c_void, min: u32, max: u32, remove: u32) -> i32;
        }
        // SAFETY: null HWND binds to this thread; MOD_NOREPEAT | ALT | SHIFT and P are valid.
        if unsafe { RegisterHotKey(core::ptr::null_mut(), 1, 0x4005, 0x50) } == 0 {
            callback(false);
            return;
        }
        while !signal.load(Ordering::Relaxed) {
            let mut message = Message { hwnd: core::ptr::null_mut(), message: 0, wparam: 0, lparam: 0, time: 0, x: 0, y: 0, private: 0 };
            // SAFETY: writable MSG-compatible storage; remove only this thread's WM_HOTKEY messages.
            if unsafe { PeekMessageW(&mut message, core::ptr::null_mut(), 0x312, 0x312, 1) } != 0 {
                let hwnd = crate::sys::find_own_window(Some("Passwords"));
                if hwnd != crate::sys::NO_HWND { let _ = crate::sys::set_foreground(hwnd); }
                callback(true);
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        // SAFETY: unregister from the same thread that owns the registration.
        unsafe { UnregisterHotKey(core::ptr::null_mut(), 1); }
    });
    stop
}

#[cfg(not(windows))]
pub fn search_hotkey(_callback: impl Fn(bool) + Send + 'static) -> std::sync::Arc<std::sync::atomic::AtomicBool> {
    std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false))
}
