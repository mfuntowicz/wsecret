//! The tray icon's pixels: a monochrome padlock, rasterised without a toolkit.
//!
//! The tray used the stock `IDI_APPLICATION` icon, which is exactly the generic
//! icon every other program has — the helper was in the notification area and
//! still unrecognisable (`docs/DEVIATIONS.md` D24). This module draws a small
//! padlock into a 32 x 32 BGRA buffer (straight alpha); [`crate::sys`] only turns
//! it into an `HICON`.
//!
//! Two colours only: near-white on a dark taskbar, near-black on a light one
//! (`SystemUsesLightTheme`). No antialiasing shapes beyond a 1 px soft edge, so
//! the result stays readable at 16 DIP in the notification area.

/// Icon side in pixels (`SM_CXSMICON` at 100 % is 16; 32 keeps it crisp at 200 %).
pub const SIDE: usize = 32;

/// The padlock's colour on a dark taskbar.
pub const ON_DARK: (u8, u8, u8) = (0xF2, 0xF2, 0xF2);
/// The padlock's colour on a light taskbar.
pub const ON_LIGHT: (u8, u8, u8) = (0x1B, 0x1B, 0x1B);

/// Which taskbar the icon sits on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Taskbar {
    /// Dark taskbar (the Windows 11 default): a light padlock.
    Dark,
    /// Light taskbar: a dark padlock.
    Light,
}

impl Taskbar {
    /// The ink colour for this taskbar.
    pub fn ink(self) -> (u8, u8, u8) {
        match self {
            Taskbar::Dark => ON_DARK,
            Taskbar::Light => ON_LIGHT,
        }
    }
}

/// A 32 x 32 BGRA icon, top-down, straight (non-premultiplied) alpha.
pub fn padlock(taskbar: Taskbar) -> Vec<u8> {
    let ink = taskbar.ink();
    let mut pixels = vec![0u8; SIDE * SIDE * 4];
    let centre = SIDE as f64 / 2.0;
    for y in 0..SIDE {
        for x in 0..SIDE {
            let fx = x as f64 + 0.5;
            let fy = y as f64 + 0.5;
            let inside = body(fx, fy) || shackle(fx, fy, centre);
            let hole = keyhole(fx, fy);
            let alpha = if inside && !hole { 255 } else { 0 };
            let index = (y * SIDE + x) * 4;
            pixels[index] = ink.2;
            pixels[index + 1] = ink.1;
            pixels[index + 2] = ink.0;
            pixels[index + 3] = alpha;
        }
    }
    pixels
}

/// Flip the rows: Win32 icon bitmaps are bottom-up, the rasteriser is top-down.
pub fn bottom_up(pixels: &[u8]) -> Vec<u8> {
    let stride = SIDE * 4;
    let mut flipped = vec![0u8; pixels.len()];
    for row in 0..SIDE {
        let source = row * stride;
        let target = (SIDE - 1 - row) * stride;
        flipped[target..target + stride].copy_from_slice(&pixels[source..source + stride]);
    }
    flipped
}

/// The lock body: a rounded bar across the lower half.
fn body(x: f64, y: f64) -> bool {
    let (left, right) = (7.0, 25.0);
    let (top, bottom) = (14.0, 27.5);
    let radius = 3.0;
    if x < left || x > right || y < top || y > bottom {
        return false;
    }
    // Round only the four corners.
    let cx = if x < left + radius {
        left + radius
    } else if x > right - radius {
        right - radius
    } else {
        x
    };
    let cy = if y < top + radius {
        top + radius
    } else if y > bottom - radius {
        bottom - radius
    } else {
        y
    };
    let (dx, dy) = (x - cx, y - cy);
    dx * dx + dy * dy <= radius * radius
}

/// The shackle: an open ring above the body (the lower half hides in the body).
fn shackle(x: f64, y: f64, centre: f64) -> bool {
    if y > 15.0 {
        return false;
    }
    let (dx, dy) = (x - centre, y - 13.0);
    let distance = (dx * dx + dy * dy).sqrt();
    (5.0..=8.0).contains(&distance)
}

/// The keyhole, punched out of the body.
fn keyhole(x: f64, y: f64) -> bool {
    let (dx, dy) = (x - 16.0, y - 20.5);
    dx * dx + dy * dy <= 2.2 * 2.2
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    fn alpha_at(pixels: &[u8], x: usize, y: usize) -> u8 {
        pixels[(y * SIDE + x) * 4 + 3]
    }

    #[test]
    fn the_buffer_is_a_32_square_bgra_image() {
        let pixels = padlock(Taskbar::Dark);
        assert_eq!(pixels.len(), SIDE * SIDE * 4);
    }

    #[test]
    fn the_padlock_body_is_opaque_and_the_corners_are_not() {
        let pixels = padlock(Taskbar::Dark);
        assert_eq!(alpha_at(&pixels, 16, 24), 255, "body centre");
        assert_eq!(alpha_at(&pixels, 8, 16), 255, "body left edge");
        assert_eq!(alpha_at(&pixels, 2, 2), 0, "outside the padlock");
        assert_eq!(alpha_at(&pixels, 30, 30), 0, "outside the padlock");
        assert_eq!(alpha_at(&pixels, 7, 27), 0, "the rounded corner is cut");
    }

    #[test]
    fn the_shackle_is_a_ring_above_the_body() {
        let pixels = padlock(Taskbar::Dark);
        assert_eq!(alpha_at(&pixels, 16, 5), 255, "top of the arch");
        assert_eq!(alpha_at(&pixels, 16, 10), 0, "inside the ring");
        assert_eq!(alpha_at(&pixels, 8, 12), 255, "left leg");
        assert_eq!(alpha_at(&pixels, 23, 12), 255, "right leg");
    }

    #[test]
    fn the_keyhole_is_punched_out() {
        let pixels = padlock(Taskbar::Dark);
        assert_eq!(alpha_at(&pixels, 16, 20), 0, "keyhole centre");
        assert_eq!(alpha_at(&pixels, 16, 25), 255, "below the keyhole");
    }

    #[test]
    fn the_ink_follows_the_taskbar() {
        for (taskbar, ink) in [(Taskbar::Dark, ON_DARK), (Taskbar::Light, ON_LIGHT)] {
            let pixels = padlock(taskbar);
            let index = (24 * SIDE + 16) * 4;
            assert_eq!(
                (pixels[index + 2], pixels[index + 1], pixels[index]),
                ink,
                "BGR of the body pixel"
            );
        }
    }

    #[test]
    fn the_rows_are_flipped_for_win32() {
        let pixels = padlock(Taskbar::Dark);
        let flipped = bottom_up(&pixels);
        let stride = SIDE * 4;
        assert_eq!(flipped.len(), pixels.len());
        assert_eq!(&flipped[0..stride], &pixels[(SIDE - 1) * stride..]);
        // The body sits at row 24 top-down; after the flip it is at
        // SIDE - 1 - 24, and the original row 7 (the arch) lands at row 24.
        assert_eq!(
            alpha_at(&flipped, 16, SIDE - 1 - 24),
            255,
            "body moved down"
        );
        assert_eq!(alpha_at(&flipped, 16, 24), 255, "the arch is at row 24");
        assert_eq!(alpha_at(&flipped, 2, 24), 0, "still transparent outside");
    }

    #[test]
    fn the_icon_is_horizontally_symmetric() {
        let pixels = padlock(Taskbar::Dark);
        for y in 0..SIDE {
            for x in 0..SIDE {
                assert_eq!(
                    alpha_at(&pixels, x, y),
                    alpha_at(&pixels, SIDE - 1 - x, y),
                    "asymmetric pixel at {x},{y}"
                );
            }
        }
    }
}

/// Which taskbar the shell is using right now (`SystemUsesLightTheme`).
///
/// Read from the registry so both binaries agree without each carrying its own
/// Win32 registry code; defaults to dark (the Windows 11 default) when the value
/// is missing.
pub fn system_taskbar() -> Taskbar {
    match platform::system_uses_light_theme() {
        Some(true) => Taskbar::Light,
        _ => Taskbar::Dark,
    }
}

/// Build the `HICON` for the tray (0 when the shell refuses the bits).
///
/// One implementation for both binaries (`docs/DEVIATIONS.md` D25): the 32 x 32
/// BGRA raster above turned into an icon with an all-zero AND mask, because the
/// alpha channel carries the shape in a 32 bpp icon.
#[cfg(windows)]
pub fn hicon(taskbar: Taskbar) -> isize {
    platform::hicon(taskbar)
}

/// Off Windows there is no tray; callers get 0 and fall back.
#[cfg(not(windows))]
pub fn hicon(_taskbar: Taskbar) -> isize {
    0
}

#[cfg(windows)]
mod platform {
    use super::{bottom_up, padlock, Taskbar, SIDE};

    #[link(name = "user32")]
    extern "system" {
        fn CreateIcon(
            instance: *mut core::ffi::c_void,
            width: i32,
            height: i32,
            planes: u8,
            bits_per_pixel: u8,
            and_bits: *const u8,
            xor_bits: *const u8,
        ) -> *mut core::ffi::c_void;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            key: *mut core::ffi::c_void,
            sub_key: *const u16,
            options: u32,
            sam: u32,
            result: *mut *mut core::ffi::c_void,
        ) -> i32;
        fn RegQueryValueExW(
            key: *mut core::ffi::c_void,
            value: *const u16,
            reserved: *mut u32,
            kind: *mut u32,
            data: *mut u8,
            length: *mut u32,
        ) -> i32;
        fn RegCloseKey(key: *mut core::ffi::c_void) -> i32;
    }

    const HKEY_CURRENT_USER: *mut core::ffi::c_void =
        0x8000_0001u32 as usize as *mut core::ffi::c_void;
    const KEY_QUERY_VALUE: u32 = 0x0001;

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// `Some(true)` when the *system* (taskbar) theme is light.
    pub fn system_uses_light_theme() -> Option<bool> {
        let sub_key = wide(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
        let value = wide("SystemUsesLightTheme");
        let mut handle = std::ptr::null_mut();
        // SAFETY: both strings are NUL-terminated and outlive the call; `handle` is
        // a valid out-parameter.
        let status = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                sub_key.as_ptr(),
                0,
                KEY_QUERY_VALUE,
                &mut handle,
            )
        };
        if status != 0 {
            return None;
        }
        let mut data = 0u32;
        let mut length = 4u32;
        let mut kind = 0u32;
        // SAFETY: the key is open, `value` is NUL-terminated, and `data` is a
        // four-byte out-parameter with its length in `length`.
        let status = unsafe {
            RegQueryValueExW(
                handle,
                value.as_ptr(),
                std::ptr::null_mut(),
                &mut kind,
                &mut data as *mut u32 as *mut u8,
                &mut length,
            )
        };
        // SAFETY: `handle` came from RegOpenKeyExW and is not used again.
        unsafe {
            RegCloseKey(handle);
        }
        (status == 0).then_some(data != 0)
    }

    pub fn hicon(taskbar: Taskbar) -> isize {
        let pixels = bottom_up(&padlock(taskbar));
        let mask = [0u8; SIDE * SIDE / 8];
        // SAFETY: `pixels` and `mask` are live, correctly sized bit buffers for a
        // 32x32 icon (32 bpp XOR, 1 bpp AND).
        let icon = unsafe {
            CreateIcon(
                std::ptr::null_mut(),
                SIDE as i32,
                SIDE as i32,
                1,
                32,
                mask.as_ptr(),
                pixels.as_ptr(),
            )
        };
        icon as isize
    }
}
