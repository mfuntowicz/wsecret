//! Raw Win32 entry points that the WinUI bindings do not expose.
//!
//! This is the **only** module in the crate that contains `unsafe`; the crate root
//! is `#![deny(unsafe_code)]` and the single `#[allow(unsafe_code)]` sits on the
//! `mod sys;` declaration in `main.rs`, so any `unsafe` anywhere else is a build
//! error rather than a review finding (`PROJECT.md` §3.5).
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
//! | DPAPI probe | answers "could this user's DPAPI be used for silent unlock" without claiming it is |
//!
//! `Hwnd` is an `isize`, not a raw pointer, so a window handle stays `Send` and a
//! background task can check the foreground window without any further `unsafe`
//! at the call site.

use core::ffi::c_void;

use wsecret_core::Zeroizing;

/// A Win32 window handle, as an integer so it is `Send` and comparable.
pub type Hwnd = isize;

/// `NULL` window handle.
pub const NO_HWND: Hwnd = 0;

/// `WDA_EXCLUDEFROMCAPTURE`.
const WDA_EXCLUDEFROMCAPTURE: u32 = 0x0000_0011;

/// `CF_UNICODETEXT`.
const CF_UNICODETEXT: u32 = 13;

/// `GMEM_MOVEABLE`.
const GMEM_MOVEABLE: u32 = 0x0002;

/// `CRYPTPROTECT_UI_FORBIDDEN`.
const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;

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
    fn OpenClipboard(owner: *mut c_void) -> i32;
    fn CloseClipboard() -> i32;
    fn EmptyClipboard() -> i32;
    fn SetClipboardData(format: u32, memory: *mut c_void) -> *mut c_void;
    fn GetClipboardData(format: u32) -> *mut c_void;
    fn IsClipboardFormatAvailable(format: u32) -> i32;
    fn RegisterClipboardFormatW(name: *const u16) -> u32;
}

#[link(name = "kernel32")]
extern "system" {
    fn GlobalAlloc(flags: u32, bytes: usize) -> *mut c_void;
    fn GlobalLock(memory: *mut c_void) -> *mut c_void;
    fn GlobalUnlock(memory: *mut c_void) -> i32;
    fn GlobalSize(memory: *mut c_void) -> usize;
    fn GlobalFree(memory: *mut c_void) -> *mut c_void;
    fn LocalFree(memory: *mut c_void) -> *mut c_void;
    fn GetCurrentProcessId() -> u32;
}

/// `DATA_BLOB` from `dpapi.h`.
#[repr(C)]
struct DataBlob {
    cb_data: u32,
    pb_data: *mut u8,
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

/// Serialises the clipboard tests: the clipboard is one machine-wide resource, so
/// two tests touching it at once would fail for the wrong reason.
#[cfg(test)]
pub(crate) static CLIPBOARD_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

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

/// Open the clipboard, retrying briefly while another process owns it.
fn open_clipboard() -> Result<(), String> {
    for attempt in 0..10u32 {
        // SAFETY: a NULL owner means "the current task", which is what a
        // background copy wants; the clipboard is closed on every path below.
        if unsafe { OpenClipboard(core::ptr::null_mut()) } != 0 {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(
            10 * u64::from(attempt + 1),
        ));
    }
    Err("the clipboard is held by another application".to_string())
}

/// Wipe a UTF-16 buffer through a volatile write so it cannot be optimised out.
fn wipe_utf16(units: &mut [u16]) {
    for unit in units.iter_mut() {
        // SAFETY: `unit` is a valid, uniquely borrowed u16; a volatile store has no
        // preconditions beyond validity.
        unsafe { core::ptr::write_volatile(unit, 0) };
    }
}

/// The three clipboard formats Windows 10/11 use to opt a copy out of history,
/// cloud sync and clipboard listeners (SECURITY-R3 R3-H-02).
///
/// They are not in the SDK headers as constants because they are registered by
/// name at runtime, and a DWORD `0` in each means "do not keep this".
const EXCLUSION_FORMATS: [&str; 3] = [
    "CanIncludeInClipboardHistory",
    "CanUploadToCloudClipboard",
    "ExcludeClipboardContentFromMonitorProcessing",
];

/// Put a DWORD `0` under one registered format name.
///
/// Returns `false` when the format could not be registered or the block could not
/// be allocated; the caller keeps the text copy working either way (the exclusion
/// is a mitigation, not the copy itself).
///
/// # Safety
///
/// The caller must have the clipboard open on this thread.
unsafe fn set_exclusion_format(name: &str) -> bool {
    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: `wide` is a NUL-terminated UTF-16 string that outlives the call.
    let format = unsafe { RegisterClipboardFormatW(wide.as_ptr()) };
    if format == 0 {
        return false;
    }
    // SAFETY: four bytes is the size of the DWORD being stored.
    let memory = unsafe { GlobalAlloc(GMEM_MOVEABLE, 4) };
    if memory.is_null() {
        return false;
    }
    // SAFETY: `memory` is a fresh four-byte GMEM_MOVEABLE block.
    let destination = unsafe { GlobalLock(memory) } as *mut u32;
    if destination.is_null() {
        // SAFETY: the block is ours and has not been handed to anyone else.
        unsafe { GlobalFree(memory) };
        return false;
    }
    // SAFETY: `destination` addresses four writable bytes.
    unsafe {
        core::ptr::write_volatile(destination, 0);
        GlobalUnlock(memory);
    }
    // SAFETY: the clipboard is open (the caller's contract) and `memory` is a
    // four-byte block the system may take ownership of.
    let stored = unsafe { !SetClipboardData(format, memory).is_null() };
    if !stored {
        // SAFETY: the system did not take ownership, so the block is still ours.
        unsafe { GlobalFree(memory) };
    }
    stored
}

/// Replace the clipboard contents with `text` (`CF_UNICODETEXT`).
///
/// The three exclusion formats are written in the same open/close bracket, so a
/// copied secret does not land in the Win+V history or in Cloud Clipboard
/// (SECURITY-R3 R3-H-02). They are best effort: if Windows refuses them the text
/// is still copied, and the 30-second clear still runs.
pub fn clipboard_set_text(text: &str) -> Result<(), String> {
    let mut units: Vec<u16> = Vec::with_capacity(text.len() + 1);
    units.extend(text.encode_utf16());
    units.push(0);
    let bytes = units.len().saturating_mul(2);
    let result = (|| -> Result<(), String> {
        // SAFETY: `bytes` is the exact byte length of the UTF-16 buffer below.
        let memory = unsafe { GlobalAlloc(GMEM_MOVEABLE, bytes) };
        if memory.is_null() {
            return Err("could not allocate clipboard memory".to_string());
        }
        // SAFETY: `memory` is a fresh GMEM_MOVEABLE block of `bytes` bytes.
        let destination = unsafe { GlobalLock(memory) } as *mut u16;
        if destination.is_null() {
            // SAFETY: `memory` is the block we just allocated and have not handed
            // to anyone else.
            unsafe { GlobalFree(memory) };
            return Err("could not lock clipboard memory".to_string());
        }
        // SAFETY: the destination holds exactly `units.len()` u16 values (`bytes`
        // bytes) and the source is a distinct, valid slice of the same length.
        unsafe {
            core::ptr::copy_nonoverlapping(units.as_ptr(), destination, units.len());
            GlobalUnlock(memory);
        }
        open_clipboard()?;
        // SAFETY: the clipboard is open on this thread, so every call in this
        // block is legal, and `set_exclusion_format` documents that requirement.
        let stored = unsafe {
            let emptied = EmptyClipboard() != 0;
            if emptied {
                for name in EXCLUSION_FORMATS {
                    let _ = set_exclusion_format(name);
                }
            }
            let stored = emptied && !SetClipboardData(CF_UNICODETEXT, memory).is_null();
            CloseClipboard();
            stored
        };
        if !stored {
            // SAFETY: the system did not take ownership, so the block is still
            // ours to release.
            unsafe { GlobalFree(memory) };
            return Err("the clipboard refused the text".to_string());
        }
        Ok(())
    })();
    wipe_utf16(&mut units);
    result
}

/// Read the clipboard as UTF-8 bytes, or `None` when it holds no text.
///
/// The returned buffer is zeroizing: whatever is on the clipboard may be a secret.
pub fn clipboard_read_text() -> Result<Option<Zeroizing<Vec<u8>>>, String> {
    // SAFETY: query only; no handle is retained.
    if unsafe { IsClipboardFormatAvailable(CF_UNICODETEXT) } == 0 {
        return Ok(None);
    }
    open_clipboard()?;
    // SAFETY: the clipboard is open on this thread. `GetClipboardData` returns a
    // handle owned by the clipboard; it stays valid until `CloseClipboard`.
    let read = unsafe {
        let handle = GetClipboardData(CF_UNICODETEXT);
        let mut units: Option<Vec<u16>> = None;
        if !handle.is_null() {
            let pointer = GlobalLock(handle) as *const u16;
            if !pointer.is_null() {
                let length = GlobalSize(handle) / 2;
                let mut buffer = Vec::new();
                for index in 0..length {
                    // SAFETY: `pointer` addresses `length` u16 values inside the
                    // locked clipboard block.
                    let unit = core::ptr::read_volatile(pointer.add(index));
                    if unit == 0 {
                        break;
                    }
                    buffer.push(unit);
                }
                units = Some(buffer);
            }
        }
        CloseClipboard();
        units
    };
    match read {
        Some(mut units) => {
            let text = String::from_utf16_lossy(&units);
            // Wipe the UTF-16 copy we built: whatever was on the clipboard may be a
            // secret that is not ours.
            wipe_utf16(&mut units);
            Ok(Some(Zeroizing::new(text.into_bytes())))
        }
        None => Ok(None),
    }
}

/// Empty the clipboard.
pub fn clipboard_clear() -> Result<(), String> {
    open_clipboard()?;
    // SAFETY: the clipboard is open on this thread.
    let emptied = unsafe {
        let emptied = EmptyClipboard() != 0;
        CloseClipboard();
        emptied
    };
    if emptied {
        Ok(())
    } else {
        Err("the clipboard refused to be emptied".to_string())
    }
}

/// Whether DPAPI can protect *and* unprotect a probe string for this user.
///
/// This is a capability probe for the unlock screen's note, nothing more: it says
/// "the machine could do silent unlock", never "silent unlock is configured".
pub fn dpapi_roundtrip_ok() -> bool {
    let mut probe = *b"wsecret-dpapi-probe";
    let input = DataBlob {
        cb_data: probe.len() as u32,
        pb_data: probe.as_mut_ptr(),
    };
    let mut protected = DataBlob {
        cb_data: 0,
        pb_data: core::ptr::null_mut(),
    };
    // SAFETY: `input` describes a live 20-byte buffer; `protected` is a valid
    // out-parameter. No entropy, no prompt, no description.
    let protected_ok = unsafe {
        CryptProtectData(
            &input,
            core::ptr::null(),
            core::ptr::null(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut protected,
        )
    } != 0;
    if !protected_ok || protected.pb_data.is_null() {
        return false;
    }
    let mut plain = DataBlob {
        cb_data: 0,
        pb_data: core::ptr::null_mut(),
    };
    // SAFETY: `protected` is the blob DPAPI just produced; `plain` is a valid
    // out-parameter. The description out-parameter is unused.
    let plain_ok = unsafe {
        CryptUnprotectData(
            &protected,
            core::ptr::null_mut(),
            core::ptr::null(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut plain,
        )
    } != 0;
    let matches = plain_ok
        && plain.cb_data as usize == probe.len()
        // SAFETY: on success DPAPI wrote `cb_data` bytes to `pb_data`.
        && unsafe {
            core::slice::from_raw_parts(plain.pb_data, probe.len()) == probe.as_slice()
        };
    // SAFETY: both pointers were allocated by DPAPI's local allocator, which is
    // freed with `LocalFree`, and each is freed exactly once here.
    unsafe {
        if !protected.pb_data.is_null() {
            LocalFree(protected.pb_data as *mut c_void);
        }
        if !plain.pb_data.is_null() {
            LocalFree(plain.pb_data as *mut c_void);
        }
    }
    matches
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

    #[test]
    fn clipboard_round_trips_and_clears() {
        let _guard = CLIPBOARD_TEST_LOCK.lock().unwrap();
        // This test owns the clipboard for a few milliseconds; it restores nothing
        // because the test process is the only one that cares during the run.
        let text = "wsecret clipboard test \u{1f511}";
        if clipboard_set_text(text).is_err() {
            // A desktop session is required; skip with a reason instead of failing
            // on a headless build agent.
            println!("skipping: clipboard unavailable in this session");
            return;
        }
        let read = clipboard_read_text().unwrap().unwrap();
        assert_eq!(read.as_slice(), text.as_bytes());
        clipboard_clear().unwrap();
        assert!(clipboard_read_text().unwrap().is_none());
    }
}
