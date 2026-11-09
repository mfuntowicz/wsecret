//! The verified-clear clipboard: copy a secret, clear it after 30 s only if ours.
//!
//! The rule (`PROJECT.md` §3, `docs/V1-ACCEPTANCE.md` F7): a copied secret is
//! cleared after [`CLEAR_AFTER_MS`] **only if the clipboard still holds what we put
//! there** — clobbering something the user copied in the meantime would be worse
//! than leaving ours behind.
//!
//! To do that without keeping the secret in memory for half a minute, the copy keeps
//! a 20-byte [`fingerprint`] of the exact text it wrote. Verification reads the
//! clipboard, fingerprints it, compares in constant time, and clears on a match.
//!
//! This used to exist twice (`wsecret-app` and `wsecret-session`); it lives here so
//! the two binaries cannot drift (`docs/DEVIATIONS.md` D24).
//!
//! Windows only: the README's platform note for the CLI applies to the UIs too.
//! Off Windows every call reports "not supported" and the rest of the binary still
//! builds.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use wsecret_core::Zeroizing;

/// How long a copied secret stays on the clipboard.
pub const CLEAR_AFTER_MS: u32 = 30_000;

/// The fingerprint of the copy that is still waiting for its clear.
///
/// A copy is cleared by a timer (the app's background task, the session's
/// `WM_TIMER`). If the process goes away first, the teardown path runs the same
/// verified clear once, on the way out (REVIEW-R3 R3-11) — that is why the pending
/// stamp is process-wide state and not a local.
static PENDING: Mutex<Option<[u8; 20]>> = Mutex::new(None);

/// Remember that a copy is on the clipboard and owes a clear.
pub fn remember_pending(stamp: [u8; 20]) {
    if let Ok(mut slot) = PENDING.lock() {
        *slot = Some(stamp);
    }
}

/// Forget the pending copy (it was cleared, or it is no longer ours).
pub fn forget_pending() {
    if let Ok(mut slot) = PENDING.lock() {
        *slot = None;
    }
}

/// Run the verified clear for a pending copy, if there is one.
///
/// Called from the teardown path, so a secret copied five seconds before the window
/// closed does not outlive the process (REVIEW-R3 R3-11). Returns `None` when there
/// was nothing pending.
pub fn clear_pending() -> Option<ClearOutcome> {
    let stamp = PENDING.lock().ok().and_then(|mut slot| slot.take())?;
    Some(clear_if_unchanged(&stamp))
}

/// What the 30-second check decided.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClearOutcome {
    /// The clipboard still held our text and was emptied.
    Cleared,
    /// The clipboard no longer holds any text.
    AlreadyEmpty,
    /// The clipboard holds something else now; it was left alone.
    LeftAlone,
    /// The clipboard could not be opened or emptied.
    Unavailable(String),
}

impl ClearOutcome {
    /// A one-line status message, safe to show (it names no secret).
    pub fn message(&self) -> String {
        match self {
            Self::Cleared => "clipboard cleared (30 s)".to_string(),
            Self::AlreadyEmpty => "clipboard was already empty".to_string(),
            Self::LeftAlone => "clipboard kept: it no longer held the copied secret".to_string(),
            Self::Unavailable(reason) => format!("clipboard not cleared: {reason}"),
        }
    }
}

/// Copy `text` to the clipboard and return the fingerprint of what was written.
///
/// The text is a rendered secret; the fingerprint is what the caller keeps.
pub fn copy(text: &str) -> Result<[u8; 20], String> {
    platform::set_text(text)?;
    Ok(fingerprint(text.as_bytes()))
}

/// Clear the clipboard if it still holds the text with `expected` fingerprint.
pub fn clear_if_unchanged(expected: &[u8; 20]) -> ClearOutcome {
    let current = match platform::read_text() {
        Ok(Some(text)) => text,
        Ok(None) => return ClearOutcome::AlreadyEmpty,
        Err(reason) => return ClearOutcome::Unavailable(reason),
    };
    if !constant_time_eq(&fingerprint(&current), expected) {
        return ClearOutcome::LeftAlone;
    }
    // `current` is dropped (wiped) before the clear so the comparison buffer is
    // gone even if emptying the clipboard fails.
    let current: Zeroizing<Vec<u8>> = current;
    drop(current);
    match platform::clear() {
        Ok(()) => ClearOutcome::Cleared,
        Err(reason) => ClearOutcome::Unavailable(reason),
    }
}

/// How many `GlobalAlloc` blocks this crate has allocated and not yet released or
/// handed to the system.
///
/// Accounting only: it makes the two invariants of audit R5 `W-4` assertable — a
/// failed clipboard open must allocate nothing, and a refused hand-off must free
/// its block — without watching process memory from a test.
static LIVE_BLOCKS: AtomicUsize = AtomicUsize::new(0);

/// The number of clipboard blocks currently allocated but not yet released.
///
/// Test hook for `SECURITY-AUDIT-R5` `W-4`; nothing in the crate reads it.
#[doc(hidden)]
pub fn live_blocks() -> usize {
    LIVE_BLOCKS.load(Ordering::SeqCst)
}

/// SHA-1 of the text (the store format's own hash; no new crypto).
pub fn fingerprint(text: &[u8]) -> [u8; 20] {
    wsecret_core::sha1::digest(text)
}

/// Constant-time comparison of two fingerprints.
fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        difference |= a ^ b;
    }
    difference == 0
}

#[cfg(windows)]
mod platform {
    use std::ffi::c_void;

    use wsecret_core::Zeroizing;

    /// `CF_UNICODETEXT`.
    const CF_UNICODETEXT: u32 = 13;
    /// `GMEM_MOVEABLE`.
    const GMEM_MOVEABLE: u32 = 0x0002;

    #[link(name = "user32")]
    extern "system" {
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
    }

    /// The three clipboard formats Windows 10/11 use to opt a copy out of history,
    /// cloud sync and clipboard listeners (SECURITY-R3 R3-H-02). They are registered
    /// by name at runtime, and a DWORD `0` in each means "do not keep this".
    const EXCLUSION_FORMATS: [&str; 3] = [
        "CanIncludeInClipboardHistory",
        "CanUploadToCloudClipboard",
        "ExcludeClipboardContentFromMonitorProcessing",
    ];

    /// Open the clipboard, retrying briefly: another process may hold it for a
    /// moment (the shell does while building the Win+V list).
    fn open() -> Result<(), String> {
        for attempt in 0..10u32 {
            // SAFETY: a NULL owner means "the current task"; the clipboard is closed
            // on every path in the callers.
            if unsafe { OpenClipboard(std::ptr::null_mut()) } != 0 {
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
            // SAFETY: `unit` is a valid, uniquely borrowed u16; a volatile store has
            // no preconditions beyond validity.
            unsafe { std::ptr::write_volatile(unit, 0) };
        }
    }

    /// Allocate a `GMEM_MOVEABLE` block and count it.
    fn allocate(bytes: usize) -> *mut c_void {
        // SAFETY: four bytes to `bytes` is a size, and `GMEM_MOVEABLE` needs no
        // further precondition.
        let memory = unsafe { GlobalAlloc(GMEM_MOVEABLE, bytes) };
        if !memory.is_null() {
            super::LIVE_BLOCKS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        memory
    }

    /// Free a block we still own, and uncount it.
    ///
    /// # Safety
    ///
    /// `memory` must be a block from [`allocate`] that the system never took
    /// ownership of.
    unsafe fn release(memory: *mut c_void) {
        // SAFETY: the caller guarantees the block is ours and unreleased.
        unsafe { GlobalFree(memory) };
        super::LIVE_BLOCKS.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }

    /// Stop counting a block the system now owns (it frees it, not us).
    fn handed_over() {
        super::LIVE_BLOCKS.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }

    /// Free a block without touching the accounting.
    ///
    /// The tests build blocks through [`set_text_with`] with a stub hand-off, so the
    /// system never owns them and the counter has already been settled.
    ///
    /// # Safety
    ///
    /// `memory` must be a block from this module that no one else owns.
    #[cfg(test)]
    pub(super) unsafe fn free_uncounted(memory: *mut c_void) -> *mut c_void {
        // SAFETY: the caller guarantees ownership.
        unsafe { GlobalFree(memory) }
    }

    /// Put a DWORD `0` under one registered format name.
    ///
    /// Returns `false` when the format could not be registered or the block could
    /// not be allocated; the caller keeps the text copy working either way (the
    /// exclusion is a mitigation, not the copy itself).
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
        let memory = allocate(4);
        if memory.is_null() {
            return false;
        }
        // SAFETY: `memory` is a fresh four-byte GMEM_MOVEABLE block.
        let destination = unsafe { GlobalLock(memory) } as *mut u32;
        if destination.is_null() {
            // SAFETY: the block is ours and has not been handed to anyone else.
            unsafe { release(memory) };
            return false;
        }
        // SAFETY: `destination` addresses four writable bytes.
        unsafe {
            std::ptr::write_volatile(destination, 0);
            GlobalUnlock(memory);
        }
        // SAFETY: the clipboard is open (caller contract) and `memory` is ours to
        // hand over.
        let stored = unsafe { !SetClipboardData(format, memory).is_null() };
        if stored {
            handed_over();
        } else {
            // SAFETY: the system did not take ownership; the block is still ours.
            unsafe { release(memory) };
        }
        stored
    }

    /// Replace the clipboard contents with `text` (`CF_UNICODETEXT`).
    pub fn set_text(text: &str) -> Result<(), String> {
        set_text_with(
            text,
            open,
            |memory| {
                // SAFETY: `set_text_with` has the clipboard open on this thread and
                // has not closed it yet, so every call here is legal and
                // `set_exclusion_format` documents that same requirement.
                unsafe {
                    let emptied = EmptyClipboard() != 0;
                    if emptied {
                        for name in EXCLUSION_FORMATS {
                            let _ = set_exclusion_format(name);
                        }
                    }
                    emptied && !SetClipboardData(CF_UNICODETEXT, memory).is_null()
                }
            },
            || {
                // SAFETY: `set_text_with` opened the clipboard on this thread.
                unsafe { CloseClipboard() };
            },
        )
    }

    /// [`set_text`] with the clipboard open, the hand-off and the close injected.
    ///
    /// The order is the fix for audit R5 `W-4`: the clipboard is opened **first**, so
    /// a failed open allocates nothing, and after that the block is released on
    /// every path that does not hand it to the system. `store` reports whether the
    /// system took ownership (`SetClipboardData` succeeded): only then must the
    /// block *not* be freed.
    ///
    /// The UTF-16 copy of the text lives on the stack-side heap buffer `units`, which
    /// is wiped on every path. Visible to the crate so the tests can inject failures.
    pub(super) fn set_text_with<Open, Store, Close>(
        text: &str,
        open: Open,
        store: Store,
        close: Close,
    ) -> Result<(), String>
    where
        Open: FnOnce() -> Result<(), String>,
        Store: FnOnce(*mut c_void) -> bool,
        Close: FnOnce(),
    {
        let mut units: Vec<u16> = Vec::with_capacity(text.len() + 1);
        units.extend(text.encode_utf16());
        units.push(0);
        let bytes = units.len().saturating_mul(2);
        let result = (|| -> Result<(), String> {
            // Opened before anything is allocated: a clipboard held by another
            // application must not leave a secret-bearing block behind.
            open()?;
            let memory = allocate(bytes);
            if memory.is_null() {
                close();
                return Err("could not allocate clipboard memory".to_string());
            }
            // SAFETY: `memory` is a fresh GMEM_MOVEABLE block of `bytes` bytes.
            let destination = unsafe { GlobalLock(memory) } as *mut u16;
            if destination.is_null() {
                // SAFETY: the block we just allocated and have not shared.
                unsafe { release(memory) };
                close();
                return Err("could not lock clipboard memory".to_string());
            }
            // SAFETY: the destination holds exactly `units.len()` u16 values and the
            // source is a distinct, valid slice of the same length.
            unsafe {
                std::ptr::copy_nonoverlapping(units.as_ptr(), destination, units.len());
                GlobalUnlock(memory);
            }
            let stored = store(memory);
            close();
            if !stored {
                // Wipe what we rendered before releasing the block, then free it (audit
                // R5 W-4: a failed copy must leave neither a live block nor a
                // recoverable copy of the secret behind).
                // SAFETY: `memory` is still our GMEM_MOVEABLE block; locking it and
                // writing its `units.len()` u16 values stays inside its `bytes` size.
                unsafe {
                    let destination = GlobalLock(memory) as *mut u16;
                    if !destination.is_null() {
                        wipe_utf16(std::slice::from_raw_parts_mut(destination, units.len()));
                        GlobalUnlock(memory);
                    }
                    release(memory);
                }
                return Err("the clipboard refused the text".to_string());
            }
            // The system owns it now; freeing it would be a use-after-free there.
            handed_over();
            Ok(())
        })();
        wipe_utf16(&mut units);
        result
    }

    /// Read the clipboard as UTF-8 bytes, or `None` when it holds no text.
    ///
    /// The returned buffer is zeroizing: whatever is on the clipboard may be a
    /// secret.
    pub fn read_text() -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        // SAFETY: query only; no handle is retained.
        if unsafe { IsClipboardFormatAvailable(CF_UNICODETEXT) } == 0 {
            return Ok(None);
        }
        open()?;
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
                        let unit = std::ptr::read_volatile(pointer.add(index));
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
                wipe_utf16(&mut units);
                Ok(Some(Zeroizing::new(text.into_bytes())))
            }
            None => Ok(None),
        }
    }

    /// Empty the clipboard.
    pub fn clear() -> Result<(), String> {
        open()?;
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
}

#[cfg(not(windows))]
mod platform {
    use wsecret_core::Zeroizing;

    pub fn set_text(_text: &str) -> Result<(), String> {
        Err("the clipboard is not available on this platform".to_string())
    }

    pub fn read_text() -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        Err("the clipboard is not available on this platform".to_string())
    }

    pub fn clear() -> Result<(), String> {
        Err("the clipboard is not available on this platform".to_string())
    }
}

/// Serialises clipboard tests. The clipboard is a machine-wide resource, so the
/// tests of every crate that uses it take this lock (the app's copy test does).
#[doc(hidden)]
pub static TEST_LOCK: Mutex<()> = Mutex::new(());

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    fn lock() -> std::sync::MutexGuard<'static, ()> {
        super::TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    #[test]
    fn fingerprints_are_stable_and_text_specific() {
        assert_eq!(fingerprint(b"abc"), fingerprint(b"abc"));
        assert_ne!(fingerprint(b"abc"), fingerprint(b"abd"));
        assert_eq!(fingerprint(b"abc").len(), 20);
    }

    #[test]
    fn outcomes_explain_themselves() {
        assert!(ClearOutcome::Cleared.message().contains("cleared"));
        assert!(ClearOutcome::LeftAlone.message().contains("kept"));
        assert!(ClearOutcome::Unavailable("locked".to_string())
            .message()
            .contains("locked"));
    }

    #[cfg(windows)]
    #[test]
    fn r3_11_a_pending_copy_is_cleared_at_teardown() {
        let _guard = lock();
        if platform::set_text("a secret copied just before exit").is_err() {
            println!("skipping: clipboard unavailable in this session");
            return;
        }
        remember_pending(fingerprint(b"a secret copied just before exit"));
        assert_eq!(clear_pending(), Some(ClearOutcome::Cleared));
        assert!(clear_pending().is_none(), "nothing pending any more");
        // A copy that is no longer ours is left alone.
        if platform::set_text("the user copied this").is_err() {
            return;
        }
        remember_pending(fingerprint(b"the secret we copied"));
        assert_eq!(clear_pending(), Some(ClearOutcome::LeftAlone));
        forget_pending();
        let _ = platform::clear();
    }

    #[cfg(windows)]
    #[test]
    fn a_foreign_clipboard_is_left_alone() {
        let _guard = lock();
        if platform::set_text("something the user copied").is_err() {
            println!("skipping: clipboard unavailable in this session");
            return;
        }
        let ours = fingerprint(b"the secret we copied");
        assert_eq!(clear_if_unchanged(&ours), ClearOutcome::LeftAlone);
        let read = platform::read_text().unwrap().unwrap();
        assert_eq!(read.as_slice(), b"something the user copied");
        let _ = platform::clear();
    }

    #[cfg(windows)]
    #[test]
    fn our_own_text_is_cleared() {
        let _guard = lock();
        let secret = "correct horse battery staple";
        let Ok(stamp) = copy(secret) else {
            println!("skipping: clipboard unavailable in this session");
            return;
        };
        assert_eq!(clear_if_unchanged(&stamp), ClearOutcome::Cleared);
        assert!(platform::read_text().unwrap().is_none());
    }

    #[cfg(windows)]
    #[test]
    fn an_empty_clipboard_is_reported_not_cleared() {
        let _guard = lock();
        if platform::clear().is_err() {
            return;
        }
        assert_eq!(
            clear_if_unchanged(&fingerprint(b"anything")),
            ClearOutcome::AlreadyEmpty
        );
    }

    // --- Audit R5 W-4: the block must not outlive a failed copy ---------------

    #[cfg(windows)]
    #[test]
    fn w4_a_failed_open_allocates_nothing() {
        let _guard = lock();
        let before = live_blocks();
        let opened = std::cell::Cell::new(false);
        let stored = std::cell::Cell::new(false);
        let result = platform::set_text_with(
            "a secret that must never reach a heap block",
            || {
                opened.set(true);
                Err("the clipboard is held by another application".to_string())
            },
            |_memory| {
                stored.set(true);
                true
            },
            || {},
        );
        assert!(result.is_err(), "a failed open must be an error");
        assert!(opened.get());
        assert!(
            !stored.get(),
            "nothing may be allocated, so nothing is offered"
        );
        assert_eq!(
            live_blocks(),
            before,
            "a failed clipboard open must allocate no GMEM block (R5 W-4)"
        );
    }

    #[cfg(windows)]
    #[test]
    fn w4_a_refused_handoff_frees_and_closes() {
        let _guard = lock();
        let before = live_blocks();
        let closed = std::cell::Cell::new(false);
        // The clipboard "opens" (no Win32 call: `store` is a stub) and then refuses
        // the text, exactly like a `SetClipboardData` that returns NULL.
        let result = platform::set_text_with(
            "a secret that the clipboard refuses",
            || Ok(()),
            |_memory| false,
            || closed.set(true),
        );
        assert!(result.is_err(), "a refused hand-off must be an error");
        assert!(
            closed.get(),
            "the clipboard must be closed on the error path"
        );
        assert_eq!(
            live_blocks(),
            before,
            "a refused hand-off must free its block (R5 W-4)"
        );
    }

    #[cfg(windows)]
    #[test]
    fn w4_a_successful_copy_hands_its_block_to_the_system() {
        let _guard = lock();
        let before = live_blocks();
        let handed: std::cell::Cell<*mut std::ffi::c_void> =
            std::cell::Cell::new(std::ptr::null_mut());
        let result = platform::set_text_with(
            "a secret that is stored",
            || Ok(()),
            |memory| {
                handed.set(memory);
                true
            },
            || {},
        );
        assert!(result.is_ok());
        assert!(!handed.get().is_null());
        assert_eq!(
            live_blocks(),
            before,
            "a block the system owns is no longer ours: it must not be counted or freed"
        );
        // Free the stub's block by hand: this test never opened the real clipboard,
        // so the system never took ownership of it.
        // SAFETY: `handed` is a live GMEM_MOVEABLE block this test allocated and the
        // stub `store` did not hand to Windows.
        let freed = unsafe { platform::free_uncounted(handed.get()) };
        assert!(freed.is_null(), "the test block must be freeable");
    }
}
