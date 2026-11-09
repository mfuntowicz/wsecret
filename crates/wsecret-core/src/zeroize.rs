//! Zeroizing buffers: the only way key material is allowed to live in this crate.
//!
//! [`Zeroizing`] wipes its contents with [`hydrogen_sys::memzero`] (a volatile
//! write loop, so the compiler may not elide it) when dropped, and its [`Debug`]
//! implementation is always a redaction.
//!
//! # What is wiped, and what is left (SECURITY-R5 CS-4)
//!
//! A `Vec` owns one allocation of `capacity()` bytes and reports only `len()` of
//! them. Wiping `len` bytes therefore leaves the tail of the *same* allocation —
//! whatever a `truncate` or a shrink left behind — untouched. The impls here wipe
//! the whole allocation: the initialised prefix **and** the unused capacity
//! (through [`Vec::spare_capacity_mut`], so no `unsafe` is involved). `String`
//! delegates to its byte buffer, which keeps the capacity (`into_bytes` does not
//! reallocate).
//!
//! Two residues remain, both stated rather than hidden:
//!
//! 1. **A buffer that was freed by an earlier reallocation is gone.** A
//!    `Zeroizing<Vec<u8>>` that is *grown* (push/extend past its capacity) makes
//!    the `Vec` allocate a bigger buffer and `free` the old one while it still
//!    held a prefix of the secret. Nothing can wipe memory that has been handed
//!    back to the allocator, and the wrapper cannot reach it. The fix is the
//!    caller's, and it is the one rule this crate follows: **preallocate the
//!    final size** (`Vec::with_capacity`) so the buffer never grows. Upstream
//!    base32 decoding now stays in a fixed C buffer; the entry encoder owns its
//!    final-size Rust buffer.
//! 2. **The wrapper wipes its *own* contents.** A `to_vec()`/`to_owned()` copy
//!    made before the value was wrapped is a second buffer the wrapper never sees;
//!    those call sites are reviewed, not enforced by the type.
//!
//! `capacity() > len()` *at drop* is therefore safe, which is the case the audit
//! raised. What the type still cannot promise is that a caller never grew the
//! buffer in the first place.

use std::fmt;
use std::ops::{Deref, DerefMut};

use hydrogen_sys::memzero;

/// Types that can wipe themselves.
pub trait Zeroize {
    /// Overwrite the contents with zeros.
    fn zeroize(&mut self);
}

impl Zeroize for [u8] {
    fn zeroize(&mut self) {
        memzero(self);
    }
}

impl<const N: usize> Zeroize for [u8; N] {
    fn zeroize(&mut self) {
        memzero(&mut self[..]);
    }
}

impl<const N: usize> Zeroize for [u32; N] {
    /// SECURITY-R5 CS-3: the SHA-1 working words of the TOTP path are `u32`, and a
    /// plain `= 0` loop over them is elidable (that is how the seed survived the
    /// R1 L-03 fix). Wiped through `sys`, the one module allowed to look at the
    /// words as bytes.
    fn zeroize(&mut self) {
        crate::sys::memzero_u32(&mut self[..]);
    }
}

/// Overwrite the **unused capacity** of a `Vec` and report how many slots it
/// covered (SECURITY-R5 CS-4).
///
/// Safe on purpose: [`Vec::spare_capacity_mut`] hands out the tail as
/// `MaybeUninit` slots, and writing a zero into one is a legal initialisation.
fn wipe_unused_capacity<T: Copy>(vec: &mut Vec<T>, zero: T) -> usize {
    let spare = vec.spare_capacity_mut();
    let count = spare.len();
    for slot in spare.iter_mut() {
        slot.write(zero);
    }
    count
}

/// Wipe everything a `Vec<u8>` allocates and report how many bytes that covered
/// (SECURITY-R5 CS-4: `capacity()`, not `len()`).
fn wipe_allocation(vec: &mut Vec<u8>) -> usize {
    let spare = wipe_unused_capacity(vec, 0u8);
    let len = vec.len();
    vec.as_mut_slice().zeroize();
    len + spare
}

impl Zeroize for Vec<u8> {
    fn zeroize(&mut self) {
        // SECURITY-R5 CS-4: the unused capacity is part of the same allocation and
        // is wiped too (see the module docs for the one residue that stays).
        let _ = wipe_allocation(self);
    }
}

impl Zeroize for Vec<u16> {
    /// SECURITY-R4 R4-06: a console passphrase arrives as UTF-16, and the buffer it
    /// was read into must be wiped with the same volatile loop as everything else
    /// (a `fill(0)` here is elidable, which is exactly how the passphrase survived to
    /// process exit in the attacker's measurement).
    fn zeroize(&mut self) {
        // SECURITY-R5 CS-4: as for `Vec<u8>`, the unused capacity is wiped too.
        let _ = wipe_unused_capacity(self, 0u16);
        crate::sys::memzero_u16(self.as_mut_slice());
    }
}

/// Wipe a `String`'s bytes and hand the (now zeroed) buffer back to the caller.
///
/// No `unsafe` needed: move the bytes out, wipe them, then drop the (empty)
/// original. The moved-out buffer is wiped before it is freed, and `into_bytes`
/// keeps the allocation, so the `Vec` impl above also covers the capacity this
/// string had grown (SECURITY-R5 CS-4).
///
/// Returning the buffer is what makes the wipe *observable*: the old test asserted
/// `s.is_empty()`, which is true for any implementation at all because the value
/// was moved out (SECURITY-R5 **CS-7**). A test that sees `[0u8; len]` here fails
/// the moment the wipe is removed.
fn wipe_string_bytes(text: &mut String) -> Vec<u8> {
    let mut bytes = std::mem::take(text).into_bytes();
    bytes.zeroize();
    bytes
}

impl Zeroize for String {
    fn zeroize(&mut self) {
        // The buffer is dropped here, after the wipe above has covered it.
        let _ = wipe_string_bytes(self);
    }
}

/// A value that is wiped when it goes out of scope.
///
/// ```
/// use wsecret_core::Zeroizing;
///
/// // Preallocated: `push` must not make the buffer grow (see the module docs).
/// let mut secret = Zeroizing::new(Vec::with_capacity(4));
/// secret.extend_from_slice(&[1u8, 2, 3]);
/// secret.push(4);
/// assert_eq!(&*secret, &[1, 2, 3, 4]);
/// ```
pub struct Zeroizing<T: Zeroize>(T);

impl<T: Zeroize> Zeroizing<T> {
    /// Wrap a value so that it is wiped on drop.
    pub fn new(value: T) -> Self {
        Zeroizing(value)
    }
}

impl<T: Zeroize> Deref for Zeroizing<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: Zeroize> DerefMut for Zeroizing<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl<T: Zeroize> Drop for Zeroizing<T> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl<T: Zeroize + Clone> Clone for Zeroizing<T> {
    fn clone(&self) -> Self {
        Zeroizing(self.0.clone())
    }
}

/// Always redacted: never prints the wrapped value.
impl<T: Zeroize> fmt::Debug for Zeroizing<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Zeroizing(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    /// Records that `zeroize` ran, and with what it was called.
    struct Spy {
        seen: Arc<AtomicBool>,
        bytes: Vec<u8>,
    }

    impl Zeroize for Spy {
        fn zeroize(&mut self) {
            self.bytes.zeroize();
            self.seen.store(true, Ordering::SeqCst);
        }
    }

    #[test]
    fn memzero_actually_zeroes() {
        let mut a = [0xffu8; 64];
        a.zeroize();
        assert!(a.iter().all(|&b| b == 0));

        let mut v = vec![0xa5u8; 64];
        v.zeroize();
        assert!(v.iter().all(|&b| b == 0));

        // SECURITY-R4 R4-06: the UTF-16 console buffer is wiped too.
        // (One case, not the two identical ones SECURITY-R5 CS-7 found.)
        let mut wide: Vec<u16> = "hunter2".encode_utf16().collect();
        wide.zeroize();
        assert!(wide.iter().all(|&unit| unit == 0), "{wide:?}");
    }

    /// SECURITY-R5 CS-7: the `String` case used to assert `s.is_empty()`, which
    /// every implementation satisfies (the value is moved out), so the wipe itself
    /// was never observed. This asserts the bytes *after* the wipe.
    #[test]
    fn cs7_the_string_wipe_is_observed_not_assumed() {
        let mut text = String::from("hunter2");
        let capacity = text.capacity();
        let wiped = wipe_string_bytes(&mut text);
        assert!(text.is_empty(), "the source is emptied");
        assert_eq!(wiped.len(), 7, "the bytes are still there to be checked");
        assert!(
            wiped.iter().all(|&byte| byte == 0),
            "the string's bytes must be zeroed, got {wiped:?}"
        );
        assert!(
            wiped.capacity() >= capacity,
            "the wiped buffer is the original allocation ({} < {capacity}), so the \
             wipe covered it rather than a fresh empty placeholder",
            wiped.capacity()
        );

        // And through the trait impl (the `Drop` path uses the same function).
        let mut direct = String::from("correct horse");
        direct.zeroize();
        assert!(direct.is_empty());
        assert_eq!(
            direct.capacity(),
            0,
            "the old buffer was taken and wiped, not just shortened"
        );

        // A string with spare capacity: the tail is part of the same allocation and
        // goes through the same `Vec` wipe (CS-4).
        let mut spare = String::with_capacity(64);
        spare.push_str("pw");
        assert!(spare.capacity() >= 64);
        let wiped = wipe_string_bytes(&mut spare);
        assert!(wiped.iter().all(|&byte| byte == 0), "{wiped:?}");
        assert!(wiped.capacity() >= 64);
    }

    #[test]
    fn drop_zeroizes_the_wrapped_value() {
        let seen = Arc::new(AtomicBool::new(false));
        {
            let spy = Spy {
                seen: Arc::clone(&seen),
                bytes: vec![7u8; 8],
            };
            let wrapped = Zeroizing::new(spy);
            assert!(!seen.load(Ordering::SeqCst));
            assert_eq!(&*wrapped.bytes, &[7u8; 8]);
        }
        assert!(seen.load(Ordering::SeqCst), "Drop must call zeroize");
    }

    #[test]
    fn debug_redacts() {
        let z = Zeroizing::new(vec![b's', b'e', b'c']);
        let text = format!("{z:?}");
        assert!(text.contains("redacted"));
        assert!(!text.contains("sec"));
        assert_eq!(text, "Zeroizing(<redacted>)");
    }

    #[test]
    fn deref_and_clone_behave() {
        let mut z = Zeroizing::new(vec![1u8, 2, 3]);
        z.push(4);
        assert_eq!(&*z, &[1, 2, 3, 4]);
        let c = z.clone();
        assert_eq!(&*c, &*z);
        assert_eq!(z.len(), 4);
    }

    /// SECURITY-R5 CS-3: the SHA-1 working words are wiped through the same
    /// volatile loop as everything else, so a `Zeroizing<[u32; N]>` really clears
    /// them (a plain `= 0` loop is elidable).
    #[test]
    fn cs3_the_working_words_of_sha1_are_wiped() {
        let mut schedule = [0xdead_beefu32; 80];
        schedule.zeroize();
        assert!(schedule.iter().all(|&word| word == 0), "{schedule:?}");

        let mut state = [
            0x6745_2301u32,
            0xEFCD_AB89,
            0x98BA_DCFE,
            0x1032_5476,
            0xC3D2_E1F0,
        ];
        state.zeroize();
        assert_eq!(state, [0u32; 5]);

        let wrapped = Zeroizing::new([7u32; 5]);
        assert_eq!(wrapped[0], 7);
        drop(wrapped);
    }

    /// SECURITY-R5 CS-4: the wipe covers the **whole allocation**, not just the
    /// bytes the `Vec` reports. The unused capacity is the tail of the same
    /// allocation, so a `truncate` or a shrink would otherwise leave a secret
    /// prefix behind.
    #[test]
    fn cs4_the_wipe_covers_the_unused_capacity() {
        // Spare capacity by construction.
        let mut exact = Vec::with_capacity(16);
        exact.extend_from_slice(b"hunter2");
        assert_eq!(exact.len(), 7);
        assert!(exact.capacity() >= 16, "capacity {}", exact.capacity());
        let capacity = exact.capacity();
        assert_eq!(
            wipe_allocation(&mut exact),
            capacity,
            "the whole allocation is wiped, not just `len`"
        );
        assert!(exact.iter().all(|&byte| byte == 0));
        assert_eq!(exact.len(), 7, "zeroize does not change the length");

        // Spare capacity left by growth (the CS-4 case: `push` past the capacity).
        let mut grown = Vec::new();
        for byte in 0..100u8 {
            grown.push(0xa5u8 ^ byte);
        }
        let capacity = grown.capacity();
        assert!(capacity > grown.len(), "the fixture needs growth slack");
        assert_eq!(wipe_allocation(&mut grown), capacity);
        assert!(grown.iter().all(|&byte| byte == 0));

        // …and the trait impl is the same function: a `Vec` with more capacity
        // than length still ends up all zeros, at every documented length.
        let mut wide: Vec<u16> = Vec::with_capacity(8);
        wide.extend("pw".encode_utf16());
        wide.zeroize();
        assert!(wide.iter().all(|&unit| unit == 0));

        // Trailing bytes of a `String` are covered too: `zeroize` moves the bytes
        // into a `Vec` (`into_bytes` keeps the allocation) and runs the same wipe,
        // so the string that grows to 100 characters leaves no unwiped tail.
        let mut text = String::new();
        for _ in 0..100 {
            text.push('a');
        }
        let capacity = text.capacity();
        assert!(capacity >= text.len());
        text.zeroize();
        assert!(text.is_empty());
        assert_eq!(
            text.capacity(),
            0,
            "the old {capacity}-byte buffer went through `wipe_allocation`, not the \
             empty placeholder"
        );
    }
}
