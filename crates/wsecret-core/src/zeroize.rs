//! Zeroizing buffers: the only way key material is allowed to live in this crate.
//!
//! [`Zeroizing`] wipes its contents with [`hydrogen_sys::memzero`] (a volatile
//! write loop, so the compiler may not elide it) when dropped, and its [`Debug`]
//! implementation is always a redaction.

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

impl Zeroize for Vec<u8> {
    fn zeroize(&mut self) {
        self.as_mut_slice().zeroize();
    }
}

impl Zeroize for Vec<u16> {
    /// SECURITY-R4 R4-06: a console passphrase arrives as UTF-16, and the buffer it
    /// was read into must be wiped with the same volatile loop as everything else
    /// (a `fill(0)` here is elidable, which is exactly how the passphrase survived to
    /// process exit in the attacker's measurement).
    fn zeroize(&mut self) {
        crate::sys::memzero_u16(self.as_mut_slice());
    }
}

impl Zeroize for String {
    fn zeroize(&mut self) {
        // No `unsafe` needed: move the bytes out, wipe them, then drop the (empty)
        // original. The moved-out buffer is wiped before it is freed.
        let mut bytes = std::mem::take(self).into_bytes();
        bytes.zeroize();
    }
}

/// A value that is wiped when it goes out of scope.
///
/// ```
/// use wsecret_core::Zeroizing;
///
/// let mut secret = Zeroizing::new(vec![1u8, 2, 3]);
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
        let mut wide: Vec<u16> = "hunter2".encode_utf16().collect();
        wide.zeroize();
        assert!(wide.iter().all(|&unit| unit == 0), "{wide:?}");

        // SECURITY-R4 R4-06: the UTF-16 console buffer is wiped too.
        let mut wide: Vec<u16> = "hunter2".encode_utf16().collect();
        wide.zeroize();
        assert!(wide.iter().all(|&unit| unit == 0), "{wide:?}");

        let mut s = String::from("hunter2");
        s.zeroize();
        assert!(s.is_empty());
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
}
