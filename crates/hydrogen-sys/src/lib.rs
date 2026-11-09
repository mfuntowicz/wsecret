//! Thin, reviewed bindings to vendored [libhydrogen](https://libhydrogen.org/)
//! and [`angt/secret` 0.21](https://github.com/angt/secret/tree/bc582b032b4c3b9420968936f251ba4d89bd3403).
//!
//! This crate exposes exactly the primitives `wsecret` needs. Everything above
//! it is safe Rust. The upstream secret API's process-global state is adapted
//! here under one mutex; derived keys and plaintext are copied out and upstream
//! `s_lock()` wipes the C state before each call returns.
//!
//! # Why hand-written decls
//! `libhydrogen-sys` requires bindgen (and therefore libclang) at build time.
//! We instead vendor the upstream C and declare the few symbols we use.
//! **Prototypes are a known trap**, so they are pinned twice by
//! `tests/signatures.rs` (SECURITY-AUDIT-R5 **CS-8**, which found this crate promising
//! that file while not having it): each declaration here is coerced, at compile time,
//! to the `unsafe extern "C" fn(..)` type its C prototype dictates, and the vendored
//! `hydrogen.h` is matched against those prototypes at run time — plus the round-trip/
//! determinism tests below. The ABI facts the declarations rest on are asserted there
//! too:
//!
//! | symbol | returns |
//! |---|---|
//! | `hydro_equal` | C `bool` (1 byte) — *not* `int` |
//! | `hydro_random_buf` | `void` — *not* `int` |
//! | `hydro_memzero` | `void` |
//! | `hydro_init`, `hydro_secretbox_*`, `hydro_pwhash_deterministic` | `int` |

#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

use core::ffi::{c_char, c_void};

/// Secretbox key size in bytes.
pub const SECRETBOX_KEYBYTES: usize = 32;
/// Secretbox per-message overhead: 20-byte SIV + 16-byte MAC.
pub const SECRETBOX_HEADERBYTES: usize = 36;
/// Secretbox context size in bytes.
pub const SECRETBOX_CONTEXTBYTES: usize = 8;
/// Password-hash master key size in bytes.
pub const PWHASH_MASTERKEYBYTES: usize = 32;
/// Password-hash context size in bytes.
pub const PWHASH_CONTEXTBYTES: usize = 8;
/// Meaningful bytes in an upstream store header.
pub const SECRET_HEADER_USED: usize = 41;
/// Size of an upstream store block.
pub const SECRET_BLOCK_SIZE: usize = 512;
/// Size of an upstream decrypted entry.
pub const SECRET_ENTRY_PLAINTEXT: usize = SECRET_BLOCK_SIZE - SECRETBOX_HEADERBYTES;
/// Minimum KDF iteration count accepted by upstream 0.21.
pub const SECRET_MIN_OPSLIMIT: u64 = 10_000;

extern "C" {
    /// `int hydro_init(void)` — `hydrogen.h:44`.
    pub fn hydro_init() -> i32;
    /// `void hydro_memzero(void *pnt, size_t len)` — `hydrogen.h:306`.
    pub fn hydro_memzero(pnt: *mut c_void, len: usize);
    /// `bool hydro_equal(const void *b1, const void *b2, size_t len)` — `hydrogen.h:310`.
    ///
    /// Returns exactly 0/1 (`impl/core.h:124`), which is why `bool` is the correct
    /// return type here; `tests/signatures.rs` checks it.
    pub fn hydro_equal(b1: *const c_void, b2: *const c_void, len: usize) -> bool;
    /// `void hydro_random_buf(void *out, size_t out_len)` — `hydrogen.h:54`.
    pub fn hydro_random_buf(out: *mut c_void, out_len: usize);
    /// `int hydro_secretbox_encrypt(..)` — `hydrogen.h:99`; 0 on success.
    pub fn hydro_secretbox_encrypt(
        c: *mut u8,
        m: *const c_void,
        mlen: usize,
        msg_id: u64,
        ctx: *const c_char,
        key: *const u8,
    ) -> i32;
    /// `int hydro_secretbox_decrypt(..)` — `hydrogen.h:103`; 0 on success, -1 on a
    /// MAC failure or a short ciphertext.
    pub fn hydro_secretbox_decrypt(
        m: *mut c_void,
        c: *const u8,
        clen: usize,
        msg_id: u64,
        ctx: *const c_char,
        key: *const u8,
    ) -> i32;
    /// `int hydro_pwhash_deterministic(..)` — `hydrogen.h:276`; 0 on success.
    pub fn hydro_pwhash_deterministic(
        h: *mut u8,
        h_len: usize,
        passwd: *const c_char,
        passwd_len: usize,
        ctx: *const c_char,
        master_key: *const u8,
        opslimit: u64,
        memlimit: usize,
        threads: u8,
    ) -> i32;
}

extern "C" {
    fn wsecret_header(header: *const c_void) -> i32;
    fn wsecret_unlock(header: *const c_void, pass: *mut c_void, len: usize, out: *mut u8) -> i32;
    fn wsecret_decrypt(key: *const u8, block: *const c_void, out: *mut u8) -> i32;
    fn wsecret_totp(value: *const u8, len: usize, counter: u64, out: *mut u8) -> i32;
    fn wsecret_totp32(value: *const u8, len: usize, counter: u64, out: *mut u8) -> i32;
}

static SECRET_STATE: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn secret_state() -> std::sync::MutexGuard<'static, ()> {
    // A panic cannot leave secret C state un-wiped: every adapter call invokes
    // s_lock() before returning. Recovering the mutex avoids a second panic.
    SECRET_STATE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The raw declarations, exposed so `tests/signatures.rs` can check them.
///
/// **Not an API.** Nothing outside this crate's own tests may call these: the safe
/// wrappers below are the only intended entry points, and this module exists so the
/// prototype check the crate docs promise is a test that really compiles against the
/// declarations (`SECURITY-AUDIT-R5` **CS-8**: the docs claimed `tests/signatures.rs`
/// and no such file existed).
#[doc(hidden)]
pub mod ffi {
    pub use super::{
        hydro_equal, hydro_init, hydro_memzero, hydro_pwhash_deterministic, hydro_random_buf,
        hydro_secretbox_decrypt, hydro_secretbox_encrypt,
    };
}

/// Initialise the library (CSPRNG state, ratchet). Call once per process.
pub fn init() {
    // SAFETY: hydro_init has no preconditions and is idempotent.
    unsafe { hydro_init() };
}

/// Fill `out` with cryptographically secure random bytes.
pub fn random_buf(out: &mut [u8]) {
    // SAFETY: `out` is a valid, exclusively borrowed buffer of the given length.
    unsafe { hydro_random_buf(out.as_mut_ptr().cast::<c_void>(), out.len()) };
}

/// Overwrite `buf` with zeros in a way the compiler may not elide.
pub fn memzero(buf: &mut [u8]) {
    // SAFETY: valid exclusive borrow; libhydrogen uses a volatile write loop.
    unsafe { hydro_memzero(buf.as_mut_ptr().cast::<c_void>(), buf.len()) };
}

/// Validate a store header with upstream `s_header()`.
///
/// Returns upstream's status: 0 for success, 1 for an unknown version, 2 for an
/// `opslimit` below [`SECRET_MIN_OPSLIMIT`], and -1 for a short Rust input.
pub fn secret_header(header: &[u8]) -> i32 {
    if header.len() < SECRET_HEADER_USED {
        return -1;
    }
    let _guard = secret_state();
    // SAFETY: the length check covers the 41 bytes s_header() copies. The mutex
    // excludes every other user of upstream's static state.
    unsafe { wsecret_header(header.as_ptr().cast::<c_void>()) }
}

/// Derive a store key with upstream `s_unlock()` and `s_lock()`.
///
/// Header validation is a separate [`secret_header`] call at the format boundary.
/// Upstream wipes `passphrase`; the derived key is copied into `out` before the
/// hidden C key is wiped. Returns upstream's password-hash status, or -1 for a
/// short Rust header.
pub fn secret_unlock(
    header: &[u8],
    passphrase: &mut [u8],
    out: &mut [u8; SECRETBOX_KEYBYTES],
) -> i32 {
    if header.len() < SECRET_HEADER_USED {
        memzero(out);
        return -1;
    }
    let _guard = secret_state();
    // SAFETY: all pointers are valid for their C sizes. `passphrase` is
    // exclusively borrowed and upstream wipes it. The mutex protects `s`.
    let rc = unsafe {
        wsecret_unlock(
            header.as_ptr().cast::<c_void>(),
            passphrase.as_mut_ptr().cast::<c_void>(),
            passphrase.len(),
            out.as_mut_ptr(),
        )
    };
    if rc != 0 {
        memzero(out);
    }
    rc
}

/// Decrypt one 512-byte entry with upstream `s_decrypt()`.
///
/// The plaintext is copied out of upstream's reused static buffer, which is then
/// wiped by `s_lock()`. Authentication failure also zeroes `out`.
#[must_use]
pub fn secret_decrypt_into(out: &mut [u8], block: &[u8], key: &[u8; SECRETBOX_KEYBYTES]) -> bool {
    if block.len() != SECRET_BLOCK_SIZE || out.len() != SECRET_ENTRY_PLAINTEXT {
        memzero(out);
        return false;
    }
    let _guard = secret_state();
    // SAFETY: lengths match the fixed upstream API, `key` is 32 bytes, and the
    // mutex prevents another caller from replacing the installed key or buffer.
    let rc = unsafe {
        wsecret_decrypt(
            key.as_ptr(),
            block.as_ptr().cast::<c_void>(),
            out.as_mut_ptr(),
        )
    };
    if rc != 0 {
        memzero(out);
    }
    rc == 0
}

fn totp_code(secret: &[u8], counter: u64, base32: bool) -> Option<u32> {
    let mut code = [0u8; 6];
    // SAFETY: `secret` is valid for `len` bytes and `code` has the six-byte
    // output size declared by secret_api.h. These functions use no global state.
    let rc = unsafe {
        if base32 {
            wsecret_totp32(secret.as_ptr(), secret.len(), counter, code.as_mut_ptr())
        } else {
            wsecret_totp(secret.as_ptr(), secret.len(), counter, code.as_mut_ptr())
        }
    };
    if rc != 0 {
        memzero(&mut code);
        return None;
    }
    let value = code
        .iter()
        .fold(0u32, |value, digit| value * 10 + u32::from(digit - b'0'));
    memzero(&mut code);
    Some(value)
}

/// Generate a six-digit HOTP value with upstream `s_totp()`.
#[must_use]
pub fn secret_totp(secret: &[u8], counter: u64) -> Option<u32> {
    totp_code(secret, counter, false)
}

/// Decode base32 and generate a six-digit HOTP value with upstream `s_totp32()`.
#[must_use]
pub fn secret_totp32(secret: &[u8], counter: u64) -> Option<u32> {
    totp_code(secret, counter, true)
}

/// Constant-time comparison.
#[must_use]
pub fn equal(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len()
        // SAFETY: both pointers are valid for `a.len()` bytes after the check above.
        && unsafe {
            hydro_equal(
                a.as_ptr().cast::<c_void>(),
                b.as_ptr().cast::<c_void>(),
                a.len(),
            )
        }
}

/// Encrypt `m` with the given key/context. Output is `SECRETBOX_HEADERBYTES + m.len()`.
///
/// # Panics
/// Panics on a libhydrogen failure, which can only come from misuse of sizes.
#[must_use]
pub fn secretbox_encrypt(m: &[u8], msg_id: u64, ctx: &[u8; 8], key: &[u8; 32]) -> Vec<u8> {
    let mut c = vec![0u8; SECRETBOX_HEADERBYTES + m.len()];
    // SAFETY: `c` is sized for header + plaintext, `m` and `key` are valid.
    let rc = unsafe {
        hydro_secretbox_encrypt(
            c.as_mut_ptr(),
            m.as_ptr().cast::<c_void>(),
            m.len(),
            msg_id,
            ctx.as_ptr().cast::<c_char>(),
            key.as_ptr(),
        )
    };
    assert_eq!(rc, 0, "hydro_secretbox_encrypt failed");
    c
}

/// Decrypt `c`; `None` on authentication failure (wrong key, tampering, wrong id).
#[must_use]
pub fn secretbox_decrypt(c: &[u8], msg_id: u64, ctx: &[u8; 8], key: &[u8; 32]) -> Option<Vec<u8>> {
    let mlen = c.len().checked_sub(SECRETBOX_HEADERBYTES)?;
    let mut m = vec![0u8; mlen];
    // libhydrogen writes the *unverified* plaintext into `m` before it checks the
    // MAC, so on failure the buffer holds attacker-influenced plaintext of a torn
    // block. Wipe it instead of just shortening the `Vec`.
    if secretbox_decrypt_into(&mut m, c, msg_id, ctx, key) {
        Some(m)
    } else {
        None
    }
}

/// Decrypt `c` into the caller's buffer; `true` on success.
///
/// `out` must be exactly `c.len() - SECRETBOX_HEADERBYTES` bytes long. This is the
/// allocating-free form of [`secretbox_decrypt`], for callers that scan many
/// messages with one reused buffer. On failure `out` is zeroed (libhydrogen has
/// already written the unverified plaintext into it).
#[must_use]
pub fn secretbox_decrypt_into(
    out: &mut [u8],
    c: &[u8],
    msg_id: u64,
    ctx: &[u8; 8],
    key: &[u8; 32],
) -> bool {
    let Some(mlen) = c.len().checked_sub(SECRETBOX_HEADERBYTES) else {
        memzero(out);
        return false;
    };
    if out.len() != mlen {
        memzero(out);
        return false;
    }
    // SAFETY: `out` is exactly the plaintext length, `c` and `key` are valid for
    // their lengths.
    let rc = unsafe {
        hydro_secretbox_decrypt(
            out.as_mut_ptr().cast::<c_void>(),
            c.as_ptr(),
            c.len(),
            msg_id,
            ctx.as_ptr().cast::<c_char>(),
            key.as_ptr(),
        )
    };
    if rc == 0 {
        true
    } else {
        memzero(out);
        false
    }
}

/// Deterministic password hashing, exactly as `angt/secret` uses it
/// (`memlimit = 0`, `threads = 1`).
///
/// # Panics
/// Panics if libhydrogen rejects the parameters.
#[must_use]
pub fn pwhash_deterministic(
    out_len: usize,
    passwd: &[u8],
    ctx: &[u8; 8],
    master_key: &[u8; 32],
    opslimit: u64,
) -> Vec<u8> {
    let mut out = vec![0u8; out_len];
    // SAFETY: all pointers valid for their stated lengths (passwd may be empty).
    let rc = unsafe {
        hydro_pwhash_deterministic(
            out.as_mut_ptr(),
            out_len,
            passwd.as_ptr().cast::<c_char>(),
            passwd.len(),
            ctx.as_ptr().cast::<c_char>(),
            master_key.as_ptr(),
            opslimit,
            0,
            1,
        )
    };
    assert_eq!(rc, 0, "hydro_pwhash_deterministic failed");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const CTX: [u8; 8] = *b"SECRET\0\0";

    #[test]
    fn random_is_not_constant() {
        init();
        let mut a = [0u8; 64];
        let mut b = [0u8; 64];
        random_buf(&mut a);
        random_buf(&mut b);
        assert_ne!(a, b);
        assert!(a.iter().any(|&x| x != 0));
    }

    #[test]
    fn secretbox_roundtrip_and_tamper() {
        init();
        let key = [7u8; 32];
        let msg = b"hello wsecret";
        let ct = secretbox_encrypt(msg, 0, &CTX, &key);
        assert_eq!(ct.len(), SECRETBOX_HEADERBYTES + msg.len());
        assert_eq!(
            secretbox_decrypt(&ct, 0, &CTX, &key).as_deref(),
            Some(&msg[..])
        );

        // wrong msg_id, wrong key, and any single-bit flip must all fail
        assert!(secretbox_decrypt(&ct, 1, &CTX, &key).is_none());
        let mut wrong = key;
        wrong[0] ^= 1;
        assert!(secretbox_decrypt(&ct, 0, &CTX, &wrong).is_none());
        for i in 0..ct.len() {
            let mut bad = ct.clone();
            bad[i] ^= 0x01;
            assert!(secretbox_decrypt(&bad, 0, &CTX, &key).is_none(), "byte {i}");
        }
    }

    #[test]
    fn secretbox_rejects_short_input() {
        let key = [0u8; 32];
        assert!(secretbox_decrypt(&[], 0, &CTX, &key).is_none());
        assert!(secretbox_decrypt(&[0u8; SECRETBOX_HEADERBYTES], 0, &CTX, &key).is_none());
    }

    #[test]
    fn decrypt_into_a_reused_buffer_matches_the_allocating_form() {
        init();
        let key = [9u8; 32];
        let msg = b"a 476-byte store block lives here";
        let ct = secretbox_encrypt(msg, 0, &CTX, &key);

        let mut buf = [0u8; 64];
        let window = &mut buf[..msg.len()];
        assert!(secretbox_decrypt_into(window, &ct, 0, &CTX, &key));
        assert_eq!(window, msg);
        assert_eq!(
            secretbox_decrypt(&ct, 0, &CTX, &key).as_deref(),
            Some(&msg[..])
        );

        // A wrong key fails and leaves no plaintext behind in the buffer.
        let mut wrong = key;
        wrong[0] ^= 1;
        assert!(!secretbox_decrypt_into(window, &ct, 0, &CTX, &wrong));
        assert!(window.iter().all(|&b| b == 0), "the buffer must be wiped");

        // A size mismatch is refused rather than written out of bounds.
        let mut short = [0xAAu8; 4];
        assert!(!secretbox_decrypt_into(&mut short, &ct, 0, &CTX, &key));
        assert!(short.iter().all(|&b| b == 0));
    }

    /// Golden value captured from the verified spike; guards against accidental
    /// parameter drift in the pwhash call.
    #[test]
    fn pwhash_golden_matches_secret() {
        init();
        let mut master = [0u8; 32];
        for (i, b) in master.iter_mut().enumerate() {
            *b = i as u8;
        }
        let ctx = *b"MASTER\0\0";
        let key = pwhash_deterministic(32, b"correct horse battery staple", &ctx, &master, 10_000);
        let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "8bf57b3e8a755a10ac458f932aaacbfd0d5dc2c5c18ac973cbe6bf3f5722af96"
        );
        // deterministic
        assert_eq!(
            key,
            pwhash_deterministic(32, b"correct horse battery staple", &ctx, &master, 10_000)
        );
        // subkey chaining must change the output
        let sub = pwhash_deterministic(32, b"2020", &ctx, &master, 10_000);
        assert_ne!(key, sub);
        // different passphrase must change the output
        assert_ne!(
            key,
            pwhash_deterministic(32, b"correct horse battery stapl3", &ctx, &master, 10_000)
        );
    }

    #[test]
    fn memzero_and_equal() {
        let mut a = [9u8; 16];
        let b = [9u8; 16];
        assert!(equal(&a, &b));
        memzero(&mut a);
        assert!(a.iter().all(|&x| x == 0));
        assert!(!equal(&a, &b));
        assert!(!equal(&[1, 2], &[1, 2, 3]), "length must be checked");
    }
}
