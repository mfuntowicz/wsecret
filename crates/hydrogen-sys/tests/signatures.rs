//! The prototype check `src/lib.rs` promises (`SECURITY-AUDIT-R5` **CS-8**).
//!
//! Hand-written `extern` declarations are safe Rust's only unchecked edge here: a
//! wrong width, a wrong owning type or a `bool` where the C returns `int` is not a
//! compile error, it is undefined behaviour at the call site. This file is the
//! assurance the module docs claim, in two halves:
//!
//! 1. **Our side (compile time).** Every declaration in [`hydrogen_sys::ffi`] is
//!    coerced to an explicitly written `unsafe extern "C" fn(..) -> ..` type, derived
//!    from the header. A drifted parameter type, order, count or return type stops
//!    this file from compiling; a renamed or missing symbol stops it from linking.
//! 2. **Their side (run time).** The vendored `hydrogen.h` is compiled in with
//!    `include_str!` and each prototype is matched after whitespace normalisation, so
//!    re-vendoring a header whose signatures moved fails the test instead of silently
//!    invalidating the declarations. The ABI facts the declarations rest on are then
//!    exercised against the real library: `hydro_equal` returns exactly `0`/`1` (which
//!    is what makes declaring it `bool` sound), `hydro_secretbox_decrypt` returns
//!    exactly `-1` on a MAC failure, and the `void` functions really write their
//!    buffers.
//!
//! What this does **not** do: it does not prove the declarations against a *new*
//! upstream header (that is a review, `PROJECT.md` forbids editing this crate
//! without one), and it does not check the two `assert_eq!(rc, 0, …)` calls in the
//! wrappers, which are still `assert!`-based panics behind an unreachable path
//! (`impl/secretbox.h`, `impl/pwhash.h` both return `0` for every parameter set this
//! crate passes).

use core::ffi::{c_char, c_int, c_void};

use hydrogen_sys::ffi::{
    hydro_equal, hydro_init, hydro_memzero, hydro_pwhash_deterministic, hydro_random_buf,
    hydro_secretbox_decrypt, hydro_secretbox_encrypt,
};

// ---------------------------------------------------------------------------
// 1. Our side: the exact type of every declaration (a compile-time pin).
//
// Each type below is written straight from the C prototype in the comment above it,
// with `int` -> `c_int`, `size_t` -> `usize`, `uint64_t` -> `u64`, `uint8_t *` ->
// `*mut u8` / `*const u8`, `void *` -> `*mut c_void` / `*const c_void`, `const char *`
// -> `*const c_char` and C `bool` -> Rust `bool`. A drift in the declaration makes the
// coercion fail, which is the whole point of this half of the file.
// ---------------------------------------------------------------------------

/// `int hydro_init(void);` — `hydrogen.h:44`
const _: unsafe extern "C" fn() -> c_int = hydro_init;

/// `void hydro_memzero(void *pnt, size_t len);` — `hydrogen.h:306`
const _: unsafe extern "C" fn(*mut c_void, usize) = hydro_memzero;

/// `bool hydro_equal(const void *b1_, const void *b2_, size_t len);` — `hydrogen.h:310`
const _: unsafe extern "C" fn(*const c_void, *const c_void, usize) -> bool = hydro_equal;

/// `void hydro_random_buf(void *out, size_t out_len);` — `hydrogen.h:54`
const _: unsafe extern "C" fn(*mut c_void, usize) = hydro_random_buf;

/// `int hydro_secretbox_encrypt(uint8_t *c, const void *m_, size_t mlen, uint64_t msg_id,
/// const char ctx[8], const uint8_t key[32]);` — `hydrogen.h:99`
const _: unsafe extern "C" fn(
    *mut u8,
    *const c_void,
    usize,
    u64,
    *const c_char,
    *const u8,
) -> c_int = hydro_secretbox_encrypt;

/// `int hydro_secretbox_decrypt(void *m_, const uint8_t *c, size_t clen, uint64_t msg_id,
/// const char ctx[8], const uint8_t key[32]);` — `hydrogen.h:103`
const _: unsafe extern "C" fn(
    *mut c_void,
    *const u8,
    usize,
    u64,
    *const c_char,
    *const u8,
) -> c_int = hydro_secretbox_decrypt;

/// `int hydro_pwhash_deterministic(uint8_t *h, size_t h_len, const char *passwd,
/// size_t passwd_len, const char ctx[8], const uint8_t master_key[32], uint64_t opslimit,
/// size_t memlimit, uint8_t threads);` — `hydrogen.h:276`
const _: unsafe extern "C" fn(
    *mut u8,
    usize,
    *const c_char,
    usize,
    *const c_char,
    *const u8,
    u64,
    usize,
    u8,
) -> c_int = hydro_pwhash_deterministic;

// ---------------------------------------------------------------------------
// 2. Their side: the vendored header still declares the prototypes we bind.
// ---------------------------------------------------------------------------

/// `hydrogen.h`, whitespace-collapsed so a re-wrapped prototype still matches.
fn header() -> String {
    let raw = include_str!("../libhydrogen/hydrogen.h");
    let mut collapsed = String::with_capacity(raw.len());
    let mut in_space = false;
    for character in raw.chars() {
        if character.is_whitespace() {
            in_space = true;
            continue;
        }
        if in_space && !collapsed.is_empty() {
            collapsed.push(' ');
        }
        in_space = false;
        collapsed.push(character);
    }
    collapsed
}

#[test]
fn cs8_every_declaration_matches_the_vendored_header() {
    let header = header();
    // (prototype as one normalised line, the declaration it justifies)
    let expected = [
        ("int hydro_init(void);", "hydro_init"),
        (
            "void hydro_memzero(void *pnt, size_t len);",
            "hydro_memzero",
        ),
        (
            "bool hydro_equal(const void *b1_, const void *b2_, size_t len);",
            "hydro_equal",
        ),
        (
            "void hydro_random_buf(void *out, size_t out_len);",
            "hydro_random_buf",
        ),
        (
            "int hydro_secretbox_encrypt(uint8_t *c, const void *m_, size_t mlen, uint64_t msg_id, \
             const char ctx[hydro_secretbox_CONTEXTBYTES], \
             const uint8_t key[hydro_secretbox_KEYBYTES]);",
            "hydro_secretbox_encrypt",
        ),
        (
            "int hydro_secretbox_decrypt(void *m_, const uint8_t *c, size_t clen, uint64_t msg_id, \
             const char ctx[hydro_secretbox_CONTEXTBYTES], \
             const uint8_t key[hydro_secretbox_KEYBYTES]) \
             _hydro_attr_warn_unused_result_;",
            "hydro_secretbox_decrypt",
        ),
        (
            "int hydro_pwhash_deterministic(uint8_t *h, size_t h_len, const char *passwd, \
             size_t passwd_len, const char ctx[hydro_pwhash_CONTEXTBYTES], \
             const uint8_t master_key[hydro_pwhash_MASTERKEYBYTES], uint64_t opslimit, \
             size_t memlimit, uint8_t threads);",
            "hydro_pwhash_deterministic",
        ),
    ];
    for (prototype, symbol) in expected {
        let normalised = prototype.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            header.contains(&normalised),
            "the vendored hydrogen.h no longer declares {symbol} as `{normalised}`: \
             re-check the declaration in src/lib.rs before trusting this crate"
        );
    }
}

// ---------------------------------------------------------------------------
// 3. The ABI facts the declarations rest on, against the real library.
// ---------------------------------------------------------------------------

/// The type widths that make the C prototypes above mean what this crate assumes.
#[test]
fn cs8_the_abi_widths_are_the_ones_the_prototypes_cross() {
    assert_eq!(core::mem::size_of::<bool>(), 1, "C `bool` is one byte");
    assert_eq!(core::mem::size_of::<c_char>(), 1, "C `char` is one byte");
    assert_eq!(
        core::mem::size_of::<c_int>(),
        4,
        "`int` is 4 bytes on every target this crate builds for"
    );
    assert_eq!(
        core::mem::size_of::<usize>(),
        core::mem::size_of::<*const c_void>(),
        "`size_t` is pointer-sized"
    );
    assert_eq!(core::mem::size_of::<u64>(), 8, "`uint64_t` is 8 bytes");
}

/// `hydro_equal` returns **exactly** `0`/`1` (`impl/core.h:124-137`), which is the only
/// reason declaring its return type as `bool` is sound: any other non-zero value would
/// be an invalid `bool`.
#[test]
fn cs8_hydro_equal_returns_exactly_zero_or_one() {
    let a = [1u8, 2, 3, 4];
    let b = [1u8, 2, 3, 4];
    let c = [1u8, 2, 3, 5];
    // SAFETY: all three pointers are valid for 4 bytes, which is the length passed.
    let (same, different) = unsafe {
        (
            hydro_equal(
                a.as_ptr().cast::<c_void>(),
                b.as_ptr().cast::<c_void>(),
                a.len(),
            ),
            hydro_equal(
                a.as_ptr().cast::<c_void>(),
                c.as_ptr().cast::<c_void>(),
                a.len(),
            ),
        )
    };
    assert!(same, "equal buffers must compare equal");
    assert!(!different, "different buffers must compare unequal");

    // Upstream's arithmetic, pinned rather than assumed: with `len = 0` and two
    // *distinct* pointers `d` stays 0, `(d - 1) >> 8 & 1` is 1, so the answer is
    // `true` — while two *identical* pointers take the `d = ~d` shortcut and answer
    // `false`. Neither matters here (`hydrogen_sys::equal` compares lengths first and
    // no caller in this workspace compares a buffer with itself), but a signature test
    // that got this backwards would be worse than none.
    // SAFETY: both pointers are valid for the zero bytes passed.
    let zero = unsafe { hydro_equal(a.as_ptr().cast::<c_void>(), c.as_ptr().cast::<c_void>(), 0) };
    assert!(
        zero,
        "a zero-length comparison of distinct pointers is `true`"
    );
}

/// The two `void` declarations really write their buffers and return nothing.
#[test]
fn cs8_the_void_functions_do_their_job() {
    // SAFETY: `hydro_init` has no preconditions and is idempotent (`impl/core.h`).
    let rc = unsafe { hydro_init() };
    assert_eq!(rc, 0, "hydro_init reports success");

    let mut bytes = [0x5Au8; 64];
    // SAFETY: `bytes` is a valid, exclusively borrowed 64-byte buffer.
    unsafe { hydro_memzero(bytes.as_mut_ptr().cast::<c_void>(), bytes.len()) };
    assert!(
        bytes.iter().all(|&byte| byte == 0),
        "memzero zeroes the buffer"
    );

    let mut random = [0u8; 64];
    // SAFETY: `random` is a valid, exclusively borrowed 64-byte buffer.
    unsafe { hydro_random_buf(random.as_mut_ptr().cast::<c_void>(), random.len()) };
    assert!(
        random.iter().any(|&byte| byte != 0),
        "hydro_random_buf fills the buffer"
    );
}

/// The `int` returns are `0` on success and exactly `-1` on refusal: `lib.rs` decides
/// with `rc == 0`, so a library that returned e.g. `1` for failure would make it accept
/// a forged block.
#[test]
fn cs8_the_int_returns_are_zero_on_success_and_minus_one_on_refusal() {
    let ctx = *b"SECRET\0\0";
    let key = [7u8; 32];
    let plain = b"a 476-byte store block lives here";
    let mut cipher = vec![0u8; hydrogen_sys::SECRETBOX_HEADERBYTES + plain.len()];
    // SAFETY: `cipher` is sized for header + plaintext, `plain` and `key` are valid.
    let rc = unsafe {
        hydro_secretbox_encrypt(
            cipher.as_mut_ptr(),
            plain.as_ptr().cast::<c_void>(),
            plain.len(),
            0,
            ctx.as_ptr().cast::<c_char>(),
            key.as_ptr(),
        )
    };
    assert_eq!(rc, 0, "encryption reports success");

    let mut out = vec![0u8; plain.len()];
    // SAFETY: `out` is exactly `cipher.len() - HEADERBYTES` bytes, as the C requires.
    let rc = unsafe {
        hydro_secretbox_decrypt(
            out.as_mut_ptr().cast::<c_void>(),
            cipher.as_ptr(),
            cipher.len(),
            0,
            ctx.as_ptr().cast::<c_char>(),
            key.as_ptr(),
        )
    };
    assert_eq!(rc, 0, "decryption reports success");
    assert_eq!(out, plain, "the plaintext round-trips");

    // A single flipped byte is a MAC failure, and the refusal is `-1`, not any other
    // non-zero value.
    cipher[0] ^= 0x01;
    // SAFETY: `out` is the plaintext length for this ciphertext; the C zeroes it again
    // on failure (`impl/secretbox.h:228-236`).
    let rc = unsafe {
        hydro_secretbox_decrypt(
            out.as_mut_ptr().cast::<c_void>(),
            cipher.as_ptr(),
            cipher.len(),
            0,
            ctx.as_ptr().cast::<c_char>(),
            key.as_ptr(),
        )
    };
    assert_eq!(rc, -1, "a forged block must be refused with exactly -1");

    // A ciphertext shorter than the header is also `-1`.
    // SAFETY: `out` is an empty buffer and the ciphertext is 8 bytes, which the C
    // refuses before writing anything.
    let rc = unsafe {
        hydro_secretbox_decrypt(
            out.as_mut_ptr().cast::<c_void>(),
            cipher.as_ptr(),
            8,
            0,
            ctx.as_ptr().cast::<c_char>(),
            key.as_ptr(),
        )
    };
    assert_eq!(rc, -1, "a short member must be refused with exactly -1");

    // The pwhash call with the parameters `lib.rs` passes (`memlimit = 0`,
    // `threads = 1`) succeeds.
    let master = [0u8; 32];
    let master_ctx = *b"MASTER\0\0";
    let mut hash = [0u8; 32];
    // SAFETY: every pointer is valid for the length passed (`master_ctx` is 8 bytes,
    // `hash` is 32, `master` is 32, the passphrase slice is 2 bytes).
    let rc = unsafe {
        hydro_pwhash_deterministic(
            hash.as_mut_ptr(),
            hash.len(),
            b"pw".as_ptr().cast::<c_char>(),
            2,
            master_ctx.as_ptr().cast::<c_char>(),
            master.as_ptr(),
            hydrogen_sys::PWHASH_MASTERKEYBYTES as u64,
            0,
            1,
        )
    };
    assert_eq!(rc, 0, "pwhash_deterministic accepts the parameters we pass");
    assert!(
        hash.iter().any(|&byte| byte != 0),
        "the derived hash is written"
    );
}
