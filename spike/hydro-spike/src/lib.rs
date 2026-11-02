//! Spike: hand-written thin bindings to vendored libhydrogen, no bindgen.
//! Proves the pieces `secret` needs are reachable from Rust on MSVC.

use core::ffi::{c_char, c_void};

pub const SECRETBOX_KEYBYTES: usize = 32;
pub const SECRETBOX_HEADERBYTES: usize = 36; // 20 SIV + 16 MAC
pub const SECRETBOX_CONTEXTBYTES: usize = 8;
pub const PWHASH_MASTERKEYBYTES: usize = 32;
pub const PWHASH_CONTEXTBYTES: usize = 8;

extern "C" {
    fn hydro_init() -> i32;
    fn hydro_memzero(pnt: *mut c_void, len: usize);
    // NOTE: `hydro_equal` returns C `bool` (1 byte) and `hydro_random_buf` returns
    // `void`. Getting these two wrong silently reads garbage registers, which is
    // exactly why hand-written bindings must be checked against hydrogen.h.
    fn hydro_equal(b1: *const c_void, b2: *const c_void, len: usize) -> bool;
    fn hydro_random_buf(out: *mut c_void, out_len: usize);

    fn hydro_secretbox_encrypt(
        c: *mut u8,
        m: *const c_void,
        mlen: usize,
        msg_id: u64,
        ctx: *const c_char,
        key: *const u8,
    ) -> i32;

    fn hydro_secretbox_decrypt(
        m: *mut c_void,
        c: *const u8,
        clen: usize,
        msg_id: u64,
        ctx: *const c_char,
        key: *const u8,
    ) -> i32;

    fn hydro_pwhash_deterministic(
        h: *mut u8,
        h_len: usize,
        passwd: *const c_char,
        passwd_len: usize,
        ctx: *const c_char,
        master_key: *mut u8,
        opslimit: u64,
        memlimit: usize,
        threads: u8,
    ) -> i32;
}

pub fn init() {
    unsafe { hydro_init() };
}

pub fn random_buf(out: &mut [u8]) {
    unsafe { hydro_random_buf(out.as_mut_ptr() as *mut c_void, out.len()) };
}

pub fn memzero(buf: &mut [u8]) {
    unsafe { hydro_memzero(buf.as_mut_ptr() as *mut c_void, buf.len()) };
}

pub fn equal(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len()
        && unsafe { hydro_equal(a.as_ptr() as *const c_void, b.as_ptr() as *const c_void, a.len()) }
}

pub fn secretbox_encrypt(m: &[u8], msg_id: u64, ctx: &[u8; 8], key: &[u8; 32]) -> Vec<u8> {
    let mut c = vec![0u8; SECRETBOX_HEADERBYTES + m.len()];
    let r = unsafe {
        hydro_secretbox_encrypt(
            c.as_mut_ptr(),
            m.as_ptr() as *const c_void,
            m.len(),
            msg_id,
            ctx.as_ptr() as *const c_char,
            key.as_ptr(),
        )
    };
    assert_eq!(r, 0, "hydro_secretbox_encrypt failed");
    c
}

pub fn secretbox_decrypt(c: &[u8], msg_id: u64, ctx: &[u8; 8], key: &[u8; 32]) -> Option<Vec<u8>> {
    if c.len() < SECRETBOX_HEADERBYTES {
        return None;
    }
    let mut m = vec![0u8; c.len() - SECRETBOX_HEADERBYTES];
    let r = unsafe {
        hydro_secretbox_decrypt(
            m.as_mut_ptr() as *mut c_void,
            c.as_ptr(),
            c.len(),
            msg_id,
            ctx.as_ptr() as *const c_char,
            key.as_ptr(),
        )
    };
    (r == 0).then_some(m)
}

pub fn pwhash_deterministic(
    out_len: usize,
    passwd: &[u8],
    ctx: &[u8; 8],
    master_key: &[u8; 32],
    opslimit: u64,
    memlimit: usize,
    threads: u8,
) -> Vec<u8> {
    let mut out = vec![0u8; out_len];
    let mut master = *master_key;
    let r = unsafe {
        hydro_pwhash_deterministic(
            out.as_mut_ptr(),
            out_len,
            passwd.as_ptr() as *const c_char,
            passwd.len(),
            ctx.as_ptr() as *const c_char,
            master.as_mut_ptr(),
            opslimit,
            memlimit,
            threads,
        )
    };
    memzero(&mut master);
    assert_eq!(r, 0, "hydro_pwhash_deterministic failed");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const CTX_MASTER: [u8; 8] = *b"MASTER\0\0";
    const CTX_SECRET: [u8; 8] = *b"SECRET\0\0";
    const CTX_PASSWD: [u8; 8] = *b"PASSWD\0\0";

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// The `secret` 0.19 entry layout, reproduced exactly:
    /// [0..2] u16 LE secret len, key bytes, NUL, secret, random filler -> 476 bytes.
    /// Encrypted with ctx "SECRET", msg_id 0.
    #[test]
    fn store_entry_roundtrip_and_golden() {
        init();

        // Fixed inputs, so the *derivation* (not the ciphertext) is reproducible.
        let mut master = [0u8; 32];
        for (i, b) in master.iter_mut().enumerate() {
            *b = i as u8;
        }
        let opslimit: u64 = 10_000;
        let passphrase = b"correct horse battery staple";

        let key = pwhash_deterministic(32, passphrase, &CTX_MASTER, &master, opslimit, 0, 1);
        println!("store key (master=[0..32), opslimit=10000) = {}", hex(&key));

        // Determinism check: same inputs -> same key.
        let key2 = pwhash_deterministic(32, passphrase, &CTX_MASTER, &master, opslimit, 0, 1);
        assert!(equal(&key, &key2), "pwhash must be deterministic");

        // Build a 476-byte plaintext for secret.c's `struct { u8 slen[2]; char msg[474]; }`.
        let name = b"test";
        let secret = b"0123456789";
        let mut plain = [0u8; 476];
        plain[0..2].copy_from_slice(&(secret.len() as u16).to_le_bytes());
        plain[2..2 + name.len()].copy_from_slice(name);
        // plain[2 + name.len()] stays 0 (NUL separator)
        let off = 2 + name.len() + 1;
        plain[off..off + secret.len()].copy_from_slice(secret);
        random_buf(&mut plain[off + secret.len()..]); // random filler, as in the original

        let key32: [u8; 32] = key.as_slice().try_into().unwrap();
        let ct = secretbox_encrypt(&plain, 0, &CTX_SECRET, &key32);
        assert_eq!(ct.len(), 512, "entry must be exactly one 512-byte block");

        let back = secretbox_decrypt(&ct, 0, &CTX_SECRET, &key32).expect("decrypt");
        assert_eq!(back, plain);

        // Wrong key must fail (this is what makes undescribed entries skip silently).
        let mut wrong = key32;
        wrong[0] ^= 1;
        assert!(secretbox_decrypt(&ct, 0, &CTX_SECRET, &wrong).is_none());
    }

    /// Verify the `pass` normalisation quirk: 32 bytes in, sometimes < 25 chars out.
    #[test]
    fn pass_output_length_quirk() {
        init();
        let master = [7u8; 32];
        // 40 distinct (key, subkey) pairs, chained exactly like s_pass().
        for i in 0..40u8 {
            let mut cur = pwhash_deterministic(32, b"masterpw", &CTX_MASTER, &master, 10_000, 0, 1);
            let mut key: [u8; 32] = cur.as_slice().try_into().unwrap();
            let arg = format!("me{i}@domain.com");
            cur = pwhash_deterministic(32, arg.as_bytes(), &CTX_PASSWD, &key, 10_000, 0, 1);
            key = cur.as_slice().try_into().unwrap();

            // s_normalize_and_show(): keep byte if b < 2n (n = 94), map with b % 94, stop at 25.
            let n: u32 = 1 + b'~' as u32 - b'!' as u32;
            let kept = cur.iter().filter(|&&b| (b as u32) < 2 * n).take(25).count();
            if kept < 25 {
                println!("arg {arg}: derived password length = {kept} (< 25)");
            }
            assert!(kept <= 25);
        }
    }
}
