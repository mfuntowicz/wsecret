#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use hydrogen_sys as sys;

fn header(master: [u8; 32], opslimit: u64) -> [u8; 512] {
    let mut block = [0u8; 512];
    block[1..33].copy_from_slice(&master);
    block[33..41].copy_from_slice(&opslimit.to_le_bytes());
    block
}

fn key(header: &[u8; 512], passphrase: &[u8]) -> [u8; 32] {
    let mut passphrase = passphrase.to_vec();
    let mut key = [0u8; 32];
    assert_eq!(sys::secret_unlock(header, &mut passphrase, &mut key), 0);
    assert!(passphrase.iter().all(|&byte| byte == 0));
    key
}

#[test]
fn independent_keys_decrypt_correctly_on_concurrent_threads() {
    sys::init();
    let header_a = header([0x11; 32], sys::SECRET_MIN_OPSLIMIT);
    let header_b = header([0x22; 32], sys::SECRET_MIN_OPSLIMIT);
    assert_eq!(sys::secret_header(&header_a), 0);
    assert_eq!(sys::secret_header(&header_b), 0);

    let key_a = key(&header_a, b"passphrase a");
    let key_b = key(&header_b, b"passphrase b");
    assert_ne!(key_a, key_b);

    let plain_a = [0x5a; sys::SECRET_ENTRY_PLAINTEXT];
    let plain_b = [0xa5; sys::SECRET_ENTRY_PLAINTEXT];
    let ctx = *b"SECRET\0\0";
    let cipher_a = sys::secretbox_encrypt(&plain_a, 0, &ctx, &key_a);
    let cipher_b = sys::secretbox_encrypt(&plain_b, 0, &ctx, &key_b);

    let mut threads = Vec::new();
    for (cipher, expected, key) in [
        (cipher_a.clone(), plain_a, key_a),
        (cipher_b.clone(), plain_b, key_b),
        (cipher_a.clone(), plain_a, key_a),
        (cipher_b.clone(), plain_b, key_b),
    ] {
        threads.push(std::thread::spawn(move || {
            for _ in 0..64 {
                let mut out = [0u8; sys::SECRET_ENTRY_PLAINTEXT];
                assert!(sys::secret_decrypt_into(&mut out, &cipher, &key));
                assert_eq!(out, expected);
            }
        }));
    }
    for thread in threads {
        thread.join().unwrap();
    }

    let mut out = [0xffu8; sys::SECRET_ENTRY_PLAINTEXT];
    assert!(!sys::secret_decrypt_into(&mut out, &cipher_a, &key_b));
    assert!(out.iter().all(|&byte| byte == 0));
}
