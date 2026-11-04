//! Interop with the **C** implementation, using bytes it actually wrote.
//!
//! `crates/wsecret-core/tests/fixtures/upstream.secret` was produced by
//! `upstream/secret.c` built and run under WSL (see the README next to it). Every
//! other store test in this crate encrypts with the same Rust constants it then
//! reads, so a wrong `ctx "SECRET"`, a wrong `msg_id`, a wrong endianness or a
//! wrong offset would keep them all green (REVIEW-R1 R1-3). This test is the only
//! one that pins those constants to foreign bytes.
//!
//! One-directional by design: `hydro_secretbox` fills the tail of each entry with
//! `hydro_random_buf`, so ciphertexts are never reproducible
//! (`docs/WINDOWS-MAPPING.md` §0.4).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use wsecret_core::format::{self, BLOCK};
use wsecret_core::{password, totp, Entry, Store};

/// The passphrase typed into the C binary.
const PASS: &[u8] = b"correct horse battery staple";

/// Master key and opslimit the C binary wrote into block 0.
const MASTER: [u8; 32] = [
    0x77, 0xf6, 0xac, 0x60, 0xac, 0xd8, 0x9a, 0x32, 0x0b, 0x73, 0xb1, 0x0d, 0xab, 0xf4, 0x56, 0xe9,
    0x7a, 0x2f, 0xc2, 0xfc, 0x3f, 0x85, 0x9b, 0x8e, 0xf6, 0x0c, 0x7e, 0xb2, 0x5a, 0x47, 0x20, 0x73,
];
const OPSLIMIT: u64 = 10_000;

/// The entries in file order, exactly as the C binary stored them.
const ENTRIES: [(&[u8], &[u8]); 3] = [
    (b"gmail", b"hunter2"),
    (b"me5@domain.com", b"s3cr3t!"),
    (b"totp32/github", b"JBSWY3DPEHPK3PXP"),
];

fn fixture() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("upstream.secret")
}

/// REVIEW-R1 R1-3: the header and the entry blocks of a C-written store parse and
/// decrypt with this build's constants.
#[test]
fn r1_3_c_written_store_opens_and_decrypts() {
    let path = fixture();
    let raw = std::fs::read(&path).unwrap();
    assert_eq!(raw.len(), BLOCK * 4, "header + three entries");

    // Block 0: the layout of PROJECT.md §1.1, read from foreign bytes.
    assert_eq!(raw[0], 0, "version at [0]");
    assert_eq!(&raw[1..33], &MASTER, "master key at [1..33]");
    assert_eq!(
        &raw[33..41],
        &OPSLIMIT.to_le_bytes(),
        "opslimit as u64 LE at [33..41]"
    );
    assert!(raw[41..BLOCK].iter().all(|&b| b == 0), "header padding");

    let store = Store::open(&path).unwrap();
    assert_eq!(store.opslimit(), OPSLIMIT);
    assert_eq!(store.header().master(), &MASTER);

    let key = store.unlock(PASS);
    // A wrong passphrase decrypts nothing, so this also proves the KDF.
    assert_eq!(
        store
            .scan_report(&store.unlock(b"not the passphrase"))
            .unwrap(),
        wsecret_core::ScanReport::default()
    );
    assert_eq!(store.scan_report(&key).unwrap().entries, 3);
    assert_eq!(store.scan_report(&key).unwrap().corrupt, 0);

    let names: Vec<Vec<u8>> = store
        .list(&key, None)
        .unwrap()
        .iter()
        .map(|name| name.to_vec())
        .collect();
    assert_eq!(
        names,
        ENTRIES
            .iter()
            .map(|(name, _)| name.to_vec())
            .collect::<Vec<_>>(),
        "file order, exactly what `secret list` printed in WSL"
    );

    for (name, secret) in ENTRIES {
        let entry = store.require(&key, name).unwrap();
        assert_eq!(entry.secret(), secret, "{}", String::from_utf8_lossy(name));
    }
    assert!(store.find(&key, b"absent").unwrap().is_none());
}

/// REVIEW-R1 R1-3: the deterministic behaviours of §1.2 against C-written data —
/// the `pass` chain (context `"PASSWD"`) and TOTP selection by key name.
#[test]
fn r1_3_c_written_store_reproduces_the_derived_behaviours() {
    let store = Store::open(fixture()).unwrap();
    let key = store.unlock(PASS);

    // `secret pass me5@domain.com` printed this in WSL: same store key, same
    // `pwhash_deterministic(.., "PASSWD", key, opslimit)`, same `< 188` mapping.
    let derived = password::derive_password(&key, &[b"me5@domain.com"], store.opslimit()).unwrap();
    assert_eq!(&*derived, b"Is\\WH'/n{VD0#%Uo}7Y");

    // `secret show totp32/github` printed a 6-digit code, so the base32 secret
    // decoded and was accepted by `s_totp` (1..=64 bytes).
    let secret = store.require(&key, b"totp32/github").unwrap();
    assert_eq!(
        totp::base32_decode(secret.secret()).unwrap().as_slice(),
        b"Hello!\xde\xad\xbe\xef"
    );
    let code = totp::code_for_key(b"totp32/github", secret.secret(), 59)
        .unwrap()
        .expect("the C binary printed a code for this entry");
    // SECURITY-R5 CS-7: `format_code(code).len() == 6` passed for *any* six digits
    // (a TOTP returning 0 included). This is the value the C binary printed at
    // t = 59 s for *this* seed: RFC 6238's dynamic truncation of HMAC-SHA1 over
    // T = 59/30 = 1 with the key this entry decodes to (`Hello!` + the four bytes
    // asserted above) is `996554`. (The audit's suggested pin, `287082`, is RFC
    // 6238's vector for the ASCII seed `12345678901234567890` — a different key;
    // `totp.rs` still pins it, correctly, against `RFC_SECRET`.)
    assert_eq!(code, 996_554);
    assert_eq!(totp::format_code(code), "996554");
    // A name without `totp`/`totp32` is printed verbatim, not as a code.
    assert_eq!(totp::code_for_key(b"gmail", b"hunter2", 59).unwrap(), None);
}

/// The Rust side of the same contract: a store this build writes is laid out the
/// way the C reader expects (block grid, header offsets, `u16 LE` length), which is
/// what makes the reverse direction (`Rust writes → C reads`) work.
#[test]
fn r1_3_a_rust_written_store_has_the_c_layout() {
    let dir = std::env::temp_dir().join(format!(
        "wsecret-fixture-{}-{:?}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("store");

    let mut store = Store::create(&path, OPSLIMIT).unwrap();
    let key = store.unlock(PASS);
    for (name, secret) in ENTRIES {
        store
            .insert(&key, &Entry::new(name, secret).unwrap())
            .unwrap();
    }
    drop(store);

    let raw = std::fs::read(&path).unwrap();
    assert_eq!(raw.len(), BLOCK * 4);
    assert_eq!(raw[0], 0);
    assert_eq!(&raw[33..41], &OPSLIMIT.to_le_bytes());
    // Every block decrypts with the C-compatible constants, and the plaintext of
    // each one starts with the `u16 LE` secret length (what `s_show` reads).
    for (index, (_, secret)) in ENTRIES.iter().enumerate() {
        let block = &raw[BLOCK * (index + 1)..BLOCK * (index + 2)];
        let plain = wsecret_core::format::CTX_SECRET;
        let decrypted = hydrogen_sys::secretbox_decrypt(
            block,
            format::SECRETBOX_MSG_ID,
            &plain,
            key.as_bytes(),
        )
        .expect("a block written by this build must decrypt");
        assert_eq!(decrypted.len(), format::ENTRY_PLAINTEXT);
        assert_eq!(
            &decrypted[0..2],
            &(secret.len() as u16).to_le_bytes(),
            "slen"
        );
    }

    // And the fixture stays untouched (this test must never write to it).
    assert_eq!(
        std::fs::metadata(fixture()).unwrap().len(),
        BLOCK as u64 * 4
    );
    let _ = std::fs::remove_dir_all(&dir);
}
