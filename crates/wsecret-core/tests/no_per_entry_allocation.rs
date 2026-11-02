//! PROJECT.md §4: "no `Vec` churn per entry when scanning; reuse one 512-byte
//! buffer" (REVIEW-R1 R1-4).
//!
//! A scan must not allocate per entry. This test counts real allocations with a
//! wrapping global allocator: with the pre-fix code (`secretbox_decrypt` returning
//! a fresh `Vec`, plus `Zeroizing::new(key.to_vec())` and
//! `Zeroizing::new(secret.to_vec())` per entry) a 200-entry `count()` allocated
//! ≥ 600 times. Now the ciphertext buffer, the plaintext buffer and the decoded
//! view are all reused or borrowed, so the count is constant and tiny.
//!
//! The whole file is one `#[test]` on purpose: the counters are process-global and
//! cargo runs tests in threads.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use wsecret_core::format::{self, BLOCK};
use wsecret_core::{Entry, Store, StoreKey};

/// A `System` allocator that counts allocations while `ARMED` is set.
struct Counting;

static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);
static ARMED: AtomicBool = AtomicBool::new(false);

fn note() {
    if ARMED.load(Ordering::Relaxed) {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
    }
}

// SAFETY: every method forwards to `System` with the same arguments, so the
// allocator contract (matching layouts, no double free) is exactly `System`'s; the
// counter is a plain relaxed atomic.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note();
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        note();
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        note();
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// Run `f`, returning how many allocations it made.
fn allocations_of<T>(f: impl FnOnce() -> T) -> (T, usize) {
    ALLOCATIONS.store(0, Ordering::SeqCst);
    ARMED.store(true, Ordering::SeqCst);
    let value = f();
    ARMED.store(false, Ordering::SeqCst);
    (value, ALLOCATIONS.load(Ordering::SeqCst))
}

const ENTRIES: usize = 200;
const PASS: &[u8] = b"correct horse battery staple";

/// Write a store with `ENTRIES` blocks straight to disk (no quadratic inserts).
fn build(path: &std::path::Path, entries: usize) -> StoreKey {
    let mut master = [0u8; 32];
    for (index, byte) in master.iter_mut().enumerate() {
        *byte = index as u8;
    }
    let header = wsecret_core::Header::new(master, format::MIN_OPSLIMIT);
    let key = StoreKey::derive(&header, PASS);
    let mut raw = Vec::with_capacity(BLOCK * (entries + 1));
    raw.extend_from_slice(&header.to_block()[..]);
    for index in 0..entries {
        let entry = Entry::new(
            format!("key-{index:04}").as_bytes(),
            format!("secret-{index:04}").as_bytes(),
        )
        .unwrap();
        let plain = entry.encode().unwrap();
        raw.extend_from_slice(&hydrogen_sys::secretbox_encrypt(
            &plain,
            format::SECRETBOX_MSG_ID,
            &format::CTX_SECRET,
            key.as_bytes(),
        ));
    }
    std::fs::write(path, &raw).unwrap();
    key
}

#[test]
fn r1_4_scanning_allocates_nothing_per_entry() {
    let dir = std::env::temp_dir().join(format!(
        "wsecret-alloc-{}-{:?}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).unwrap();

    // A one-entry store and a 200-entry store, built before measuring.
    let small_path = dir.join("small");
    let large_path = dir.join("large");
    let key = build(&small_path, 1);
    assert_eq!(
        build(&large_path, ENTRIES).as_bytes(),
        key.as_bytes(),
        "same header, same key"
    );
    let small = Store::open(&small_path).unwrap();
    let large = Store::open(&large_path).unwrap();
    assert_eq!(small.count(&key).unwrap(), 1);
    assert_eq!(large.count(&key).unwrap(), ENTRIES);

    // Counting the entries walks every block and must not allocate.
    let (count, small_allocs) = allocations_of(|| small.count(&key).unwrap());
    assert_eq!(count, 1);
    let (count, large_allocs) = allocations_of(|| large.count(&key).unwrap());
    assert_eq!(count, ENTRIES);
    println!("allocations: 1 entry={small_allocs}, {ENTRIES} entries={large_allocs}");
    assert!(
        large_allocs <= small_allocs + 2,
        "a scan allocated {large_allocs} times for {ENTRIES} entries vs \
         {small_allocs} for 1: the scan is allocating per entry"
    );
    assert!(
        large_allocs < 10,
        "{ENTRIES} entries took {large_allocs} allocations; the old code took \
         at least {}",
        ENTRIES * 3
    );

    // The same for the reporting scan.
    let (report, report_allocs) = allocations_of(|| large.scan_report(&key).unwrap());
    assert_eq!(report.entries, ENTRIES);
    assert_eq!(report.corrupt, 0);
    assert!(
        report_allocs < 10,
        "scan_report: {report_allocs} allocations"
    );

    // A lookup materialises exactly one entry (two `Vec`s), not one per block.
    let (found, find_allocs) = allocations_of(|| large.require(&key, b"key-0199").unwrap());
    assert_eq!(found.secret(), b"secret-0199");
    assert!(
        find_allocs < 10,
        "a worst-case lookup took {find_allocs} allocations"
    );

    // `list` necessarily allocates one name per match (that is its output), so it
    // is not measured here; it uses the same allocation-free scan.
    assert_eq!(large.list(&key, Some(b"key-01")).unwrap().len(), 100);

    let _ = std::fs::remove_dir_all(&dir);
}
