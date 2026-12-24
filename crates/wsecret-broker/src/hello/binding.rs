//! Versioned v1 Hello sidecar record and hardened atomic sidecar I/O.
//!
//! The `<store>.hello` layout is documented in the parent module.

use std::path::{Path, PathBuf};

use libhydrogen_sys::ENTRY_BYTES;
use wsecret_core::windows::file as winfile;

use super::{Failure, MAX_CRED_ID, WireStatus};

/// Sidecar magic.
const MAGIC: &[u8; 4] = b"WSHB";
/// Sidecar format version.
const RECORD_VERSION: u8 = 1;
/// Maximum accepted sidecar size (fixed fields + max cred id + sealed).
const MAX_RECORD: u64 = (132 + MAX_CRED_ID + ENTRY_BYTES) as u64;

/// Parsed sidecar record (all binding fields included).
pub(super) struct Record {
    /// Store identity binding (header master field).
    pub(super) store_master: [u8; 32],
    /// Account binding (`hydro_hash` of the user SID).
    pub(super) user_sid_hash: [u8; 32],
    /// Credential id (device binding).
    pub(super) cred_id: Vec<u8>,
    /// PRF input salt (32 bytes, default WebAuthn-PRF hash mode).
    pub(super) prf_salt: [u8; 32],
    /// hydro_secretbox nonce (24 bytes).
    pub(super) nonce: [u8; 24],
    /// The 512-byte hydro_secretbox seal.
    pub(super) sealed: [u8; ENTRY_BYTES],
}

/// The sidecar path for a store: `<store>.hello`.
fn sidecar_path(store: &Path) -> PathBuf {
    let mut name = store.as_os_str().to_owned();
    name.push(".hello");
    PathBuf::from(name)
}

/// Reads and validates the sidecar; `Ok(None)` = absent.
pub(super) fn load_record(store: &Path) -> Result<Option<Record>, WireStatus> {
    let path = sidecar_path(store);
    let file = match winfile::open_store_read(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(WireStatus::Io),
    };
    let len = winfile::file_len(&file).map_err(|_| WireStatus::Io)?;
    if len > MAX_RECORD {
        return Err(WireStatus::HelloFailed);
    }
    let mut buf = vec![0u8; len as usize];
    let got_all = winfile::read_at(&file, 0, &mut buf).map_err(|_| WireStatus::Io)?;
    if !got_all {
        return Err(WireStatus::HelloFailed);
    }
    parse_record(&buf).map(Some)
}

/// Parses the versioned record with exact-length checks (any deviation is
/// [`WireStatus::HelloFailed`]; a corrupt binding is never used).
fn parse_record(buf: &[u8]) -> Result<Record, WireStatus> {
    let bad = WireStatus::HelloFailed;
    if buf.len() < 74 || &buf[0..4] != MAGIC || buf[4] != RECORD_VERSION || buf[5..8] != [0; 3] {
        return Err(bad);
    }
    let cred_len = u16::from_le_bytes([buf[72], buf[73]]) as usize;
    if cred_len == 0 || cred_len > MAX_CRED_ID {
        return Err(bad);
    }
    let need = 74 + cred_len + 32 + 24 + 2 + ENTRY_BYTES;
    if buf.len() != need {
        return Err(bad);
    }
    let mut store_master = [0u8; 32];
    store_master.copy_from_slice(&buf[8..40]);
    let mut user_sid_hash = [0u8; 32];
    user_sid_hash.copy_from_slice(&buf[40..72]);
    let mut at = 74 + cred_len;
    let mut prf_salt = [0u8; 32];
    prf_salt.copy_from_slice(&buf[at..at + 32]);
    at += 32;
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&buf[at..at + 24]);
    at += 24;
    let sealed_len = u16::from_le_bytes([buf[at], buf[at + 1]]) as usize;
    at += 2;
    if sealed_len != ENTRY_BYTES {
        return Err(bad);
    }
    let mut sealed = [0u8; ENTRY_BYTES];
    sealed.copy_from_slice(&buf[at..at + ENTRY_BYTES]);
    Ok(Record {
        store_master,
        user_sid_hash,
        cred_id: buf[74..74 + cred_len].to_vec(),
        prf_salt,
        nonce,
        sealed,
    })
}

/// Serializes the record.
fn encode_record(record: &Record) -> Vec<u8> {
    let mut out = Vec::with_capacity(132 + record.cred_id.len() + ENTRY_BYTES);
    out.extend_from_slice(MAGIC);
    out.push(RECORD_VERSION);
    out.push(0); // flags
    out.extend_from_slice(&0u16.to_le_bytes()); // reserved
    out.extend_from_slice(&record.store_master);
    out.extend_from_slice(&record.user_sid_hash);
    out.extend_from_slice(&(record.cred_id.len() as u16).to_le_bytes());
    out.extend_from_slice(&record.cred_id);
    out.extend_from_slice(&record.prf_salt);
    out.extend_from_slice(&record.nonce);
    out.extend_from_slice(&(ENTRY_BYTES as u16).to_le_bytes());
    out.extend_from_slice(&record.sealed);
    out
}

/// Atomically publishes the sidecar record.
///
/// The encoded record is written to a fresh same-directory temp file created
/// through the hardened exclusive-create path, flushed, and read back through
/// the hardened read path before replacing the sidecar with `rename`. The
/// final path is read back again before success is reported. Any failure
/// before the rename leaves an existing binding untouched and removes the
/// owned temp file.
pub(super) fn write_record(store: &Path, record: &Record) -> Result<(), Failure> {
    if record.cred_id.is_empty() || record.cred_id.len() > MAX_CRED_ID {
        return Err(Failure::Write);
    }
    let bytes = encode_record(record);
    let path = sidecar_path(store);
    let mut nonce = [0u8; 16];
    libhydrogen_sys::random_buf(&mut nonce);
    let temp = path.with_file_name(format!(".wsecret-{:032x}.tmp", u128::from_le_bytes(nonce)));
    let file = winfile::create_store(&temp).map_err(|_| Failure::Write)?;
    let result = (|| {
        let written = winfile::write_at(&file, 0, &bytes).map_err(|_| Failure::Write)?;
        if written != bytes.len() || !winfile::flush(&file) {
            return Err(Failure::Write);
        }
        drop(file);
        verify_file(&temp, &bytes)?;
        std::fs::rename(&temp, &path).map_err(|_| Failure::Write)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(temp);
        return result;
    }
    verify_file(&path, &bytes)
}

/// Deletes the binding record (idempotent).
pub(super) fn forget(store: &Path) -> Result<(), WireStatus> {
    match std::fs::remove_file(sidecar_path(store)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(WireStatus::Io),
    }
}

/// Reads `path` through the hardened read path and requires the exact bytes.
fn verify_file(path: &Path, expected: &[u8]) -> Result<(), Failure> {
    let file = winfile::open_store_read(path).map_err(|_| Failure::Verify)?;
    let len = winfile::file_len(&file).map_err(|_| Failure::Verify)?;
    if len != expected.len() as u64 {
        return Err(Failure::Verify);
    }
    let mut buf = [0u8; MAX_RECORD as usize];
    let actual = &mut buf[..expected.len()];
    let got_all = winfile::read_at(&file, 0, actual).map_err(|_| Failure::Verify)?;
    if !got_all || actual != expected {
        return Err(Failure::Verify);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new(label: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("wsecret-hello-{}-{label}", std::process::id()));
            fs::create_dir(&path).unwrap();
            Self { path }
        }

        fn store(&self) -> PathBuf {
            self.path.join("vault.ws")
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn sample_record(seed: u8) -> Record {
        Record {
            store_master: [seed; 32],
            user_sid_hash: [seed.wrapping_add(1); 32],
            cred_id: vec![seed, 0xAA, 0x55],
            prf_salt: [seed.wrapping_add(2); 32],
            nonce: [seed.wrapping_add(3); 24],
            sealed: [seed.wrapping_add(4); ENTRY_BYTES],
        }
    }

    fn assert_record_eq(actual: &Record, expected: &Record) {
        assert_eq!(actual.store_master, expected.store_master);
        assert_eq!(actual.user_sid_hash, expected.user_sid_hash);
        assert_eq!(actual.cred_id, expected.cred_id);
        assert_eq!(actual.prf_salt, expected.prf_salt);
        assert_eq!(actual.nonce, expected.nonce);
        assert_eq!(actual.sealed, expected.sealed);
    }

    #[test]
    fn record_round_trips_exactly() {
        let record = sample_record(1);
        let bytes = encode_record(&record);
        assert_record_eq(&parse_record(&bytes).unwrap(), &record);
        // Any truncation or tail is rejected.
        assert!(matches!(
            parse_record(&bytes[..bytes.len() - 1]),
            Err(WireStatus::HelloFailed)
        ));
        let mut with_tail = bytes.clone();
        with_tail.push(0);
        assert!(matches!(
            parse_record(&with_tail),
            Err(WireStatus::HelloFailed)
        ));
    }

    #[test]
    fn write_record_publishes_atomically_and_replaces() {
        let dir = TestDir::new("atomic");
        let store = dir.store();
        let sidecar = sidecar_path(&store);

        let first = sample_record(1);
        assert!(matches!(write_record(&store, &first), Ok(())));
        assert_eq!(fs::read(&sidecar).unwrap(), encode_record(&first));
        let loaded = load_record(&store).unwrap().expect("first record");
        assert_record_eq(&loaded, &first);
        assert_eq!(fs::read_dir(&dir.path).unwrap().count(), 1);

        let second = sample_record(2);
        assert!(matches!(write_record(&store, &second), Ok(())));
        assert_eq!(fs::read(&sidecar).unwrap(), encode_record(&second));
        let loaded = load_record(&store).unwrap().expect("second record");
        assert_record_eq(&loaded, &second);
        assert_eq!(fs::read_dir(&dir.path).unwrap().count(), 1);
    }

    #[test]
    fn failed_update_preserves_old_binding_and_cleans_temp() {
        let dir = TestDir::new("preserve");
        let store = dir.store();
        let sidecar = sidecar_path(&store);

        let old = sample_record(1);
        assert!(matches!(write_record(&store, &old), Ok(())));

        // Withhold FILE_SHARE_DELETE so Windows must reject the rename.
        use std::os::windows::fs::OpenOptionsExt;
        let reader = fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&sidecar)
            .unwrap();
        let new = sample_record(2);
        assert!(matches!(write_record(&store, &new), Err(Failure::Write)));

        let loaded = load_record(&store).unwrap().expect("old record");
        assert_record_eq(&loaded, &old);
        assert_eq!(fs::read(&sidecar).unwrap(), encode_record(&old));
        assert_eq!(fs::read_dir(&dir.path).unwrap().count(), 1);

        drop(reader);
        assert!(matches!(write_record(&store, &new), Ok(())));
        let loaded = load_record(&store).unwrap().expect("new record");
        assert_record_eq(&loaded, &new);
    }

    #[test]
    fn invalid_record_is_rejected_without_touching_binding() {
        let dir = TestDir::new("invalid");
        let store = dir.store();
        let sidecar = sidecar_path(&store);

        let old = sample_record(1);
        assert!(matches!(write_record(&store, &old), Ok(())));

        let mut empty = sample_record(2);
        empty.cred_id.clear();
        assert!(matches!(write_record(&store, &empty), Err(Failure::Write)));

        let mut too_long = sample_record(3);
        too_long.cred_id = vec![0x5A; MAX_CRED_ID + 1];
        assert!(matches!(
            write_record(&store, &too_long),
            Err(Failure::Write)
        ));

        let loaded = load_record(&store).unwrap().expect("old record");
        assert_record_eq(&loaded, &old);
        assert_eq!(fs::read(&sidecar).unwrap(), encode_record(&old));
        assert_eq!(fs::read_dir(&dir.path).unwrap().count(), 1);

        // The maximum credential id is accepted and round-trips.
        let mut max = sample_record(4);
        max.cred_id = vec![0x5A; MAX_CRED_ID];
        assert!(matches!(write_record(&store, &max), Ok(())));
        let loaded = load_record(&store).unwrap().expect("max record");
        assert_record_eq(&loaded, &max);
        assert_eq!(encode_record(&max).len() as u64, MAX_RECORD);
    }

    #[test]
    fn load_record_rejects_corruption_and_unreadable_paths() {
        let dir = TestDir::new("corrupt");
        let store = dir.store();
        let sidecar = sidecar_path(&store);

        assert!(matches!(load_record(&store), Ok(None)));

        let record = sample_record(1);
        let valid = encode_record(&record);
        fs::write(&sidecar, &valid).unwrap();
        let loaded = load_record(&store).unwrap().expect("valid record");
        assert_record_eq(&loaded, &record);

        for offset in [0, 4, 5, 6, 7] {
            let mut damaged = valid.clone();
            damaged[offset] ^= 1;
            fs::write(&sidecar, &damaged).unwrap();
            assert!(matches!(load_record(&store), Err(WireStatus::HelloFailed)));
        }
        let mut zero_cred = valid.clone();
        zero_cred[72..74].copy_from_slice(&0u16.to_le_bytes());
        fs::write(&sidecar, &zero_cred).unwrap();
        assert!(matches!(load_record(&store), Err(WireStatus::HelloFailed)));

        let mut huge_cred = valid.clone();
        huge_cred[72..74].copy_from_slice(&((MAX_CRED_ID + 1) as u16).to_le_bytes());
        fs::write(&sidecar, &huge_cred).unwrap();
        assert!(matches!(load_record(&store), Err(WireStatus::HelloFailed)));

        let mut bad_sealed_len = valid.clone();
        let sealed_len_at = 74 + record.cred_id.len() + 32 + 24;
        bad_sealed_len[sealed_len_at..sealed_len_at + 2]
            .copy_from_slice(&((ENTRY_BYTES - 1) as u16).to_le_bytes());
        fs::write(&sidecar, &bad_sealed_len).unwrap();
        assert!(matches!(load_record(&store), Err(WireStatus::HelloFailed)));

        fs::write(&sidecar, vec![0u8; MAX_RECORD as usize + 1]).unwrap();
        assert!(matches!(load_record(&store), Err(WireStatus::HelloFailed)));

        // A directory at the sidecar path is not a readable binding.
        fs::remove_file(&sidecar).unwrap();
        fs::create_dir(&sidecar).unwrap();
        assert!(matches!(load_record(&store), Err(WireStatus::Io)));
    }

    #[test]
    fn forget_is_idempotent_and_reports_errors() {
        let dir = TestDir::new("forget");
        let store = dir.store();
        let sidecar = sidecar_path(&store);

        assert!(matches!(forget(&store), Ok(())));

        let record = sample_record(1);
        assert!(matches!(write_record(&store, &record), Ok(())));
        assert!(sidecar.exists());
        assert!(matches!(forget(&store), Ok(())));
        assert!(!sidecar.exists());
        assert!(matches!(load_record(&store), Ok(None)));
        assert!(matches!(forget(&store), Ok(())));

        // A directory at the sidecar path cannot be removed as a file.
        fs::create_dir(&sidecar).unwrap();
        assert!(matches!(forget(&store), Err(WireStatus::Io)));
    }
}
