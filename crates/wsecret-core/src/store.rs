//! The store file: header, entry blocks, locking, scanning, slot reuse.
//!
//! A store is a flat sequence of 512-byte blocks (see [`crate::format`]). There
//! is no count and no index, so every operation is a linear scan — that is the
//! upstream design and the reason a 1 000-entry store is still a sub-50 ms read.
//!
//! # Concurrency
//!
//! * Writes open the file with no sharing (`CreateFileW(.., dwShareMode = 0)`), so
//!   two writers cannot coexist.
//! * On top of that, the 512-byte block being written is locked with
//!   `LockFileEx` before the seek and released by a guard afterwards, on every
//!   path including errors.
//! * Scanning reuses exactly one 512-byte stack buffer; nothing is allocated per
//!   scanned entry.
//! * Every write is followed by a durability barrier (`sync_all`, i.e.
//!   `FlushFileBuffers`) **before** the call reports success — SECURITY-R5 CS-2.
//!   See [`Syncer`] for what the format still cannot promise.
//!
//! # Deletion
//!
//! Upstream deletes by renaming the key to `DELETED:*` and reuses the first such
//! slot for the next write. [`Store::remove`] does the rename and
//! [`Store::insert`] reuses the slot, so a store stays the same size instead of
//! growing forever.

use std::ffi::OsStr;
use std::fmt;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::entry::{Entry, EntryRef};
use crate::error::{Error, Result};
use crate::format::{self, Header, BLOCK};
use crate::key::StoreKey;
use crate::name;
use crate::sys;
use crate::zeroize::Zeroizing;

/// Environment variable that overrides the store path (upstream `SECRET_STORE`).
pub const ENV_STORE: &str = "SECRET_STORE";

/// File name used inside the home directory (upstream `$HOME/.secret`).
pub const DEFAULT_FILE_NAME: &str = ".secret";

/// The default store path: `$SECRET_STORE`, else `<home>/.secret`.
///
/// On Windows `<home>` is `%USERPROFILE%`; elsewhere it is `$HOME`
/// (`docs/WINDOWS-MAPPING.md` §1.4).
pub fn default_path() -> Result<PathBuf> {
    let store = std::env::var_os(ENV_STORE);
    let home = if cfg!(windows) {
        std::env::var_os("USERPROFILE")
    } else {
        std::env::var_os("HOME")
    };
    default_path_from(store.as_deref(), home.as_deref())
}

/// The pure part of [`default_path`], so it can be tested without touching the
/// process environment.
pub fn default_path_from(store: Option<&OsStr>, home: Option<&OsStr>) -> Result<PathBuf> {
    let path = if let Some(store) = store {
        if !store.is_empty() {
            PathBuf::from(store)
        } else {
            default_file_in(home)?
        }
    } else {
        default_file_in(home)?
    };
    // SECURITY-R4 R4-03: `SECRET_STORE=CON` used to hang every binary forever with
    // no diagnostic. The device check happens here *and* in `Store::open_with`, so
    // `--store CON` is caught too.
    validate_path(&path)?;
    Ok(path)
}

fn default_file_in(home: Option<&OsStr>) -> Result<PathBuf> {
    match home {
        Some(home) if !home.is_empty() => Ok(PathBuf::from(home).join(DEFAULT_FILE_NAME)),
        _ => Err(Error::NoStorePath),
    }
}

/// The Win32 device names that are never a store file.
const DEVICE_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$", "COM1", "COM2", "COM3", "COM4",
    "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7",
    "LPT8", "LPT9",
];

/// Whether `path` names a Windows device instead of a file (SECURITY-R4 R4-03).
///
/// Two shapes are refused, in every directory:
///
/// * the reserved device names, **including the extension form** — `CON`, `con`,
///   `CON.txt` and `NUL.dat` are all the device on Windows, because the loader
///   ignores everything after the first dot;
/// * the Win32 device namespace, i.e. any path starting `\\.\` (also spelled
///   `//./`), which is how `\.\pipe\x` or `\.\CON` would reach the device layer.
///
/// Opening `CON` for reading blocks until somebody types at that console (i.e.
/// forever in a service or a script) and `NUL` accepts writes and discards them, so
/// neither can be a store: the first wedges the CLI, the app and the logon helper
/// (and with them the eviction watchdog), the second silently loses every secret.
/// The check is deliberately platform-independent so it is unit-testable
/// everywhere; on Unix a file literally named `CON` is refused as well, which is
/// the price of one rule for all three binaries.
pub fn validate_path(path: &Path) -> Result<()> {
    let refused = || Error::DevicePath {
        path: path.display().to_string(),
    };
    // `\.\…` and `//./…`: the device namespace.
    let text = path.as_os_str().to_string_lossy().replace('/', "\\");
    if text.starts_with(r"\\.\") {
        return Err(refused());
    }
    // The file-name component, up to the first dot (device names ignore extensions).
    let Some(name) = path.file_name() else {
        return Ok(());
    };
    let name = name.to_string_lossy();
    let stem = name.split('.').next().unwrap_or_default();
    if DEVICE_NAMES
        .iter()
        .any(|device| stem.eq_ignore_ascii_case(device))
    {
        return Err(refused());
    }
    Ok(())
}

/// An open store file.
///
/// Opening reads only the 512-byte header; entries are decrypted on demand with
/// the [`StoreKey`] the caller derives from the passphrase. Keeping the key
/// outside the `Store` is what lets a caller prompt for a passphrase after the
/// file is open, exactly like upstream.
pub struct Store {
    file: File,
    path: PathBuf,
    header: Header,
    writable: bool,
    /// The durability barrier taken after every write (SECURITY-R5 CS-2).
    syncer: Box<dyn Syncer + Send + Sync>,
}

/// Which write a durability barrier follows (SECURITY-R5 CS-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SyncPoint {
    /// The 512-byte header block `Store::create` writes.
    Header,
    /// One 512-byte entry block (`insert`/`replace`/`remove`).
    Block,
}

/// The durability barrier a store takes after a write.
///
/// A trait rather than a bare `File::sync_all()` call so the barrier is a
/// **testable seam**: no portable test can make a real `FlushFileBuffers` fail or
/// observe that it ran, and "the write is durable" is exactly the property that
/// must not rot silently. The tests substitute a recorder for [`FlushToDisk`].
///
/// What it cannot fix, stated plainly: the format has no journal, so
/// `replace`/`replace_at`/`remove` overwrite the old block **in place**. A power
/// loss in the middle of such a write destroys the old entry and leaves a torn
/// block that every scan skips by design (`docs/DEVIATIONS.md` D12). Syncing
/// after the write makes the *new* bytes durable; it cannot make the overwrite
/// atomic. Only a new append (a growing store) is fully protected: the header and
/// every appended block are on the disk before the caller is told they are
/// stored.
trait Syncer: fmt::Debug {
    /// Flush `file` to stable storage. Called while the target block is locked.
    fn sync(&self, file: &File, point: SyncPoint) -> io::Result<()>;
}

/// The real barrier: `FlushFileBuffers` (`std::fs::File::sync_all`).
#[derive(Debug, Clone, Copy, Default)]
struct FlushToDisk;

impl Syncer for FlushToDisk {
    fn sync(&self, file: &File, _point: SyncPoint) -> io::Result<()> {
        file.sync_all()
    }
}

/// Map a barrier failure to the error the caller sees.
///
/// The block *was* written; what failed is the flush. Reporting it as a plain
/// `Io` error would read as "nothing was saved", which is a lie in the other
/// direction, so it gets its own variant with its own wording.
fn durable(syncer: &(dyn Syncer + Send + Sync), file: &File, point: SyncPoint) -> Result<()> {
    syncer.sync(file, point).map_err(Error::SyncFailed)
}

impl Store {
    /// Create a new store (upstream `init`): fails if the file already exists.
    ///
    /// The master key is 32 random bytes written in plaintext, and `opslimit` is
    /// stored as a little-endian `u64`. The header is flushed before this returns
    /// (SECURITY-R5 CS-2): a store that is gone after a power loss but was reported
    /// as created is worse than a refusal, so a failed write or flush deletes the
    /// file again instead of leaving a 0-byte or half-written store behind.
    pub fn create(path: impl AsRef<Path>, opslimit: u64) -> Result<Self> {
        Self::create_with_syncer(path, opslimit, Box::new(FlushToDisk))
    }

    /// [`Store::create`] with an explicit durability barrier (the CS-2 test seam).
    fn create_with_syncer(
        path: impl AsRef<Path>,
        opslimit: u64,
        syncer: Box<dyn Syncer + Send + Sync>,
    ) -> Result<Self> {
        crate::init();
        if opslimit < format::MIN_OPSLIMIT {
            return Err(Error::OpslimitTooSmall(format::MIN_OPSLIMIT));
        }
        // SECURITY-R4 R4-03: `init` on a device would either block or discard.
        validate_path(path.as_ref())?;
        // No ceiling: upstream's `argz_ull opslimit` has no `.max`, so
        // `secret init opslimit 50000000` must produce the same store here
        // (REVIEW-R2 R2-1). The caller warns above `format::WARN_OPSLIMIT`; an
        // unattended caller is the one that applies a policy ceiling.
        let path = path.as_ref().to_path_buf();
        let header = Header::generate(opslimit);
        let block = header.to_block();
        let mut file = match sys::create_new(&path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Err(Error::StoreExists),
            Err(e) => return Err(Error::Io(e)),
        };
        // SECURITY-R5 CS-2: write **and** flush, then decide. On either failure the
        // file we just created is removed, because a 0-byte (or torn) store makes
        // the next `init` say "already exists" and the next `open` say
        // "truncated", with no way back that the user could have caused.
        let written = file
            .write_all(&block[..])
            .map_err(Error::Io)
            .and_then(|()| durable(&*syncer, &file, SyncPoint::Header));
        if let Err(error) = written {
            drop(file);
            let _ = std::fs::remove_file(&path);
            return Err(error);
        }
        Ok(Store {
            file,
            path,
            header,
            writable: true,
            syncer,
        })
    }

    /// Open an existing store read-only.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_with(path.as_ref(), false, None)
    }

    /// Open an existing store for writing (exclusive: no sharing).
    pub fn open_rw(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_with(path.as_ref(), true, None)
    }

    /// Open read-only and refuse a header above `max` (a policy ceiling).
    ///
    /// The parser itself has no ceiling — parity with upstream, REVIEW-R2 R2-1 —
    /// so this is how an unattended caller (the logon helper) refuses a store that
    /// would keep it deriving for hours. `None` means "no ceiling".
    pub fn open_with_limit(path: impl AsRef<Path>, max: Option<u64>) -> Result<Self> {
        Self::open_with(path.as_ref(), false, max)
    }

    /// [`Store::open_rw`] with a policy ceiling on `opslimit`.
    pub fn open_rw_with_limit(path: impl AsRef<Path>, max: Option<u64>) -> Result<Self> {
        Self::open_with(path.as_ref(), true, max)
    }

    fn open_with(path: &Path, writable: bool, max_opslimit: Option<u64>) -> Result<Self> {
        crate::init();
        // SECURITY-R4 R4-03: refuse a device before CreateFileW, because opening
        // `CON` blocks forever and there is no deadline to apply afterwards.
        validate_path(path)?;
        let opened = if writable {
            sys::open_rw(path)
        } else {
            sys::open_read(path)
        };
        let mut file = match opened {
            Ok(file) => file,
            Err(e) => return Err(map_open_error(e)),
        };
        let header = read_header(&mut file)?;
        header.check_ceiling(max_opslimit)?;
        Ok(Store {
            file,
            path: path.to_path_buf(),
            header,
            writable,
            syncer: Box::new(FlushToDisk),
        })
    }

    /// The path this store was opened from.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The plaintext header (master key redacted by its `Debug`).
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// The iteration count from the header.
    pub fn opslimit(&self) -> u64 {
        self.header.opslimit()
    }

    /// Refuse this store if deriving its key would exceed `budget`
    /// (SECURITY-R4 R4-04, deviation D19).
    ///
    /// Called by the interactive front ends *before* the passphrase prompt, so a
    /// hostile header is a one-line refusal instead of a process that looks hung.
    pub fn check_kdf_budget(&self, budget: Option<std::time::Duration>) -> Result<()> {
        self.header.check_budget(budget)
    }

    /// The warning to print for this store's `opslimit`, if it is not the default
    /// (SECURITY-R4 R4-05).
    pub fn opslimit_warning(&self) -> Option<String> {
        self.header.warning()
    }

    /// Whether this handle may write.
    pub fn is_writable(&self) -> bool {
        self.writable
    }

    /// Derive the store key for a passphrase.
    ///
    /// A wrong passphrase is not an error here: it simply produces a key that
    /// decrypts nothing, and every scan then reports "no entries" — exactly what
    /// upstream does before it asks the user to retype the passphrase.
    pub fn unlock(&self, passphrase: &[u8]) -> StoreKey {
        StoreKey::derive(&self.header, passphrase)
    }

    /// Find one entry by exact key name.
    pub fn find(&self, key: &StoreKey, name: &[u8]) -> Result<Option<Entry>> {
        name::validate(name)?;
        Ok(self.scan(key, Some(name))?.found.map(|(_, entry)| entry))
    }

    /// Find one entry or fail with [`Error::SecretNotFound`].
    pub fn require(&self, key: &StoreKey, name: &[u8]) -> Result<Entry> {
        self.find(key, name)?.ok_or(Error::SecretNotFound)
    }

    /// Whether an entry with this key name exists.
    pub fn exists(&self, key: &StoreKey, name: &[u8]) -> Result<bool> {
        Ok(self.find(key, name)?.is_some())
    }

    /// List key names in file order, optionally filtered by an ASCII
    /// case-insensitive substring (upstream `list [NEEDLE]`, deviation D5).
    pub fn list(&self, key: &StoreKey, needle: Option<&[u8]>) -> Result<Vec<Zeroizing<Vec<u8>>>> {
        Ok(self.list_with_report(key, needle)?.0)
    }

    /// [`Store::list`] plus the scan report, in one pass over the file.
    ///
    /// A caller that prints a list should tell the user when `report.corrupt > 0`:
    /// those entries decrypted but could not be read, so they are silently missing
    /// from the list (REVIEW-R1 R1-5).
    pub fn list_with_report(
        &self,
        key: &StoreKey,
        needle: Option<&[u8]>,
    ) -> Result<(Vec<Zeroizing<Vec<u8>>>, ScanReport)> {
        let mut names: Vec<Zeroizing<Vec<u8>>> = Vec::new();
        let mut report = ScanReport::default();
        self.walk(key, |_, entry| {
            report.entries += 1;
            let Some(entry) = entry else {
                report.corrupt += 1;
                return true;
            };
            let matches = match needle {
                Some(needle) if !needle.is_empty() => ascii_contains(entry.key(), needle),
                _ => true,
            };
            if matches {
                names.push(Zeroizing::new(entry.key().to_vec()));
            }
            true
        })?;
        Ok((names, report))
    }

    /// Store a new entry, reusing the first `DELETED:` slot if there is one.
    ///
    /// Fails with [`Error::SecretExists`] if the key name is already present
    /// (upstream `set`/`new` semantics).
    pub fn insert(&mut self, key: &StoreKey, entry: &Entry) -> Result<()> {
        self.ensure_writable()?;
        let scan = self.scan(key, Some(entry.key()))?;
        if scan.found.is_some() {
            return Err(Error::SecretExists);
        }
        let offset = match scan.deleted {
            Some(offset) => offset,
            None => self.append_offset()?,
        };
        self.write_entry_at(key, offset, entry)
    }

    /// Overwrite an existing entry in place (upstream `update`/`renew`).
    pub fn replace(&mut self, key: &StoreKey, entry: &Entry) -> Result<()> {
        self.replace_at(key, entry.key(), entry)
    }

    /// Overwrite the entry stored under `old_name` with `entry`, which may carry a
    /// **different** name: this is upstream's in-place rename.
    ///
    /// `s_do` (update) looks the entry up by the old key, seeks back to that very
    /// block and writes the new key there, so the file keeps its size and no
    /// `DELETED:` tombstone appears. Composing `remove` + `insert` instead would
    /// leave a tombstone visible to `list` and could reuse a different slot.
    ///
    /// Note that upstream *also* succeeds when `entry.key()` already exists
    /// elsewhere, silently producing two entries with that name and losing the old
    /// one; callers that care about data loss must check [`Store::exists`] first.
    pub fn replace_at(&mut self, key: &StoreKey, old_name: &[u8], entry: &Entry) -> Result<()> {
        self.ensure_writable()?;
        name::validate(old_name)?;
        let (offset, _) = self
            .scan(key, Some(old_name))?
            .found
            .ok_or(Error::SecretNotFound)?;
        self.write_entry_at(key, offset, entry)
    }

    /// Mark an entry deleted by renaming it to `DELETED:<name>`; its slot is then
    /// reused by the next [`Store::insert`].
    pub fn remove(&mut self, key: &StoreKey, name: &[u8]) -> Result<()> {
        self.ensure_writable()?;
        name::validate(name)?;
        let (offset, _) = self
            .scan(key, Some(name))?
            .found
            .ok_or(Error::SecretNotFound)?;

        // `DELETED:` + name must still satisfy the 255-byte key limit, so a name
        // longer than 247 bytes is truncated for the tombstone (upstream has no
        // delete command at all; the tombstone only has to mark the slot).
        let room = format::KEY_MAX.saturating_sub(format::DELETED_PREFIX.len());
        let mut tombstone = Zeroizing::new(Vec::with_capacity(
            format::DELETED_PREFIX.len() + name.len().min(room),
        ));
        tombstone.extend_from_slice(format::DELETED_PREFIX);
        tombstone.extend_from_slice(&name[..name.len().min(room)]);
        let entry = Entry::new(&tombstone, &[])?;
        self.write_entry_at(key, offset, &entry)
    }

    /// Derive the store key, accepting the pre-D30 passphrase form.
    ///
    /// Builds before `DEVIATIONS.md` D30 handed the console line back verbatim, so
    /// a store written from an interactive prompt is keyed by `passphrase +
    /// "\r\n"`. Try the clean form first; if it decrypts nothing, try the legacy
    /// one and report which worked, so the caller can warn the user.
    pub fn unlock_legacy_aware(&self, passphrase: &[u8]) -> Result<(StoreKey, bool)> {
        let key = self.unlock(passphrase);
        // An empty store cannot tell the two forms apart; keep the clean one.
        if self.block_count()? <= 1 {
            return Ok((key, false));
        }
        if self.scan_report(&key)?.entries > 0 {
            return Ok((key, false));
        }
        if passphrase.ends_with(b"\r\n") {
            return Ok((key, false));
        }
        let mut legacy = Zeroizing::new(passphrase.to_vec());
        legacy.extend_from_slice(b"\r\n");
        let legacy_key = self.unlock(&legacy);
        if self.scan_report(&legacy_key)?.entries > 0 {
            return Ok((legacy_key, true));
        }
        Ok((key, false))
    }

    /// How many 512-byte blocks the file holds, header included.
    ///
    /// This is the one piece of "how big is this store" a *wrong* passphrase can
    /// still answer, which is what makes the difference between "empty store" and
    /// "your passphrase does not open these entries" diagnosable
    /// (`crates/wsecret-app/src/vault.rs`).
    pub fn block_count(&self) -> Result<u64> {
        let bytes = self.file.metadata()?.len();
        Ok(bytes / BLOCK as u64)
    }

    /// Number of decryptable entries (deleted slots included).
    pub fn count(&self, key: &StoreKey) -> Result<usize> {
        Ok(self.scan_report(key)?.entries)
    }

    /// What a full scan saw: how many entries decrypted, and how many of those
    /// were unreadable.
    ///
    /// Upstream fatals on a name it cannot parse; we skip it (a hostile or torn
    /// entry must never stop a scan), but silently hiding *user data* is worse than
    /// reporting it. A caller that prints a list should tell the user when
    /// `corrupt > 0` (REVIEW-R1 R1-5). Undecryptable blocks are not counted: they
    /// are indistinguishable from another store's data and are skipped by design.
    pub fn scan_report(&self, key: &StoreKey) -> Result<ScanReport> {
        let mut report = ScanReport::default();
        self.walk(key, |_, entry| {
            report.entries += 1;
            if entry.is_none() {
                report.corrupt += 1;
            }
            true
        })?;
        Ok(report)
    }

    fn ensure_writable(&self) -> Result<()> {
        if self.writable {
            Ok(())
        } else {
            Err(Error::ReadOnlyStore)
        }
    }

    /// Where a new block would be appended: after the last *whole* block, so a
    /// torn trailing write never desynchronises the block grid.
    fn append_offset(&self) -> Result<u64> {
        let len = self.file.metadata()?.len();
        let whole = len.saturating_sub(BLOCK as u64) / BLOCK as u64;
        Ok(BLOCK as u64 + whole * BLOCK as u64)
    }

    /// Encrypt and write one 512-byte block, under a byte-range lock covering
    /// exactly that block, and flush it before reporting success
    /// (SECURITY-R5 CS-2).
    fn write_entry_at(&mut self, key: &StoreKey, offset: u64, entry: &Entry) -> Result<()> {
        let plain = entry.encode()?;
        let cipher = hydrogen_sys::secretbox_encrypt(
            &plain,
            format::SECRETBOX_MSG_ID,
            &format::CTX_SECRET,
            key.as_bytes(),
        );
        if cipher.len() != BLOCK {
            // Defensive: impossible for a 476-byte plaintext, but never panic on
            // a size we are about to write to disk.
            return Err(Error::EntryMalformed);
        }

        // Seek and write through `&File` (std implements both for shared
        // references) so the lock guard's immutable borrow stays valid.
        let file = &self.file;
        let _lock = sys::lock_range(file, offset, BLOCK as u64)?;
        let mut file = file;
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(&cipher)?;
        // SECURITY-R5 CS-2: "saved" must mean "on the disk". A crash between the
        // write and the flush can leave neither the old nor the new block readable
        // (a torn block is skipped by `walk`), so the flush happens here, while the
        // block is still locked, and a failure is reported to the caller instead of
        // returning success.
        durable(&*self.syncer, file, SyncPoint::Block)
    }

    /// One linear scan: the first `DELETED:` slot and, if requested, the entry
    /// whose key equals `want`.
    fn scan(&self, key: &StoreKey, want: Option<&[u8]>) -> Result<Scan> {
        let mut out = Scan {
            found: None,
            deleted: None,
        };
        self.walk(key, |offset, entry| {
            let Some(entry) = entry else {
                return true;
            };
            if out.deleted.is_none() && entry.is_deleted() {
                out.deleted = Some(offset);
            }
            if let Some(want) = want {
                // Constant-time compare, like upstream's `hydro_equal`.
                if hydrogen_sys::equal(entry.key(), want) {
                    out.found = Some((offset, entry.to_entry()));
                    return false;
                }
            }
            true
        })?;
        Ok(out)
    }

    /// Walk every decryptable entry in file order. Undecryptable blocks (wrong
    /// key, a torn write, foreign data) are skipped silently, as upstream does;
    /// blocks that decrypt but do not decode are reported as `None` so a caller can
    /// count them ([`Store::scan_report`]).
    ///
    /// The visitor borrows the entry, so a scan allocates **nothing** per entry:
    /// one 512-byte ciphertext buffer and one 476-byte plaintext buffer are reused
    /// for the whole file, and both are wiped afterwards.
    ///
    /// `visit` returns `false` to stop early.
    fn walk<F>(&self, key: &StoreKey, mut visit: F) -> Result<()>
    where
        F: FnMut(u64, Option<EntryRef<'_>>) -> bool,
    {
        // One buffer for the whole scan; no per-entry allocation for the
        // ciphertext, and the plaintext is wiped as soon as the scan ends.
        let mut block = Zeroizing::new([0u8; BLOCK]);
        let mut plain = Zeroizing::new([0u8; format::ENTRY_PLAINTEXT]);
        let mut file = &self.file;
        file.seek(SeekFrom::Start(BLOCK as u64))?;
        let mut offset = BLOCK as u64;
        loop {
            let read = read_block(&mut file, &mut block[..])?;
            if read < BLOCK {
                break;
            }
            let decrypted = hydrogen_sys::secretbox_decrypt_into(
                &mut plain[..],
                &block[..],
                format::SECRETBOX_MSG_ID,
                &format::CTX_SECRET,
                key.as_bytes(),
            );
            if decrypted {
                let entry = EntryRef::decode(&plain[..]).ok();
                if !visit(offset, entry) {
                    break;
                }
            }
            offset += BLOCK as u64;
        }
        Ok(())
    }
}

impl fmt::Debug for Store {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Store")
            .field("path", &self.path)
            .field("writable", &self.writable)
            .field("header", &self.header)
            .finish()
    }
}

struct Scan {
    found: Option<(u64, Entry)>,
    deleted: Option<u64>,
}

/// The result of a full scan; see [`Store::scan_report`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScanReport {
    /// How many entries decrypted with this key (deleted slots included).
    pub entries: usize,
    /// How many of those decrypted but did not decode as an entry: a corrupt or
    /// hostile block that is being skipped.
    pub corrupt: usize,
}

fn map_open_error(e: io::Error) -> Error {
    // ERROR_SHARING_VIOLATION means another handle holds the store exclusively.
    if cfg!(windows) && e.raw_os_error() == Some(32) {
        return Error::StoreLocked;
    }
    match e.kind() {
        io::ErrorKind::NotFound => Error::StoreNotFound,
        _ => Error::Io(e),
    }
}

fn read_header(file: &mut File) -> Result<Header> {
    let mut block = Zeroizing::new([0u8; BLOCK]);
    file.seek(SeekFrom::Start(0))?;
    if read_block(file, &mut block[..])? < BLOCK {
        return Err(Error::StoreTruncated);
    }
    Header::parse(&block[..])
}

/// Read up to `buf.len()` bytes, retrying on `Interrupted`. Returns the number of
/// bytes actually read, which is short only at end of file.
fn read_block<R: Read>(file: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut done = 0usize;
    while done < buf.len() {
        match file.read(&mut buf[done..]) {
            Ok(0) => break,
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(done)
}

/// ASCII-only case-insensitive substring search (deviation D5: no locale).
fn ascii_contains(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use crate::testutil::TestDir;
    use std::time::{Duration, Instant};

    /// Smallest legal opslimit: keeps the many test stores fast without changing
    /// the format (only the derivation cost).
    const OPS: u64 = format::MIN_OPSLIMIT;
    const PASS: &[u8] = b"correct horse battery staple";

    fn master_00_1f() -> [u8; 32] {
        let mut master = [0u8; 32];
        for (i, b) in master.iter_mut().enumerate() {
            *b = i as u8;
        }
        master
    }

    #[test]
    fn a_legacy_crlf_store_still_opens_with_the_clean_passphrase() {
        // DEVIATIONS.md D30: a store written by an interactive console prompt
        // before the fix is keyed by `passphrase + "\r\n"`.
        let dir = TestDir::new("legacy-passphrase");
        let path = dir.file("store");
        let mut store = Store::create(&path, OPS).unwrap();
        let mut legacy = Zeroizing::new(b"hunter2".to_vec());
        legacy.extend_from_slice(b"\r\n");
        let legacy_key = store.unlock(&legacy);
        store
            .insert(&legacy_key, &Entry::new(b"gmail", b"hunter2").unwrap())
            .unwrap();
        drop(store);

        let store = Store::open(&path).unwrap();
        let (key, used_legacy) = store.unlock_legacy_aware(b"hunter2").unwrap();
        assert!(used_legacy, "the legacy form is what opens this store");
        assert_eq!(store.count(&key).unwrap(), 1);

        // An already-suffixed passphrase is never suffixed twice.
        let (_, used_legacy) = store.unlock_legacy_aware(&legacy).unwrap();
        assert!(!used_legacy);

        // A genuinely wrong passphrase stays wrong.
        let (key, used_legacy) = store.unlock_legacy_aware(b"wrong").unwrap();
        assert!(!used_legacy);
        assert_eq!(store.count(&key).unwrap(), 0);
    }

    /// Build a store file by hand, exactly as the C implementation lays it out:
    /// header block, then one encrypted 512-byte block per entry.
    fn write_fixture(path: &Path, header: &Header, entries: &[(&[u8], &[u8])]) -> StoreKey {
        let key = StoreKey::derive(header, PASS);
        let mut file = File::create(path).unwrap();
        file.write_all(&header.to_block()[..]).unwrap();
        for (name, secret) in entries {
            let entry = Entry::new(name, secret).unwrap();
            let plain = entry.encode().unwrap();
            let cipher = hydrogen_sys::secretbox_encrypt(
                &plain,
                format::SECRETBOX_MSG_ID,
                &format::CTX_SECRET,
                key.as_bytes(),
            );
            assert_eq!(cipher.len(), BLOCK);
            file.write_all(&cipher).unwrap();
        }
        file.flush().unwrap();
        key
    }

    /// A durability barrier that records the calls and can be told to fail
    /// (SECURITY-R5 CS-2's test seam).
    #[derive(Debug, Clone)]
    struct RecordingSyncer {
        seen: std::sync::Arc<std::sync::Mutex<Vec<SyncPoint>>>,
        /// Fail the `n`th call (1-based); `None` never fails.
        fail_at: Option<usize>,
    }

    impl RecordingSyncer {
        fn new() -> RecordingSyncer {
            RecordingSyncer {
                seen: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
                fail_at: None,
            }
        }

        fn failing_at(call: usize) -> RecordingSyncer {
            RecordingSyncer {
                seen: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
                fail_at: Some(call),
            }
        }

        fn points(&self) -> Vec<SyncPoint> {
            self.seen
                .lock()
                .map(|seen| seen.clone())
                .unwrap_or_default()
        }
    }

    impl Syncer for RecordingSyncer {
        fn sync(&self, file: &File, point: SyncPoint) -> io::Result<()> {
            let call = {
                let mut seen = match self.seen.lock() {
                    Ok(seen) => seen,
                    Err(poison) => poison.into_inner(),
                };
                seen.push(point);
                seen.len()
            };
            if self.fail_at == Some(call) {
                return Err(io::Error::other("injected flush failure"));
            }
            file.sync_all()
        }
    }

    /// SECURITY-R5 CS-2: every write is followed by a durability barrier, and the
    /// barrier is the *last* thing before success is reported — the header of a
    /// fresh store and every appended/rewritten block alike.
    #[test]
    fn cs2_the_header_and_every_block_are_flushed() {
        let dir = TestDir::new("cs2-flush");
        let path = dir.file("store");
        let syncer = RecordingSyncer::new();
        let mut store =
            Store::create_with_syncer(&path, OPS, Box::new(syncer.clone())).expect("create");
        assert_eq!(
            syncer.points(),
            vec![SyncPoint::Header],
            "the header must be on the disk before `init` reports success"
        );

        let key = store.unlock(PASS);
        // Append (growing store), append again, then an in-place overwrite.
        store
            .insert(&key, &Entry::new(b"one", b"1").unwrap())
            .unwrap();
        store
            .insert(&key, &Entry::new(b"two", b"2").unwrap())
            .unwrap();
        store
            .replace(&key, &Entry::new(b"two", b"22").unwrap())
            .unwrap();
        // …and a tombstone (which is an in-place overwrite of the same block).
        store.remove(&key, b"one").unwrap();
        assert_eq!(
            syncer.points(),
            vec![
                SyncPoint::Header,
                SyncPoint::Block,
                SyncPoint::Block,
                SyncPoint::Block,
                SyncPoint::Block,
            ],
            "one barrier per write, none skipped"
        );

        // The data is what the flush covered: read it back through a fresh handle.
        drop(store);
        let store = Store::open(&path).unwrap();
        assert_eq!(store.require(&key, b"two").unwrap().secret(), b"22");
        assert_eq!(
            store.count(&key).unwrap(),
            2,
            "the tombstone is still an entry"
        );
    }

    /// SECURITY-R5 CS-2: a failed flush is *reported*, never swallowed. The block
    /// was written; what is missing is durability, and the caller must be able to
    /// say so instead of exiting 0.
    #[test]
    fn cs2_a_failed_flush_is_reported_and_the_entry_is_still_there() {
        let dir = TestDir::new("cs2-flush-fail");
        let path = dir.file("store");
        // The header flush is call 1, so failing call 2 is the first entry write.
        let syncer = RecordingSyncer::failing_at(2);
        let mut store =
            Store::create_with_syncer(&path, OPS, Box::new(syncer.clone())).expect("create");
        let key = store.unlock(PASS);
        let error = store
            .insert(&key, &Entry::new(b"gmail", b"hunter2").unwrap())
            .expect_err("a failed flush must not report success");
        assert!(
            matches!(error, Error::SyncFailed(_)),
            "a flush failure has its own wording, not a plain i/o error: {error:?}"
        );
        let text = error.to_string();
        assert!(text.contains("flushed"), "{text}");
        assert!(text.contains("power loss"), "{text}");
        assert!(!text.contains("hunter2"), "{text}");
        // The bytes did reach the file, so the entry is readable: the error says
        // "not durable", not "not written".
        assert_eq!(store.require(&key, b"gmail").unwrap().secret(), b"hunter2");
        drop(store);
        let store = Store::open(&path).unwrap();
        assert_eq!(store.count(&key).unwrap(), 1);
    }

    /// SECURITY-R5 CS-2: `init` that cannot flush its header leaves **no** store
    /// behind. Before this fix a failed header write left a 0-byte file that the
    /// next `init` called "already exists" and the next `open` called "truncated".
    #[test]
    fn cs2_a_store_whose_header_cannot_be_flushed_is_not_left_behind() {
        let dir = TestDir::new("cs2-header-fail");
        let path = dir.file("store");
        let syncer = RecordingSyncer::failing_at(1);
        let error = Store::create_with_syncer(&path, OPS, Box::new(syncer.clone()))
            .expect_err("a header that cannot be flushed is a failed init");
        assert!(matches!(error, Error::SyncFailed(_)), "got {error:?}");
        assert_eq!(syncer.points(), vec![SyncPoint::Header]);
        assert!(
            !path.exists(),
            "the half-created store must be removed again"
        );
        // …so a retry is a clean create, not "already exists".
        let store = Store::create(&path, OPS).expect("retry");
        drop(store);
    }

    #[test]
    fn create_writes_exactly_one_header_block() {
        let dir = TestDir::new("create");
        let path = dir.file("store");
        let store = Store::create(&path, 12_345).unwrap();
        assert_eq!(store.opslimit(), 12_345);
        assert_eq!(store.header().version(), 0);
        assert!(store.is_writable());
        drop(store);

        let raw = std::fs::read(&path).unwrap();
        assert_eq!(raw.len(), BLOCK);
        assert_eq!(raw[0], 0, "version");
        assert_eq!(&raw[33..41], &12_345u64.to_le_bytes(), "opslimit LE");
        assert!(raw[41..].iter().all(|&b| b == 0), "rest of header is zero");
        assert!(
            raw[1..33].iter().any(|&b| b != 0),
            "master key must be random, not zero"
        );
    }

    #[test]
    fn create_refuses_to_overwrite() {
        let dir = TestDir::new("create-twice");
        let path = dir.file("store");
        let store = Store::create(&path, OPS).unwrap();
        drop(store);
        let err = Store::create(&path, OPS).unwrap_err();
        assert!(matches!(err, Error::StoreExists), "got {err:?}");
    }

    #[test]
    fn create_rejects_a_too_small_opslimit() {
        let dir = TestDir::new("create-opslimit");
        let path = dir.file("store");
        assert!(matches!(
            Store::create(&path, 99),
            Err(Error::OpslimitTooSmall(100))
        ));
        assert!(!path.exists(), "nothing may be created on a rejected init");
        assert!(Store::create(&path, 100).is_ok());
    }

    /// SECURITY-R1 H-01 / REVIEW-R2 R2-1, write side: `init` has upstream's floor
    /// and **no** ceiling, so every `secret init opslimit N` with `N >= 100`
    /// produces a store here too. The validator is asserted; no huge KDF is run.
    #[test]
    fn r2_1_create_accepts_every_upstream_legal_opslimit() {
        let dir = TestDir::new("create-opslimit-max");
        for ok in [
            format::MIN_OPSLIMIT,
            format::DEFAULT_OPSLIMIT,
            format::WARN_OPSLIMIT,
            50_000_000,
            u64::MAX,
        ] {
            let path = dir.file(&format!("store-{ok}"));
            let store = Store::create(&path, ok).expect("upstream accepts this value");
            assert_eq!(store.opslimit(), ok);
            drop(store);
            // …and the header it wrote parses back with the same value.
            let raw = std::fs::read(&path).unwrap();
            assert_eq!(
                Header::parse(&raw).unwrap().opslimit(),
                ok,
                "a store we create must be one we can open"
            );
        }
    }

    /// SECURITY-R1 H-01, read side: a swapped store whose header claims
    /// `opslimit = 2^64-1` used to hang every unlock for ~10^11 years. The
    /// *parser* now accepts it (parity), so the guard is the caller's policy
    /// ceiling — which must be a typed error, immediately.
    ///
    /// SECURITY-R5 CS-7: each row now names the **exact** variant it must produce.
    /// `OpslimitTooBig(_) | OpslimitTooSmall(_)` let the `opslimit = 0` row pass on
    /// the wrong error, i.e. the test could not tell the floor from the ceiling.
    #[test]
    fn sec_r1_h01_open_rejects_a_hostile_opslimit_instead_of_hanging() {
        // The floor (0 and 1) is refused by the parser, the ceiling by the caller's
        // policy limit; both must be the *typed* error, never a derivation.
        #[derive(Clone, Copy, Debug)]
        enum Refusal {
            Floor,
            Ceiling,
        }
        let dir = TestDir::new("hostile-opslimit");
        for (tag, opslimit, refusal) in [
            ("max", u64::MAX, Refusal::Ceiling),
            ("zero", 0u64, Refusal::Floor),
            ("one", 1u64, Refusal::Floor),
            ("above", format::DEFAULT_MAX_OPSLIMIT + 1, Refusal::Ceiling),
        ] {
            let path = dir.file(tag);
            let mut block = Header::new(master_00_1f(), format::DEFAULT_OPSLIMIT).to_block();
            block[format::HEADER_OPSLIMIT_OFFSET..format::HEADER_USED]
                .copy_from_slice(&opslimit.to_le_bytes());
            std::fs::write(&path, &block[..]).unwrap();

            let started = Instant::now();
            let error =
                Store::open_with_limit(&path, Some(format::DEFAULT_MAX_OPSLIMIT)).unwrap_err();
            match (refusal, &error) {
                (Refusal::Floor, Error::OpslimitTooSmall(floor)) => {
                    assert_eq!(*floor, format::MIN_OPSLIMIT, "opslimit {opslimit}")
                }
                (Refusal::Ceiling, Error::OpslimitTooBig(ceiling)) => assert_eq!(
                    *ceiling,
                    format::DEFAULT_MAX_OPSLIMIT,
                    "opslimit {opslimit}: the refusal names the limit it applied"
                ),
                _ => panic!("opslimit {opslimit}: expected {refusal:?}, got {error:?}"),
            }
            // A sanity bound, not a proof: `open_with_limit` refuses from the header
            // alone, and the `max` row could not finish a derivation at all. The
            // typed variant above is the assertion that carries the claim.
            assert!(
                started.elapsed() < Duration::from_millis(500),
                "opslimit {opslimit} must be refused, not computed"
            );
        }
        // A legitimate count still opens, so no real store is broken.
        let path = dir.file("ok");
        let block = Header::new(master_00_1f(), format::DEFAULT_OPSLIMIT).to_block();
        std::fs::write(&path, &block[..]).unwrap();
        assert_eq!(Store::open(&path).unwrap().opslimit(), 10_000);

        // REVIEW-R2 R2-1: an upstream store above the *warn* threshold opens with
        // no ceiling at all — the parity case this finding is about.
        let big = dir.file("upstream-big");
        let mut block = Header::new(master_00_1f(), 50_000_000).to_block();
        block[format::HEADER_OPSLIMIT_OFFSET..format::HEADER_USED]
            .copy_from_slice(&50_000_000u64.to_le_bytes());
        std::fs::write(&big, &block[..]).unwrap();
        assert_eq!(Store::open(&big).unwrap().opslimit(), 50_000_000);
        assert!(Store::open_with_limit(&big, Some(format::DEFAULT_MAX_OPSLIMIT)).is_err());
        assert!(Store::open_with_limit(&big, None).is_ok());
    }

    #[test]
    fn open_reads_the_header_and_reports_missing_or_broken_files() {
        let dir = TestDir::new("open");
        let path = dir.file("store");
        drop(Store::create(&path, OPS).unwrap());
        let store = Store::open(&path).unwrap();
        assert_eq!(store.opslimit(), OPS);
        assert!(!store.is_writable());
        assert_eq!(store.path(), path.as_path());
        drop(store);

        assert!(matches!(
            Store::open(dir.file("nope")),
            Err(Error::StoreNotFound)
        ));

        let short = dir.file("short");
        std::fs::write(&short, [0u8; 100]).unwrap();
        assert!(matches!(Store::open(&short), Err(Error::StoreTruncated)));

        let empty = dir.file("empty");
        std::fs::write(&empty, []).unwrap();
        assert!(matches!(Store::open(&empty), Err(Error::StoreTruncated)));

        let wrong_version = dir.file("version");
        let mut block = [0u8; BLOCK];
        block[0] = 9;
        std::fs::write(&wrong_version, block).unwrap();
        assert!(matches!(
            Store::open(&wrong_version),
            Err(Error::UnknownVersion(9))
        ));
    }

    #[cfg_attr(
        not(windows),
        ignore = "store writes need the Win32 byte-range lock (see `sys`)"
    )]
    #[test]
    fn open_rw_is_writable() {
        let dir = TestDir::new("open-rw");
        let path = dir.file("store");
        drop(Store::create(&path, OPS).unwrap());
        let mut store = Store::open_rw(&path).unwrap();
        assert!(store.is_writable());
        let key = store.unlock(PASS);
        store
            .insert(&key, &Entry::new(b"k", b"v").unwrap())
            .unwrap();
        assert_eq!(store.require(&key, b"k").unwrap().secret(), b"v");
    }

    #[test]
    fn read_only_store_refuses_writes() {
        let dir = TestDir::new("read-only");
        let path = dir.file("store");
        drop(Store::create(&path, OPS).unwrap());
        let mut store = Store::open(&path).unwrap();
        let key = store.unlock(PASS);
        let entry = Entry::new(b"k", b"v").unwrap();
        assert!(matches!(
            store.insert(&key, &entry),
            Err(Error::ReadOnlyStore)
        ));
        assert!(matches!(
            store.replace(&key, &entry),
            Err(Error::ReadOnlyStore)
        ));
        assert!(matches!(
            store.remove(&key, b"k"),
            Err(Error::ReadOnlyStore)
        ));
    }

    #[cfg_attr(
        not(windows),
        ignore = "store writes need the Win32 byte-range lock (see `sys`)"
    )]
    #[test]
    fn insert_and_find_round_trip() {
        let dir = TestDir::new("insert");
        let path = dir.file("store");
        let mut store = Store::create(&path, OPS).unwrap();
        let key = store.unlock(PASS);

        store
            .insert(&key, &Entry::new(b"gmail", b"hunter2").unwrap())
            .unwrap();
        store
            .insert(&key, &Entry::new(b"github", b"gh-token").unwrap())
            .unwrap();

        assert_eq!(store.count(&key).unwrap(), 2);
        assert_eq!(store.require(&key, b"gmail").unwrap().secret(), b"hunter2");
        assert_eq!(
            store.require(&key, b"github").unwrap().secret(),
            b"gh-token"
        );
        assert!(store.exists(&key, b"gmail").unwrap());
        assert!(!store.exists(&key, b"gitlab").unwrap());
        assert!(store.find(&key, b"gitlab").unwrap().is_none());
        assert!(matches!(
            store.require(&key, b"gitlab"),
            Err(Error::SecretNotFound)
        ));

        // Entries are appended as whole 512-byte blocks after the header.
        let len = std::fs::metadata(&path).unwrap().len();
        assert_eq!(len, BLOCK as u64 * 3);
        assert_eq!(
            store
                .list(&key, None)
                .unwrap()
                .iter()
                .map(|k| k.to_vec())
                .collect::<Vec<_>>(),
            vec![b"gmail".to_vec(), b"github".to_vec()]
        );
    }

    #[cfg_attr(
        not(windows),
        ignore = "store writes need the Win32 byte-range lock (see `sys`)"
    )]
    #[test]
    fn insert_refuses_duplicates() {
        let dir = TestDir::new("duplicate");
        let path = dir.file("store");
        let mut store = Store::create(&path, OPS).unwrap();
        let key = store.unlock(PASS);
        store
            .insert(&key, &Entry::new(b"k", b"one").unwrap())
            .unwrap();
        let err = store
            .insert(&key, &Entry::new(b"k", b"two").unwrap())
            .unwrap_err();
        assert!(matches!(err, Error::SecretExists), "got {err:?}");
        assert_eq!(store.require(&key, b"k").unwrap().secret(), b"one");
        assert_eq!(std::fs::metadata(&path).unwrap().len(), BLOCK as u64 * 2);
    }

    #[cfg_attr(
        not(windows),
        ignore = "store writes need the Win32 byte-range lock (see `sys`)"
    )]
    #[test]
    fn insert_rejects_invalid_key_names() {
        let dir = TestDir::new("bad-names");
        let path = dir.file("store");
        let mut store = Store::create(&path, OPS).unwrap();
        let key = store.unlock(PASS);
        // `Entry::new` validates, and so must a hand-built entry reach the store.
        assert!(Entry::new(b"", b"v").is_err());
        assert!(Entry::new(b"a b", b"v").is_err());
        assert!(store
            .insert(&key, &Entry::new(b"ok", b"v").unwrap())
            .is_ok());
        assert!(matches!(
            store.find(&key, b"a b"),
            Err(Error::KeySpecialChars)
        ));
    }

    #[cfg_attr(
        not(windows),
        ignore = "store writes need the Win32 byte-range lock (see `sys`)"
    )]
    #[test]
    fn replace_updates_in_place() {
        let dir = TestDir::new("replace");
        let path = dir.file("store");
        let mut store = Store::create(&path, OPS).unwrap();
        let key = store.unlock(PASS);
        store
            .insert(&key, &Entry::new(b"a", b"first").unwrap())
            .unwrap();
        store
            .insert(&key, &Entry::new(b"b", b"second").unwrap())
            .unwrap();
        let before = std::fs::metadata(&path).unwrap().len();

        store
            .replace(&key, &Entry::new(b"a", b"FIRST").unwrap())
            .unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().len(), before, "in place");
        assert_eq!(store.require(&key, b"a").unwrap().secret(), b"FIRST");
        assert_eq!(store.require(&key, b"b").unwrap().secret(), b"second");
        assert_eq!(store.count(&key).unwrap(), 2);

        // A missing key cannot be replaced (upstream `update` requires it).
        let err = store
            .replace(&key, &Entry::new(b"missing", b"x").unwrap())
            .unwrap_err();
        assert!(matches!(err, Error::SecretNotFound), "got {err:?}");
    }

    /// REVIEW-R1 R1-1: upstream's `update KEY NEWKEY` writes the new name into the
    /// *old* entry's block. Composing remove+insert leaves a `DELETED:` tombstone
    /// visible to `list` and can reuse a different slot; `replace_at` cannot.
    #[cfg_attr(
        not(windows),
        ignore = "store writes need the Win32 byte-range lock (see `sys`)"
    )]
    #[test]
    fn r1_1_rename_in_place_keeps_the_size_and_leaves_no_tombstone() {
        let dir = TestDir::new("rename-in-place");
        let path = dir.file("store");
        let mut store = Store::create(&path, OPS).unwrap();
        let key = store.unlock(PASS);
        store
            .insert(&key, &Entry::new(b"a", b"one").unwrap())
            .unwrap();
        store
            .insert(&key, &Entry::new(b"b", b"two").unwrap())
            .unwrap();
        // An unrelated tombstone sits *before* the renamed entry: a remove+insert
        // composition would reuse it and move the entry.
        store
            .insert(&key, &Entry::new(b"gone", b"x").unwrap())
            .unwrap();
        store.remove(&key, b"gone").unwrap();
        let before = std::fs::metadata(&path).unwrap().len();
        assert_eq!(before, BLOCK as u64 * 4);

        store
            .replace_at(&key, b"a", &Entry::new(b"c", b"uno").unwrap())
            .unwrap();

        assert_eq!(std::fs::metadata(&path).unwrap().len(), before, "in place");
        let names: Vec<Vec<u8>> = store
            .list(&key, None)
            .unwrap()
            .iter()
            .map(|k| k.to_vec())
            .collect();
        // The renamed entry stayed in slot 0: no tombstone was added for it and
        // the pre-existing DELETED slot was not consumed.
        assert_eq!(
            names,
            vec![b"c".to_vec(), b"b".to_vec(), b"DELETED:gone".to_vec()]
        );
        assert!(!store.exists(&key, b"a").unwrap());
        assert_eq!(store.require(&key, b"c").unwrap().secret(), b"uno");
        assert_eq!(store.require(&key, b"b").unwrap().secret(), b"two");

        // `replace` is the same-name case of `replace_at`.
        store
            .replace(&key, &Entry::new(b"c", b"zwei").unwrap())
            .unwrap();
        assert_eq!(store.require(&key, b"c").unwrap().secret(), b"zwei");
        assert_eq!(std::fs::metadata(&path).unwrap().len(), before);

        // Renaming from a name that is not there is an error, not a write.
        assert!(matches!(
            store.replace_at(&key, b"missing", &Entry::new(b"d", b"x").unwrap()),
            Err(Error::SecretNotFound)
        ));
        assert!(matches!(
            store.replace_at(&key, b"a b", &Entry::new(b"d", b"x").unwrap()),
            Err(Error::KeySpecialChars)
        ));
        assert_eq!(std::fs::metadata(&path).unwrap().len(), before);
    }

    /// REVIEW-R1 N4: with several tombstones the **first** one in the file is the
    /// slot the next write reuses (upstream `if (create && !slot …)`).
    #[cfg_attr(
        not(windows),
        ignore = "store writes need the Win32 byte-range lock (see `sys`)"
    )]
    #[test]
    fn n4_the_first_of_two_tombstones_is_reused() {
        let dir = TestDir::new("two-tombstones");
        let path = dir.file("store");
        let mut store = Store::create(&path, OPS).unwrap();
        let key = store.unlock(PASS);
        for name in [&b"a"[..], b"b", b"c"] {
            store
                .insert(&key, &Entry::new(name, b"v").unwrap())
                .unwrap();
        }
        let before = std::fs::metadata(&path).unwrap().len();
        store.remove(&key, b"b").unwrap();
        store.remove(&key, b"c").unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().len(), before);

        store
            .insert(&key, &Entry::new(b"new", b"w").unwrap())
            .unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().len(), before);
        let names: Vec<Vec<u8>> = store
            .list(&key, None)
            .unwrap()
            .iter()
            .map(|k| k.to_vec())
            .collect();
        assert_eq!(
            names,
            vec![b"a".to_vec(), b"new".to_vec(), b"DELETED:c".to_vec()],
            "the first tombstone (b) was reused, the second (c) was not"
        );
    }

    /// REVIEW-R1 R1-5: an entry that decrypts but does not decode is *user data we
    /// cannot read*, not noise. It stays skipped (no whole-file integrity), but a
    /// scan must be able to say how many there were.
    #[cfg_attr(
        not(windows),
        ignore = "store writes need the Win32 byte-range lock (see `sys`)"
    )]
    #[test]
    fn r1_5_corrupt_entries_are_counted_not_silently_hidden() {
        let dir = TestDir::new("corrupt-report");
        let path = dir.file("store");
        let mut store = Store::create(&path, OPS).unwrap();
        let key = store.unlock(PASS);
        store
            .insert(&key, &Entry::new(b"good", b"v").unwrap())
            .unwrap();
        drop(store);

        // A block that authenticates with the real key but whose key name has a
        // space: it decrypts, so it is not "foreign data".
        let mut hostile = vec![0u8; format::ENTRY_PLAINTEXT];
        hostile[0..2].copy_from_slice(&1u16.to_le_bytes());
        hostile[2..6].copy_from_slice(b"a b\0");
        hostile[6] = b'x';
        let cipher = hydrogen_sys::secretbox_encrypt(
            &hostile,
            format::SECRETBOX_MSG_ID,
            &format::CTX_SECRET,
            key.as_bytes(),
        );
        let mut raw = std::fs::read(&path).unwrap();
        raw.extend_from_slice(&cipher);
        std::fs::write(&path, &raw).unwrap();

        let store = Store::open(&path).unwrap();
        let report = store.scan_report(&key).unwrap();
        assert_eq!(report.entries, 2, "both blocks decrypted");
        assert_eq!(report.corrupt, 1, "one of them is unreadable");
        assert_eq!(store.count(&key).unwrap(), 2);
        // Still skipped for listing, so one bad block cannot break `list`.
        assert_eq!(store.list(&key, None).unwrap().len(), 1);
        assert_eq!(
            store.scan_report(&store.unlock(b"wrong")).unwrap(),
            ScanReport::default()
        );
    }

    #[cfg_attr(
        not(windows),
        ignore = "store writes need the Win32 byte-range lock (see `sys`)"
    )]
    #[test]
    fn remove_marks_deleted_and_the_slot_is_reused() {
        let dir = TestDir::new("slot-reuse");
        let path = dir.file("store");
        let mut store = Store::create(&path, OPS).unwrap();
        let key = store.unlock(PASS);

        store
            .insert(&key, &Entry::new(b"a", b"1").unwrap())
            .unwrap();
        store
            .insert(&key, &Entry::new(b"b", b"2").unwrap())
            .unwrap();
        let before = std::fs::metadata(&path).unwrap().len();

        store.remove(&key, b"a").unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().len(),
            before,
            "deletion must not grow the file"
        );
        assert!(!store.exists(&key, b"a").unwrap());
        assert_eq!(store.count(&key).unwrap(), 2, "the tombstone still counts");
        // The tombstone is a normal entry whose key starts with DELETED:.
        let keys = store.list(&key, None).unwrap();
        assert_eq!(keys.len(), 2);
        assert_eq!(&*keys[0], b"DELETED:a");

        // The next insert reuses the first DELETED slot: still two blocks, and
        // the new entry takes the old position.
        store
            .insert(&key, &Entry::new(b"c", b"3").unwrap())
            .unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().len(), before);
        let keys: Vec<Vec<u8>> = store
            .list(&key, None)
            .unwrap()
            .iter()
            .map(|k| k.to_vec())
            .collect();
        assert_eq!(keys, vec![b"c".to_vec(), b"b".to_vec()]);
        assert_eq!(store.require(&key, b"c").unwrap().secret(), b"3");
        assert_eq!(store.require(&key, b"b").unwrap().secret(), b"2");

        // Removing something that is not there is an error, not a write.
        assert!(matches!(
            store.remove(&key, b"zzz"),
            Err(Error::SecretNotFound)
        ));
    }

    #[cfg_attr(
        not(windows),
        ignore = "store writes need the Win32 byte-range lock (see `sys`)"
    )]
    #[test]
    fn remove_of_a_long_name_still_fits_the_key_limit() {
        let dir = TestDir::new("long-tombstone");
        let path = dir.file("store");
        let mut store = Store::create(&path, OPS).unwrap();
        let key = store.unlock(PASS);
        let long = vec![b'k'; format::KEY_MAX];
        store
            .insert(&key, &Entry::new(&long, b"v").unwrap())
            .unwrap();
        store.remove(&key, &long).unwrap();

        // `DELETED:` + a 255-byte name would be 263 bytes, so the name is
        // truncated to keep the tombstone a legal key (255 bytes).
        let keys = store.list(&key, None).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].len(), format::KEY_MAX);
        assert!(keys[0].starts_with(format::DELETED_PREFIX));

        assert!(store
            .insert(&key, &Entry::new(b"next", b"v").unwrap())
            .is_ok());
        assert_eq!(std::fs::metadata(&path).unwrap().len(), BLOCK as u64 * 2);
    }

    #[cfg_attr(
        not(windows),
        ignore = "store writes need the Win32 byte-range lock (see `sys`)"
    )]
    #[test]
    fn wrong_passphrase_skips_entries_instead_of_failing() {
        let dir = TestDir::new("wrong-pass");
        let path = dir.file("store");
        let mut store = Store::create(&path, OPS).unwrap();
        let key = store.unlock(PASS);
        store
            .insert(&key, &Entry::new(b"gmail", b"hunter2").unwrap())
            .unwrap();
        drop(store);

        let store = Store::open(&path).unwrap();
        let wrong = store.unlock(b"not the passphrase");
        // No error: every block simply fails to authenticate and is skipped.
        assert!(store.list(&wrong, None).unwrap().is_empty());
        assert!(store.find(&wrong, b"gmail").unwrap().is_none());
        assert_eq!(store.count(&wrong).unwrap(), 0);

        // The right one still works, so the file was not touched.
        let right = store.unlock(PASS);
        assert_eq!(
            store.require(&right, b"gmail").unwrap().secret(),
            b"hunter2"
        );
    }

    #[cfg_attr(
        not(windows),
        ignore = "store writes need the Win32 byte-range lock (see `sys`)"
    )]
    #[test]
    fn undecryptable_and_partial_blocks_are_skipped() {
        let dir = TestDir::new("corrupt");
        let path = dir.file("store");
        let mut store = Store::create(&path, OPS).unwrap();
        let key = store.unlock(PASS);
        store
            .insert(&key, &Entry::new(b"a", b"1").unwrap())
            .unwrap();
        store
            .insert(&key, &Entry::new(b"b", b"2").unwrap())
            .unwrap();
        drop(store);

        // Flip one byte in the second entry block (offset 512) and append a torn
        // partial block: both must be ignored, `b` must still be found.
        let mut raw = std::fs::read(&path).unwrap();
        raw[BLOCK + 7] ^= 0xff;
        raw.extend_from_slice(&[0xaa; 100]);
        std::fs::write(&path, &raw).unwrap();

        let store = Store::open(&path).unwrap();
        let key = store.unlock(PASS);
        assert!(store.find(&key, b"a").unwrap().is_none(), "corrupted entry");
        assert_eq!(store.require(&key, b"b").unwrap().secret(), b"2");
        assert_eq!(store.count(&key).unwrap(), 1);
        assert_eq!(store.list(&key, None).unwrap().len(), 1);
    }

    #[cfg_attr(
        not(windows),
        ignore = "store writes need the Win32 byte-range lock (see `sys`)"
    )]
    #[test]
    fn list_needle_is_ascii_case_insensitive() {
        let dir = TestDir::new("needle");
        let path = dir.file("store");
        let mut store = Store::create(&path, OPS).unwrap();
        let key = store.unlock(PASS);
        for name in [&b"GitHub"[..], b"gitlab", b"Mail", b"totp32/github"] {
            store
                .insert(&key, &Entry::new(name, b"x").unwrap())
                .unwrap();
        }
        let names = |needle: Option<&[u8]>| -> Vec<Vec<u8>> {
            store
                .list(&key, needle)
                .unwrap()
                .iter()
                .map(|k| k.to_vec())
                .collect()
        };
        assert_eq!(names(None).len(), 4);
        assert_eq!(names(Some(b"")), names(None), "empty needle matches all");
        assert_eq!(
            names(Some(b"GIT")),
            vec![
                b"GitHub".to_vec(),
                b"gitlab".to_vec(),
                b"totp32/github".to_vec()
            ]
        );
        assert_eq!(names(Some(b"mail")), vec![b"Mail".to_vec()]);
        assert!(names(Some(b"nope")).is_empty());
        // A needle longer than any key never matches and never panics.
        assert!(names(Some(&vec![b'z'; 300])).is_empty());
    }

    #[test]
    fn ascii_contains_matches_std_semantics() {
        assert!(ascii_contains(b"abc", b""));
        assert!(ascii_contains(b"abc", b"ABC"));
        assert!(ascii_contains(b"ABC", b"abc"));
        assert!(ascii_contains(b"xxABCxx", b"abc"));
        assert!(!ascii_contains(b"abc", b"abcd"));
        assert!(!ascii_contains(b"", b"a"));
        // Non-ASCII is folded byte-wise only (deviation D5).
        assert!(!ascii_contains("Ünïcode".as_bytes(), "ünïcode".as_bytes()));
    }

    /// The hard interop test: a store laid out byte-for-byte like the Linux
    /// binary writes it must parse, and every offset must be where PROJECT.md
    /// says it is.
    #[test]
    fn hand_built_upstream_fixture_parses() {
        let dir = TestDir::new("fixture");
        let path = dir.file("upstream.secret");
        let header = Header::new(master_00_1f(), 10_000);
        let secret = b"s3cr3t!";
        let key = write_fixture(&path, &header, &[(b"me5@domain.com", secret)]);

        let raw = std::fs::read(&path).unwrap();
        assert_eq!(raw.len(), 2 * BLOCK, "header block + one entry block");

        // --- block 0 -------------------------------------------------------
        assert_eq!(raw[0], 0, "version at [0]");
        assert_eq!(&raw[1..33], &master_00_1f(), "master key at [1..33]");
        assert_eq!(
            &raw[33..41],
            &10_000u64.to_le_bytes(),
            "opslimit at [33..41]"
        );
        assert!(
            raw[41..512].iter().all(|&b| b == 0),
            "header padding is zero"
        );

        // --- block 1: 36-byte secretbox header, then 476-byte plaintext -----
        let block = &raw[BLOCK..2 * BLOCK];
        let plain = hydrogen_sys::secretbox_decrypt(
            block,
            format::SECRETBOX_MSG_ID,
            &format::CTX_SECRET,
            key.as_bytes(),
        )
        .expect("the derived store key must open the entry");
        assert_eq!(plain.len(), format::ENTRY_PLAINTEXT);
        assert_eq!(&plain[0..2], &(secret.len() as u16).to_le_bytes());
        assert_eq!(
            &plain[2..16],
            b"me5@domain.com",
            "key right after the length"
        );
        assert_eq!(plain[16], 0, "NUL separator after the key");
        assert_eq!(&plain[17..17 + secret.len()], secret);
        assert_eq!(
            2 + b"me5@domain.com".len() + 1 + secret.len(),
            17 + secret.len(),
            "plaintext layout: length, key, NUL, secret"
        );

        // --- and through the public API ------------------------------------
        let store = Store::open(&path).unwrap();
        assert_eq!(store.opslimit(), 10_000);
        let store_key = store.unlock(PASS);
        assert_eq!(
            store_key.as_bytes(),
            key.as_bytes(),
            "unlock must reproduce the fixture key"
        );
        let entry = store.require(&store_key, b"me5@domain.com").unwrap();
        assert_eq!(entry.secret(), secret);
        assert_eq!(entry.key(), b"me5@domain.com");
        assert_eq!(
            store.list(&store_key, Some(b"DOMAIN")).unwrap().len(),
            1,
            "needle folding over a fixture entry"
        );
    }

    #[test]
    fn fixture_with_a_binary_secret_and_maximum_key() {
        let dir = TestDir::new("fixture-binary");
        let path = dir.file("upstream.secret");
        let header = Header::new(master_00_1f(), 10_000);
        let name = vec![b'k'; format::KEY_MAX];
        let secret: Vec<u8> = (0..=255u8).cycle().take(200).collect();
        let key = write_fixture(&path, &header, &[(&name, &secret)]);

        let store = Store::open(&path).unwrap();
        let store_key = store.unlock(PASS);
        assert_eq!(store_key.as_bytes(), key.as_bytes());
        let entry = store.require(&store_key, &name).unwrap();
        assert_eq!(entry.secret(), &secret[..]);
    }

    #[test]
    fn default_path_prefers_the_environment() {
        use std::ffi::OsStr;
        let home = OsStr::new(r"C:\Users\test");
        assert_eq!(
            default_path_from(Some(OsStr::new(r"D:\store")), Some(home)).unwrap(),
            PathBuf::from(r"D:\store")
        );
        assert_eq!(
            default_path_from(Some(OsStr::new("")), Some(home)).unwrap(),
            PathBuf::from(home).join(DEFAULT_FILE_NAME)
        );
        assert_eq!(
            default_path_from(None, Some(home)).unwrap(),
            PathBuf::from(home).join(DEFAULT_FILE_NAME)
        );
        assert!(matches!(
            default_path_from(None, None),
            Err(Error::NoStorePath)
        ));
        assert!(matches!(
            default_path_from(Some(OsStr::new("")), Some(OsStr::new(""))),
            Err(Error::NoStorePath)
        ));
    }

    /// SECURITY-R4 R4-03 / V1-ACCEPTANCE S3: a device path used to wedge every
    /// binary forever with no diagnostic. `SECRET_STORE=CON` (or `--store CON`) is
    /// now a typed refusal, and every ordinary path still works.
    #[test]
    fn r4_03_device_paths_are_refused_before_the_open() {
        use std::ffi::OsStr;
        // The environment path: the same place `default_path()` resolves it.
        for device in [
            "CON",
            "con",
            "NUL",
            "COM1",
            "LPT9",
            r"C:\tmp\CON",
            r"D:\x\NUL.dat",
        ] {
            let error = default_path_from(Some(OsStr::new(device)), None)
                .expect_err("a device is not a store");
            assert!(
                matches!(error, Error::DevicePath { .. }),
                "{device}: {error:?}"
            );
        }
        // The device namespace, in both spellings.
        for device in [r"\\.\pipe\wsecret", r"\\.\CON", "//./pipe/wsecret"] {
            assert!(
                matches!(
                    validate_path(Path::new(device)),
                    Err(Error::DevicePath { .. })
                ),
                "{device} must be refused"
            );
        }
        // Ordinary paths, including the upstream default and a UNC share.
        for ok in [
            r"C:\Users\me\.secret",
            r"\\server\share\.secret",
            "relative/store",
            "/home/me/.secret",
            r"C:\tmp\CONSOLE",
            r"C:\tmp\NUL2",
        ] {
            assert!(
                validate_path(Path::new(ok)).is_ok(),
                "{ok} must be accepted"
            );
        }
        // …and the real open refuses too, so `--store CON` cannot reach CreateFileW.
        let error = Store::open("CON").expect_err("open must refuse a device");
        assert!(matches!(error, Error::DevicePath { .. }), "{error:?}");
        let error = Store::create("NUL", OPS).expect_err("create must refuse a device");
        assert!(matches!(error, Error::DevicePath { .. }), "{error:?}");
    }

    /// SECURITY-R4 R4-04: the store-level accessor the CLI and the app call before
    /// prompting — a `2^64-1` header is refused without deriving anything.
    #[test]
    fn r4_04_the_store_refuses_a_kdf_budget_overrun_before_deriving() {
        let dir = TestDir::new("kdf-budget");
        let path = dir.file("store");
        let store = Store::create(&path, OPS).unwrap();
        assert!(store
            .check_kdf_budget(Some(format::DEFAULT_KDF_BUDGET))
            .is_ok());
        drop(store);

        // Patch the header the way an attacker with write access would.
        let mut raw = std::fs::read(&path).unwrap();
        raw[format::HEADER_OPSLIMIT_OFFSET..format::HEADER_USED]
            .copy_from_slice(&u64::MAX.to_le_bytes());
        std::fs::write(&path, &raw).unwrap();
        let store = Store::open(&path).unwrap();
        assert_eq!(store.opslimit(), u64::MAX);
        assert!(matches!(
            store.check_kdf_budget(Some(format::DEFAULT_KDF_BUDGET)),
            Err(Error::OpslimitTooSlow { .. })
        ));
        // No budget, no refusal: the caller asked for it explicitly.
        assert!(store.check_kdf_budget(None).is_ok());
        // R4-05: the header's deviation from the default is visible here too.
        assert!(store.opslimit_warning().is_some());
        drop(store);
    }

    #[test]
    fn debug_redacts_the_master_key() {
        let dir = TestDir::new("debug");
        let path = dir.file("store");
        let store = Store::create(&path, OPS).unwrap();
        let text = format!("{store:?}");
        assert!(text.contains("redacted"));
        assert!(!text.contains(&format!("{:?}", store.header().master())[1..20]));
    }

    #[cfg(windows)]
    #[test]
    fn a_second_writer_is_refused_while_the_first_is_open() {
        let dir = TestDir::new("exclusive");
        let path = dir.file("store");
        let store = Store::create(&path, OPS).unwrap();
        let err = Store::open_rw(&path).unwrap_err();
        assert!(matches!(err, Error::StoreLocked), "got {err:?}");
        drop(store);
        assert!(Store::open_rw(&path).is_ok());
    }

    /// PROJECT.md §4: open + verify + scan of a 1 000-entry store must take
    /// < 50 ms in release, and a single entry encrypt/decrypt < 1 ms.
    #[test]
    fn scanning_1000_entries_is_fast() {
        let dir = TestDir::new("perf");
        let path = dir.file("store");
        // A realistic iteration count, so the measurement includes the real
        // passphrase-verification cost and not a toy one.
        let header = Header::new(master_00_1f(), format::DEFAULT_OPSLIMIT);
        let key = StoreKey::derive(&header, PASS);

        // Build the file directly (1000 encrypted blocks) so the measurement is
        // about opening and scanning, not about 1000 quadratic inserts.
        {
            let mut file = File::create(&path).unwrap();
            file.write_all(&header.to_block()[..]).unwrap();
            for i in 0..1000usize {
                let entry = Entry::new(
                    format!("key-{i:04}").as_bytes(),
                    format!("secret-{i:04}").as_bytes(),
                )
                .unwrap();
                let plain = entry.encode().unwrap();
                let cipher = hydrogen_sys::secretbox_encrypt(
                    &plain,
                    format::SECRETBOX_MSG_ID,
                    &format::CTX_SECRET,
                    key.as_bytes(),
                );
                file.write_all(&cipher).unwrap();
            }
        }
        assert_eq!(std::fs::metadata(&path).unwrap().len(), BLOCK as u64 * 1001);

        // Warm the OS cache and the library once, so the measurement is stable.
        assert_eq!(
            Store::open(&path).unwrap().list(&key, None).unwrap().len(),
            1000
        );

        // --- the PROJECT.md target: open + verify + scan --------------------
        let started = Instant::now();
        let store = Store::open(&path).unwrap();
        let store_key = store.unlock(PASS);
        let names = store.list(&store_key, None).unwrap();
        let open_scan = started.elapsed();
        assert_eq!(names.len(), 1000);

        // --- scan only ------------------------------------------------------
        let started = Instant::now();
        let names = store.list(&store_key, None).unwrap();
        let scan = started.elapsed();

        // --- worst-case single lookup (the last block) ----------------------
        let started = Instant::now();
        let found = store.require(&store_key, b"key-0999").unwrap();
        let single = started.elapsed();

        // --- one entry encrypt/decrypt round trip ---------------------------
        let entry = Entry::new(b"bench", b"benchmark-secret").unwrap();
        let started = Instant::now();
        let plain = entry.encode().unwrap();
        let cipher = hydrogen_sys::secretbox_encrypt(
            &plain,
            format::SECRETBOX_MSG_ID,
            &format::CTX_SECRET,
            store_key.as_bytes(),
        );
        let back = Entry::decode(
            &hydrogen_sys::secretbox_decrypt(
                &cipher,
                format::SECRETBOX_MSG_ID,
                &format::CTX_SECRET,
                store_key.as_bytes(),
            )
            .unwrap(),
        )
        .unwrap();
        let round_trip = started.elapsed();
        assert_eq!(back.secret(), b"benchmark-secret");

        assert_eq!(names.len(), 1000);
        assert_eq!(found.secret(), b"secret-0999");
        println!(
            "1000 entries: open+unlock+scan {open_scan:?}, scan {scan:?}, worst-case lookup {single:?}, entry round trip {round_trip:?} (profile={})",
            if cfg!(debug_assertions) {
                "debug"
            } else {
                "release"
            }
        );

        // Generous by design: the target is 50 ms in release, but a debug build
        // is ~10x slower and CI machines vary, so only release is held to it.
        let budget = if cfg!(debug_assertions) {
            Duration::from_millis(750)
        } else {
            Duration::from_millis(50)
        };
        assert!(
            open_scan < budget,
            "open+unlock+scan of 1000 entries took {open_scan:?}, budget {budget:?}"
        );
        assert!(
            scan < budget,
            "scanning 1000 entries took {scan:?}, budget {budget:?}"
        );
        assert!(
            single < budget,
            "single lookup over 1000 entries took {single:?}, budget {budget:?}"
        );
        // SECURITY-R5 CS-7: this used to be unconditional although it is a
        // release-only budget (a debug build is ~10x slower, like the others above).
        // A single entry round trip is two secretbox calls; only the shipped profile
        // is held to 1 ms.
        if !cfg!(debug_assertions) {
            assert!(
                round_trip < Duration::from_millis(1),
                "one entry encrypt+decrypt took {round_trip:?}, budget 1ms"
            );
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn writes_report_unsupported_off_windows() {
        let dir = TestDir::new("unsupported");
        let path = dir.file("store");
        let mut store = Store::create(&path, OPS).unwrap();
        let key = store.unlock(PASS);
        let err = store
            .insert(&key, &Entry::new(b"k", b"v").unwrap())
            .unwrap_err();
        assert!(matches!(err, Error::Unsupported(_)), "got {err:?}");
        // Reading and creating still work, so a store made on Windows stays
        // readable here.
        assert_eq!(store.count(&key).unwrap(), 0);
    }
}
