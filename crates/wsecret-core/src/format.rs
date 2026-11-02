//! The store file format: 512-byte blocks, exactly as `angt/secret` writes them.
//!
//! ```text
//! block 0 (plaintext header, 512 B):
//!   [0]       version          = 0
//!   [1..33]   master key       32 B random, PLAINTEXT (this is what makes the file shareable)
//!   [33..41]  opslimit         u64 LE, default 10000 (init argument)
//!   [41..512] zero
//! block N (encrypted entry, 512 B):
//!   [0..36]   secretbox header: 20 B SIV + 16 B MAC
//!   [36..512] ciphertext       = 476 B plaintext
//! plaintext (476 B):
//!   [0..2]    secret length    u16 LE
//!   [2..]     key (UTF-8, no NUL) + NUL + secret bytes + random filler to 476
//! ```
//!
//! Nothing else is in the file: no counts, no metadata, no footer. A trailing
//! partial block (a torn write) is ignored by every reader, including upstream.

use std::fmt;
use std::time::Duration;

use crate::error::{Error, Result};
use crate::zeroize::Zeroizing;

/// Size of one store block, in bytes.
pub const BLOCK: usize = 512;

/// The only store version this build understands.
pub const VERSION: u8 = 0;

/// Size of the plaintext master key in the header.
pub const MASTER_KEYBYTES: usize = 32;

/// Size of the little-endian `u64` iteration count in the header.
pub const OPSLIMIT_BYTES: usize = 8;

/// Size of a derived key (`hydro_pwhash_MASTERKEYBYTES`, also the secretbox key size).
pub const PWHASH_KEYBYTES: usize = hydrogen_sys::PWHASH_MASTERKEYBYTES;

/// Offset of the version byte inside block 0.
pub const HEADER_VERSION_OFFSET: usize = 0;

/// Offset of the plaintext master key inside block 0.
pub const HEADER_MASTER_OFFSET: usize = 1;

/// Offset of the little-endian opslimit inside block 0.
pub const HEADER_OPSLIMIT_OFFSET: usize = HEADER_MASTER_OFFSET + MASTER_KEYBYTES;

/// Number of header bytes that are meaningful; `[41..512]` is zero.
pub const HEADER_USED: usize = HEADER_OPSLIMIT_OFFSET + OPSLIMIT_BYTES;

/// Secretbox overhead per message: 20-byte SIV + 16-byte MAC.
pub const SECRETBOX_HEADERBYTES: usize = hydrogen_sys::SECRETBOX_HEADERBYTES;

/// Size of the secretbox plaintext of one entry (512 - 36 = 476).
pub const ENTRY_PLAINTEXT: usize = BLOCK - SECRETBOX_HEADERBYTES;

/// Size of the `u16` little-endian secret length inside the entry plaintext.
pub const SECRET_LEN_BYTES: usize = 2;

/// Size of the key/NUL/secret/filler area (476 - 2 = 474).
pub const ENTRY_MSG: usize = ENTRY_PLAINTEXT - SECRET_LEN_BYTES;

/// Maximum key-name length in bytes (upstream `S_KEYLENMAX`).
pub const KEY_MAX: usize = 255;

/// Number of characters a generated/derived password has at most
/// (upstream `S_PWDGENLEN`).
pub const PWD_LEN: usize = 25;

/// Default iteration count for `init` (upstream default argument).
pub const DEFAULT_OPSLIMIT: u64 = 10_000;

/// Minimum iteration count accepted by `init` (upstream `argz_ull.min`).
///
/// This is exactly upstream's floor (`argz_ull opslimit.min = 100`), so no store
/// upstream can create is refused here. There is deliberately **no** floor-free
/// path: `0`/`1` would silently downgrade the KDF to microseconds per passphrase
/// guess (SECURITY-R1 H-01).
///
/// Note the residual, which is parity-forced and cannot be fixed without breaking
/// interop: because the floor is 100, an attacker who can swap the store file can
/// still pick `opslimit = 100` (100× cheaper than the default 10 000). The floor
/// blocks the *downgrade to nothing*, not every downgrade.
pub const MIN_OPSLIMIT: u64 = 100;

/// Iteration count above which the KDF is slow enough to be worth a warning.
///
/// ~2.8 s on the reference machine. Upstream accepts any `u64 >= 100` with no
/// ceiling (`argz_ull` has no `.max`), so a store created by
/// `secret init opslimit 50000000` is legitimate and **must** open here
/// (REVIEW-R2 R2-1). It is also the shared upstream denial of service, so a value
/// above this threshold prints one warning instead of being refused.
pub const WARN_OPSLIMIT: u64 = 1 << 24;

/// The ceiling an **unattended** caller applies unless it is configured otherwise
/// (the session helper's `max_opslimit` policy knob, REVIEW-R2 R2-1).
///
/// The header parser itself has no ceiling — parity with upstream — so this is a
/// policy value, not a format rule. 2^24 is ~3 s here: enough for any realistic
/// `init` argument, small enough that a hostile header cannot wedge a logon
/// helper that nobody is watching.
pub const DEFAULT_MAX_OPSLIMIT: u64 = WARN_OPSLIMIT;

/// Measured cost of **one** libhydrogen `pwhash` (Gimli) iteration on the
/// reference machine: 152 ns.
///
/// Measured with the shipped `wsecret.exe` on the ARM64 box the v1 acceptance
/// numbers were taken on (1.52 ms per 10 000 iterations, i.e. the default store,
/// and 7.6 s for `opslimit = 50 000 000`). The KDF is a plain iteration count with
/// no memory hardness, so the cost is linear and this constant is enough to turn an
/// `opslimit` from an attacker-writable header into a wall-clock estimate.
///
/// Used only to decide whether to *refuse* a store before deriving a key
/// (SECURITY-R4 R4-04 / deviation D19); it is never used to weaken anything.
pub const KDF_NANOS_PER_ITERATION: u64 = 152;

/// Default wall-clock budget for one key derivation, for callers that face a
/// human (the CLI and the app).
///
/// 60 s is ~394 million iterations at [`KDF_NANOS_PER_ITERATION`]: far above every
/// realistic store (the upstream default is 10 000, the documented big example is
/// 50 000 000 = 7.6 s) and far below the ~584 years an `opslimit = 2^64-1` header
/// asks for. The point is that the refusal happens *before* the derivation starts,
/// so a hostile header costs a file read, not a hang.
pub const DEFAULT_KDF_BUDGET: Duration = Duration::from_secs(60);

/// The largest `opslimit` whose estimated derivation still fits in `budget`.
///
/// Exposed for `--help`-style text and for tests; a budget of zero means "nothing
/// fits".
pub fn kdf_budget_opslimit(budget: Duration) -> u64 {
    let per = u128::from(KDF_NANOS_PER_ITERATION);
    if per == 0 {
        return u64::MAX;
    }
    u64::try_from(budget.as_nanos() / per).unwrap_or(u64::MAX)
}

/// The estimated wall-clock time the KDF needs for `opslimit` iterations.
///
/// Saturating: `u64::MAX` iterations report ~584 years rather than wrapping to a
/// small number (which would defeat the check).
pub fn estimated_kdf_time(opslimit: u64) -> Duration {
    Duration::from_nanos(opslimit.saturating_mul(KDF_NANOS_PER_ITERATION))
}

/// Refuse an `opslimit` whose estimated derivation exceeds `budget`.
///
/// `None` means "no time budget" (the caller configured an explicit numeric
/// ceiling instead, or asked for no limit at all). This is a *policy* check like
/// [`Header::check_ceiling`]: the parser keeps accepting every upstream-legal value
/// (REVIEW-R2 R2-1), and the refusal happens before any key is derived.
pub fn check_kdf_budget(opslimit: u64, budget: Option<Duration>) -> Result<()> {
    let Some(budget) = budget else {
        return Ok(());
    };
    if estimated_kdf_time(opslimit) > budget {
        return Err(Error::OpslimitTooSlow {
            opslimit,
            budget_secs: budget.as_secs(),
        });
    }
    Ok(())
}

/// The one-line warning printed when a store's `opslimit` is **not** the upstream
/// default of 10 000, or `None` when it is.
///
/// SECURITY-R4 R4-05: a header edit that turns `opslimit 10000` into `100` makes the
/// correct passphrase decrypt nothing — an empty vault with exit 0 and no warning,
/// which is exactly the confusion a tampered store (sync client, backup, malware)
/// relies on. So *any* deviation from the default is now announced on stderr:
///
/// * below the default: a loud `warning:`, because that is the direction that makes
///   offline guessing cheaper and is never what a user meant to do;
/// * above [`WARN_OPSLIMIT`]: the existing "every unlock will take a long time";
/// * in between: a quieter `note:`, because a deliberate `init 20000` is legitimate
///   and upstream accepts it.
///
/// Returned as a string so every front end (CLI stderr, session log, app status)
/// can print the same words once, without this crate knowing about terminals.
pub fn opslimit_warning(opslimit: u64) -> Option<String> {
    if opslimit == DEFAULT_OPSLIMIT {
        return None;
    }
    if opslimit < DEFAULT_OPSLIMIT {
        let cheaper = DEFAULT_OPSLIMIT / opslimit.max(1);
        return Some(format!(
            "warning: this store's opslimit is {opslimit}, below the default {DEFAULT_OPSLIMIT}; \
             every passphrase guess is about {cheaper}x cheaper for anyone who steals the file. If \
             you did not choose this value, treat the store as tampered with: restore a backup and \
             do not store new secrets in it until you have"
        ));
    }
    if opslimit > WARN_OPSLIMIT {
        return Some(format!(
            "warning: this store's opslimit is {opslimit}, above {WARN_OPSLIMIT}; every unlock will \
             take a long time (that is the store's own setting, and upstream accepts it too)"
        ));
    }
    Some(format!(
        "note: this store's opslimit is {opslimit}, not the default {DEFAULT_OPSLIMIT} (that is the \
         store's own setting, and upstream accepts it too)"
    ))
}

/// Secretbox message id; upstream always passes 0.
pub const SECRETBOX_MSG_ID: u64 = 0;

/// Key-derivation context for the store key: the 8-byte NUL-padded `"MASTER"`.
pub const CTX_MASTER: [u8; 8] = *b"MASTER\0\0";

/// Secretbox context for entries: the 8-byte NUL-padded `"SECRET"`.
pub const CTX_SECRET: [u8; 8] = *b"SECRET\0\0";

/// Key-derivation context for `pass`: the 8-byte NUL-padded `"PASSWD"`.
pub const CTX_PASSWD: [u8; 8] = *b"PASSWD\0\0";

/// Prefix that marks a deleted entry (whose slot the next write reuses).
pub const DELETED_PREFIX: &[u8] = b"DELETED:";

/// The plaintext header of block 0.
///
/// The master key is public by design (it is what makes a store shareable), but
/// it is still held in a [`Zeroizing`] buffer so that copies of the header do not
/// linger in freed memory, and its [`fmt::Debug`] is redacted.
pub struct Header {
    version: u8,
    master: Zeroizing<[u8; MASTER_KEYBYTES]>,
    opslimit: u64,
}

impl Header {
    /// Build a header around an existing master key (used by tests and fixtures).
    pub fn new(master: [u8; MASTER_KEYBYTES], opslimit: u64) -> Self {
        Header {
            version: VERSION,
            master: Zeroizing::new(master),
            opslimit,
        }
    }

    /// Build a header with a fresh random master key.
    pub fn generate(opslimit: u64) -> Self {
        crate::init();
        let mut master = Zeroizing::new([0u8; MASTER_KEYBYTES]);
        hydrogen_sys::random_buf(&mut master[..]);
        Header {
            version: VERSION,
            master,
            opslimit,
        }
    }

    /// Parse block 0. `block` may be longer than [`BLOCK`]; only the first block
    /// is read. `[HEADER_USED..BLOCK]` is not required to be zero (upstream never
    /// checks it, and being liberal here keeps foreign stores readable).
    pub fn parse(block: &[u8]) -> Result<Self> {
        if block.len() < BLOCK {
            return Err(Error::StoreTruncated);
        }
        let version = block[HEADER_VERSION_OFFSET];
        if version != VERSION {
            return Err(Error::UnknownVersion(version));
        }
        let mut master = Zeroizing::new([0u8; MASTER_KEYBYTES]);
        master.copy_from_slice(&block[HEADER_MASTER_OFFSET..HEADER_OPSLIMIT_OFFSET]);
        let opslimit_bytes: [u8; OPSLIMIT_BYTES] = block[HEADER_OPSLIMIT_OFFSET..HEADER_USED]
            .try_into()
            .map_err(|_| Error::StoreTruncated)?;
        let opslimit = u64::from_le_bytes(opslimit_bytes);
        // The header is attacker-writable (SECURITY-R1 H-01), so the *floor* is
        // enforced here: `0`/`1` would turn the KDF into a microsecond-per-guess
        // downgrade. The floor is exactly upstream's, so no upstream store is
        // refused.
        //
        // There is deliberately **no ceiling**: upstream's `argz_ull opslimit` has
        // no `.max`, so `secret init opslimit 50000000` produces a legitimate store
        // that must open here (REVIEW-R2 R2-1). An unattended caller applies its
        // own ceiling with [`Header::check_ceiling`]; an interactive one warns
        // ([`opslimit_warning`]).
        if opslimit < MIN_OPSLIMIT {
            return Err(Error::OpslimitTooSmall(MIN_OPSLIMIT));
        }
        Ok(Header {
            version,
            master,
            opslimit,
        })
    }

    /// Refuse a header whose `opslimit` is above `max` (a policy ceiling, not a
    /// format rule — see [`DEFAULT_MAX_OPSLIMIT`]).
    ///
    /// `None` means "no ceiling", which is what an interactive front end uses:
    /// the value is the store owner's own choice and upstream accepts it.
    pub fn check_ceiling(&self, max: Option<u64>) -> Result<()> {
        match max {
            Some(max) if self.opslimit > max => Err(Error::OpslimitTooBig(max)),
            _ => Ok(()),
        }
    }

    /// The warning to print for this header, if its `opslimit` is not the default.
    pub fn warning(&self) -> Option<String> {
        opslimit_warning(self.opslimit)
    }

    /// Refuse this header if its estimated derivation exceeds `budget`
    /// (SECURITY-R4 R4-04, deviation D19).
    pub fn check_budget(&self, budget: Option<Duration>) -> Result<()> {
        check_kdf_budget(self.opslimit, budget)
    }

    /// Serialise to the 512-byte block 0, with `[HEADER_USED..]` zeroed.
    pub fn to_block(&self) -> Zeroizing<[u8; BLOCK]> {
        let mut block = Zeroizing::new([0u8; BLOCK]);
        block[HEADER_VERSION_OFFSET] = self.version;
        block[HEADER_MASTER_OFFSET..HEADER_OPSLIMIT_OFFSET].copy_from_slice(&self.master[..]);
        block[HEADER_OPSLIMIT_OFFSET..HEADER_USED].copy_from_slice(&self.opslimit.to_le_bytes());
        block
    }

    /// The format version byte (always [`VERSION`] for a header we produced).
    pub fn version(&self) -> u8 {
        self.version
    }

    /// The plaintext master key.
    pub fn master(&self) -> &[u8; MASTER_KEYBYTES] {
        &self.master
    }

    /// The iteration count used for key derivation.
    pub fn opslimit(&self) -> u64 {
        self.opslimit
    }
}

impl Clone for Header {
    fn clone(&self) -> Self {
        Header {
            version: self.version,
            master: self.master.clone(),
            opslimit: self.opslimit,
        }
    }
}

impl fmt::Debug for Header {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Header")
            .field("version", &self.version)
            .field("master", &"<redacted>")
            .field("opslimit", &self.opslimit)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    fn master_00_1f() -> [u8; 32] {
        let mut m = [0u8; 32];
        for (i, b) in m.iter_mut().enumerate() {
            *b = i as u8;
        }
        m
    }

    #[test]
    fn layout_constants_match_project_contract() {
        assert_eq!(BLOCK, 512);
        assert_eq!(ENTRY_PLAINTEXT, 476);
        assert_eq!(ENTRY_MSG, 474);
        assert_eq!(SECRETBOX_HEADERBYTES, 36);
        assert_eq!(KEY_MAX, 255);
        assert_eq!(PWD_LEN, 25);
        assert_eq!(HEADER_MASTER_OFFSET, 1);
        assert_eq!(HEADER_OPSLIMIT_OFFSET, 33);
        assert_eq!(HEADER_USED, 41);
        assert_eq!(PWHASH_KEYBYTES, MASTER_KEYBYTES);
        assert_eq!(PWHASH_KEYBYTES, hydrogen_sys::SECRETBOX_KEYBYTES);
        assert_eq!(DEFAULT_OPSLIMIT, 10_000);
        assert_eq!(MIN_OPSLIMIT, 100);
        assert_eq!(WARN_OPSLIMIT, 16_777_216);
        assert_eq!(DEFAULT_MAX_OPSLIMIT, WARN_OPSLIMIT);
        const { assert!(DEFAULT_MAX_OPSLIMIT > DEFAULT_OPSLIMIT) };
        assert_eq!(SECRETBOX_MSG_ID, 0);
    }

    #[test]
    fn contexts_are_nul_padded_eight_byte_strings() {
        assert_eq!(&CTX_MASTER, b"MASTER\0\0");
        assert_eq!(&CTX_SECRET, b"SECRET\0\0");
        assert_eq!(&CTX_PASSWD, b"PASSWD\0\0");
        assert_eq!(CTX_MASTER.len(), hydrogen_sys::PWHASH_CONTEXTBYTES);
        assert_eq!(CTX_SECRET.len(), hydrogen_sys::SECRETBOX_CONTEXTBYTES);
    }

    #[test]
    fn header_offsets_are_exact() {
        let h = Header::new(master_00_1f(), 10_000);
        let block = h.to_block();
        assert_eq!(block.len(), BLOCK);
        assert_eq!(block[0], 0, "version at offset 0");
        assert_eq!(&block[1..33], &master_00_1f(), "master at [1..33]");
        assert_eq!(
            &block[33..41],
            &10_000u64.to_le_bytes(),
            "opslimit u64 LE at [33..41]"
        );
        assert!(
            block[41..].iter().all(|&b| b == 0),
            "rest of the header block is zero"
        );
    }

    #[test]
    fn header_round_trips() {
        let h = Header::new(master_00_1f(), 12_345);
        let parsed = Header::parse(&h.to_block()[..]).unwrap();
        assert_eq!(parsed.version(), 0);
        assert_eq!(parsed.master(), &master_00_1f());
        assert_eq!(parsed.opslimit(), 12_345);
    }

    #[test]
    fn generated_header_has_a_random_master_and_the_right_opslimit() {
        let a = Header::generate(100);
        let b = Header::generate(100);
        assert_ne!(a.master(), b.master());
        assert_eq!(a.opslimit(), 100);
        assert!(a.master().iter().any(|&x| x != 0));
    }

    #[test]
    fn header_rejects_short_input_and_unknown_version() {
        assert!(matches!(
            Header::parse(&[0u8; 511]),
            Err(Error::StoreTruncated)
        ));
        let mut block = [0u8; BLOCK];
        block[0] = 1;
        assert!(matches!(
            Header::parse(&block),
            Err(Error::UnknownVersion(1))
        ));
    }

    /// SECURITY-R1 H-01: the `opslimit` in a swapped store file must not be able
    /// to downgrade the KDF to microseconds (0/1).
    #[test]
    fn sec_r1_h01_rejects_a_hostile_opslimit() {
        let mut block = [0u8; BLOCK];
        block[HEADER_MASTER_OFFSET..HEADER_OPSLIMIT_OFFSET].copy_from_slice(&master_00_1f());

        for tiny in [0u64, 1, 2, MIN_OPSLIMIT - 1] {
            block[HEADER_OPSLIMIT_OFFSET..HEADER_USED].copy_from_slice(&tiny.to_le_bytes());
            assert!(
                matches!(Header::parse(&block), Err(Error::OpslimitTooSmall(100))),
                "opslimit {tiny} must be refused"
            );
        }

        // Every legitimate value still parses, including both bounds.
        for ok in [MIN_OPSLIMIT, DEFAULT_OPSLIMIT, WARN_OPSLIMIT] {
            block[HEADER_OPSLIMIT_OFFSET..HEADER_USED].copy_from_slice(&ok.to_le_bytes());
            assert_eq!(Header::parse(&block).unwrap().opslimit(), ok);
        }
    }

    /// REVIEW-R2 R2-1: upstream's `argz_ull opslimit` has `.min = 100` and no
    /// `.max`, so `secret init opslimit 50000000` creates a *legitimate* store.
    /// The header parser must accept it (the validator is asserted here; a 5e7
    /// derivation is never run).
    #[test]
    fn r2_1_the_header_parser_accepts_an_upstream_opslimit_above_the_warn_threshold() {
        let mut block = [0u8; BLOCK];
        block[HEADER_MASTER_OFFSET..HEADER_OPSLIMIT_OFFSET].copy_from_slice(&master_00_1f());
        for ok in [
            50_000_000u64,
            WARN_OPSLIMIT + 1,
            u32::MAX as u64,
            u64::MAX, // the 2^64-1 hang is now the *policy* ceiling's job
        ] {
            block[HEADER_OPSLIMIT_OFFSET..HEADER_USED].copy_from_slice(&ok.to_le_bytes());
            let parsed = Header::parse(&block).expect("no ceiling in the parser");
            assert_eq!(parsed.opslimit(), ok);
        }
    }

    /// REVIEW-R2 R2-1 + SECURITY-R4 R4-05: a store whose `opslimit` is not the
    /// upstream default says so, and the direction matters.
    ///
    /// R2-1 pinned "warn above 2^24, silent at or below it". R4-05 showed why that
    /// is not enough: a header edit `10000 -> 100` makes the correct passphrase
    /// decrypt nothing (an empty vault, exit 0, no warning), so *every* deviation
    /// from the default is now announced. The above-threshold wording is unchanged.
    #[test]
    fn r2_1_r4_05_any_non_default_opslimit_is_announced() {
        // The default is silent: an untouched store must not chatter.
        assert!(opslimit_warning(DEFAULT_OPSLIMIT).is_none());

        // Below the default is the loud direction (cheaper offline guessing).
        for low in [MIN_OPSLIMIT, 101, 9_999] {
            let warning = opslimit_warning(low).expect("below the default must warn");
            assert!(warning.starts_with("warning: "), "{warning}");
            assert!(warning.contains(&low.to_string()), "{warning}");
            assert!(warning.contains("tampered"), "{warning}");
        }

        // Above the warning threshold: R2-1's wording, unchanged.
        let warning = opslimit_warning(WARN_OPSLIMIT + 1).expect("above the threshold");
        assert!(warning.starts_with("warning: "), "{warning}");
        assert!(warning.contains("16777217"), "{warning}");
        let big = opslimit_warning(50_000_000).expect("the upstream case");
        assert!(big.contains("50000000"), "{big}");

        // Between the default and the warning threshold: a quieter note.
        let note = opslimit_warning(DEFAULT_OPSLIMIT + 1).expect("still not the default");
        assert!(note.starts_with("note: "), "{note}");
        assert!(note.contains("10001"), "{note}");

        // The header carries the same answer, so callers do not re-derive it.
        let slow = Header::new(master_00_1f(), 50_000_000);
        assert!(slow.warning().is_some());
        assert!(Header::new(master_00_1f(), DEFAULT_OPSLIMIT)
            .warning()
            .is_none());
    }

    /// SECURITY-R4 R4-04 / deviation D19: the KDF cost is linear and was measured
    /// at 152 ns per iteration, so an `opslimit` from an attacker-writable header
    /// can be turned into a wall-clock estimate *before* deriving anything.
    #[test]
    fn r4_04_the_kdf_cost_estimate_is_linear_and_saturating() {
        assert_eq!(KDF_NANOS_PER_ITERATION, 152);
        assert_eq!(DEFAULT_KDF_BUDGET, Duration::from_secs(60));
        assert_eq!(
            estimated_kdf_time(DEFAULT_OPSLIMIT),
            Duration::from_micros(1_520)
        );
        assert_eq!(estimated_kdf_time(50_000_000), Duration::from_millis(7_600));
        // 2^64-1 iterations: ~584 years, not a wrapped small number.
        let hostile = estimated_kdf_time(u64::MAX);
        assert!(hostile.as_secs() > 1_000_000_000, "{hostile:?}");
        // The budget in iterations is what --help can quote.
        assert_eq!(kdf_budget_opslimit(DEFAULT_KDF_BUDGET), 394_736_842);
        assert_eq!(kdf_budget_opslimit(Duration::ZERO), 0);
    }

    /// SECURITY-R4 R4-04 / V1-ACCEPTANCE S4: `2^64-1` is refused in microseconds,
    /// the upstream-legal 50 000 000 store passes, and `None` disables the check
    /// (the caller asked for no limit).
    #[test]
    fn r4_04_a_hostile_opslimit_is_refused_and_a_slow_but_legal_one_passes() {
        let hostile = Header::new(master_00_1f(), u64::MAX);
        let error = hostile
            .check_budget(Some(DEFAULT_KDF_BUDGET))
            .expect_err("2^64-1 must be refused before deriving");
        assert!(matches!(
            error,
            Error::OpslimitTooSlow {
                opslimit: u64::MAX,
                budget_secs: 60
            }
        ));
        let text = error.to_string();
        assert!(text.contains("--max-opslimit"), "actionable: {text}");

        // REVIEW-R2 R2-1: the store upstream creates must still open (7.6 s).
        assert!(Header::new(master_00_1f(), 50_000_000)
            .check_budget(Some(DEFAULT_KDF_BUDGET))
            .is_ok());
        // The default and the warning threshold fit easily.
        for ok in [DEFAULT_OPSLIMIT, WARN_OPSLIMIT] {
            assert!(Header::new(master_00_1f(), ok)
                .check_budget(Some(DEFAULT_KDF_BUDGET))
                .is_ok());
        }
        // No budget: no refusal (an explicit ceiling or "no limit" was asked for).
        assert!(hostile.check_budget(None).is_ok());
    }

    /// REVIEW-R2 R2-1: the opt-in ceiling is a *policy* knob, so a configured
    /// value accepts what the default refuses.
    #[test]
    fn r2_1_the_policy_ceiling_is_opt_in_and_configurable() {
        let header = Header::new(master_00_1f(), 50_000_000);
        assert!(header.check_ceiling(None).is_ok(), "no ceiling by default");
        assert!(matches!(
            header.check_ceiling(Some(1_000)),
            Err(Error::OpslimitTooBig(1_000))
        ));
        assert!(header.check_ceiling(Some(DEFAULT_MAX_OPSLIMIT)).is_err());
        assert!(header.check_ceiling(Some(50_000_000)).is_ok());
        // A default-value store passes the default ceiling.
        assert!(Header::new(master_00_1f(), DEFAULT_OPSLIMIT)
            .check_ceiling(Some(DEFAULT_MAX_OPSLIMIT))
            .is_ok());
    }

    #[test]
    fn header_debug_redacts_the_master_key() {
        let h = Header::new(master_00_1f(), 10_000);
        let text = format!("{h:?}");
        assert!(text.contains("redacted"));
        assert!(text.contains("10000"));
        assert!(!text.contains("0, 1, 2"));
    }
}
