//! Windows Hello key wrapping: the store key behind a per-use Hello gesture.
//!
//! `docs/WINDOWS-HELLO-PLAN.md` §2 (scheme) and `docs/WINDOWS-HELLO-API.md`
//! (the Win32 surface); the frozen format and the resolved ambiguities are
//! recorded in `docs/DEVIATIONS.md` **D40**. The tier wraps the 32-byte store key
//! in an RSA-2048 key of the **Microsoft Passport Key Storage Provider** (the
//! Hello KSP): `NCryptEncrypt` is silent (public-key side), `NCryptDecrypt`
//! demands the Windows Hello gesture (private-key side) — so a same-user process
//! can no longer unwrap the key with a silent `CryptUnprotectData` call, and the
//! wrapped blob is useless off the machine even to someone with the Windows
//! password.
//!
//! # What lives here
//!
//! * the **frozen blob codec** ([`Blob`]) — the sidecar `<store>.unlock.hello`;
//! * the **`ncrypt.dll` externs**, hand-declared ([`platform`]; no `windows`
//!   crate — `docs/DEVIATIONS.md` D8/D9) with non-Windows stubs that report
//!   [`Error::Unsupported`];
//! * the four tier operations over a **parameterised provider name**:
//!   [`enrol`], [`unlock`], [`status`], [`remove`]. Tests run against
//!   [`MS_KEY_STORAGE_PROVIDER`] (the software KSP — silent, no UI, never blocks);
//!   the Hello KSP ([`MS_NGC_KEY_STORAGE_PROVIDER`]) is owner-verified only
//!   (`docs/DEVIATIONS.md` D40).
//!
//! # The per-use gate (owner decision 5)
//!
//! Enrolment is **refused** unless the created key provably demands the Hello
//! gesture on every unwrap: after `NCryptFinalizeKey` (and again before every
//! unwrap) `NgcCacheType` must read back `1`, `PinCacheIsGestureRequired` must
//! read back `1`, and `Key Usage` must not allow key import — otherwise the key
//! is substitutable and the tier is consent theatre (`WINDOWS-HELLO-API.md` §6).
//! There is no consent-only mode. The readback is the load-bearing check; the
//! property *sets* are best-effort (an unknown property cannot be forced onto a
//! foreign KSP, and a KSP that does not honour the gate simply fails the
//! readback). [`GateCheck::Injected`] is the test seam (the [`FakePrompter`]
//! pattern) — production code passes [`GateCheck::RequirePerUse`] only.
//!
//! # Key substitution
//!
//! The blob stores a **public-key fingerprint** (SHA-256 of the exported RSA
//! public blob) taken at enrolment. Every unwrap re-exports the key under the
//! same name and compares: a same-user attacker who recreated `wsecret//<id>`
//! with their own key (`WINDOWS-HELLO-API.md` §6) is detected at unwrap, not
//! silently wrapped around at next enrolment (the gate readback catches that
//! side).
//!
//! # Secrets on disk
//!
//! Nothing sensitive is ever written: the sidecar holds the RSA wrap
//! (ciphertext), the public master key and opslimit (both plaintext in the store
//! header already — `PROJECT.md` §1.1), and the public-key fingerprint. The
//! store key travels only as [`StoreKey`] / [`Zeroizing`] buffers. The custom
//! [`fmt::Debug`] impls print lengths and fingerprints, never bytes.
//!
//! [`FakePrompter`]: crate::store (the seam pattern, `wsecret-session::unlock`)
//! [`fmt::Debug`]: std::fmt::Debug

use std::fmt;
use std::path::{Path, PathBuf};

use wsecret_core::{Header, Store, StoreKey, Zeroizing};

use crate::store;

/// Magic at the head of every `<store>.unlock.hello` blob.
pub const MAGIC: &[u8; 8] = b"WSHELLO\0";

/// The frozen blob version ([`MAGIC`] + this byte is the format's identity).
pub const HELLO_VERSION: u8 = 1;

/// Bytes before the wrapped key: magic, version, scheme, master, opslimit,
/// fingerprint, wrapped length. Frozen — see `docs/DEVIATIONS.md` D40.
pub const BLOB_HEADER_LEN: usize = 8 + 1 + 1 + 32 + 8 + 32 + 4;

/// The Hello KSP. Undocumented in the provider table but confirmed by
/// `KeyStorageProviderNames.PassportKeyStorageProvider` and `certutil -csp`
/// (`WINDOWS-HELLO-API.md` §3); absent on Server SKUs.
pub const MS_NGC_KEY_STORAGE_PROVIDER: &str = "Microsoft Passport Key Storage Provider";

/// The software KSP — the documented one (`MS_KEY_STORAGE_PROVIDER` in the SDK).
/// Silent, no TPM, no UI: **the tests' provider**. Never used in production.
pub const MS_KEY_STORAGE_PROVIDER: &str = "Microsoft Software Key Storage Provider";

/// The key algorithm.
pub const ALG_RSA: &str = "RSA";

/// The key name is `wsecret//<id>` with `<id>` = 32 hex of SHA-256(master key)
/// (`WINDOWS-HELLO-PLAN.md` §2) — one credential per store.
pub const KEY_NAME_PREFIX: &str = "wsecret//";

/// The fixed, recognizable consent text (`WINDOWS-HELLO-API.md` §6: the prompt
/// is phishable in principle, so the wording never varies).
pub const USE_CONTEXT: &str = "wsecret wants to unlock your secret store";

/// The sidecar suffix: the blob lives beside the store (owner decision 1).
pub const HELLO_BLOB_SUFFIX: &str = ".unlock.hello";

/// The wrapped plaintext is exactly the 32-byte store key.
pub const STORE_KEY_LEN: usize = 32;

// Property names (`WINDOWS-HELLO-API.md` §3). The last two are undocumented —
// the load-bearing gate; `NgcCacheTypeProperty` is the legacy spelling.
const PROP_LENGTH: &str = "Length";
const PROP_KEY_USAGE: &str = "Key Usage";
const PROP_UI_POLICY: &str = "UI Policy";
const PROP_USE_CONTEXT: &str = "Use Context";
const PROP_HWND: &str = "HWND Handle";
const PROP_NGC_CACHE_TYPE: &str = "NgcCacheType";
const PROP_NGC_CACHE_TYPE_LEGACY: &str = "NgcCacheTypeProperty";
const PROP_PIN_CACHE_IS_GESTURE_REQUIRED: &str = "PinCacheIsGestureRequired";

/// `NCRYPT_ALLOW_DECRYPT_FLAG` — the only usage our key needs.
pub const NCRYPT_ALLOW_DECRYPT_FLAG: u32 = 0x1;
/// `NCRYPT_ALLOW_KEY_IMPORT_FLAG` — an importable key is substitutable; the
/// readback must never contain it (`WINDOWS-HELLO-API.md` §2.B.2).
pub const NCRYPT_ALLOW_KEY_IMPORT_FLAG: u32 = 0x8;

/// Everything that can go wrong in the Hello tier.
///
/// No variant ever carries key material, a wrapped blob or a key name
/// (`PROJECT.md` §3.7): only static text and `ncrypt` status codes.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// This platform cannot do it (the non-Windows stub).
    Unsupported(&'static str),
    /// An `ncrypt` call failed; `status` is the raw `SECURITY_STATUS`.
    Ncrypt {
        /// What we were doing, in plain words.
        what: &'static str,
        /// The raw `SECURITY_STATUS` (a negative `HRESULT`).
        status: i32,
    },
    /// The Hello credential is gone (`NTE_NO_KEY`/`NTE_BAD_KEYSET`): TPM clear,
    /// PIN reset, profile rebuild, or `--hello-remove` — re-enrol.
    KeyGone,
    /// The Windows Security dialog was cancelled. Never retried.
    Cancelled,
    /// The sidecar blob is not one of ours, is torn, or its wrap did not open.
    Blob(&'static str),
    /// The blob was sealed for a different store header (master or opslimit).
    WrongStore,
    /// The key under our name is not the key we enrolled with (substitution).
    Substituted,
    /// The per-use gate could not be proven; enrolment/unlock refused
    /// (owner decision 5 — no consent-only mode).
    Gate(&'static str),
    /// Reading the current user's SID failed; contains only a Windows error
    /// code, never the SID or any key material.
    Sid {
        /// Which Win32 operation failed.
        what: &'static str,
        /// The raw `GetLastError` value.
        status: i32,
    },
    /// A `wsecret-core` failure while checking the unwrapped key.
    Core(wsecret_core::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Unsupported(what) => {
                write!(f, "{what} is not supported on this platform")
            }
            Error::Ncrypt { what, status } => {
                write!(f, "{what} failed (status {status:#010x})")
            }
            Error::KeyGone => f.write_str(
                "the Windows Hello key is gone (TPM reset, PIN reset or --hello-remove); \
                 run --enrol-hello again",
            ),
            Error::Cancelled => f.write_str("the Windows Hello prompt was cancelled"),
            Error::Blob(reason) => write!(f, "the Hello unlock blob is unusable: {reason}"),
            Error::WrongStore => f.write_str(
                "the Hello unlock blob was sealed for a different store; run --enrol-hello again",
            ),
            Error::Substituted => f.write_str(
                "the Windows Hello key under our name is not the enrolled key (it was replaced); \
                 refusing to unwrap — run --enrol-hello again",
            ),
            Error::Gate(reason) => {
                write!(f, "no per-use Windows Hello gesture is proven: {reason}")
            }
            Error::Sid { what, status } => {
                write!(f, "{what} failed (Windows error {status:#010x})")
            }
            Error::Core(error) => write!(f, "secret store: {error}"),
        }
    }
}

impl From<wsecret_core::Error> for Error {
    fn from(error: wsecret_core::Error) -> Error {
        Error::Core(error)
    }
}

/// The padding scheme for the wrap; frozen as the blob's scheme tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    /// PKCS#1 v1.5 — the proven baseline (`NCRYPT_PAD_PKCS1_FLAG`).
    Pkcs1,
    /// OAEP-SHA256 — probed at enrolment, used when the KSP accepts it
    /// (`NCRYPT_PAD_OAEP_FLAG`).
    OaepSha256,
}

impl Scheme {
    /// The frozen tag byte.
    pub fn tag(self) -> u8 {
        match self {
            Scheme::Pkcs1 => 0,
            Scheme::OaepSha256 => 1,
        }
    }

    /// The scheme for a tag byte; anything else is an unknown blob.
    pub fn from_tag(tag: u8) -> Result<Scheme> {
        match tag {
            0 => Ok(Scheme::Pkcs1),
            1 => Ok(Scheme::OaepSha256),
            _ => Err(Error::Blob("unknown wrapping scheme")),
        }
    }

    /// The short name for status lines.
    pub fn name(self) -> &'static str {
        match self {
            Scheme::Pkcs1 => "pkcs1",
            Scheme::OaepSha256 => "oaep-sha256",
        }
    }
}

/// Result alias for the Hello tier.
pub type Result<T> = std::result::Result<T, Error>;

/// The frozen sidecar blob.
///
/// ```text
/// [0..8]     magic "WSHELLO\0"
/// [8]        version u8 = 1
/// [9]        scheme u8: 0 = PKCS#1 v1.5, 1 = OAEP-SHA256
/// [10..42]   master key (32 B) — binds the blob to one store header
/// [42..50]   opslimit u64 LE — same binding
/// [50..82]   public-key fingerprint (32 B, SHA-256 of the exported RSA public blob)
/// [82..86]   wrapped length cb u32 LE (256 for RSA-2048)
/// [86..]     NCryptEncrypt(store key, 32) — the only secret, as ciphertext
/// ```
///
/// `Debug` prints the scheme, the wrapped **length** and the fingerprint — never
/// bytes (a blob may appear only as length/fingerprint).
#[derive(Clone, PartialEq, Eq)]
pub struct Blob {
    /// How the store key is wrapped.
    pub scheme: Scheme,
    /// The store's master key (public — it is plaintext in the store header).
    pub master: [u8; 32],
    /// The store's opslimit (public, same).
    pub opslimit: u64,
    /// SHA-256 of the enrolled key's exported RSA public blob.
    pub fingerprint: [u8; 32],
    /// The RSA wrap of the 32-byte store key. Ciphertext, not a secret.
    pub wrapped: Vec<u8>,
}

impl Blob {
    /// A blob for `header`, wrapping `wrapped` under `fingerprint`'s key.
    pub fn new(header: &Header, scheme: Scheme, fingerprint: [u8; 32], wrapped: Vec<u8>) -> Blob {
        Blob {
            scheme,
            master: *header.master(),
            opslimit: header.opslimit(),
            fingerprint,
            wrapped,
        }
    }

    /// The frozen byte layout (see the type docs).
    pub fn encode(&self) -> Vec<u8> {
        let wrapped_len = u32::try_from(self.wrapped.len()).unwrap_or(u32::MAX);
        let mut out = Vec::with_capacity(BLOB_HEADER_LEN.saturating_add(self.wrapped.len()));
        out.extend_from_slice(MAGIC);
        out.push(HELLO_VERSION);
        out.push(self.scheme.tag());
        out.extend_from_slice(&self.master);
        out.extend_from_slice(&self.opslimit.to_le_bytes());
        out.extend_from_slice(&self.fingerprint);
        out.extend_from_slice(&wrapped_len.to_le_bytes());
        out.extend_from_slice(&self.wrapped);
        out
    }

    /// Parse the frozen byte layout. Every truncation, trailing byte, unknown
    /// version and unknown scheme is a clean error, never a panic.
    pub fn decode(bytes: &[u8]) -> Result<Blob> {
        if bytes.len() < BLOB_HEADER_LEN {
            return Err(Error::Blob("it is truncated"));
        }
        if &bytes[..8] != MAGIC {
            return Err(Error::Blob("it is not a wsecret Hello blob"));
        }
        if bytes[8] != HELLO_VERSION {
            return Err(Error::Blob("unknown Hello blob version"));
        }
        let scheme = Scheme::from_tag(bytes[9])?;
        let mut master = [0u8; 32];
        master.copy_from_slice(&bytes[10..42]);
        let mut opslimit = [0u8; 8];
        opslimit.copy_from_slice(&bytes[42..50]);
        let mut fingerprint = [0u8; 32];
        fingerprint.copy_from_slice(&bytes[50..82]);
        let mut length = [0u8; 4];
        length.copy_from_slice(&bytes[82..86]);
        let wrapped_len = u32::from_le_bytes(length) as usize;
        let rest = &bytes[BLOB_HEADER_LEN..];
        if rest.len() != wrapped_len {
            return Err(Error::Blob("its wrapped key has the wrong length"));
        }
        Ok(Blob {
            scheme,
            master,
            opslimit: u64::from_le_bytes(opslimit),
            fingerprint,
            wrapped: rest.to_vec(),
        })
    }

    /// Whether this blob was sealed for the store with this header — the same
    /// master/opslimit binding the DPAPI tier uses (`wsecret-session::unlock`,
    /// SECURITY-R1 H-01: a swapped store must not unlock with our blob).
    pub fn matches(&self, header: &Header) -> bool {
        self.master[..] == header.master()[..] && self.opslimit == header.opslimit()
    }
}

impl fmt::Debug for Blob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Blob")
            .field("scheme", &self.scheme)
            .field("wrapped_len", &self.wrapped.len())
            .field("fingerprint", &fingerprint_hex(&self.fingerprint))
            .finish()
    }
}

/// What [`enrol`] produced. `Debug` shows lengths and the fingerprint only.
#[derive(Clone, PartialEq, Eq)]
pub struct Enrolment {
    /// The frozen sidecar bytes to write to `<store>.unlock.hello`.
    pub blob: Vec<u8>,
    /// The enrolled key's public-key fingerprint (also inside `blob`).
    pub fingerprint: [u8; 32],
    /// The padding scheme chosen by the enrolment probe.
    pub scheme: Scheme,
    /// How many bytes the RSA wrap occupies (256 for RSA-2048).
    pub wrapped_len: usize,
}

impl fmt::Debug for Enrolment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Enrolment")
            .field("blob_len", &self.blob.len())
            .field("scheme", &self.scheme)
            .field("wrapped_len", &self.wrapped_len)
            .field("fingerprint", &fingerprint_hex(&self.fingerprint))
            .finish()
    }
}

/// What [`remove`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Removed {
    /// The key was deleted (or treated as gone — `ERROR_INVALID_STATE`,
    /// `WINDOWS-HELLO-PLAN.md` §2.C).
    Deleted,
    /// There was no key under our name.
    AlreadyGone,
}

/// The sidecar blob as [`status`] read it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlobStatus {
    /// No `<store>.unlock.hello` exists.
    Missing,
    /// The blob decoded and this is what it says.
    Usable(BlobInfo),
    /// The blob exists but is torn, foreign or from another format.
    Unusable(&'static str),
}

/// What a decoded blob reports (`Debug` is lengths and fingerprint only).
#[derive(Clone, PartialEq, Eq)]
pub struct BlobInfo {
    /// The wrapping scheme.
    pub scheme: Scheme,
    /// How many bytes the RSA wrap occupies.
    pub wrapped_len: usize,
    /// The enrolled key's fingerprint.
    pub fingerprint: [u8; 32],
    /// Whether the blob binds to the store the caller opened.
    pub binds_store: bool,
}

impl fmt::Debug for BlobInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlobInfo")
            .field("scheme", &self.scheme)
            .field("wrapped_len", &self.wrapped_len)
            .field("fingerprint", &fingerprint_hex(&self.fingerprint))
            .field("binds_store", &self.binds_store)
            .finish()
    }
}

/// The KSP key as [`status`] found it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyStatus {
    /// A key exists under our name.
    Present {
        /// The per-use gate readback (the real one — `status` never injects).
        gate: GateState,
        /// SHA-256 of the exported public blob, when it could be exported.
        fingerprint: Option<[u8; 32]>,
    },
    /// No key under our name.
    Gone,
    /// The provider (or the key open) failed: no Hello on this device.
    Unavailable,
}

/// The full [`status`] report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    /// What the sidecar says.
    pub blob: BlobStatus,
    /// What the KSP says.
    pub key: KeyStatus,
}

impl Status {
    /// Whether the blob binds to this store **and** the key matches its
    /// fingerprint (when both sides are readable).
    pub fn fingerprint_matches(&self) -> Option<bool> {
        let BlobStatus::Usable(info) = &self.blob else {
            return None;
        };
        match &self.key {
            KeyStatus::Present {
                fingerprint: Some(current),
                ..
            } => Some(*current == info.fingerprint),
            _ => None,
        }
    }

    /// Whether the whole tier is usable right now: a blob that binds, a key
    /// that matches it, and a proven per-use gate.
    pub fn usable(&self) -> bool {
        let BlobStatus::Usable(info) = &self.blob else {
            return false;
        };
        if !info.binds_store {
            return false;
        }
        match &self.key {
            KeyStatus::Present { gate, .. } => {
                gate_proven(gate).is_ok() && self.fingerprint_matches() != Some(false)
            }
            _ => false,
        }
    }
}

/// The per-use gate readback (`WINDOWS-HELLO-PLAN.md` §1): what the key itself
/// says about demanding a gesture. `None` = the property did not read back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GateState {
    /// `NgcCacheType` (or the legacy `NgcCacheTypeProperty`); must be 1.
    pub ngc_cache_type: Option<u32>,
    /// `PinCacheIsGestureRequired`; must be 1.
    pub pin_cache_is_gesture_required: Option<u32>,
    /// `Key Usage`; must not allow key import.
    pub key_usage: Option<u32>,
}

/// How the gate readback is obtained.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateCheck {
    /// Read the gate properties back from the key and refuse unless they prove
    /// a per-use gesture. **The only thing production passes.**
    RequirePerUse,
    /// Test seam: treat this state as the readback instead of asking the KSP
    /// (the software KSP has no NGC gate to read). Never construct this outside
    /// tests — a fake gate is exactly the consent theatre owner decision 5
    /// forbids.
    Injected(GateState),
}

/// Owner decision 5, as one pure rule: the key must demand the Hello gesture on
/// **every** unwrap, or enrolment and unlock are refused.
pub fn gate_proven(state: &GateState) -> Result<()> {
    if state.ngc_cache_type != Some(1) {
        return Err(Error::Gate(
            "NgcCacheType did not read back as 1 — the key may open without a gesture",
        ));
    }
    if state.pin_cache_is_gesture_required != Some(1) {
        return Err(Error::Gate(
            "PinCacheIsGestureRequired did not read back as 1 — the gesture may be cached",
        ));
    }
    match state.key_usage {
        Some(usage) if usage & NCRYPT_ALLOW_KEY_IMPORT_FLAG == 0 => Ok(()),
        Some(_) => Err(Error::Gate(
            "Key Usage allows key import — the key is substitutable",
        )),
        None => Err(Error::Gate("Key Usage did not read back")),
    }
}

/// The current user's Passport key name `<SID>//wsecret//<id>`, where `<id>`
/// is 32 hex of SHA-256(master key). The SID qualification is required by the
/// Passport KSP; omitting it fails with `ERROR_INVALID_SID` (0x80070539).
pub fn key_name(master: &[u8; 32]) -> Result<String> {
    let sid = platform::current_user_sid()?;
    Ok(key_name_for_sid(&sid, master))
}

fn key_name_for_sid(sid: &str, master: &[u8; 32]) -> String {
    let digest = sha256(master);
    let mut name = format!("{sid}//{KEY_NAME_PREFIX}");
    for byte in &digest[..16] {
        name.push_str(&format!("{byte:02x}"));
    }
    name
}

/// The path of the Hello sidecar belonging to `store_path` (owner decision 1).
pub fn blob_path(store_path: &Path) -> PathBuf {
    let mut name = store_path.as_os_str().to_os_string();
    name.push(HELLO_BLOB_SUFFIX);
    PathBuf::from(name)
}

/// The fingerprint as lowercase hex — the one form of a blob allowed on a
/// status line ("a blob may appear only as length/fingerprint").
pub fn fingerprint_hex(fingerprint: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in fingerprint {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Enrol: create the per-store key in `provider_name`'s KSP, prove the gate,
/// wrap `store_key`, and return the frozen sidecar bytes to write.
///
/// Refuses ([`Error::Gate`]) unless the created key provably demands a gesture
/// on every unwrap (owner decision 5) — and deletes the half-made key so a
/// refused enrolment leaves nothing behind. The caller writes the blob with the
/// owner-only DACL (`wsecret-session::sys::write_private_file`, D14).
pub fn enrol(
    provider_name: &str,
    store: &Store,
    store_key: &StoreKey,
    gate: &GateCheck,
) -> Result<Enrolment> {
    let header = store.header();
    let name = key_name(header.master())?;
    let provider = platform::open_provider(provider_name)?;
    let key = platform::create_key(&provider, ALG_RSA, &name, true)?;
    let outcome = enrol_with_key(&key, header, store_key, gate);
    if outcome.is_err() {
        // `NCryptCreatePersistedKey(NCRYPT_OVERWRITE_KEY_FLAG)` already replaced
        // any previous key, so a failed enrolment must not leave this half-made
        // one under our name either.
        let _ = platform::delete_key(key);
    }
    outcome
}

/// The body of [`enrol`], against an already-created key.
fn enrol_with_key(
    key: &platform::Key,
    header: &Header,
    store_key: &StoreKey,
    gate: &GateCheck,
) -> Result<Enrolment> {
    platform::set_dword(key, PROP_LENGTH, 2048)?;
    platform::set_dword(key, PROP_KEY_USAGE, NCRYPT_ALLOW_DECRYPT_FLAG)?;
    // The gate properties are undocumented (`WINDOWS-HELLO-API.md` §6): set
    // them best-effort — the readback below is what actually refuses.
    let _ = platform::set_dword(key, PROP_NGC_CACHE_TYPE, 1)
        .or_else(|_| platform::set_dword(key, PROP_NGC_CACHE_TYPE_LEGACY, 1));
    let _ = platform::set_dword(key, PROP_PIN_CACHE_IS_GESTURE_REQUIRED, 1);
    // Documented belt (`NCRYPT_UI_FORCE_HIGH_PROTECTION_FLAG`); efficacy on the
    // NGC KSP is unverified — the gate readback stays load-bearing.
    let _ = platform::set_ui_policy(key);
    let _ = platform::set_use_context(key, USE_CONTEXT);
    platform::finalize(key)?;
    let state = read_gate(key, gate);
    gate_proven(&state)?;
    // The padding probe: wrap with OAEP-SHA256 if the KSP accepts it, else fall
    // back to the proven PKCS#1 v1.5 — the choice is frozen in the blob.
    let (scheme, wrapped) = match platform::encrypt(key, store_key.as_bytes(), Scheme::OaepSha256) {
        Ok(wrapped) => (Scheme::OaepSha256, wrapped),
        Err(_) => (
            Scheme::Pkcs1,
            platform::encrypt(key, store_key.as_bytes(), Scheme::Pkcs1)?,
        ),
    };
    let fingerprint = sha256(&platform::export_public(key)?);
    let blob = Blob::new(header, scheme, fingerprint, wrapped);
    let wrapped_len = blob.wrapped.len();
    Ok(Enrolment {
        blob: blob.encode(),
        fingerprint,
        scheme,
        wrapped_len,
    })
}

/// Unlock: unwrap the store key from a sidecar blob and verify it opens `store`.
///
/// Every unwrap re-proves the gate and the public-key fingerprint before the
/// private-key operation (which may prompt — `WINDOWS-HELLO-API.md` §2.B), then
/// asks the same SA-5 question every tier asks ([`store::key_opens_the_store`]).
/// `hwnd` anchors the Windows Security dialog (`None` when the caller has no
/// window); the plaintext is wiped on every return path.
pub fn unlock(
    provider_name: &str,
    store: &Store,
    blob: &[u8],
    gate: &GateCheck,
    hwnd: Option<isize>,
) -> Result<StoreKey> {
    let header = store.header();
    let parsed = Blob::decode(blob)?;
    if !parsed.matches(header) {
        return Err(Error::WrongStore);
    }
    let name = key_name(header.master())?;
    let provider = platform::open_provider(provider_name)?;
    let key = platform::open_key(&provider, &name)?;
    // Anti-substitution before the prompt (WINDOWS-HELLO-API.md §2.B.2): the
    // gate readback and the fingerprint, or nothing.
    let state = read_gate(&key, gate);
    gate_proven(&state)?;
    let fingerprint = sha256(&platform::export_public(&key)?);
    if fingerprint != parsed.fingerprint {
        return Err(Error::Substituted);
    }
    if let Some(hwnd) = hwnd {
        let _ = platform::set_hwnd(&key, hwnd);
    }
    let _ = platform::set_use_context(&key, USE_CONTEXT);
    let _ = platform::set_dword(&key, PROP_PIN_CACHE_IS_GESTURE_REQUIRED, 1);
    let plain = platform::decrypt(&key, &parsed.wrapped, parsed.scheme)?;
    if plain.len() != STORE_KEY_LEN {
        return Err(Error::Blob("its wrapped key has the wrong length"));
    }
    let bytes = Zeroizing::new(
        <[u8; STORE_KEY_LEN]>::try_from(&plain[..])
            .map_err(|_| Error::Blob("its wrapped key has the wrong length"))?,
    );
    let store_key = StoreKey::new(*bytes);
    // SECURITY-R5 SA-5, the same rule the DPAPI and passphrase tiers ask.
    if !store::key_opens_the_store(store, &store_key)? {
        return Err(Error::Blob(
            "its key opens no entry in this store (the store was re-created or re-keyed); \
             run --enrol-hello again",
        ));
    }
    Ok(store_key)
}

/// Status: what the sidecar and the KSP say right now, no passphrase needed.
///
/// The gate readback here is always the real one — `status` never injects.
pub fn status(provider_name: &str, header: &Header, blob: Option<&[u8]>) -> Status {
    let blob_status = match blob {
        None => BlobStatus::Missing,
        Some(bytes) => match Blob::decode(bytes) {
            Ok(parsed) => BlobStatus::Usable(BlobInfo {
                scheme: parsed.scheme,
                wrapped_len: parsed.wrapped.len(),
                fingerprint: parsed.fingerprint,
                binds_store: parsed.matches(header),
            }),
            Err(Error::Blob(reason)) => BlobStatus::Unusable(reason),
            Err(_) => BlobStatus::Unusable("unusable"),
        },
    };
    let name = match key_name(header.master()) {
        Ok(name) => name,
        Err(_) => {
            return Status {
                blob: blob_status,
                key: KeyStatus::Unavailable,
            };
        }
    };
    let key_status = match platform::open_provider(provider_name) {
        Err(_) => KeyStatus::Unavailable,
        Ok(provider) => match platform::open_key(&provider, &name) {
            Err(Error::KeyGone) => KeyStatus::Gone,
            Err(_) => KeyStatus::Unavailable,
            Ok(key) => {
                let gate = read_gate(&key, &GateCheck::RequirePerUse);
                let fingerprint = platform::export_public(&key)
                    .ok()
                    .map(|bytes| sha256(&bytes));
                KeyStatus::Present { gate, fingerprint }
            }
        },
    };
    Status {
        blob: blob_status,
        key: key_status,
    }
}

/// Remove: delete the per-store key (`WINDOWS-HELLO-PLAN.md` §2.C). The caller
/// deletes the sidecar blob — this stays file-free so `wsecret-app` can reuse it.
///
/// A missing key and an undeletable one (`ERROR_INVALID_STATE`) both report
/// "gone"; only a real KSP failure is an error.
pub fn remove(provider_name: &str, header: &Header) -> Result<Removed> {
    let name = key_name(header.master())?;
    let provider = platform::open_provider(provider_name)?;
    let key = match platform::open_key(&provider, &name) {
        Ok(key) => key,
        Err(Error::KeyGone) => return Ok(Removed::AlreadyGone),
        Err(error) => return Err(error),
    };
    match platform::delete_key(key) {
        Ok(()) => Ok(Removed::Deleted),
        Err(Error::Ncrypt { status, .. }) if status == platform::ERROR_INVALID_STATE => {
            // Undeletable is gone for our purposes (KWH #87, plan §2.C).
            Ok(Removed::Deleted)
        }
        Err(error) => Err(error),
    }
}

/// The gate readback: real when [`GateCheck::RequirePerUse`], the seam otherwise.
fn read_gate(key: &platform::Key, gate: &GateCheck) -> GateState {
    match gate {
        GateCheck::Injected(state) => *state,
        GateCheck::RequirePerUse => GateState {
            ngc_cache_type: platform::get_dword(key, PROP_NGC_CACHE_TYPE)
                .ok()
                .or_else(|| platform::get_dword(key, PROP_NGC_CACHE_TYPE_LEGACY).ok()),
            pin_cache_is_gesture_required: platform::get_dword(
                key,
                PROP_PIN_CACHE_IS_GESTURE_REQUIRED,
            )
            .ok(),
            key_usage: platform::get_dword(key, PROP_KEY_USAGE).ok(),
        },
    }
}

// ---- SHA-256 (public data only: key names and public-key fingerprints) ----

/// SHA-256 (FIPS 180-4). Used only over **public** material — the store's
/// plaintext master key and exported public-key blobs — so no secret is ever in
/// this function's input.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    // Pad: 0x80, zeros, then the bit length as u64 BE — into whole 64-byte blocks.
    let mut padded = Vec::with_capacity(data.len().saturating_add(72));
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&(data.len() as u64).wrapping_mul(8).to_be_bytes());
    let (blocks, _) = padded.as_chunks::<64>();
    for block in blocks {
        let mut w = [0u32; 64];
        let (words, _) = block.as_chunks::<4>();
        for (index, word) in words.iter().enumerate() {
            w[index] = u32::from_be_bytes(*word);
        }
        for index in 16..64 {
            let s0 = w[index - 15].rotate_right(7)
                ^ w[index - 15].rotate_right(18)
                ^ (w[index - 15] >> 3);
            let s1 = w[index - 2].rotate_right(17)
                ^ w[index - 2].rotate_right(19)
                ^ (w[index - 2] >> 10);
            w[index] = w[index - 16]
                .wrapping_add(s0)
                .wrapping_add(w[index - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for index in 0..64 {
            let big1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let choose = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(big1)
                .wrapping_add(choose)
                .wrapping_add(K[index])
                .wrapping_add(w[index]);
            let big0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let majority = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = big0.wrapping_add(majority);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }
    let mut out = [0u8; 32];
    for (index, word) in state.iter().enumerate() {
        out[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

// ---- the ncrypt.dll surface ------------------------------------------------

#[cfg(windows)]
mod platform {
    //! The `ncrypt.dll` surface, hand-declared (`WINDOWS-HELLO-API.md` §3;
    //! no `windows` crate — `docs/DEVIATIONS.md` D8/D9). Handles are opaque
    //! `*mut c_void` (ULONG_PTR) and every one of them goes through
    //! `NCryptFreeObject` — never `LocalFree`, never `CloseHandle`.
    //!
    //! Safety: `wsecret-ops`' root denies `unsafe`; the crate's single
    //! `#[cfg_attr(windows, allow(unsafe_code))]` sits on [`super`] (W-7) and
    //! every `unsafe` block below carries a `// SAFETY:` comment naming its
    //! invariant. The wrappers in this module are safe; `unsafe` never leaves it.

    use std::ffi::c_void;
    use std::ptr;

    use wsecret_core::Zeroizing;

    use super::{Error, Result, Scheme};

    /// `SECURITY_STATUS` is a `LONG`.
    type Status = i32;

    /// `NCRYPT_HANDLE` / `NCRYPT_PROV_HANDLE` / `NCRYPT_KEY_HANDLE` (ULONG_PTR).
    type Handle = *mut c_void;

    pub const ERROR_INVALID_STATE: Status = 0x8007_139fu32 as Status;
    const NTE_BAD_DATA: Status = 0x8009_0005u32 as Status;
    const NTE_NO_KEY: Status = 0x8009_000du32 as Status;
    const NTE_BAD_KEYSET: Status = 0x8009_0016u32 as Status;
    const NTE_BUFFER_TOO_SMALL: Status = 0x8009_0028u32 as Status;
    const NTE_USER_CANCELLED: Status = 0x8009_0036u32 as Status;
    const ERROR_CANCELLED: Status = 0x8007_04c7u32 as Status;

    const NCRYPT_PAD_PKCS1_FLAG: u32 = 0x2;
    const NCRYPT_PAD_OAEP_FLAG: u32 = 0x4;
    const NCRYPT_OVERWRITE_KEY_FLAG: u32 = 0x80;
    const NCRYPT_UI_FORCE_HIGH_PROTECTION_FLAG: u32 = 0x2;

    /// `BCRYPT_OAEP_PADDING_INFO` — the `pPaddingInfo` of an OAEP wrap.
    #[repr(C)]
    struct OaepPaddingInfo {
        alg_id: *const u16,
        label: *const u8,
        label_len: u32,
    }

    /// `NCRYPT_UI_POLICY` — the documented belt (`dwVersion` 0).
    #[repr(C)]
    struct UiPolicy {
        version: u32,
        flags: u32,
        creation_title: *const u16,
        friendly_name: *const u16,
        description: *const u16,
    }

    /// `SID_AND_ATTRIBUTES`; `TokenUser` starts with this structure.
    #[repr(C)]
    struct SidAndAttributes {
        sid: *const c_void,
        _attributes: u32,
    }

    // SAFETY: every declaration matches the Windows SDK's `ncrypt.h` prototype
    // (`extern "system"` = stdcall), handles are opaque pointer-sized values the
    // wrappers below acquire from the same API, and every call site upholds the
    // documented preconditions (live handles, buffers of the stated lengths).
    // This is one block because the ten imports are one contract: `ncrypt.dll`
    // handle ownership, with `NCryptFreeObject` as the only release.
    #[link(name = "ncrypt")]
    extern "system" {
        fn NCryptOpenStorageProvider(provider: *mut Handle, name: *const u16, flags: u32)
            -> Status;
        fn NCryptOpenKey(
            provider: Handle,
            key: *mut Handle,
            name: *const u16,
            legacy: u32,
            flags: u32,
        ) -> Status;
        fn NCryptCreatePersistedKey(
            provider: Handle,
            key: *mut Handle,
            alg: *const u16,
            name: *const u16,
            legacy: u32,
            flags: u32,
        ) -> Status;
        fn NCryptSetProperty(
            handle: Handle,
            property: *const u16,
            value: *const u8,
            length: u32,
            flags: u32,
        ) -> Status;
        fn NCryptGetProperty(
            handle: Handle,
            property: *const u16,
            output: *mut u8,
            length: u32,
            written: *mut u32,
            flags: u32,
        ) -> Status;
        fn NCryptFinalizeKey(key: Handle, flags: u32) -> Status;
        fn NCryptEncrypt(
            key: Handle,
            plain: *const u8,
            plain_len: u32,
            padding: *mut c_void,
            output: *mut u8,
            output_len: u32,
            written: *mut u32,
            flags: u32,
        ) -> Status;
        fn NCryptDecrypt(
            key: Handle,
            cipher: *const u8,
            cipher_len: u32,
            padding: *mut c_void,
            output: *mut u8,
            output_len: u32,
            written: *mut u32,
            flags: u32,
        ) -> Status;
        fn NCryptDeleteKey(key: Handle, flags: u32) -> Status;
        fn NCryptFreeObject(handle: Handle) -> Status;
        // The 11th import: the fingerprint needs key-identifying bytes and the
        // 10-function table has none — wraps are randomized and `NCryptSignHash`
        // is a private (prompting) operation (`docs/DEVIATIONS.md` D40).
        fn NCryptExportKey(
            key: Handle,
            export: Handle,
            blob_type: *const u16,
            parameters: *mut c_void,
            output: *mut u8,
            output_len: u32,
            written: *mut u32,
            flags: u32,
        ) -> Status;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn GetTokenInformation(
            token: Handle,
            class: u32,
            information: *mut c_void,
            length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *const c_void, string_sid: *mut *mut u16) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(memory: *mut c_void) -> *mut c_void;
    }

    /// An owned provider handle.
    pub struct Provider {
        raw: Handle,
    }

    impl Drop for Provider {
        fn drop(&mut self) {
            if !self.raw.is_null() {
                // SAFETY: `raw` is a provider handle this struct owns and no
                // other release exists for it; `NCryptFreeObject` is the
                // documented one and the handle is not used afterwards.
                unsafe {
                    NCryptFreeObject(self.raw);
                }
            }
        }
    }

    /// An owned key handle. `owned` goes false when `NCryptDeleteKey` already
    /// freed it (it frees the handle on success), so `Drop` never double-frees.
    pub struct Key {
        raw: Handle,
        owned: bool,
    }

    impl Drop for Key {
        fn drop(&mut self) {
            if self.owned && !self.raw.is_null() {
                // SAFETY: `raw` is a key handle this struct owns; either no
                // delete happened, or the delete failed and left the handle to
                // us. `NCryptFreeObject` is the documented release and the
                // handle is not used afterwards.
                unsafe {
                    NCryptFreeObject(self.raw);
                }
            }
        }
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn map_status(what: &'static str, status: Status) -> Error {
        match status {
            NTE_NO_KEY | NTE_BAD_KEYSET => Error::KeyGone,
            NTE_USER_CANCELLED | ERROR_CANCELLED => Error::Cancelled,
            _ => Error::Ncrypt { what, status },
        }
    }

    fn check(status: Status, what: &'static str) -> Result<()> {
        if status == 0 {
            Ok(())
        } else {
            Err(map_status(what, status))
        }
    }

    /// `0x8028xxxx` (TPM) and `WINBIO_*` are transient (`WINDOWS-HELLO-API.md`
    /// §5): bounded retry with a delay. A cancellation is **never** retried.
    fn transient(status: Status) -> bool {
        let raw = status as u32;
        (0x8028_0000..=0x8028_ffff).contains(&raw)
            || status == 0x8009_8044u32 as Status
            || status == 0x8009_8046u32 as Status
    }

    fn retry<T>(mut op: impl FnMut() -> Result<T>, what: &'static str) -> Result<T> {
        let mut attempt = 0;
        loop {
            match op() {
                Ok(value) => return Ok(value),
                Err(Error::Ncrypt { status, .. }) if transient(status) && attempt < 2 => {
                    attempt += 1;
                    std::thread::sleep(std::time::Duration::from_millis(250));
                }
                Err(Error::Ncrypt { status, .. }) if transient(status) => {
                    return Err(map_status(what, status));
                }
                Err(error) => return Err(error),
            }
        }
    }

    fn sid_error(what: &'static str) -> Error {
        let status = std::io::Error::last_os_error().raw_os_error().unwrap_or(-1);
        Error::Sid { what, status }
    }

    /// String form of the current process token's user SID. The Passport KSP
    /// requires persisted key names to be qualified by this SID.
    pub fn current_user_sid() -> Result<String> {
        const TOKEN_USER: u32 = 1;
        const ERROR_INVALID_DATA: i32 = 13;
        // GetCurrentProcessToken() is the documented pseudo-handle (HANDLE)-4;
        // unlike a real token handle it must not be closed.
        let token = usize::MAX.wrapping_sub(3) as Handle;
        let mut needed = 0u32;
        // SAFETY: the pseudo-handle identifies this process token; a null buffer
        // with length zero is the documented size query and `needed` is valid.
        let _ = unsafe { GetTokenInformation(token, TOKEN_USER, ptr::null_mut(), 0, &mut needed) };
        if needed == 0 {
            return Err(sid_error("sizing the current user SID"));
        }
        let words = (needed as usize).div_ceil(std::mem::size_of::<usize>());
        let mut storage = vec![0usize; words];
        // SAFETY: `storage` is aligned and holds at least `needed` bytes; the
        // pseudo-handle and out-parameter remain valid for this call.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TOKEN_USER,
                storage.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err(sid_error("reading the current user SID"));
        }
        // SAFETY: a successful TokenUser query returns SID_AND_ATTRIBUTES first;
        // `storage` provides the required alignment and lifetime.
        let user = unsafe { &*(storage.as_ptr() as *const SidAndAttributes) };
        let mut wide = ptr::null_mut();
        // SAFETY: `user.sid` belongs to the live token-information buffer and
        // `wide` is a valid out-parameter owned by LocalFree on success.
        let ok = unsafe { ConvertSidToStringSidW(user.sid, &mut wide) };
        if ok == 0 {
            return Err(sid_error("formatting the current user SID"));
        }
        // SAFETY: ConvertSidToStringSidW returns a NUL-terminated UTF-16 string;
        // scan only that allocation, then copy it before releasing it.
        let mut length = 0usize;
        unsafe {
            while *wide.add(length) != 0 {
                length += 1;
            }
        }
        let units = unsafe { std::slice::from_raw_parts(wide, length) };
        let converted = String::from_utf16(units);
        // SAFETY: `wide` was returned by ConvertSidToStringSidW and is released
        // exactly once after the Rust copy has been attempted.
        let _ = unsafe { LocalFree(wide.cast()) };
        let sid = converted.map_err(|_| Error::Sid {
            what: "encoding the current user SID",
            status: ERROR_INVALID_DATA,
        })?;
        Ok(sid)
    }

    pub fn open_provider(name: &str) -> Result<Provider> {
        let wide_name = wide(name);
        let mut raw: Handle = ptr::null_mut();
        // SAFETY: `wide_name` is a NUL-terminated UTF-16 string that outlives
        // the call and `raw` is a valid out-parameter; on success the handle it
        // receives is owned by the returned `Provider`.
        let status = unsafe { NCryptOpenStorageProvider(&mut raw, wide_name.as_ptr(), 0) };
        check(status, "opening the key storage provider")?;
        Ok(Provider { raw })
    }

    pub fn create_key(provider: &Provider, alg: &str, name: &str, overwrite: bool) -> Result<Key> {
        let wide_alg = wide(alg);
        let wide_name = wide(name);
        let flags = if overwrite {
            NCRYPT_OVERWRITE_KEY_FLAG
        } else {
            0
        };
        let mut raw: Handle = ptr::null_mut();
        // SAFETY: `provider.raw` is a live provider handle, both strings are
        // NUL-terminated and outlive the call, `raw` is a valid out-parameter,
        // and the handle it receives is owned by the returned `Key`.
        let status = unsafe {
            NCryptCreatePersistedKey(
                provider.raw,
                &mut raw,
                wide_alg.as_ptr(),
                wide_name.as_ptr(),
                0,
                flags,
            )
        };
        check(status, "creating the Hello key")?;
        Ok(Key { raw, owned: true })
    }

    pub fn open_key(provider: &Provider, name: &str) -> Result<Key> {
        let wide_name = wide(name);
        let mut raw: Handle = ptr::null_mut();
        // SAFETY: `provider.raw` is a live provider handle, `wide_name` is
        // NUL-terminated and outlives the call, `raw` is a valid out-parameter,
        // and the handle it receives is owned by the returned `Key`.
        let status = unsafe { NCryptOpenKey(provider.raw, &mut raw, wide_name.as_ptr(), 0, 0) };
        check(status, "opening the Hello key")?;
        Ok(Key { raw, owned: true })
    }

    pub fn set_dword(key: &Key, property: &str, value: u32) -> Result<()> {
        let wide_name = wide(property);
        let bytes = value.to_le_bytes();
        // SAFETY: `key.raw` is a live key handle, `wide_name` is NUL-terminated
        // and outlives the call, and `bytes` is a valid 4-byte DWORD value for
        // the duration of the call.
        let status = unsafe {
            NCryptSetProperty(
                key.raw,
                wide_name.as_ptr(),
                bytes.as_ptr(),
                bytes.len() as u32,
                0,
            )
        };
        check(status, "setting a key property")
    }

    /// The documented belt: `UI Policy` with `NCRYPT_UI_FORCE_HIGH_PROTECTION`.
    pub fn set_ui_policy(key: &Key) -> Result<()> {
        let wide_name = wide(super::PROP_UI_POLICY);
        let title = wide("wsecret");
        let friendly = wide("wsecret");
        let description = wide(super::USE_CONTEXT);
        let policy = UiPolicy {
            version: 0,
            flags: NCRYPT_UI_FORCE_HIGH_PROTECTION_FLAG,
            creation_title: title.as_ptr(),
            friendly_name: friendly.as_ptr(),
            description: description.as_ptr(),
        };
        // SAFETY: `key.raw` is a live key handle; `policy` and its three
        // NUL-terminated strings live on this stack frame for the duration of
        // the call, and the KSP copies what it keeps.
        let status = unsafe {
            NCryptSetProperty(
                key.raw,
                wide_name.as_ptr(),
                (&policy as *const UiPolicy).cast(),
                std::mem::size_of::<UiPolicy>() as u32,
                0,
            )
        };
        check(status, "setting the UI policy")
    }

    pub fn set_use_context(key: &Key, text: &str) -> Result<()> {
        let wide_name = wide(super::PROP_USE_CONTEXT);
        let value = wide(text);
        let bytes = unsafe {
            // SAFETY: `value` is a `Vec<u16>`; re-viewing its initialised
            // elements as bytes is sound — `u16` has no padding and the Vec
            // outlives the borrow used for the call below.
            std::slice::from_raw_parts(value.as_ptr().cast::<u8>(), value.len() * 2)
        };
        // SAFETY: `key.raw` is a live key handle, `wide_name` is NUL-terminated,
        // and `bytes` covers the UTF-16 text *including* its NUL (the documented
        // byte length for this property).
        let status = unsafe {
            NCryptSetProperty(
                key.raw,
                wide_name.as_ptr(),
                bytes.as_ptr(),
                bytes.len() as u32,
                0,
            )
        };
        check(status, "setting the consent text")
    }

    pub fn set_hwnd(key: &Key, hwnd: isize) -> Result<()> {
        let wide_name = wide(super::PROP_HWND);
        let bytes = (hwnd as usize).to_ne_bytes();
        // SAFETY: `key.raw` is a live key handle, `wide_name` is NUL-terminated
        // and outlives the call, and `bytes` is the pointer-sized HWND value.
        let status = unsafe {
            NCryptSetProperty(
                key.raw,
                wide_name.as_ptr(),
                bytes.as_ptr(),
                bytes.len() as u32,
                0,
            )
        };
        check(status, "setting the prompt window")
    }

    pub fn get_dword(key: &Key, property: &str) -> Result<u32> {
        let wide_name = wide(property);
        let mut value = 0u32;
        let mut written = 0u32;
        // SAFETY: `key.raw` is a live key handle, `wide_name` is NUL-terminated
        // and outlives the call, and both out-parameters are valid.
        let status = unsafe {
            NCryptGetProperty(
                key.raw,
                wide_name.as_ptr(),
                (&mut value as *mut u32).cast(),
                4,
                &mut written,
                0,
            )
        };
        check(status, "reading a key property")?;
        Ok(value)
    }

    pub fn finalize(key: &Key) -> Result<()> {
        retry(
            || {
                // SAFETY: `key.raw` is a live key handle we own; the flags are 0
                // (no legacy store). May block on the Windows Security dialog —
                // that is the design (`WINDOWS-HELLO-API.md` §2.A.7).
                let status = unsafe { NCryptFinalizeKey(key.raw, 0) };
                check(status, "finalizing the Hello key")
            },
            "finalizing the Hello key",
        )
    }

    fn padding(scheme: Scheme, oaep: &OaepPaddingInfo) -> (*mut c_void, u32) {
        match scheme {
            Scheme::Pkcs1 => (ptr::null_mut(), NCRYPT_PAD_PKCS1_FLAG),
            Scheme::OaepSha256 => (
                (oaep as *const OaepPaddingInfo).cast_mut().cast(),
                NCRYPT_PAD_OAEP_FLAG,
            ),
        }
    }

    pub fn encrypt(key: &Key, plain: &[u8], scheme: Scheme) -> Result<Vec<u8>> {
        let oaep_name = wide("SHA256");
        let oaep = OaepPaddingInfo {
            alg_id: oaep_name.as_ptr(),
            label: ptr::null(),
            label_len: 0,
        };
        let (padding_ptr, flags) = padding(scheme, &oaep);
        let plain_len = u32::try_from(plain.len()).map_err(|_| Error::Ncrypt {
            what: "wrapping the store key",
            status: NTE_BAD_DATA,
        })?;
        let mut written = 0u32;
        // SAFETY: `key.raw` is a live key handle, `plain` covers `plain_len`
        // bytes, `oaep` (when used) is live on this frame, and a null output
        // with length 0 is the documented sizing call.
        let status = unsafe {
            NCryptEncrypt(
                key.raw,
                plain.as_ptr(),
                plain_len,
                padding_ptr,
                ptr::null_mut(),
                0,
                &mut written,
                flags,
            )
        };
        if status != 0 && status != NTE_BUFFER_TOO_SMALL {
            return Err(map_status("sizing the wrapped key", status));
        }
        let mut out = vec![0u8; written as usize];
        // SAFETY: same as the sizing call, plus `out` is a valid buffer of
        // exactly `written` bytes for the wrapped result.
        let status = unsafe {
            NCryptEncrypt(
                key.raw,
                plain.as_ptr(),
                plain_len,
                padding_ptr,
                out.as_mut_ptr(),
                written,
                &mut written,
                flags,
            )
        };
        check(status, "wrapping the store key")?;
        out.truncate(written as usize);
        Ok(out)
    }

    pub fn decrypt(key: &Key, wrapped: &[u8], scheme: Scheme) -> Result<Zeroizing<Vec<u8>>> {
        let oaep_name = wide("SHA256");
        let oaep = OaepPaddingInfo {
            alg_id: oaep_name.as_ptr(),
            label: ptr::null(),
            label_len: 0,
        };
        let (padding_ptr, flags) = padding(scheme, &oaep);
        let wrapped_len = u32::try_from(wrapped.len()).map_err(|_| Error::Ncrypt {
            what: "unwrapping the store key",
            status: NTE_BAD_DATA,
        })?;
        // The plaintext is the store key: born inside a `Zeroizing` buffer, so
        // every return path wipes it (CS-4 wipes the whole allocation).
        let mut out = Zeroizing::new(vec![0u8; wrapped.len()]);
        let mut written = 0u32;
        // SAFETY: `key.raw` is a live key handle, `wrapped` covers `wrapped_len`
        // bytes, `oaep` (when used) is live on this frame, and `out` is a valid
        // buffer of `wrapped.len()` bytes for the unwrapped result. The call may
        // block on the Windows Security dialog — the private-key operation is
        // the one that demands the Hello gesture.
        let status = retry(
            || {
                let status = unsafe {
                    NCryptDecrypt(
                        key.raw,
                        wrapped.as_ptr(),
                        wrapped_len,
                        padding_ptr,
                        out.as_mut_ptr(),
                        out.len() as u32,
                        &mut written,
                        flags,
                    )
                };
                if status == 0 {
                    Ok(())
                } else {
                    Err(map_status("unwrapping the store key", status))
                }
            },
            "unwrapping the store key",
        );
        status?;
        if (written as usize) > out.len() {
            return Err(Error::Blob("its wrapped key has the wrong length"));
        }
        out.truncate(written as usize);
        match out.len() {
            32 => Ok(out),
            _ => Err(Error::Blob("its wrapped key has the wrong length")),
        }
    }

    /// The public half of the key, as `BCRYPT_RSAPUBLIC_BLOB` bytes — the
    /// fingerprint's input. Deterministic and prompt-free.
    pub fn export_public(key: &Key) -> Result<Vec<u8>> {
        let blob_type = wide("RSAPUBLICBLOB");
        let mut written = 0u32;
        // SAFETY: `key.raw` is a live key handle, `blob_type` is NUL-terminated
        // and outlives the call, and a null output with length 0 is the
        // documented sizing call.
        let status = unsafe {
            NCryptExportKey(
                key.raw,
                ptr::null_mut(),
                blob_type.as_ptr(),
                ptr::null_mut(),
                ptr::null_mut(),
                0,
                &mut written,
                0,
            )
        };
        if status != 0 && status != NTE_BUFFER_TOO_SMALL {
            return Err(map_status("sizing the exported public key", status));
        }
        let mut out = vec![0u8; written as usize];
        // SAFETY: same as the sizing call, plus `out` is a valid buffer of
        // exactly `written` bytes for the public blob.
        let status = unsafe {
            NCryptExportKey(
                key.raw,
                ptr::null_mut(),
                blob_type.as_ptr(),
                ptr::null_mut(),
                out.as_mut_ptr(),
                written,
                &mut written,
                0,
            )
        };
        check(status, "exporting the public key")?;
        out.truncate(written as usize);
        Ok(out)
    }

    /// Delete the key and free its handle (`NCryptDeleteKey` frees it on
    /// success; on failure the `Key`'s `Drop` still releases it).
    pub fn delete_key(key: Key) -> Result<()> {
        // SAFETY: `key.raw` is a live key handle owned by `key`; on success the
        // call frees it, which `owned = false` records so `Drop` cannot
        // double-free. On failure the handle stays owned and is freed on drop.
        let status = unsafe { NCryptDeleteKey(key.raw, 0) };
        if status == 0 {
            let mut key = key;
            key.owned = false;
            Ok(())
        } else {
            Err(map_status("deleting the Hello key", status))
        }
    }
}

#[cfg(not(windows))]
mod platform {
    //! The non-Windows stub: the tier exists, the platform does not. No
    //! `unsafe` lives here (the crate root's `deny(unsafe_code)` holds).

    use wsecret_core::Zeroizing;

    use super::{Error, Result, Scheme};

    pub const ERROR_INVALID_STATE: i32 = 0i32.wrapping_sub(1);

    pub struct Provider;
    pub struct Key;

    pub fn current_user_sid() -> Result<String> {
        Err(Error::Unsupported("Windows Hello key wrapping"))
    }

    pub fn open_provider(_name: &str) -> Result<Provider> {
        Err(Error::Unsupported("Windows Hello key wrapping"))
    }

    pub fn create_key(
        _provider: &Provider,
        _alg: &str,
        _name: &str,
        _overwrite: bool,
    ) -> Result<Key> {
        Err(Error::Unsupported("Windows Hello key wrapping"))
    }

    pub fn open_key(_provider: &Provider, _name: &str) -> Result<Key> {
        Err(Error::Unsupported("Windows Hello key wrapping"))
    }

    pub fn set_dword(_key: &Key, _property: &str, _value: u32) -> Result<()> {
        Err(Error::Unsupported("Windows Hello key wrapping"))
    }

    pub fn set_ui_policy(_key: &Key) -> Result<()> {
        Err(Error::Unsupported("Windows Hello key wrapping"))
    }

    pub fn set_use_context(_key: &Key, _text: &str) -> Result<()> {
        Err(Error::Unsupported("Windows Hello key wrapping"))
    }

    pub fn set_hwnd(_key: &Key, _hwnd: isize) -> Result<()> {
        Err(Error::Unsupported("Windows Hello key wrapping"))
    }

    pub fn get_dword(_key: &Key, _property: &str) -> Result<u32> {
        Err(Error::Unsupported("Windows Hello key wrapping"))
    }

    pub fn finalize(_key: &Key) -> Result<()> {
        Err(Error::Unsupported("Windows Hello key wrapping"))
    }

    pub fn encrypt(_key: &Key, _plain: &[u8], _scheme: Scheme) -> Result<Vec<u8>> {
        Err(Error::Unsupported("Windows Hello key wrapping"))
    }

    pub fn decrypt(_key: &Key, _wrapped: &[u8], _scheme: Scheme) -> Result<Zeroizing<Vec<u8>>> {
        Err(Error::Unsupported("Windows Hello key wrapping"))
    }

    pub fn export_public(_key: &Key) -> Result<Vec<u8>> {
        Err(Error::Unsupported("Windows Hello key wrapping"))
    }

    pub fn delete_key(_key: Key) -> Result<()> {
        Err(Error::Unsupported("Windows Hello key wrapping"))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    fn header() -> Header {
        Header::new([0x5au8; 32], 10_000)
    }

    fn fingerprint(fill: u8) -> [u8; 32] {
        [fill; 32]
    }

    fn blob() -> Blob {
        Blob::new(&header(), Scheme::Pkcs1, fingerprint(0xab), vec![7u8; 256])
    }

    #[test]
    fn sha256_matches_the_fips_vectors() {
        assert_eq!(
            fingerprint_hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            fingerprint_hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            fingerprint_hex(&sha256(&[b'a'; 1000])),
            "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3"
        );
    }

    #[test]
    fn the_frozen_blob_layout_round_trips() {
        let original = blob();
        let bytes = original.encode();
        assert_eq!(bytes.len(), BLOB_HEADER_LEN + 256);
        assert_eq!(&bytes[..8], MAGIC);
        assert_eq!(bytes[8], HELLO_VERSION);
        assert_eq!(bytes[9], 0, "PKCS#1 is tag 0");
        assert_eq!(&bytes[10..42], &[0x5au8; 32]);
        assert_eq!(&bytes[42..50], &10_000u64.to_le_bytes());
        assert_eq!(&bytes[50..82], &fingerprint(0xab));
        assert_eq!(&bytes[82..86], &256u32.to_le_bytes());
        assert_eq!(&bytes[86..], &[7u8; 256][..]);
        let decoded = Blob::decode(&bytes).unwrap();
        assert_eq!(decoded, original);
        assert!(decoded.matches(&header()));
    }

    #[test]
    fn a_corrupt_foreign_or_torn_blob_is_rejected_without_panicking() {
        let bytes = blob().encode();
        assert!(Blob::decode(&[]).is_err());
        assert!(Blob::decode(&bytes[..85]).is_err());
        // Every truncation is an error, never a panic.
        for cut in 0..bytes.len() {
            assert!(Blob::decode(&bytes[..cut]).is_err(), "cut at {cut}");
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(Blob::decode(&trailing).is_err());
        let mut foreign = bytes.clone();
        foreign[..8].copy_from_slice(b"NOTME??\0");
        assert!(matches!(Blob::decode(&foreign), Err(Error::Blob(_))));
        // A wrapped length that does not match the bytes present.
        let mut bad_length = bytes.clone();
        bad_length[82..86].copy_from_slice(&255u32.to_le_bytes());
        assert!(matches!(Blob::decode(&bad_length), Err(Error::Blob(_))));
    }

    #[test]
    fn an_unknown_version_or_scheme_is_refused() {
        let bytes = blob().encode();
        let mut version = bytes.clone();
        version[8] = HELLO_VERSION + 1;
        assert!(matches!(Blob::decode(&version), Err(Error::Blob(_))));
        let mut scheme = bytes;
        scheme[9] = 2;
        assert!(matches!(Blob::decode(&scheme), Err(Error::Blob(_))));
        assert_eq!(Scheme::from_tag(0).unwrap().tag(), 0);
        assert_eq!(Scheme::from_tag(1).unwrap().tag(), 1);
        assert!(Scheme::from_tag(2).is_err());
    }

    #[test]
    fn the_blob_binds_the_master_and_the_opslimit() {
        let decoded = Blob::decode(&blob().encode()).unwrap();
        assert!(decoded.matches(&header()));
        assert!(!decoded.matches(&Header::new([0x00u8; 32], 10_000)));
        assert!(!decoded.matches(&Header::new([0x5au8; 32], 10_001)));
    }

    #[test]
    fn the_key_name_is_derived_from_the_store_master() {
        let sid = "S-1-5-21-1-2-3-1001";
        let prefix = format!("{sid}//{KEY_NAME_PREFIX}");
        let name = key_name_for_sid(sid, &[0x5au8; 32]);
        assert!(name.starts_with(&prefix), "{name}");
        assert_eq!(name.len(), prefix.len() + 32);
        assert!(name[prefix.len()..].chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(name, key_name_for_sid(sid, &[0x5au8; 32]), "deterministic");
        assert_ne!(
            name,
            key_name_for_sid(sid, &[0x5bu8; 32]),
            "one store, one credential"
        );
        #[cfg(windows)]
        assert!(key_name(&[0x5au8; 32])
            .unwrap()
            .ends_with(&name[prefix.len() - KEY_NAME_PREFIX.len()..]));
    }

    #[test]
    fn the_sidecar_lives_next_to_the_store() {
        let path = Path::new(r"C:\Users\someone\.secret");
        assert_eq!(
            blob_path(path),
            PathBuf::from(r"C:\Users\someone\.secret.unlock.hello")
        );
        assert_eq!(HELLO_BLOB_SUFFIX, ".unlock.hello");
    }

    /// Owner decision 5 as one rule: all three readbacks must prove the gesture.
    #[test]
    fn the_gate_demands_the_per_use_readback() {
        let proven = GateState {
            ngc_cache_type: Some(1),
            pin_cache_is_gesture_required: Some(1),
            key_usage: Some(NCRYPT_ALLOW_DECRYPT_FLAG),
        };
        assert!(gate_proven(&proven).is_ok());
        for broken in [
            GateState {
                ngc_cache_type: Some(0),
                ..proven
            },
            GateState {
                ngc_cache_type: None,
                ..proven
            },
            GateState {
                pin_cache_is_gesture_required: Some(0),
                ..proven
            },
            GateState {
                pin_cache_is_gesture_required: None,
                ..proven
            },
            GateState {
                key_usage: Some(NCRYPT_ALLOW_DECRYPT_FLAG | NCRYPT_ALLOW_KEY_IMPORT_FLAG),
                ..proven
            },
            GateState {
                key_usage: None,
                ..proven
            },
        ] {
            assert!(
                matches!(gate_proven(&broken), Err(Error::Gate(_))),
                "{broken:?}"
            );
        }
    }

    #[test]
    fn the_debug_output_shows_lengths_and_fingerprints_only() {
        // The rule: "a blob may appear only as length/fingerprint". A wrapped
        // payload of distinctive bytes must not surface in `Debug` (the lengths
        // are chosen so no reported number contains the byte's decimal value).
        let mut original = blob();
        original.wrapped = vec![0x2au8; 250];
        original.fingerprint = fingerprint(0x00);
        let debug = format!("{original:?}");
        assert!(debug.contains("wrapped_len: 250"), "{debug}");
        assert!(!debug.contains("42"), "{debug}");
        let enrolment = Enrolment {
            blob: original.encode(),
            fingerprint: original.fingerprint,
            scheme: original.scheme,
            wrapped_len: original.wrapped.len(),
        };
        let debug = format!("{enrolment:?}");
        assert!(debug.contains("wrapped_len: 250"), "{debug}");
        assert!(!debug.contains("42"), "{debug}");
        assert!(debug.contains(&fingerprint_hex(&fingerprint(0x00))));
    }

    #[test]
    fn a_garbage_sidecar_is_a_clean_error() {
        // The status path must classify junk, not panic on it.
        assert!(matches!(
            Blob::decode(b"not a hello blob at all, just text"),
            Err(Error::Blob(_))
        ));
    }

    // ---- the software-KSP round trip (Windows only, never a UI) ------------

    #[cfg(windows)]
    mod ksp {
        #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

        use wsecret_core::Store;

        use super::*;

        /// The gate a test injects: the software KSP has no NGC gate to read,
        /// so the seam claims the readback the Hello KSP would produce.
        fn gate_ok() -> GateCheck {
            GateCheck::Injected(GateState {
                ngc_cache_type: Some(1),
                pin_cache_is_gesture_required: Some(1),
                key_usage: Some(NCRYPT_ALLOW_DECRYPT_FLAG),
            })
        }

        struct Fixture {
            dir: PathBuf,
            store: Store,
            key: StoreKey,
        }

        fn fixture(tag: &str) -> Fixture {
            let dir = std::env::temp_dir().join(format!("wsecret-ops-hello-{tag}"));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("store");
            let mut store = Store::create(&path, wsecret_core::format::MIN_OPSLIMIT).unwrap();
            let key = store.unlock(b"passphrase");
            store
                .insert(
                    &key,
                    &wsecret_core::Entry::new(b"gmail", b"hunter2").unwrap(),
                )
                .unwrap();
            Fixture { dir, store, key }
        }

        impl Drop for Fixture {
            fn drop(&mut self) {
                let _ = remove(MS_KEY_STORAGE_PROVIDER, self.store.header());
                let _ = std::fs::remove_dir_all(&self.dir);
            }
        }

        /// Wipe behaviour, part one: the 32-byte store key never appears in the
        /// sidecar bytes (part two is the `Debug` redaction test above; the
        /// returned key travels as `StoreKey`, which wipes itself on drop).
        #[test]
        fn the_store_key_round_trips_via_the_software_ksp_and_never_lands_in_the_blob() {
            let fx = fixture("roundtrip");
            let enrolment = enrol(MS_KEY_STORAGE_PROVIDER, &fx.store, &fx.key, &gate_ok())
                .expect("software-KSP enrolment");
            assert_eq!(enrolment.wrapped_len, 256, "RSA-2048 wraps to 256 bytes");
            assert!(
                enrolment
                    .blob
                    .windows(STORE_KEY_LEN)
                    .all(|window| window != fx.key.as_bytes()),
                "the plaintext store key must not appear in the sidecar"
            );
            let unlocked = unlock(
                MS_KEY_STORAGE_PROVIDER,
                &fx.store,
                &enrolment.blob,
                &gate_ok(),
                None,
            )
            .expect("software-KSP unwrap");
            assert_eq!(unlocked.as_bytes(), fx.key.as_bytes());
            // `StoreKey` wipes itself on drop (wsecret-core's contract).
            drop(unlocked);
        }

        #[test]
        fn a_substituted_key_is_refused_at_unwrap() {
            let fx = fixture("substituted");
            let enrolment = enrol(MS_KEY_STORAGE_PROVIDER, &fx.store, &fx.key, &gate_ok()).unwrap();
            // The substitution attack (WINDOWS-HELLO-API.md §6): recreate
            // `wsecret//<id>` with a *different* key (created **and finalized**
            // — an unfinalized create is discarded and would change nothing).
            let provider = platform::open_provider(MS_KEY_STORAGE_PROVIDER).unwrap();
            let name = key_name(fx.store.header().master()).unwrap();
            let replacement = platform::create_key(&provider, ALG_RSA, &name, true).unwrap();
            platform::set_dword(&replacement, PROP_LENGTH, 2048).unwrap();
            platform::finalize(&replacement).unwrap();
            drop(replacement);
            let error = unlock(
                MS_KEY_STORAGE_PROVIDER,
                &fx.store,
                &enrolment.blob,
                &gate_ok(),
                None,
            )
            .unwrap_err();
            assert!(matches!(error, Error::Substituted), "{error:?}");
        }

        #[test]
        fn a_corrupted_wrap_fails_cleanly() {
            let fx = fixture("corrupt");
            let enrolment = enrol(MS_KEY_STORAGE_PROVIDER, &fx.store, &fx.key, &gate_ok()).unwrap();
            let mut bytes = enrolment.blob.clone();
            let last = bytes.len() - 1;
            bytes[last] ^= 0xff;
            assert!(
                unlock(MS_KEY_STORAGE_PROVIDER, &fx.store, &bytes, &gate_ok(), None).is_err(),
                "a flipped ciphertext byte must not unwrap"
            );
        }

        /// Gate-readback refusal, enrolment side (injectable): the half-made key
        /// is deleted, so a refused enrolment leaves nothing behind.
        #[test]
        fn enrolment_refuses_when_the_gate_readback_fails() {
            for broken in [
                GateCheck::Injected(GateState {
                    ngc_cache_type: Some(0),
                    pin_cache_is_gesture_required: Some(1),
                    key_usage: Some(NCRYPT_ALLOW_DECRYPT_FLAG),
                }),
                GateCheck::Injected(GateState {
                    ngc_cache_type: Some(1),
                    pin_cache_is_gesture_required: None,
                    key_usage: Some(NCRYPT_ALLOW_DECRYPT_FLAG),
                }),
                GateCheck::Injected(GateState {
                    ngc_cache_type: Some(1),
                    pin_cache_is_gesture_required: Some(1),
                    key_usage: Some(NCRYPT_ALLOW_DECRYPT_FLAG | NCRYPT_ALLOW_KEY_IMPORT_FLAG),
                }),
            ] {
                let fx = fixture("gate-refuse");
                let error =
                    enrol(MS_KEY_STORAGE_PROVIDER, &fx.store, &fx.key, &broken).unwrap_err();
                assert!(matches!(error, Error::Gate(_)), "{error:?}");
                // Nothing left behind under the store's key name.
                let status = status(MS_KEY_STORAGE_PROVIDER, fx.store.header(), None);
                assert_eq!(status.key, KeyStatus::Gone, "{broken:?}");
            }
        }

        /// Gate-readback refusal, unwrap side (injectable).
        #[test]
        fn unlock_refuses_when_the_gate_is_not_proven() {
            let fx = fixture("gate-unlock");
            let enrolment = enrol(MS_KEY_STORAGE_PROVIDER, &fx.store, &fx.key, &gate_ok()).unwrap();
            let broken = GateCheck::Injected(GateState {
                ngc_cache_type: None,
                pin_cache_is_gesture_required: Some(1),
                key_usage: Some(NCRYPT_ALLOW_DECRYPT_FLAG),
            });
            let error = unlock(
                MS_KEY_STORAGE_PROVIDER,
                &fx.store,
                &enrolment.blob,
                &broken,
                None,
            )
            .unwrap_err();
            assert!(matches!(error, Error::Gate(_)), "{error:?}");
        }

        /// The real readback (`GateCheck::RequirePerUse`) refuses a KSP that has
        /// no NGC gate at all — the software KSP must never satisfy it. This is
        /// the scripted negative the session relies on.
        #[test]
        fn the_real_readback_refuses_a_ksp_without_the_gate() {
            let fx = fixture("real-gate");
            let error = enrol(
                MS_KEY_STORAGE_PROVIDER,
                &fx.store,
                &fx.key,
                &GateCheck::RequirePerUse,
            )
            .unwrap_err();
            assert!(matches!(error, Error::Gate(_)), "{error:?}");
        }

        #[test]
        fn status_reports_the_enrolment_and_remove_cleans_it_up() {
            let fx = fixture("status");
            let before = status(MS_KEY_STORAGE_PROVIDER, fx.store.header(), None);
            assert_eq!(before.blob, BlobStatus::Missing);
            assert_eq!(before.key, KeyStatus::Gone);
            assert!(!before.usable());

            let enrolment = enrol(MS_KEY_STORAGE_PROVIDER, &fx.store, &fx.key, &gate_ok()).unwrap();
            let after = status(
                MS_KEY_STORAGE_PROVIDER,
                fx.store.header(),
                Some(&enrolment.blob),
            );
            assert!(matches!(after.blob, BlobStatus::Usable(_)));
            assert!(matches!(after.key, KeyStatus::Present { .. }));
            assert_eq!(after.fingerprint_matches(), Some(true));

            assert_eq!(
                remove(MS_KEY_STORAGE_PROVIDER, fx.store.header()).unwrap(),
                Removed::Deleted
            );
            assert_eq!(
                remove(MS_KEY_STORAGE_PROVIDER, fx.store.header()).unwrap(),
                Removed::AlreadyGone
            );
        }

        /// A blob sealed for another store is refused before any prompt.
        #[test]
        fn a_blob_for_another_store_is_refused() {
            let fx = fixture("wrong-store");
            let enrolment = enrol(MS_KEY_STORAGE_PROVIDER, &fx.store, &fx.key, &gate_ok()).unwrap();
            let other = fixture("wrong-store-other");
            let error = unlock(
                MS_KEY_STORAGE_PROVIDER,
                &other.store,
                &enrolment.blob,
                &gate_ok(),
                None,
            )
            .unwrap_err();
            assert!(matches!(error, Error::WrongStore), "{error:?}");
        }
    }
}
