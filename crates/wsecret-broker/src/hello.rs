//! Native Windows Hello unlock via WebAuthn PRF (hmac-secret) — "Hello via
//! native WebAuthn PRF/hmac-secret with required UV, not sign-only or
//! consent+DPAPI".
//!
//! # What is sealed (explicit residency disclosure)
//!
//! The Hello binding wraps a broker-PRIVATE unlock capability: the master
//! passphrase (passphrase-equivalent material) that the broker retained in
//! locked memory for the current unlocked epoch (see `main.rs`'s broker
//! state docs). It does NOT wrap or persist the raw partition/session key:
//! no core `Session` API exposes key bytes, none is added, and the on-disk
//! sidecar contains no plaintext key material — only the hydro_secretbox
//! seal under the WebAuthn PRF output. A party holding the sidecar AND able
//! to satisfy the authenticator's user verification (biometric/PIN of the
//! enrolled Windows user) can recover the passphrase; that is exactly the
//! guarantee Windows Hello sells, and the store itself remains
//! passphrase-encrypted and portable.
//!
//! # Ceremony shape (microsoft/webauthn `webauthn.h`; Windows SDK 26100
//! bindings `windows_sys::Win32::Networking::WindowsWebServices`)
//!
//! - Enrollment: `WebAuthNAuthenticatorMakeCredential` (platform
//!   authenticator, resident credential, `bEnablePrf`, UV REQUIRED,
//!   attestation NONE) → credential id, then a PROBE
//!   `WebAuthNAuthenticatorGetAssertion` with a fresh 32-byte salt MUST
//!   return `pHmacSecret.cbFirst == 32` with the UV flag set in the
//!   authenticator data (registration-time `bPrfEnabled` is NOT trusted —
//!   Windows Hello has been observed reporting it false while PRF works,
//!   and true while it does not).
//! - Unlock: `WebAuthNAuthenticatorGetAssertion` over the stored credential
//!   id with the SAME salt (default WebAuthn-PRF hash mode, `dwFlags = 0`),
//!   UV REQUIRED again; the UV (0x04) and UP (0x01) bits of the returned
//!   authenticator-data flags are verified before the 32-byte output is
//!   used. CTAP 2.2 keeps distinct `CredRandomWithUV`/`CredRandomWithoutUV`
//!   values, so a UV=0 output derives a DIFFERENT key — the flag check is
//!   load-bearing, not ceremony.
//!
//! # Fail-disabled
//!
//! The availability query checks the API version and platform authenticator.
//! Actual support is established only by the enrollment assertion. No PRF
//! output means no binding; there is no fallback to a weaker mechanism.
//!
//! # Sidecar record (`<store>.hello`)
//!
//! Versioned binary written through the same hardened creation path as the
//! store (`winfile::create_store`: exclusive create, non-inheritable;
//! reparse points are rejected on read):
//!
//! ```text
//! 0   4    magic "WSHB"
//! 4   1    version = 1
//! 5   1    flags = 0
//! 6   2    reserved = 0
//! 8   32   store_master (header master field: store identity binding)
//! 40  32   user_sid_hash (hydro_hash of the user SID: account binding)
//! 72  2    cred_id_len (u16 LE, 1..=1024)
//! 74  N    cred_id (WebAuthn credential id: device binding)
//! 74+N  32 prf_salt (PRF input, default WebAuthn-PRF hash mode)
//! 106+N 24 nonce (hydro_secretbox)
//! 130+N 2  sealed_len (u16 LE = 512)
//! 132+N 512 sealed (hydro_secretbox of the 476-byte capability envelope)
//! ```
//!
//! Capability envelope plaintext (476 bytes, ctx `WSHELLO1`):
//! `u8 version = 1 | u8 pass_len | passphrase bytes | zero padding`.
//! The WebAuthn user handle is `hydro_hash(store_master | user_sid_hash)`
//! under ctx `WSHLOUSR` (32 bytes, distinct per store — enrolling a second
//! store never overwrites the first credential on the same authenticator).
//!
//! Recovery/unbind: deleting the sidecar (or `HelloForget`) removes the
//! binding; the store stays passphrase-unlockable forever. Users can also
//! delete the passkey in Windows Settings — that destroys the wrap key and
//! Hello unlock reports [`WireStatus::HelloFailed`] until re-enrollment.

mod binding;

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use binding::{Record, load_record, write_record};
use windows_sys::Win32::Foundation::{HWND, NTE_USER_CANCELLED};

use windows_sys::Win32::Networking::WindowsWebServices::{
    WEBAUTHN_ASSERTION, WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
    WEBAUTHN_AUTHENTICATOR_ATTACHMENT_PLATFORM, WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS,
    WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS, WEBAUTHN_CLIENT_DATA,
    WEBAUTHN_COSE_ALGORITHM_ECDSA_P256_WITH_SHA256, WEBAUTHN_COSE_CREDENTIAL_PARAMETER,
    WEBAUTHN_COSE_CREDENTIAL_PARAMETERS, WEBAUTHN_CREDENTIAL_ATTESTATION, WEBAUTHN_CREDENTIAL_EX,
    WEBAUTHN_CREDENTIAL_LIST, WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY, WEBAUTHN_HASH_ALGORITHM_SHA_256,
    WEBAUTHN_HMAC_SECRET_SALT, WEBAUTHN_HMAC_SECRET_SALT_VALUES, WEBAUTHN_RP_ENTITY_INFORMATION,
    WEBAUTHN_USER_ENTITY_INFORMATION, WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
    WebAuthNAuthenticatorGetAssertion, WebAuthNAuthenticatorMakeCredential,
    WebAuthNCancelCurrentOperation, WebAuthNFreeAssertion, WebAuthNFreeCredentialAttestation,
    WebAuthNGetApiVersionNumber, WebAuthNGetCancellationId,
    WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{GA_ROOTOWNER, GetAncestor, GetForegroundWindow};
use windows_sys::core::GUID;
use windows_sys::w;

use libhydrogen_sys::{self, ENTRY_BYTES, ENTRY_PAYLOAD};
use wsecret_core::session::SecretBytes;
use wsecret_core::store::Store;
use wsecret_core::windows::{file as winfile, security};

use crate::ipc::ReaderSignals;
use crate::protocol::{HelloState, WireStatus};

/// Stable RP ID for the Hello credential. CHANGING THIS ORPHANS EVERY
/// ENROLLED CREDENTIAL (the wrap key becomes unrecoverable) — it is part of
/// the compatibility contract forever. (`w!` yields `PCWSTR`.)
const RP_ID: *const u16 = w!("wsecret.local");
/// RP display name.
const RP_NAME: *const u16 = w!("WSecret");
/// User entity name.
const USER_NAME: *const u16 = w!("wsecret");
/// User entity display label.
const USER_DISPLAY: *const u16 = w!("WSecret");
/// hydro_secretbox context for the capability envelope (distinct from the
/// store's MASTER/SECRET/PASSWD contexts).
const CTX_HELLO: &[u8; 8] = b"WSHELLO1";
/// hydro_hash context for the user-SID binding.
const CTX_SID: &[u8; 8] = b"WSHLOSID";
/// hydro_hash context for the WebAuthn user handle.
const CTX_USER: &[u8; 8] = b"WSHLOUSR";
/// Maximum credential id bytes.
const MAX_CRED_ID: usize = 1024;
/// WebAuthn options `dwVersion` for the PRF flow (v6: bEnablePrf /
/// pHmacSecretSaltValues).
const OPTIONS_VERSION: u32 = 6;
/// Entity/client-data struct version (`WEBAUTHN_*_CURRENT_VERSION` = 1).
const STRUCT_VERSION: u32 = 1;
/// Authenticator-data flag bits we require (UP | UV).
const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
/// Upstream passphrase cap (`s_ask_pass`): 127 content bytes.
const MAX_PASS: usize = 127;

/// Stable, non-secret stage identifiers for the existing v1 error aux field.
/// In particular, Windows accepting a gesture does not guarantee PRF output.
#[derive(Debug)]
pub(super) enum Failure {
    Status(WireStatus),
    Create,
    Assertion,
    MissingPrf,
    Verification,
    Write,
    Verify,
    Read,
    Unseal,
    Forget,
    Protection,
    StoreChanged,
}

impl Failure {
    pub(super) fn op_error(self) -> crate::OpError {
        let (status, aux) = match self {
            Self::Status(status) => (status, 0),
            Self::Create => (WireStatus::HelloFailed, 0x4801),
            Self::Assertion => (WireStatus::HelloFailed, 0x4802),
            Self::MissingPrf => (WireStatus::HelloUnavailable, 0x4803),
            Self::Verification => (WireStatus::HelloFailed, 0x4804),
            Self::Write => (WireStatus::Io, 0x4805),
            Self::Verify => (WireStatus::Io, 0x4806),
            Self::Read => (WireStatus::HelloFailed, 0x4807),
            Self::Unseal => (WireStatus::HelloFailed, 0x4808),
            Self::Forget => (WireStatus::Io, 0x4809),
            Self::Protection => (WireStatus::MemoryProtection, 0x480a),
            Self::StoreChanged => (WireStatus::Conflict, 0x480b),
        };
        (status, aux, false)
    }
}

/// Cheap availability: webauthn.dll speaks the PRF options version AND a
/// user-verifying platform authenticator exists. Advisory only — the
/// enrollment PRF probe is the binding capability check.
pub fn availability() -> HelloState {
    // SAFETY: query-only calls; no borrowed pointers.
    unsafe {
        if WebAuthNGetApiVersionNumber() < OPTIONS_VERSION {
            return HelloState::Unsupported;
        }
        let mut available: i32 = 0;
        if WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable(&mut available) < 0
            || available == 0
        {
            return HelloState::Unsupported;
        }
    }
    HelloState::Available
}

/// Binding state for `store`: [`HelloState::Enrolled`] only when a record
/// exists AND its store/SID bindings match this machine and account.
pub fn state(store: &Path, store_master: &[u8; 32]) -> HelloState {
    if availability() == HelloState::Unsupported {
        return HelloState::Unsupported;
    }
    match load_record(store) {
        Ok(Some(record)) if bindings_match(&record, store_master) => HelloState::Enrolled,
        Ok(_) => HelloState::Available,
        Err(_) => HelloState::BindingError,
    }
}

/// The modal phase needs only public binding metadata. Do not copy the
/// passphrase or open a key-use batch while Windows is creating threads.
pub(super) fn enroll(
    store: &Path,
    store_master: &[u8; 32],
    pass: &SecretBytes,
    ceremony: &Ceremony,
) -> Result<(), Failure> {
    if availability() == HelloState::Unsupported {
        return Err(Failure::Status(WireStatus::HelloUnavailable));
    }
    let mut prf_salt = [0u8; 32];
    libhydrogen_sys::random_buf(&mut prf_salt);
    let cred_id = make_credential(store_master, ceremony)?;
    let sealed = prf_assertion(&cred_id, &prf_salt, ceremony, |key| seal(pass, key))?;

    // No disk publication before the key-use closing snapshot has passed.
    let mut nonce = [0u8; 24];
    libhydrogen_sys::random_buf(&mut nonce);
    let record = Record {
        store_master: *store_master,
        user_sid_hash: sid_binding().map_err(Failure::Status)?,
        cred_id,
        prf_salt,
        nonce,
        sealed,
    };
    ceremony.check()?;
    publish(store, &record)
}

fn publish(store: &Path, record: &Record) -> Result<(), Failure> {
    // The prompt can take minutes. The path may now name a different vault.
    let (_, header) = Store::open_read(store).map_err(|_| Failure::StoreChanged)?;
    if !bindings_match(record, &header.master) {
        return Err(Failure::StoreChanged);
    }
    write_record(store, record)
}

pub(super) fn unlock(
    store: &Path,
    store_master: &[u8; 32],
    ceremony: &Ceremony,
) -> Result<SecretBytes, Failure> {
    if availability() == HelloState::Unsupported {
        return Err(Failure::Status(WireStatus::HelloUnavailable));
    }
    let record = load_record(store)
        .map_err(|_| Failure::Read)?
        .filter(|record| bindings_match(record, store_master))
        .ok_or(Failure::Status(WireStatus::HelloNotEnrolled))?;
    prf_assertion(&record.cred_id, &record.prf_salt, ceremony, |key| {
        unseal(&record.sealed, key)
    })
}

pub(super) fn forget(store: &Path) -> Result<(), Failure> {
    binding::forget(store).map_err(|_| Failure::Forget)
}

fn seal(pass: &SecretBytes, key: &[u8; 32]) -> Result<[u8; ENTRY_BYTES], Failure> {
    if !(1..=MAX_PASS).contains(&pass.len()) {
        return Err(Failure::Status(WireStatus::InputInvalid));
    }
    let mut plain = SecretBytes::new(ENTRY_PAYLOAD).map_err(|_| Failure::Protection)?;
    let envelope: &mut [u8; ENTRY_PAYLOAD] = plain.as_mut_slice().try_into().unwrap();
    envelope[0] = 1;
    envelope[1] = pass.len() as u8;
    envelope[2..2 + pass.len()].copy_from_slice(pass.as_slice());
    let mut sealed = [0u8; ENTRY_BYTES];
    libhydrogen_sys::secretbox_encrypt(&mut sealed, envelope, CTX_HELLO, key);
    Ok(sealed)
}

fn unseal(sealed: &[u8; ENTRY_BYTES], key: &[u8; 32]) -> Result<SecretBytes, Failure> {
    let mut plain = SecretBytes::new(ENTRY_PAYLOAD).map_err(|_| Failure::Protection)?;
    let envelope: &mut [u8; ENTRY_PAYLOAD] = plain.as_mut_slice().try_into().unwrap();
    if !libhydrogen_sys::secretbox_decrypt(envelope, sealed, CTX_HELLO, key)
        || envelope[0] != 1
        || !(1..=MAX_PASS).contains(&(envelope[1] as usize))
    {
        return Err(Failure::Unseal);
    }
    SecretBytes::from_slice(&envelope[2..2 + envelope[1] as usize]).map_err(|_| Failure::Protection)
}

/// Store + account binding check (constant-time compares via `hydro_equal`).
fn bindings_match(record: &Record, store_master: &[u8; 32]) -> bool {
    let sid_ok = match sid_binding() {
        Ok(sid) => libhydrogen_sys::equal(&record.user_sid_hash, &sid),
        Err(_) => false,
    };
    sid_ok && libhydrogen_sys::equal(&record.store_master, store_master)
}

// ---- WebAuthn ceremonies -------------------------------------------------

/// `WebAuthNAuthenticatorMakeCredential` with PRF enabled; returns the
/// credential id. Fail-closed on any API failure.
fn make_credential(store_master: &[u8; 32], ceremony: &Ceremony) -> Result<Vec<u8>, Failure> {
    let user_id = user_handle(store_master).map_err(Failure::Status)?;
    let client = ClientData::new("webauthn.create");
    let client_data = client.view();

    let mut rp = zeroed::<WEBAUTHN_RP_ENTITY_INFORMATION>();
    rp.dwVersion = STRUCT_VERSION;
    rp.pwszId = RP_ID;
    rp.pwszName = RP_NAME;

    let mut user = zeroed::<WEBAUTHN_USER_ENTITY_INFORMATION>();
    user.dwVersion = STRUCT_VERSION;
    user.cbId = user_id.len() as u32;
    user.pbId = user_id.as_ptr() as *mut u8;
    user.pwszName = USER_NAME;
    user.pwszDisplayName = USER_DISPLAY;

    let mut param = zeroed::<WEBAUTHN_COSE_CREDENTIAL_PARAMETER>();
    param.dwVersion = STRUCT_VERSION;
    param.pwszCredentialType = WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY;
    param.lAlg = WEBAUTHN_COSE_ALGORITHM_ECDSA_P256_WITH_SHA256;
    let mut params = zeroed::<WEBAUTHN_COSE_CREDENTIAL_PARAMETERS>();
    params.cCredentialParameters = 1;
    params.pCredentialParameters = &mut param;

    let mut opts = zeroed::<WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS>();
    opts.dwVersion = OPTIONS_VERSION;
    opts.dwTimeoutMilliseconds = remaining_ms(ceremony.deadline);
    opts.dwAuthenticatorAttachment = WEBAUTHN_AUTHENTICATOR_ATTACHMENT_PLATFORM;
    // bPreferResidentKey overrides bRequireResidentKey; leave it FALSE.
    opts.bRequireResidentKey = 1;
    opts.dwUserVerificationRequirement = WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED;
    opts.dwAttestationConveyancePreference = WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE;
    opts.bEnablePrf = 1;

    let mut attestation: *mut WEBAUTHN_CREDENTIAL_ATTESTATION = std::ptr::null_mut();
    let result = ceremony.call(Failure::Create, |cancel| {
        opts.pCancellationId = cancel;
        // SAFETY: inputs live through this synchronous call.
        unsafe {
            WebAuthNAuthenticatorMakeCredential(
                ceremony.parent,
                &rp,
                &user,
                &params,
                &client_data,
                &opts,
                &mut attestation,
            )
        }
    });
    let credential = result.and_then(|()| {
        // SAFETY: DLL-owned output lives until FreeCredentialAttestation below.
        let att = unsafe { attestation.as_ref() }.ok_or(Failure::Create)?;
        if att.pbCredentialId.is_null()
            || !(1..=MAX_CRED_ID).contains(&(att.cbCredentialId as usize))
        {
            return Err(Failure::Create);
        }
        // SAFETY: validated non-null credential span returned by the DLL.
        Ok(unsafe {
            std::slice::from_raw_parts(att.pbCredentialId, att.cbCredentialId as usize).to_vec()
        })
    });
    if !attestation.is_null() {
        // SAFETY: release once, including a late result after cancellation.
        unsafe { WebAuthNFreeCredentialAttestation(attestation) };
    }
    credential
}

/// `WebAuthNAuthenticatorGetAssertion` with the PRF salt (default
/// WebAuthn-PRF hash mode) and REQUIRED user verification. Verifies the
/// UP/UV flags and consumes the PRF directly in the DLL-owned buffer.
fn prf_assertion<T>(
    cred_id: &[u8],
    prf_salt: &[u8; 32],
    ceremony: &Ceremony,
    consume: impl FnOnce(&[u8; 32]) -> Result<T, Failure>,
) -> Result<T, Failure> {
    let client = ClientData::new("webauthn.get");
    let client_data = client.view();

    let mut cred = zeroed::<WEBAUTHN_CREDENTIAL_EX>();
    cred.dwVersion = STRUCT_VERSION;
    cred.cbId = cred_id.len() as u32;
    cred.pbId = cred_id.as_ptr() as *mut u8;
    cred.pwszCredentialType = WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY;

    let mut cred_ptr: *mut WEBAUTHN_CREDENTIAL_EX = &mut cred;
    let mut allow = zeroed::<WEBAUTHN_CREDENTIAL_LIST>();
    allow.cCredentials = 1;
    allow.ppCredentials = &mut cred_ptr;

    let mut salt = zeroed::<WEBAUTHN_HMAC_SECRET_SALT>();
    salt.cbFirst = 32;
    salt.pbFirst = prf_salt.as_ptr() as *mut u8;
    let mut salt_values = zeroed::<WEBAUTHN_HMAC_SECRET_SALT_VALUES>();
    salt_values.pGlobalHmacSalt = &mut salt;

    let mut opts = zeroed::<WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS>();
    opts.dwVersion = OPTIONS_VERSION;
    opts.dwTimeoutMilliseconds = remaining_ms(ceremony.deadline);
    opts.dwAuthenticatorAttachment = WEBAUTHN_AUTHENTICATOR_ATTACHMENT_PLATFORM;
    opts.dwUserVerificationRequirement = WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED;
    opts.pAllowCredentialList = &mut allow;
    opts.pHmacSecretSaltValues = &mut salt_values;
    // dwFlags stays 0: default WebAuthn-PRF salt hashing (interop mode).
    let mut assertion = std::ptr::null_mut();
    let result = ceremony.call(Failure::Assertion, |cancel| {
        opts.pCancellationId = cancel;
        // SAFETY: inputs live through this synchronous call.
        unsafe {
            WebAuthNAuthenticatorGetAssertion(
                ceremony.parent,
                RP_ID,
                &client_data,
                &opts,
                &mut assertion,
            )
        }
    });
    let output = result.and_then(|()| {
        // SAFETY: DLL-owned output remains valid up to FreeAssertion below.
        let assertion = unsafe { assertion.as_ref() }.ok_or(Failure::Assertion)?;
        after_ceremony(|| {
            // SAFETY: the DLL owns all referenced buffers for this borrow.
            consume(unsafe { verified_prf(assertion) }?)
        })
    });
    if !assertion.is_null() {
        // SAFETY: release exactly once even when admission or validation failed.
        unsafe { WebAuthNFreeAssertion(assertion) };
    }
    output
}

/// The broker serializes commands. This is the quiescent gap after all
/// modal calls, before any PRF or passphrase bytes are read. Registration
/// refuses active work; a late worker during key use still poisons at drain.
fn after_ceremony<T>(operation: impl FnOnce() -> Result<T, Failure>) -> Result<T, Failure> {
    security::register_discovered_threads_for_session().map_err(|_| Failure::Protection)?;
    let batch = security::begin_operation_batch().map_err(|_| Failure::Protection)?;
    let result = operation();
    drop(batch);
    if security::process_is_poisoned() {
        return Err(Failure::Protection);
    }
    result
}

/// # Safety
/// All non-null buffers must be valid for their advertised sizes for the
/// lifetime of the assertion, as guaranteed by WebAuthNAuthenticatorGetAssertion.
unsafe fn verified_prf(assertion: &WEBAUTHN_ASSERTION) -> Result<&[u8; 32], Failure> {
    if assertion.cbAuthenticatorData < 33 || assertion.pbAuthenticatorData.is_null() {
        return Err(Failure::Verification);
    }
    // SAFETY: authenticator data is a 32-byte RP ID hash followed by flags.
    let flags = unsafe { *assertion.pbAuthenticatorData.add(32) };
    if flags & (FLAG_UP | FLAG_UV) != (FLAG_UP | FLAG_UV) {
        return Err(Failure::Verification);
    }
    if assertion.dwVersion < 3 || assertion.pHmacSecret.is_null() {
        return Err(Failure::MissingPrf);
    }
    // SAFETY: assertion v3+ supplies this extension; the guard excludes null.
    let salt = unsafe { &*assertion.pHmacSecret };
    if salt.cbFirst != 32 || salt.pbFirst.is_null() {
        return Err(Failure::MissingPrf);
    }
    // SAFETY: validated the exact native output size and pointer.
    Ok(unsafe { &*salt.pbFirst.cast::<[u8; 32]>() })
}

/// Owned client-data JSON for one ceremony.
struct ClientData {
    json: Vec<u8>,
}

impl ClientData {
    /// Builds `{"type":…,"challenge":<base64url 32 random>,"origin":…}`.
    fn new(ceremony: &str) -> ClientData {
        let mut challenge = [0u8; 32];
        libhydrogen_sys::random_buf(&mut challenge);
        let encoded = base64url(&challenge);
        let json = format!(
            "{{\"type\":\"{ceremony}\",\"challenge\":\"{encoded}\",\"origin\":\"https://wsecret.local\"}}"
        )
        .into_bytes();
        ClientData { json }
    }

    /// The `WEBAUTHN_CLIENT_DATA` view (valid while `self` is borrowed).
    fn view(&self) -> WEBAUTHN_CLIENT_DATA {
        let mut data = zeroed::<WEBAUTHN_CLIENT_DATA>();
        data.dwVersion = STRUCT_VERSION;
        data.cbClientDataJSON = self.json.len() as u32;
        data.pbClientDataJSON = self.json.as_ptr() as *mut u8;
        data.pwszHashAlgId = WEBAUTHN_HASH_ALGORITHM_SHA_256;
        data
    }
}

/// WebAuthn user handle: `hydro_hash(store_master | user_sid_hash)` — 32
/// bytes, distinct per store, within `WEBAUTHN_MAX_USER_ID_LENGTH`.
fn user_handle(store_master: &[u8; 32]) -> Result<Vec<u8>, WireStatus> {
    let sid_hash = sid_binding()?;
    let mut input = Vec::with_capacity(64);
    input.extend_from_slice(store_master);
    input.extend_from_slice(&sid_hash);
    let mut out = [0u8; 32];
    libhydrogen_sys::hash(&mut out, &input, CTX_USER);
    libhydrogen_sys::memzero(&mut input);
    Ok(out.to_vec())
}

/// Account binding: `hydro_hash(current user SID)`.
fn sid_binding() -> Result<[u8; 32], WireStatus> {
    let sid = winfile::current_user_sid().map_err(|_| WireStatus::Io)?;
    let mut out = [0u8; 32];
    libhydrogen_sys::hash(&mut out, &sid, CTX_SID);
    Ok(out)
}

// ---- helpers -------------------------------------------------------------

fn zeroed<T: Copy>() -> T {
    // SAFETY: all WebAuthn structs here are PODs (scalars, pointers and
    // nested PODs); zero-initialization is the documented init pattern.
    unsafe { std::mem::zeroed() }
}

fn remaining_ms(deadline: Instant) -> u32 {
    let left = deadline.saturating_duration_since(Instant::now());
    left.clamp(Duration::from_secs(1), Duration::from_secs(300))
        .as_millis() as u32
}

/// One stable top-level parent and one request budget for both prompts.
pub(super) struct Ceremony {
    parent: HWND,
    signals: Arc<ReaderSignals>,
    request_id: u32,
    deadline: Instant,
}

impl Ceremony {
    pub(super) fn new(signals: &Arc<ReaderSignals>, request_id: u32, deadline: Instant) -> Self {
        // SAFETY: query only. A transient Settings flyout can disappear when
        // the first Hello dialog takes focus; keep its root owner instead.
        let parent = unsafe { GetAncestor(GetForegroundWindow(), GA_ROOTOWNER) };
        Self {
            parent,
            signals: Arc::clone(signals),
            request_id,
            deadline,
        }
    }

    fn check(&self) -> Result<(), Failure> {
        if self.signals.canceled(self.request_id) {
            return Err(Failure::Status(WireStatus::Cancelled));
        }
        if Instant::now() >= self.deadline {
            return Err(Failure::Status(WireStatus::Timeout));
        }
        Ok(())
    }

    fn call(
        &self,
        stage: Failure,
        operation: impl FnOnce(*mut GUID) -> i32,
    ) -> Result<(), Failure> {
        self.check()?;
        let mut cancel = zeroed::<GUID>();
        // SAFETY: the DLL initializes the caller-owned identifier.
        if self.parent.is_null() || unsafe { WebAuthNGetCancellationId(&mut cancel) } < 0 {
            return Err(stage);
        }
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let signals = Arc::clone(&self.signals);
        let id = self.request_id;
        let deadline = self.deadline;
        let cancellation = cancel;
        let watcher = security::spawn_hardened_thread(move || {
            loop {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() || signals.canceled(id) {
                    // SAFETY: this copy identifies only the current native call.
                    unsafe { WebAuthNCancelCurrentOperation(&cancellation) };
                    return;
                }
                if done_rx.recv_timeout(left.min(Duration::from_millis(100)))
                    != Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                {
                    return;
                }
            }
        })
        .map_err(|_| Failure::Protection)?;
        let hr = operation(&mut cancel);
        let _ = done_tx.send(());
        watcher.join().map_err(|_| Failure::Protection)?;
        self.check()?;
        // HRESULT_FROM_WIN32(ERROR_CANCELLED / ERROR_TIMEOUT), respectively.
        const CANCELLED: i32 = 0x800704c7_u32 as i32;
        const TIMEOUT: i32 = 0x800705b4_u32 as i32;
        match hr {
            NTE_USER_CANCELLED | CANCELLED => Err(Failure::Status(WireStatus::Cancelled)),
            TIMEOUT => Err(Failure::Status(WireStatus::Timeout)),
            _ if hr < 0 => Err(stage),
            _ => Ok(()),
        }
    }
}

/// Minimal base64url (no padding) for the client-data challenge.
fn base64url(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[(n >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[n as usize & 63] as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completed_assertion_requires_both_flags_and_full_prf() {
        fn check(flags: u8, auth_len: u32, prf_len: Option<u32>) -> Result<[u8; 32], Failure> {
            let mut auth_data = [0u8; 37];
            auth_data[32] = flags;
            let mut key = [0x23u8; 32];
            let mut output = WEBAUTHN_HMAC_SECRET_SALT {
                cbFirst: prf_len.unwrap_or(0),
                pbFirst: key.as_mut_ptr(),
                ..Default::default()
            };
            let assertion = WEBAUTHN_ASSERTION {
                dwVersion: 3,
                cbAuthenticatorData: auth_len,
                pbAuthenticatorData: auth_data.as_mut_ptr(),
                pHmacSecret: if prf_len.is_some() {
                    &mut output
                } else {
                    std::ptr::null_mut()
                },
                ..Default::default()
            };
            // SAFETY: all non-null spans point to the buffers above, and all
            // cases advertise at most their actual lengths.
            unsafe { verified_prf(&assertion).copied() }
        }

        for flags in [0, FLAG_UP, FLAG_UV] {
            assert!(matches!(
                check(flags, 37, Some(32)),
                Err(Failure::Verification)
            ));
        }
        let both = FLAG_UP | FLAG_UV;
        assert_eq!(check(both, 37, Some(32)).unwrap(), [0x23; 32]);
        assert!(matches!(
            check(both, 32, Some(32)),
            Err(Failure::Verification)
        ));
        for len in [Some(31), None] {
            assert!(matches!(check(both, 37, len), Err(Failure::MissingPrf)));
        }
    }

    #[test]
    fn enrollment_survives_native_workers_but_not_unregistered_key_use() {
        // Process protection and poison are process-wide. The first child
        // seals under a resident session, the next reopens from disk alone.
        const ROLE: &str = "WSECRET_TEST_HELLO_ROLE";
        const FIXTURE: &str = "WSECRET_TEST_HELLO_STORE";
        const PASS: &[u8] = b"fixture passphrase";
        const KEY: &[u8; 32] = &[0x35; 32];
        use wsecret_core::session::{Session, initialize_native_memory};
        use wsecret_core::store::ScanOutcome;

        let Some(role) = std::env::var_os(ROLE) else {
            let dir = std::env::temp_dir().join(format!("wsecret-hello-{}", std::process::id()));
            std::fs::create_dir(&dir).unwrap();
            let store = dir.join("fixture.secret");
            for phase in ["enroll", "reopen"] {
                let output = std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", "hello::tests::enrollment_survives_native_workers_but_not_unregistered_key_use"])
                    .env(ROLE, phase)
                    .env(FIXTURE, &store)
                    .output()
                    .unwrap();
                if !output.status.success() {
                    let _ = std::fs::remove_dir_all(&dir);
                    panic!("Hello {phase} failed: {output:?}");
                }
            }
            assert!(store.exists());
            std::fs::remove_dir_all(dir).unwrap();
            return;
        };
        let path = std::path::PathBuf::from(std::env::var_os(FIXTURE).unwrap());
        security::init_process_protection().unwrap();
        libhydrogen_sys::init();
        initialize_native_memory().unwrap();
        if role == "enroll" {
            let (mut store, header, _) =
                Store::create(&path, wsecret_core::format::OPS_LIMIT_MIN).unwrap();
            let session = Session::unlock(&header, &mut PASS.to_vec()).unwrap();
            store
                .append_or_reuse(None, &session, b"name", b"value")
                .unwrap();
            let material = SecretBytes::from_slice(PASS).unwrap();

            // A real, previously unregistered thread started by a native
            // operation stays alive through seal and the next store lookup.
            let (tx, rx) = std::sync::mpsc::channel::<()>();
            let worker = std::thread::spawn(move || rx.recv().unwrap());
            let record = Record {
                store_master: header.master,
                user_sid_hash: sid_binding().unwrap(),
                cred_id: vec![1, 2, 3],
                prf_salt: [4; 32],
                nonce: [5; 24],
                sealed: after_ceremony(|| seal(&material, KEY)).unwrap(),
            };
            publish(&path, &record).unwrap();
            assert!(matches!(
                store.find(&session, b"name", false).unwrap(),
                ScanOutcome::Found { .. }
            ));
            tx.send(()).unwrap();
            worker.join().unwrap();
        } else {
            let record = load_record(&path).unwrap().unwrap();
            let (mut store, header) = Store::open_read(&path).unwrap();
            assert!(bindings_match(&record, &header.master));
            assert!(matches!(
                after_ceremony(|| unseal(&record.sealed, &[7; 32])),
                Err(Failure::Unseal)
            ));
            let mut pass = after_ceremony(|| unseal(&record.sealed, KEY)).unwrap();
            let session = Session::unlock(&header, pass.as_mut_slice()).unwrap();
            let ScanOutcome::Found { value, .. } = store.find(&session, b"name", false).unwrap()
            else {
                panic!("reopened the wrong partition");
            };
            assert_eq!(value.as_slice(), b"value");
            let mut wrong = record;
            wrong.store_master[0] ^= 1;
            assert!(matches!(publish(&path, &wrong), Err(Failure::StoreChanged)));
            assert!(bindings_match(
                &load_record(&path).unwrap().unwrap(),
                &header.master
            ));
            forget(&path).unwrap();
            assert!(load_record(&path).unwrap().is_none());

            // A worker created DURING key use must still fail closed.
            let (tx, rx) = std::sync::mpsc::channel::<()>();
            let mut worker = None;
            let result = after_ceremony(|| {
                worker = Some(std::thread::spawn(move || rx.recv().unwrap()));
                seal(&SecretBytes::from_slice(PASS).unwrap(), KEY)
            });
            tx.send(()).unwrap();
            worker.unwrap().join().unwrap();
            assert!(matches!(result, Err(Failure::Protection)));
            assert!(security::process_is_poisoned());
        }
    }

    #[test]
    fn base64url_matches_rfc4648_vectors() {
        assert_eq!(base64url(b""), "");
        assert_eq!(base64url(b"f"), "Zg");
        assert_eq!(base64url(b"fo"), "Zm8");
        assert_eq!(base64url(b"foo"), "Zm9v");
        assert_eq!(base64url(b"foob"), "Zm9vYg");
    }
}
