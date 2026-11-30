//! L3 Hello-bound enrollment, persistent manifest and recovery types.
//!
//! The sidecar contains no plaintext private key. Its sealed record is readable
//! only by the same VBS image and secure Hello owner; the public manifest is
//! sufficient for listing identities while locked.

use core::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use wsecret_core::Header;
use wsecret_ssh::proto::{self, Identity, Request};

use crate::enclave_abi::{MAX_ABI_LEN, MAX_CREDENTIAL_NAME, MAX_IDENTITIES};
use crate::error::{Error, Result};

#[cfg(windows)]
use crate::backend::EnclaveWorker;

const SIDECAR_MAGIC: &[u8; 8] = b"WSAGHEL\0";
const SIDECAR_VERSION: u32 = 1;
const MAX_SIDECAR_LEN: usize = 2 * MAX_ABI_LEN;
const HELLO_SIDECAR_SUFFIX: &str = ".agent.hello";

/// Public store-header binding used by both the sidecar and every auth transcript.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct StoreBinding {
    master: [u8; 32],
    opslimit: u64,
}

impl StoreBinding {
    /// Bind to the exact public master key and opslimit in a store header.
    pub fn new(master: [u8; 32], opslimit: u64) -> Self {
        Self { master, opslimit }
    }

    /// Public master key bytes (also plaintext in the store header).
    pub fn master(&self) -> &[u8; 32] {
        &self.master
    }

    /// Public store opslimit.
    pub fn opslimit(&self) -> u64 {
        self.opslimit
    }

    /// SHA-256(master || opslimit LE), included in every Hello transcript.
    pub fn id(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(self.master);
        hash.update(self.opslimit.to_le_bytes());
        hash.finalize().into()
    }
}

impl From<&Header> for StoreBinding {
    fn from(header: &Header) -> Self {
        Self::new(*header.master(), header.opslimit())
    }
}

impl fmt::Debug for StoreBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoreBinding")
            .field("store_id", &hex(&self.id()))
            .finish()
    }
}

/// Location and store binding for one independent agent Hello sidecar.
#[derive(Debug, Clone)]
pub struct HelloStoreConfig {
    /// Owner-only, atomically replaced agent sidecar path.
    pub sidecar_path: PathBuf,
    /// Exact store header to which enrollment is bound.
    pub store: StoreBinding,
}

impl HelloStoreConfig {
    /// Use an explicit sidecar path and public store binding.
    pub fn new(sidecar_path: PathBuf, store: StoreBinding) -> Self {
        Self {
            sidecar_path,
            store,
        }
    }

    /// Derive `<store>.agent.hello` without changing the store or vault Hello tier.
    pub fn for_store(store_path: &Path, header: &Header) -> Self {
        let mut sidecar = store_path.as_os_str().to_os_string();
        sidecar.push(HELLO_SIDECAR_SUFFIX);
        Self::new(PathBuf::from(sidecar), StoreBinding::from(header))
    }
}

/// Actual OS/user Hello prerequisites. Enrollment additionally requires signed
/// image loading plus create/export/sign/verify proof; this probe alone is not
/// a claim that enrollment will succeed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HelloCapability {
    /// Exact secure owner ID to use in `CreateEnclave`.
    pub owner_id: [u8; 32],
    /// `IsSupportedAsync` succeeded for this user/device.
    pub configured: bool,
}

/// Probe VBS and Hello prerequisites without creating a credential or sidecar.
pub fn probe_hello() -> Result<HelloCapability> {
    #[cfg(windows)]
    {
        EnclaveWorker::probe_hello()
    }
    #[cfg(not(windows))]
    {
        Err(Error::UnsupportedPlatform(
            "Windows Hello agent custody requires Windows",
        ))
    }
}

/// Outcome for the credential half of explicit enrollment removal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialRemoval {
    /// The named agent credential was deleted.
    Deleted,
    /// The credential was already absent.
    AlreadyGone,
    /// The sidecar was removed but credential deletion failed with this status.
    Failed(i32),
}

/// Result of removing the sidecar first and then attempting credential deletion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloRemoval {
    /// Public agent credential name; never a private key or signed payload.
    pub credential_name: String,
    /// Whether/how the credential was removed. An orphan is reported explicitly.
    pub credential: CredentialRemoval,
}

/// An active L3 manifest and its lazy, serialized enclave/Hello worker.
#[derive(Debug)]
pub struct HelloAgent {
    #[cfg(windows)]
    pub(crate) worker: EnclaveWorker,
    previous_credential: Option<String>,
}

impl HelloAgent {
    /// Enroll a newly passphrase-provisioned key set transactionally.
    ///
    /// A candidate enclave must provision, prove a new RSA-2048 Hello credential,
    /// seal, clear, and fresh-load/sign successfully before the old sidecar is
    /// atomically replaced. Failure leaves the old sidecar untouched and deletes
    /// only the candidate credential. An older credential is never overwritten;
    /// its public name is returned for separate explicit cleanup.
    pub fn enroll(
        enclave_image: &Path,
        config: &HelloStoreConfig,
        keys: &[wsecret_ssh::SshKey],
    ) -> Result<Self> {
        #[cfg(windows)]
        {
            let previous_credential = match read_sidecar(&config.sidecar_path) {
                Ok(sidecar) => Some(sidecar.credential_name),
                Err(Error::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
                    None
                }
                Err(_) => None,
            };
            let worker = EnclaveWorker::enroll_hello(enclave_image, config, keys)?;
            Ok(Self {
                worker,
                previous_credential,
            })
        }
        #[cfg(not(windows))]
        {
            let _ = (enclave_image, config, keys);
            Err(Error::UnsupportedPlatform(
                "Windows Hello agent enrollment requires Windows",
            ))
        }
    }

    /// Recover only the public manifest. No enclave or plaintext key is created
    /// until the first sign request; every sign still needs a fresh Hello proof.
    pub fn open(enclave_image: &Path, config: &HelloStoreConfig) -> Result<Self> {
        #[cfg(windows)]
        {
            Ok(Self {
                worker: EnclaveWorker::open_hello(enclave_image, config)?,
                previous_credential: None,
            })
        }
        #[cfg(not(windows))]
        {
            let _ = (enclave_image, config);
            Err(Error::UnsupportedPlatform(
                "Windows Hello agent recovery requires Windows",
            ))
        }
    }

    /// Remove the sidecar, then make a best-effort named credential deletion.
    /// A credential deletion failure is returned as data because the sidecar is
    /// already gone and cannot be honestly rolled back.
    pub fn remove_enrollment(config: &HelloStoreConfig) -> Result<HelloRemoval> {
        #[cfg(windows)]
        {
            EnclaveWorker::remove_hello(config)
        }
        #[cfg(not(windows))]
        {
            let _ = config;
            Err(Error::UnsupportedPlatform(
                "Windows Hello agent removal requires Windows",
            ))
        }
    }

    /// Name of a previous enrollment left for separate cleanup, if one existed.
    pub fn previous_credential(&self) -> Option<&str> {
        self.previous_credential.as_deref()
    }

    /// Whether this process currently holds an unlocked enclave key set.
    pub fn is_unlocked(&self) -> bool {
        #[cfg(windows)]
        {
            self.worker.is_unlocked()
        }
        #[cfg(not(windows))]
        {
            false
        }
    }

    /// Dispatch stock OpenSSH semantics. Listing uses only the public manifest;
    /// adding to a fixed persistent enrollment is refused rather than silently
    /// mutating it without reprovisioning.
    pub fn dispatch(&self, request: Request) -> wsecret_ssh::Result<Vec<u8>> {
        #[cfg(windows)]
        {
            Ok(self.worker.dispatch(request))
        }
        #[cfg(not(windows))]
        {
            let _ = request;
            Ok(vec![proto::SSH_AGENT_FAILURE])
        }
    }
}

/// Candidate sidecar whose persistence is gated on a fresh unlock proof.
/// Production and fake lifecycle tests use the same commit guard.
#[derive(Debug)]
pub(crate) struct EnrollmentTransaction {
    sidecar: Sidecar,
    verified: bool,
}

impl EnrollmentTransaction {
    pub fn sealed(sidecar: Sidecar) -> Self {
        Self {
            sidecar,
            verified: false,
        }
    }

    pub fn sidecar(&self) -> &Sidecar {
        &self.sidecar
    }

    pub fn mark_fresh_unlock_verified(&mut self) {
        self.verified = true;
    }

    pub fn commit(self, persist: impl FnOnce(&Sidecar) -> Result<()>) -> Result<Sidecar> {
        if !self.verified {
            return Err(Error::HelloProtocol(
                "an enrollment cannot be committed before fresh unlock verification",
            ));
        }
        persist(&self.sidecar)?;
        Ok(self.sidecar)
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Sidecar {
    pub store: StoreBinding,
    pub owner_id: [u8; 32],
    pub credential_name: String,
    pub identities: Vec<Identity>,
    pub sealed: Vec<u8>,
}

impl Sidecar {
    pub fn new(
        store: StoreBinding,
        owner_id: [u8; 32],
        credential_name: String,
        identities: Vec<Identity>,
        sealed: Vec<u8>,
    ) -> Result<Self> {
        let sidecar = Self {
            store,
            owner_id,
            credential_name,
            identities,
            sealed,
        };
        sidecar.validate()?;
        Ok(sidecar)
    }

    pub fn validate(&self) -> Result<()> {
        if self.credential_name.is_empty()
            || self.credential_name.len() > MAX_CREDENTIAL_NAME
            || self.credential_name.contains('\0')
            || self.identities.len() > MAX_IDENTITIES
            || self.sealed.is_empty()
            || self.sealed.len() > MAX_ABI_LEN
        {
            return Err(Error::EnrollmentCorrupt("invalid public field lengths"));
        }
        let mut unique = std::collections::BTreeSet::new();
        for identity in &self.identities {
            let (kind, public) = proto::split_public_blob(&identity.public_blob)
                .map_err(|_| Error::EnrollmentCorrupt("invalid manifest public key"))?;
            if kind != "ssh-ed25519" || public.len() != 32 || !unique.insert(&identity.public_blob)
            {
                return Err(Error::EnrollmentCorrupt(
                    "invalid or duplicate manifest key",
                ));
            }
            if identity.comment.len() > MAX_ABI_LEN {
                return Err(Error::EnrollmentCorrupt("manifest comment is too long"));
            }
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut output = Vec::new();
        output.extend_from_slice(SIDECAR_MAGIC);
        push_u32(&mut output, SIDECAR_VERSION);
        output.extend_from_slice(self.store.master());
        output.extend_from_slice(&self.store.opslimit().to_le_bytes());
        output.extend_from_slice(&self.owner_id);
        push_u32(&mut output, self.credential_name.len() as u32);
        output.extend_from_slice(self.credential_name.as_bytes());
        push_u32(&mut output, self.identities.len() as u32);
        for identity in &self.identities {
            push_u32(&mut output, identity.public_blob.len() as u32);
            output.extend_from_slice(&identity.public_blob);
            push_u32(&mut output, identity.comment.len() as u32);
            output.extend_from_slice(identity.comment.as_bytes());
        }
        push_u32(&mut output, self.sealed.len() as u32);
        output.extend_from_slice(&self.sealed);
        if output.len() > MAX_SIDECAR_LEN {
            return Err(Error::EnrollmentCorrupt("sidecar exceeds its size bound"));
        }
        Ok(output)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_SIDECAR_LEN {
            return Err(Error::EnrollmentCorrupt("sidecar exceeds its size bound"));
        }
        let mut cursor = Cursor { bytes, position: 0 };
        if cursor.take(8)? != SIDECAR_MAGIC {
            return Err(Error::EnrollmentCorrupt("not an agent Hello sidecar"));
        }
        if cursor.u32()? != SIDECAR_VERSION {
            return Err(Error::EnrollmentCorrupt("unknown sidecar version"));
        }
        let master = cursor.array::<32>()?;
        let opslimit = cursor.u64()?;
        let owner_id = cursor.array::<32>()?;
        let name_len = cursor.u32()? as usize;
        let name = core::str::from_utf8(cursor.take(name_len)?)
            .map_err(|_| Error::EnrollmentCorrupt("credential name is not UTF-8"))?
            .to_string();
        let count = cursor.u32()? as usize;
        if count > MAX_IDENTITIES {
            return Err(Error::EnrollmentCorrupt("too many manifest identities"));
        }
        let mut identities = Vec::with_capacity(count);
        for _ in 0..count {
            let public_len = cursor.u32()? as usize;
            let public_blob = cursor.take(public_len)?.to_vec();
            let comment_len = cursor.u32()? as usize;
            let comment = core::str::from_utf8(cursor.take(comment_len)?)
                .map_err(|_| Error::EnrollmentCorrupt("manifest comment is not UTF-8"))?
                .to_string();
            identities.push(Identity {
                public_blob,
                comment,
            });
        }
        let sealed_len = cursor.u32()? as usize;
        let sealed = cursor.take(sealed_len)?.to_vec();
        if cursor.position != bytes.len() {
            return Err(Error::EnrollmentCorrupt("trailing sidecar bytes"));
        }
        Self::new(
            StoreBinding::new(master, opslimit),
            owner_id,
            name,
            identities,
            sealed,
        )
    }

    pub fn matches(&self, store: StoreBinding) -> bool {
        self.store == store
    }
}

pub(crate) fn read_sidecar(path: &Path) -> Result<Sidecar> {
    let file = std::fs::File::open(path)
        .map_err(|error| Error::io("reading the agent Hello sidecar", error))?;
    let mut bytes = Vec::new();
    file.take((MAX_SIDECAR_LEN + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|error| Error::io("reading the agent Hello sidecar", error))?;
    Sidecar::decode(&bytes)
}

pub(crate) fn write_sidecar(path: &Path, sidecar: &Sidecar) -> Result<()> {
    let bytes = sidecar.encode()?;
    wsecret_ops::private_file::write_private_file(path, &bytes)
        .map_err(|error| Error::io("atomically writing the agent Hello sidecar", error))
}

pub(crate) fn manifest(keys: &[wsecret_ssh::SshKey]) -> Result<Vec<Identity>> {
    if keys.is_empty() || keys.len() > MAX_IDENTITIES {
        return Err(Error::HelloConfiguration(
            "enrollment requires between one and 4096 keys",
        ));
    }
    let mut identities = Vec::with_capacity(keys.len());
    let mut unique = std::collections::BTreeSet::new();
    for key in keys {
        key.validate()?;
        if !unique.insert(&key.public_blob) {
            return Err(Error::HelloConfiguration(
                "enrollment contains a duplicate public key",
            ));
        }
        identities.push(Identity {
            public_blob: key.public_blob.clone(),
            comment: key.comment.clone(),
        });
    }
    Ok(identities)
}

struct Cursor<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl Cursor<'_> {
    fn take(&mut self, length: usize) -> Result<&[u8]> {
        let end = self
            .position
            .checked_add(length)
            .ok_or(Error::EnrollmentCorrupt("sidecar length overflow"))?;
        let output = self
            .bytes
            .get(self.position..end)
            .ok_or(Error::EnrollmentCorrupt("truncated sidecar"))?;
        self.position = end;
        Ok(output)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?
            .try_into()
            .map_err(|_| Error::EnrollmentCorrupt("truncated fixed sidecar field"))
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }
}

fn push_u32(output: &mut Vec<u8>, value: u32) {
    output.extend_from_slice(&value.to_le_bytes());
}

fn hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use fmt::Write as _;
        let _ignored = write!(output, "{byte:02x}");
    }
    output
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    fn sidecar() -> Sidecar {
        let public_blob = proto::encode_public_blob("ssh-ed25519", &[7; 32]).unwrap();
        Sidecar::new(
            StoreBinding::new([3; 32], 100_000),
            [9; 32],
            "S-1-5-21-test//wsecret-agent//candidate".to_string(),
            vec![Identity {
                public_blob,
                comment: "disposable-test-key".to_string(),
            }],
            vec![1, 2, 3, 4],
        )
        .unwrap()
    }

    fn temporary_path(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "wsecret-agent-hello-{label}-{}-{nonce}.agent.hello",
            std::process::id()
        ))
    }

    #[test]
    fn sidecar_round_trip_is_strict_and_store_bound() {
        let original = sidecar();
        let encoded = original.encode().unwrap();
        let decoded = Sidecar::decode(&encoded).unwrap();
        assert_eq!(decoded.store, original.store);
        assert_eq!(decoded.owner_id, original.owner_id);
        assert_eq!(decoded.credential_name, original.credential_name);
        assert_eq!(decoded.identities.len(), 1);
        assert_eq!(decoded.sealed, original.sealed);
        assert!(decoded.matches(original.store));
        assert!(!decoded.matches(StoreBinding::new([4; 32], 100_000)));
        assert!(!decoded.matches(StoreBinding::new([3; 32], 100_001)));

        for length in 0..encoded.len() {
            assert!(
                Sidecar::decode(&encoded[..length]).is_err(),
                "length {length}"
            );
        }
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(Sidecar::decode(&trailing).is_err());
        let mut foreign = encoded;
        foreign[0] ^= 1;
        assert!(Sidecar::decode(&foreign).is_err());
    }

    #[test]
    fn candidate_commit_requires_fresh_unlock_and_preserves_old_sidecar_on_failure() {
        let path = temporary_path("rollback");
        let previous = b"previous verified enrollment";
        std::fs::write(&path, previous).unwrap();
        let mut writes = 0;

        let unverified = EnrollmentTransaction::sealed(sidecar());
        assert!(unverified
            .commit(|_| {
                writes += 1;
                Ok(())
            })
            .is_err());
        assert_eq!(writes, 0);
        assert_eq!(std::fs::read(&path).unwrap(), previous);

        let mut verified = EnrollmentTransaction::sealed(sidecar());
        verified.mark_fresh_unlock_verified();
        assert!(verified
            .commit(|_| {
                writes += 1;
                Err(Error::HelloProtocol("injected persistence failure"))
            })
            .is_err());
        assert_eq!(writes, 1);
        assert_eq!(std::fs::read(&path).unwrap(), previous);

        let mut verified = EnrollmentTransaction::sealed(sidecar());
        verified.mark_fresh_unlock_verified();
        let committed = verified
            .commit(|candidate| write_sidecar(&path, candidate))
            .unwrap();
        let recovered = read_sidecar(&path).unwrap();
        assert_eq!(recovered.credential_name, committed.credential_name);
        assert_eq!(recovered.sealed, committed.sealed);
        let _ignored = std::fs::remove_file(&path);
        let mut temp = path.as_os_str().to_os_string();
        temp.push(".tmp");
        let _ignored = std::fs::remove_file(PathBuf::from(temp));
    }
}
