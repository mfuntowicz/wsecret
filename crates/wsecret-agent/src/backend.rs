//! Explicit L1/L2 custody selection and the serialized enclave broker worker.

use core::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use wsecret_core::Zeroizing;
use wsecret_ssh::proto::{self, Identity, Request};
use wsecret_ssh::SshKey;

use crate::custody::KeyStore;
use crate::error::{Error, Result};

/// Process custody is the compatible default. `Auto` is an explicit opt-in to
/// L1 fallback; `RequireEnclave` never accepts a key unless L2 starts fully.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CustodyMode {
    /// Ordinary in-process key custody (L1).
    Process,
    /// Try VBS L2, explicitly falling back to host memory on startup failure.
    Auto,
    /// Require a functioning signed VBS enclave; never fall back after failure.
    RequireEnclave,
}

/// Backend selection and the signed primary image to use for L2.
#[derive(Debug, Clone)]
pub struct CustodyConfig {
    /// Requested capability/fallback policy.
    pub mode: CustodyMode,
    /// Signed `wsecret-enclave.dll`; unused in process mode.
    pub enclave_image: PathBuf,
}

impl CustodyConfig {
    /// Use the default image adjacent to the current executable.
    pub fn new(mode: CustodyMode) -> Self {
        let enclave_image = std::env::current_exe()
            .ok()
            .and_then(|path| {
                path.parent()
                    .map(|parent| parent.join("wsecret-enclave.dll"))
            })
            .unwrap_or_else(|| PathBuf::from("wsecret-enclave.dll"));
        Self {
            mode,
            enclave_image,
        }
    }

    /// Override the signed image, primarily for packaging and isolated tests.
    pub fn with_enclave_image(mut self, image: PathBuf) -> Self {
        self.enclave_image = image;
        self
    }
}

impl Default for CustodyConfig {
    fn default() -> Self {
        Self::new(CustodyMode::Process)
    }
}

/// The actual backend selected after capability/deployment probing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CustodyBackendKind {
    /// Private keys and silent signing remain exposed to same-user processes.
    HostMemory,
    /// Private keys remain in a volatile, non-debug VBS enclave.
    VbsEnclave,
}

/// Honest runtime custody status. There is no Hello or persistence in L2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CustodyStatus {
    /// Actual active backend, never merely the requested mode.
    pub backend: CustodyBackendKind,
    /// User-selected routing policy.
    pub requested: CustodyMode,
    /// True only when `Auto` fell back during startup.
    pub fallback: bool,
}

impl fmt::Display for CustodyStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.backend {
            CustodyBackendKind::HostMemory => {
                f.write_str("host-memory (L1; same-user key-reading and silent-signing risk)")
            }
            CustodyBackendKind::VbsEnclave => {
                f.write_str("vbs-enclave (L2; volatile, no Hello or persistence)")
            }
        }
    }
}

/// Probe the requested backend without binding a pipe or accepting key input.
pub fn probe_custody(config: &CustodyConfig) -> Result<CustodyStatus> {
    let router = CustodyRouter::new(config)?;
    Ok(router.status)
}

pub(crate) struct CustodyRouter {
    backend: Backend,
    status: CustodyStatus,
}

enum Backend {
    Process(Mutex<KeyStore>),
    #[cfg(windows)]
    Enclave(EnclaveWorker),
}

impl fmt::Debug for CustodyRouter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CustodyRouter")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

impl CustodyRouter {
    pub(crate) fn new(config: &CustodyConfig) -> Result<Arc<Self>> {
        if config.mode != CustodyMode::Process {
            #[cfg(windows)]
            match EnclaveWorker::start(config) {
                Ok(worker) => {
                    return Ok(Arc::new(Self {
                        backend: Backend::Enclave(worker),
                        status: CustodyStatus {
                            backend: CustodyBackendKind::VbsEnclave,
                            requested: config.mode,
                            fallback: false,
                        },
                    }));
                }
                Err(error) if config.mode == CustodyMode::RequireEnclave => return Err(error),
                Err(_) => {}
            }
            #[cfg(not(windows))]
            if config.mode == CustodyMode::RequireEnclave {
                return Err(Error::VbsUnsupported);
            }
        }
        Ok(Arc::new(Self {
            backend: Backend::Process(Mutex::new(KeyStore::new())),
            status: CustodyStatus {
                backend: CustodyBackendKind::HostMemory,
                requested: config.mode,
                fallback: config.mode == CustodyMode::Auto,
            },
        }))
    }

    pub(crate) fn status(&self) -> CustodyStatus {
        self.status
    }

    #[cfg(windows)]
    pub(crate) fn enclave_region(&self) -> Option<(usize, usize)> {
        match &self.backend {
            Backend::Enclave(worker) => Some(worker.region),
            Backend::Process(_) => None,
        }
    }

    pub(crate) fn dispatch(&self, request: Request) -> wsecret_ssh::Result<Vec<u8>> {
        match &self.backend {
            Backend::Process(store) => match store.lock() {
                Ok(mut store) => store.dispatch(request),
                Err(_) => Ok(failure()),
            },
            #[cfg(windows)]
            Backend::Enclave(worker) => Ok(worker.dispatch(request)),
        }
    }
}

#[cfg(windows)]
enum WorkerMessage {
    Dispatch {
        request: Request,
        response: std::sync::mpsc::SyncSender<Vec<u8>>,
    },
    Close,
}

#[cfg(windows)]
struct EnclaveWorker {
    sender: std::sync::mpsc::Sender<WorkerMessage>,
    join: Mutex<Option<std::thread::JoinHandle<()>>>,
    region: (usize, usize),
}

#[cfg(windows)]
impl EnclaveWorker {
    fn start(config: &CustodyConfig) -> Result<Self> {
        let mut client = EnclaveClient::create(&config.enclave_image)?;
        let region = client.enclave.region();
        // SelfCheck must succeed before the worker or pipe can accept private input.
        client.self_check()?;
        let (sender, receiver) = std::sync::mpsc::channel();
        let join = std::thread::Builder::new()
            .name("wsecret-enclave-worker".to_string())
            .spawn(move || {
                while let Ok(message) = receiver.recv() {
                    match message {
                        WorkerMessage::Dispatch { request, response } => {
                            let reply = client
                                .dispatch(request)
                                .unwrap_or_else(|_| vec![proto::SSH_AGENT_FAILURE]);
                            let _ignored = response.send(reply);
                        }
                        WorkerMessage::Close => break,
                    }
                }
                // EnclaveClient::drop sends Clear before Terminate/DeleteEnclave.
                drop(client);
            })
            .map_err(|error| Error::io("spawning the enclave custody worker", error))?;
        Ok(Self {
            sender,
            join: Mutex::new(Some(join)),
            region,
        })
    }

    fn dispatch(&self, request: Request) -> Vec<u8> {
        let (response, receiver) = std::sync::mpsc::sync_channel(1);
        if self
            .sender
            .send(WorkerMessage::Dispatch { request, response })
            .is_err()
        {
            return failure();
        }
        receiver.recv().unwrap_or_else(|_| failure())
    }
}

#[cfg(windows)]
impl Drop for EnclaveWorker {
    fn drop(&mut self) {
        let _ignored = self.sender.send(WorkerMessage::Close);
        if let Ok(join) = self.join.get_mut() {
            if let Some(join) = join.take() {
                let _ignored = join.join();
            }
        }
    }
}

#[cfg(windows)]
struct EnclaveClient {
    enclave: crate::sys::VbsEnclave,
    owner_id: [u8; 32],
}

#[cfg(windows)]
impl EnclaveClient {
    fn create(image: &std::path::Path) -> Result<Self> {
        use sha2::{Digest, Sha256};

        let sid = crate::sys::current_user_sid()
            .map_err(|error| Error::io("reading the current-user enclave owner", error))?;
        let mut hash = Sha256::new();
        hash.update(b"wsecret-agent-volatile\0");
        hash.update(sid.as_bytes());
        let owner_id: [u8; 32] = hash.finalize().into();
        Ok(Self {
            enclave: crate::sys::VbsEnclave::load(image, owner_id)?,
            owner_id,
        })
    }

    fn self_check(&mut self) -> Result<()> {
        let owner_id = self.owner_id;
        let (status, _) = self.exchange(crate::enclave_abi::OP_SELF_CHECK, &owner_id, 0)?;
        if status == crate::enclave_abi::STATUS_OK {
            Ok(())
        } else {
            Err(Error::EnclaveProtocol(
                "the enclave rejected its VBS identity self-check",
            ))
        }
    }

    fn exchange(&mut self, op: u32, input: &[u8], initial_output: usize) -> Result<(i32, Vec<u8>)> {
        use crate::enclave_abi::*;
        use core::ffi::c_void;

        if input.len() > MAX_ABI_LEN || initial_output > MAX_ABI_LEN {
            return Err(Error::EnclaveProtocol(
                "enclave request exceeds the ABI bound",
            ));
        }
        let mut capacity = initial_output;
        for attempt in 0..2 {
            let mut output = vec![0u8; capacity];
            let mut call = CallHeader {
                abi_version: ABI_VERSION,
                op,
                status: STATUS_INVALID,
                flags: 0,
                input: input.as_ptr().cast::<c_void>(),
                input_len: input.len() as u32,
                output: output.as_mut_ptr().cast::<c_void>(),
                output_len: capacity as u32,
                needed_len: 0,
                hello_routine: core::ptr::null_mut(),
                hello_context: core::ptr::null_mut(),
            };
            self.enclave.call(&mut call)?;
            if call.status == STATUS_BUFFER_TOO_SMALL
                && attempt == 0
                && call.needed_len as usize > capacity
                && call.needed_len as usize <= MAX_ABI_LEN
            {
                capacity = call.needed_len as usize;
                continue;
            }
            if call.status == STATUS_OK {
                if call.needed_len != 0 || call.output_len as usize > capacity {
                    return Err(Error::EnclaveProtocol("invalid enclave output length"));
                }
                output.truncate(call.output_len as usize);
                return Ok((call.status, output));
            }
            return Ok((call.status, Vec::new()));
        }
        Err(Error::EnclaveProtocol(
            "enclave output sizing did not converge",
        ))
    }

    fn dispatch(&mut self, request: Request) -> wsecret_ssh::Result<Vec<u8>> {
        use crate::enclave_abi::*;

        match request {
            Request::Identities => {
                let Ok((STATUS_OK, output)) = self.exchange(OP_LIST, &[], 0) else {
                    return Ok(failure());
                };
                let Some(listed) = decode_identities(&output) else {
                    return Ok(failure());
                };
                let mut identities = Vec::with_capacity(listed.len());
                for identity in listed {
                    let Ok(public_blob) =
                        proto::encode_public_blob("ssh-ed25519", &identity.public)
                    else {
                        return Ok(failure());
                    };
                    identities.push(Identity {
                        public_blob,
                        comment: identity.comment.to_string(),
                    });
                }
                match proto::encode_identities_response(&identities) {
                    Ok(response) => Ok(response),
                    Err(_) => Ok(failure()),
                }
            }
            Request::AddIdentity(key) => {
                let Some(input) = encode_add(&key) else {
                    return Ok(failure());
                };
                let input = Zeroizing::new(input);
                match self.exchange(OP_ADD, &input, 0) {
                    Ok((STATUS_OK, _)) => Ok(success()),
                    _ => Ok(failure()),
                }
            }
            Request::RemoveIdentity(public_blob) => {
                let Some(public) = ed25519_public(&public_blob) else {
                    return Ok(failure());
                };
                match self.exchange(OP_REMOVE, &public, 0) {
                    Ok((STATUS_OK, _)) => Ok(success()),
                    _ => Ok(failure()),
                }
            }
            Request::Sign {
                public_blob,
                data,
                flags: _,
            } => {
                let Some(public) = ed25519_public(&public_blob) else {
                    return Ok(failure());
                };
                if data.len() > MAX_ABI_LEN - 32 {
                    return Ok(failure());
                }
                let mut input = Zeroizing::new(Vec::with_capacity(32 + data.len()));
                input.extend_from_slice(&public);
                input.extend_from_slice(&data);
                let Ok((STATUS_OK, signature)) = self.exchange(OP_SIGN, &input, 64) else {
                    return Ok(failure());
                };
                if signature.len() != 64 {
                    return Ok(failure());
                }
                let mut blob = Vec::with_capacity(4 + "ssh-ed25519".len() + 4 + 64);
                proto::push_str(&mut blob, "ssh-ed25519")?;
                proto::push_string(&mut blob, &signature)?;
                proto::encode_sign_response(&blob)
            }
            Request::Unknown(_) => Ok(failure()),
        }
    }
}

#[cfg(windows)]
impl Drop for EnclaveClient {
    fn drop(&mut self) {
        let _ignored = self.exchange(crate::enclave_abi::OP_CLEAR, &[], 0);
    }
}

#[cfg(windows)]
fn encode_add(key: &SshKey) -> Option<Vec<u8>> {
    use crate::enclave_abi::{push_u32, MAX_ABI_LEN};

    key.validate().ok()?;
    let public: &[u8; 32] = key.public_key().ok()?.try_into().ok()?;
    if key.private_blob.len() != 64 || key.comment.len() > MAX_ABI_LEN - 100 {
        return None;
    }
    let mut output = Vec::with_capacity(100 + key.comment.len());
    push_u32(&mut output, key.comment.len() as u32);
    output.extend_from_slice(public);
    output.extend_from_slice(&key.private_blob);
    output.extend_from_slice(key.comment.as_bytes());
    Some(output)
}

#[cfg(windows)]
fn ed25519_public(public_blob: &[u8]) -> Option<[u8; 32]> {
    let (kind, public) = proto::split_public_blob(public_blob).ok()?;
    if kind != "ssh-ed25519" {
        return None;
    }
    public.try_into().ok()
}

fn success() -> Vec<u8> {
    vec![proto::SSH_AGENT_SUCCESS]
}

fn failure() -> Vec<u8> {
    vec![proto::SSH_AGENT_FAILURE]
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use super::*;

    #[test]
    fn process_remains_the_compatible_default() {
        let router = CustodyRouter::new(&CustodyConfig::default()).unwrap();
        assert_eq!(router.status().backend, CustodyBackendKind::HostMemory);
        assert!(!router.status().fallback);
        assert_eq!(router.status().requested, CustodyMode::Process);
    }

    #[test]
    fn unavailable_enclave_is_explicit_fallback_or_fail_closed() {
        let missing = PathBuf::from("wsecret-test-image-that-does-not-exist.dll");
        let auto = CustodyRouter::new(
            &CustodyConfig::new(CustodyMode::Auto).with_enclave_image(missing.clone()),
        )
        .unwrap();
        assert_eq!(auto.status().backend, CustodyBackendKind::HostMemory);
        assert!(auto.status().fallback);

        let required = CustodyRouter::new(
            &CustodyConfig::new(CustodyMode::RequireEnclave).with_enclave_image(missing),
        );
        assert!(required.is_err());
    }

    #[test]
    fn status_never_describes_l1_as_enclave_backed() {
        let status = CustodyStatus {
            backend: CustodyBackendKind::HostMemory,
            requested: CustodyMode::Auto,
            fallback: true,
        }
        .to_string();
        assert!(status.contains("host-memory"));
        assert!(status.contains("silent-signing"));
        assert!(!status.contains("vbs-enclave"));
    }
}
