//! Explicit L1/L2/L3 custody selection and serialized enclave/Hello workers.

use core::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use wsecret_core::Zeroizing;
use wsecret_ssh::proto::{self, Identity, Request};
use wsecret_ssh::SshKey;

use crate::custody::KeyStore;
use crate::error::{Error, Result};
use crate::hello::{HelloAgent, HelloStoreConfig};

/// Process custody is the compatible default. `Auto` is an explicit opt-in to
/// L1 fallback; required modes never accept a key after startup failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CustodyMode {
    /// Ordinary in-process key custody (L1).
    Process,
    /// Try VBS L2, explicitly falling back to host memory on startup failure.
    Auto,
    /// Require a functioning signed VBS enclave; never fall back after failure.
    RequireEnclave,
    /// Require an existing Hello enrollment and fresh proof for every signature.
    RequireHello,
}

/// Backend selection and the signed primary image to use for L2/L3.
#[derive(Debug, Clone)]
pub struct CustodyConfig {
    /// Requested capability/fallback policy.
    pub mode: CustodyMode,
    /// Signed `wsecret-enclave.dll`; unused in process mode.
    pub enclave_image: PathBuf,
    /// Sidecar/store binding required by `RequireHello`; ignored by L1/L2.
    pub hello: Option<HelloStoreConfig>,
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
            hello: None,
        }
    }

    /// Override the signed image, primarily for packaging and isolated tests.
    pub fn with_enclave_image(mut self, image: PathBuf) -> Self {
        self.enclave_image = image;
        self
    }

    /// Configure an existing L3 enrollment for `RequireHello`.
    pub fn with_hello_store(mut self, hello: HelloStoreConfig) -> Self {
        self.hello = Some(hello);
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
    /// Same-image sealed VBS persistence with fresh RSA-PSS Hello authorization.
    VbsHello,
}

/// Honest runtime custody status. L2 has no Hello or persistence; L3 never
/// silently falls back to either of the lower tiers.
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
            CustodyBackendKind::VbsHello => f.write_str(
                "vbs-enclave-hello (L3; same-image sealed persistence, fresh Hello proof per signature)",
            ),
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
    #[cfg(windows)]
    Hello(HelloAgent),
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
        if config.mode == CustodyMode::RequireHello {
            #[cfg(windows)]
            {
                let hello = config.hello.clone().ok_or(Error::HelloConfiguration(
                    "RequireHello needs a sidecar path and store binding",
                ))?;
                let agent = HelloAgent::open(&config.enclave_image, &hello)?;
                return Ok(Arc::new(Self {
                    backend: Backend::Hello(agent),
                    status: CustodyStatus {
                        backend: CustodyBackendKind::VbsHello,
                        requested: config.mode,
                        fallback: false,
                    },
                }));
            }
            #[cfg(not(windows))]
            {
                return Err(Error::UnsupportedPlatform(
                    "Windows Hello agent custody requires Windows",
                ));
            }
        }
        if matches!(config.mode, CustodyMode::Auto | CustodyMode::RequireEnclave) {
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
            Backend::Enclave(worker) => worker.region(),
            Backend::Hello(agent) => agent.worker.region(),
            Backend::Process(_) => None,
        }
    }

    pub(crate) fn dispatch(
        &self,
        request: Request,
        shutdown: Option<&crate::sys::Shutdown>,
    ) -> wsecret_ssh::Result<Vec<u8>> {
        match &self.backend {
            Backend::Process(store) => match store.lock() {
                Ok(mut store) => store.dispatch(request),
                Err(_) => Ok(failure()),
            },
            #[cfg(windows)]
            Backend::Enclave(worker) => Ok(worker.dispatch(request, shutdown)),
            #[cfg(windows)]
            Backend::Hello(agent) => Ok(agent.dispatch_with_shutdown(request, shutdown)),
        }
    }

    pub(crate) fn cancel_pending(&self) {
        match &self.backend {
            Backend::Process(_) => {}
            #[cfg(windows)]
            Backend::Enclave(worker) => worker.cancel_pending(),
            #[cfg(windows)]
            Backend::Hello(agent) => agent.worker.cancel_pending(),
        }
    }
}

#[cfg(windows)]
type SharedRegion = Arc<Mutex<Option<(usize, usize)>>>;

#[cfg(windows)]
enum WorkerMessage {
    Dispatch {
        request: Request,
        response: std::sync::mpsc::SyncSender<Vec<u8>>,
    },
    Close,
}

#[cfg(windows)]
pub(crate) struct EnclaveWorker {
    sender: std::sync::mpsc::Sender<WorkerMessage>,
    join: Mutex<Option<std::thread::JoinHandle<()>>>,
    region: SharedRegion,
    cancel: Arc<std::sync::atomic::AtomicBool>,
    manifest: Option<Arc<Mutex<crate::hello::Sidecar>>>,
    unlocked: Option<Arc<std::sync::atomic::AtomicBool>>,
}

#[cfg(windows)]
impl fmt::Debug for EnclaveWorker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnclaveWorker")
            .field("region", &self.region())
            .field("persistent", &self.manifest.is_some())
            .finish_non_exhaustive()
    }
}

#[cfg(windows)]
impl EnclaveWorker {
    fn start(config: &CustodyConfig) -> Result<Self> {
        let mut client = EnclaveClient::create(&config.enclave_image)?;
        // SelfCheck must succeed before the worker or pipe can accept private input.
        client.self_check()?;
        let region = Arc::new(Mutex::new(Some(client.enclave.region())));
        let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (sender, receiver) = std::sync::mpsc::channel();
        let thread_cancel = cancel.clone();
        let join = std::thread::Builder::new()
            .name("wsecret-enclave-worker".to_string())
            .spawn(move || l2_loop(client, receiver, thread_cancel))
            .map_err(|error| Error::io("spawning the enclave custody worker", error))?;
        Ok(Self {
            sender,
            join: Mutex::new(Some(join)),
            region,
            cancel,
            manifest: None,
            unlocked: None,
        })
    }

    pub(crate) fn probe_hello() -> Result<crate::hello::HelloCapability> {
        if !crate::sys::vbs_supported() {
            return Err(Error::VbsUnsupported);
        }
        let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (setup, result) = std::sync::mpsc::sync_channel(1);
        let join = std::thread::Builder::new()
            .name("wsecret-hello-probe".to_string())
            .spawn(move || {
                let outcome = crate::sys::HelloClient::new(cancel).map(|hello| {
                    let capabilities = hello.capabilities();
                    crate::hello::HelloCapability {
                        owner_id: capabilities.owner_id,
                        configured: capabilities.configured,
                    }
                });
                let _ignored = setup.send(outcome);
            })
            .map_err(|error| Error::io("spawning the Windows Hello probe", error))?;
        let outcome = result.recv().map_err(|_| Error::WorkerTerminated)?;
        join.join().map_err(|_| Error::WorkerTerminated)?;
        outcome
    }

    pub(crate) fn open_hello(image: &std::path::Path, config: &HelloStoreConfig) -> Result<Self> {
        use std::sync::atomic::AtomicBool;

        let sidecar = crate::hello::read_sidecar(&config.sidecar_path)?;
        if !sidecar.matches(config.store) {
            return Err(Error::WrongStore);
        }
        let manifest = Arc::new(Mutex::new(sidecar));
        let region = Arc::new(Mutex::new(None));
        let unlocked = Arc::new(AtomicBool::new(false));
        let cancel = Arc::new(AtomicBool::new(false));
        let image = image.to_path_buf();
        let config = config.clone();
        let (setup, ready) = std::sync::mpsc::sync_channel(1);
        let (sender, receiver) = std::sync::mpsc::channel();
        let thread_manifest = manifest.clone();
        let thread_region = region.clone();
        let thread_unlocked = unlocked.clone();
        let thread_cancel = cancel.clone();
        let join = std::thread::Builder::new()
            .name("wsecret-hello-worker".to_string())
            .spawn(move || {
                let runtime = (|| {
                    if !crate::sys::vbs_supported() {
                        return Err(Error::VbsUnsupported);
                    }
                    let hello = crate::sys::HelloClient::new(thread_cancel.clone())?;
                    let owner = hello.capabilities().owner_id;
                    let sidecar = lock_manifest(&thread_manifest)?.clone();
                    if sidecar.owner_id != owner {
                        return Err(Error::EnrollmentStale);
                    }
                    let mut candidate = EnclaveClient::with_owner(&image, owner)?;
                    candidate.self_check()?;
                    candidate.validate_sidecar(&sidecar)?;
                    drop(candidate);
                    Ok(HelloRuntime {
                        image,
                        config,
                        hello,
                        manifest: thread_manifest,
                        client: None,
                        unlocked: thread_unlocked,
                        region: thread_region,
                    })
                })();
                match runtime {
                    Ok(runtime) => {
                        if setup.send(Ok(())).is_ok() {
                            hello_loop(runtime, receiver, thread_cancel);
                        }
                    }
                    Err(error) => {
                        let _ignored = setup.send(Err(error));
                    }
                }
            })
            .map_err(|error| Error::io("spawning the Windows Hello worker", error))?;
        match ready.recv() {
            Ok(Ok(())) => Ok(Self {
                sender,
                join: Mutex::new(Some(join)),
                region,
                cancel,
                manifest: Some(manifest),
                unlocked: Some(unlocked),
            }),
            Ok(Err(error)) => {
                let _ignored = join.join();
                Err(error)
            }
            Err(_) => {
                let _ignored = join.join();
                Err(Error::WorkerTerminated)
            }
        }
    }

    pub(crate) fn enroll_hello(
        image: &std::path::Path,
        config: &HelloStoreConfig,
        keys: &[SshKey],
    ) -> Result<Self> {
        use std::sync::atomic::AtomicBool;

        let identities = crate::hello::manifest(keys)?;
        let owned_keys = keys.to_vec();
        let image = image.to_path_buf();
        let config = config.clone();
        let region = Arc::new(Mutex::new(None));
        let unlocked = Arc::new(AtomicBool::new(false));
        let cancel = Arc::new(AtomicBool::new(false));
        let (setup, ready) = std::sync::mpsc::sync_channel(1);
        let (sender, receiver) = std::sync::mpsc::channel();
        let thread_region = region.clone();
        let thread_unlocked = unlocked.clone();
        let thread_cancel = cancel.clone();
        let join = std::thread::Builder::new()
            .name("wsecret-hello-enrollment".to_string())
            .spawn(move || {
                let enrolled = (|| {
                    if !crate::sys::vbs_supported() {
                        return Err(Error::VbsUnsupported);
                    }
                    let hello = crate::sys::HelloClient::new(thread_cancel.clone())?;
                    let owner_id = hello.capabilities().owner_id;
                    let mut candidate = EnclaveClient::with_owner(&image, owner_id)?;
                    candidate.self_check()?;
                    for key in &owned_keys {
                        let input = encode_add(key).ok_or(Error::HelloProtocol(
                            "an enrollment key could not be encoded",
                        ))?;
                        let input = Zeroizing::new(input);
                        let (status, _) =
                            candidate.exchange(crate::enclave_abi::OP_ADD, &input, 0)?;
                        expect_status(
                            "provisioning the candidate enclave",
                            status,
                            crate::enclave_abi::STATUS_OK,
                        )?;
                    }
                    // The worker must not retain its host-side SshKey clones for
                    // the rest of the enrollment event loop.
                    drop(owned_keys);
                    let candidate_id = crate::sys::random_candidate_id()?;
                    let sid = crate::sys::current_user_sid().map_err(|error| {
                        Error::io("reading the current-user Hello credential owner", error)
                    })?;
                    let name = credential_name(&sid, &config.store, &candidate_id);
                    let credential = hello.create(&name)?;
                    let mut cleanup = CandidateCredential {
                        hello: &hello,
                        name: Some(name.clone()),
                    };
                    let public = credential.public_key()?;
                    let prepare = encode_enrollment(config.store, &name, &public)?;
                    let (status, output) = candidate.exchange(
                        crate::enclave_abi::OP_PREPARE_ENROLLMENT,
                        &prepare,
                        1024,
                    )?;
                    expect_status(
                        "preparing candidate Hello enrollment",
                        status,
                        crate::enclave_abi::STATUS_AUTH_REQUIRED,
                    )?;
                    let request = parse_auth_request(
                        &output,
                        crate::enclave_abi::AUTH_ENROLL,
                        config.store,
                        owner_id,
                        None,
                    )?;
                    if request.name != name || !request.resealed.is_empty() {
                        return Err(Error::HelloProtocol(
                            "invalid enrollment authorization reply",
                        ));
                    }
                    let signature = credential.sign(&request.challenge.encode())?;
                    let (status, sealed) = candidate.exchange(
                        crate::enclave_abi::OP_SEAL,
                        &signature,
                        crate::enclave_abi::MAX_ABI_LEN,
                    )?;
                    expect_status(
                        "sealing the verified candidate enrollment",
                        status,
                        crate::enclave_abi::STATUS_OK,
                    )?;
                    if sealed.is_empty() {
                        return Err(Error::HelloProtocol("the candidate returned an empty seal"));
                    }

                    let sidecar = crate::hello::Sidecar::new(
                        config.store,
                        owner_id,
                        name.clone(),
                        identities,
                        sealed,
                    )?;
                    let mut transaction = crate::hello::EnrollmentTransaction::sealed(sidecar);

                    // Prove a clear -> load -> OpenAsync -> sign -> verify cycle
                    // before replacing any prior sidecar.
                    candidate.clear()?;
                    let load = encode_load(transaction.sidecar())?;
                    let (status, output) =
                        candidate.exchange(crate::enclave_abi::OP_LOAD_SEALED, &load, 1024)?;
                    expect_status(
                        "loading the candidate sealed enrollment",
                        status,
                        crate::enclave_abi::STATUS_AUTH_REQUIRED,
                    )?;
                    let request = parse_auth_request(
                        &output,
                        crate::enclave_abi::AUTH_LOAD,
                        config.store,
                        owner_id,
                        None,
                    )?;
                    if request.name != name || !request.resealed.is_empty() {
                        return Err(Error::HelloProtocol("invalid candidate unlock reply"));
                    }
                    let reopened = hello.open(&name)?;
                    let signature = reopened.sign(&request.challenge.encode())?;
                    let (status, _) =
                        candidate.exchange(crate::enclave_abi::OP_AUTHORIZE, &signature, 0)?;
                    expect_status(
                        "verifying the fresh candidate unlock",
                        status,
                        crate::enclave_abi::STATUS_OK,
                    )?;
                    transaction.mark_fresh_unlock_verified();
                    let sidecar = transaction.commit(|sidecar| {
                        crate::hello::write_sidecar(&config.sidecar_path, sidecar)
                    })?;
                    cleanup.name = None; // candidate is now the enrolled credential.
                    drop(cleanup);
                    let manifest = Arc::new(Mutex::new(sidecar));
                    *lock_region(&thread_region)? = Some(candidate.enclave.region());
                    thread_unlocked.store(true, std::sync::atomic::Ordering::Release);
                    Ok(HelloRuntime {
                        image,
                        config,
                        hello,
                        manifest,
                        client: Some(candidate),
                        unlocked: thread_unlocked,
                        region: thread_region,
                    })
                })();
                match enrolled {
                    Ok(runtime) => {
                        let manifest = runtime.manifest.clone();
                        if setup.send(Ok(manifest)).is_ok() {
                            hello_loop(runtime, receiver, thread_cancel);
                        }
                    }
                    Err(error) => {
                        let _ignored = setup.send(Err(error));
                    }
                }
            })
            .map_err(|error| Error::io("spawning the Hello enrollment worker", error))?;
        match ready.recv() {
            Ok(Ok(manifest)) => Ok(Self {
                sender,
                join: Mutex::new(Some(join)),
                region,
                cancel,
                manifest: Some(manifest),
                unlocked: Some(unlocked),
            }),
            Ok(Err(error)) => {
                let _ignored = join.join();
                Err(error)
            }
            Err(_) => {
                let _ignored = join.join();
                Err(Error::WorkerTerminated)
            }
        }
    }

    pub(crate) fn remove_hello(config: &HelloStoreConfig) -> Result<crate::hello::HelloRemoval> {
        let sidecar = crate::hello::read_sidecar(&config.sidecar_path)?;
        if !sidecar.matches(config.store) {
            return Err(Error::WrongStore);
        }
        std::fs::remove_file(&config.sidecar_path)
            .map_err(|error| Error::io("removing the agent Hello sidecar", error))?;
        let name = sidecar.credential_name;
        let remove_name = name.clone();
        let join = std::thread::Builder::new()
            .name("wsecret-hello-removal".to_string())
            .spawn(move || {
                let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
                crate::sys::HelloClient::management(cancel)
                    .and_then(|hello| hello.delete(&remove_name))
            })
            .map_err(|error| Error::io("spawning the Hello removal worker", error))?;
        let outcome = join.join().map_err(|_| Error::WorkerTerminated)?;
        let credential = match outcome {
            Ok(()) => crate::hello::CredentialRemoval::Deleted,
            Err(Error::EnrollmentStale) | Err(Error::HelloNotConfigured) => {
                crate::hello::CredentialRemoval::AlreadyGone
            }
            Err(error) => crate::hello::CredentialRemoval::Failed(error_status(&error)),
        };
        Ok(crate::hello::HelloRemoval {
            credential_name: name,
            credential,
        })
    }

    pub(crate) fn is_unlocked(&self) -> bool {
        self.unlocked
            .as_ref()
            .is_some_and(|unlocked| unlocked.load(std::sync::atomic::Ordering::Acquire))
    }

    fn region(&self) -> Option<(usize, usize)> {
        self.region.lock().ok().and_then(|region| *region)
    }

    pub(crate) fn dispatch(
        &self,
        request: Request,
        shutdown: Option<&crate::sys::Shutdown>,
    ) -> Vec<u8> {
        if self.cancelled(shutdown) {
            return failure();
        }
        // A Hello prompt must not block public listing or poison the global router.
        if matches!(&request, Request::Identities) {
            if let Some(manifest) = &self.manifest {
                let reply = match lock_manifest(manifest) {
                    Ok(sidecar) => encode_manifest_response(&sidecar.identities),
                    Err(_) => failure(),
                };
                return if self.cancelled(shutdown) {
                    failure()
                } else {
                    reply
                };
            }
        }
        let (response, receiver) = std::sync::mpsc::sync_channel(1);
        if self
            .sender
            .send(WorkerMessage::Dispatch { request, response })
            .is_err()
        {
            return failure();
        }
        receive_dispatch_response(&receiver, &self.cancel, shutdown)
    }

    fn cancelled(&self, shutdown: Option<&crate::sys::Shutdown>) -> bool {
        self.cancel.load(std::sync::atomic::Ordering::Acquire)
            || shutdown.is_some_and(crate::sys::Shutdown::is_requested)
    }

    pub(crate) fn cancel_pending(&self) {
        self.cancel
            .store(true, std::sync::atomic::Ordering::Release);
        let _ignored = self.sender.send(WorkerMessage::Close);
    }
}

#[cfg(windows)]
fn receive_dispatch_response(
    receiver: &std::sync::mpsc::Receiver<Vec<u8>>,
    cancel: &std::sync::atomic::AtomicBool,
    shutdown: Option<&crate::sys::Shutdown>,
) -> Vec<u8> {
    loop {
        if cancel.load(std::sync::atomic::Ordering::Acquire)
            || shutdown.is_some_and(crate::sys::Shutdown::is_requested)
        {
            return failure();
        }
        match receiver.recv_timeout(std::time::Duration::from_millis(10)) {
            Ok(_)
                if cancel.load(std::sync::atomic::Ordering::Acquire)
                    || shutdown.is_some_and(crate::sys::Shutdown::is_requested) =>
            {
                return failure();
            }
            Ok(reply) => return reply,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return failure(),
        }
    }
}

#[cfg(windows)]
impl Drop for EnclaveWorker {
    fn drop(&mut self) {
        self.cancel_pending();
        if let Ok(join) = self.join.get_mut() {
            if let Some(join) = join.take() {
                let _ignored = join.join();
            }
        }
    }
}

#[cfg(windows)]
struct HelloRuntime {
    image: PathBuf,
    config: HelloStoreConfig,
    hello: crate::sys::HelloClient,
    manifest: Arc<Mutex<crate::hello::Sidecar>>,
    client: Option<EnclaveClient>,
    unlocked: Arc<std::sync::atomic::AtomicBool>,
    region: SharedRegion,
}

#[cfg(windows)]
impl HelloRuntime {
    fn clear_client(&mut self) {
        self.client.take();
        self.unlocked
            .store(false, std::sync::atomic::Ordering::Release);
        if let Ok(mut region) = self.region.lock() {
            *region = None;
        }
    }

    fn sign(&mut self, public_blob: &[u8], data: &[u8]) -> Vec<u8> {
        let result = self.sign_inner(public_blob, data);
        if result.is_err() {
            // Also discards a pending challenge after cancellation or transport
            // failure. A later request must reload and authorize a fresh nonce.
            self.clear_client();
        }
        match result {
            Ok(signature) if signature.len() == 64 => {
                let mut blob = Vec::with_capacity(4 + "ssh-ed25519".len() + 4 + 64);
                if proto::push_str(&mut blob, "ssh-ed25519").is_err()
                    || proto::push_string(&mut blob, &signature).is_err()
                {
                    return failure();
                }
                proto::encode_sign_response(&blob).unwrap_or_else(|_| failure())
            }
            _ => failure(),
        }
    }

    fn sign_inner(&mut self, public_blob: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        use crate::enclave_abi::*;

        let public = ed25519_public(public_blob)
            .ok_or(Error::HelloProtocol("invalid Ed25519 public key"))?;
        let sidecar = lock_manifest(&self.manifest)?.clone();
        if !sidecar
            .identities
            .iter()
            .any(|identity| identity.public_blob == public_blob)
        {
            return Err(Error::HelloProtocol("the key is not in the Hello manifest"));
        }
        if self.client.is_none() {
            let owner_id = self.hello.capabilities().owner_id;
            if sidecar.owner_id != owner_id {
                return Err(Error::EnrollmentStale);
            }
            let mut candidate = EnclaveClient::with_owner(&self.image, owner_id)?;
            candidate.self_check()?;
            let mut input = Zeroizing::new(Vec::new());
            input.extend_from_slice(sidecar.store.master());
            input.extend_from_slice(&sidecar.store.opslimit().to_le_bytes());
            push_u32(&mut input, sidecar.sealed.len() as u32);
            input.extend_from_slice(&sidecar.sealed);
            input.extend_from_slice(sidecar.manifest_id());
            input.extend_from_slice(&public);
            input.extend_from_slice(data);
            let (status, output) = candidate.exchange(OP_UNLOCK_SIGN, &input, 1024)?;
            expect_status("starting Hello unlock/sign", status, STATUS_AUTH_REQUIRED)?;
            let request = parse_auth_request(
                &output,
                AUTH_SIGN,
                sidecar.store,
                owner_id,
                Some((&public, data)),
            )?;
            if !request.resealed.is_empty() {
                // Stale sealing keys are rotated durably before key use. A write
                // failure drops the candidate without asking for or using a proof.
                let mut updated = sidecar.clone();
                updated.sealed = request.resealed.to_vec();
                crate::hello::write_sidecar(&self.config.sidecar_path, &updated)?;
                *lock_manifest(&self.manifest)? = updated;
            }
            let credential = self.hello.open(request.name)?;
            let signature = credential.sign(&request.challenge.encode())?;
            let (status, signature) = candidate.exchange(OP_AUTHORIZE, &signature, 64)?;
            expect_status("authorizing Hello unlock/sign", status, STATUS_OK)?;
            *lock_region(&self.region)? = Some(candidate.enclave.region());
            self.client = Some(candidate);
            self.unlocked
                .store(true, std::sync::atomic::Ordering::Release);
            return Ok(signature);
        }

        if data.len() > MAX_ABI_LEN - 32 {
            return Err(Error::HelloProtocol(
                "SSH sign request exceeds the ABI bound",
            ));
        }
        let mut input = Zeroizing::new(Vec::with_capacity(32 + data.len()));
        input.extend_from_slice(&public);
        input.extend_from_slice(data);
        let client = self.client.as_mut().ok_or(Error::WorkerTerminated)?;
        let (status, output) = client.exchange(OP_SIGN, &input, 1024)?;
        expect_status(
            "starting a Hello SSH signature",
            status,
            STATUS_AUTH_REQUIRED,
        )?;
        let request = parse_auth_request(
            &output,
            AUTH_SIGN,
            sidecar.store,
            self.hello.capabilities().owner_id,
            Some((&public, data)),
        )?;
        if !request.resealed.is_empty() {
            return Err(Error::HelloProtocol(
                "unexpected reseal during an unlocked sign",
            ));
        }
        let credential = self.hello.open(request.name)?;
        let signature = credential.sign(&request.challenge.encode())?;
        let (status, signature) = client.exchange(OP_AUTHORIZE, &signature, 64)?;
        expect_status("authorizing a Hello SSH signature", status, STATUS_OK)?;
        Ok(signature)
    }

    fn remove(&mut self, public_blob: &[u8]) -> Vec<u8> {
        let result = self.remove_inner(public_blob);
        if result.is_err() {
            self.clear_client();
        }
        if result.is_ok() {
            success()
        } else {
            failure()
        }
    }

    fn remove_inner(&mut self, public_blob: &[u8]) -> Result<()> {
        let public = ed25519_public(public_blob)
            .ok_or(Error::HelloProtocol("invalid Ed25519 public key"))?;
        let mut sidecar = lock_manifest(&self.manifest)?.clone();
        let Some(index) = sidecar
            .identities
            .iter()
            .position(|identity| identity.public_blob == public_blob)
        else {
            return Err(Error::HelloProtocol("the key is not in the Hello manifest"));
        };
        sidecar.identities.remove(index);
        let client = self.client.as_mut().ok_or(Error::HelloProtocol(
            "a locked persistent enrollment cannot reseal a removal without Hello",
        ))?;
        let (status, _) = client.exchange(crate::enclave_abi::OP_REMOVE, &public, 0)?;
        expect_status(
            "removing an enclave-resident key",
            status,
            crate::enclave_abi::STATUS_OK,
        )?;
        let (status, sealed) = client.exchange(
            crate::enclave_abi::OP_RESEAL,
            &[],
            crate::enclave_abi::MAX_ABI_LEN,
        )?;
        expect_status(
            "resealing after key removal",
            status,
            crate::enclave_abi::STATUS_OK,
        )?;
        sidecar.sealed = sealed;
        sidecar.rebind_manifest()?;
        // Removal never prompts and is persisted only after the unlocked enclave
        // has resealed the smaller key set. Locked removal fails without touching
        // either the old sidecar or the public manifest.
        crate::hello::write_sidecar(&self.config.sidecar_path, &sidecar)?;
        *lock_manifest(&self.manifest)? = sidecar;
        Ok(())
    }
}

#[cfg(windows)]
fn l2_loop(
    mut client: EnclaveClient,
    receiver: std::sync::mpsc::Receiver<WorkerMessage>,
    cancel: Arc<std::sync::atomic::AtomicBool>,
) {
    while let Ok(message) = receiver.recv() {
        match message {
            WorkerMessage::Dispatch { request, response } => {
                let cancelled = || cancel.load(std::sync::atomic::Ordering::Acquire);
                let reply = if cancelled() {
                    failure()
                } else {
                    client.dispatch(request).unwrap_or_else(|_| failure())
                };
                let _ignored = response.send(if cancelled() { failure() } else { reply });
            }
            WorkerMessage::Close => break,
        }
    }
    // EnclaveClient::drop sends Clear before Terminate/DeleteEnclave.
}

#[cfg(windows)]
fn hello_loop(
    mut runtime: HelloRuntime,
    receiver: std::sync::mpsc::Receiver<WorkerMessage>,
    cancel: Arc<std::sync::atomic::AtomicBool>,
) {
    while let Ok(message) = receiver.recv() {
        match message {
            WorkerMessage::Dispatch { request, response } => {
                let cancelled = || cancel.load(std::sync::atomic::Ordering::Acquire);
                let reply = if cancelled() {
                    failure()
                } else {
                    match request {
                        Request::Identities => match lock_manifest(&runtime.manifest) {
                            Ok(sidecar) => encode_manifest_response(&sidecar.identities),
                            Err(_) => failure(),
                        },
                        Request::AddIdentity(_) => failure(),
                        Request::RemoveIdentity(public) => runtime.remove(&public),
                        Request::Sign {
                            public_blob,
                            data,
                            flags: _,
                        } => runtime.sign(&public_blob, &data),
                        Request::Unknown(_) => failure(),
                    }
                };
                if cancelled() {
                    // A signature that raced shutdown is never released. Drop the
                    // candidate and its pending authorization before the Close join.
                    runtime.clear_client();
                    let _ignored = response.send(failure());
                } else {
                    let _ignored = response.send(reply);
                }
            }
            WorkerMessage::Close => break,
        }
    }
    runtime.clear_client();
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
        Self::with_owner(image, owner_id)
    }

    fn with_owner(image: &std::path::Path, owner_id: [u8; 32]) -> Result<Self> {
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

    fn validate_sidecar(&mut self, sidecar: &crate::hello::Sidecar) -> Result<()> {
        let input = Zeroizing::new(encode_load(sidecar)?);
        let (status, output) = self.exchange(crate::enclave_abi::OP_LOAD_SEALED, &input, 1024)?;
        expect_status(
            "validating the sealed Hello manifest",
            status,
            crate::enclave_abi::STATUS_AUTH_REQUIRED,
        )?;
        let request = parse_auth_request(
            &output,
            crate::enclave_abi::AUTH_LOAD,
            sidecar.store,
            self.owner_id,
            None,
        )?;
        if request.name != sidecar.credential_name {
            return Err(Error::EnrollmentCorrupt(
                "sealed credential does not match the public manifest",
            ));
        }
        Ok(())
    }

    fn clear(&mut self) -> Result<()> {
        let (status, _) = self.exchange(crate::enclave_abi::OP_CLEAR, &[], 0)?;
        expect_status(
            "clearing enclave key material",
            status,
            crate::enclave_abi::STATUS_OK,
        )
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
            if matches!(call.status, STATUS_OK | STATUS_AUTH_REQUIRED) {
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
                Ok(encode_manifest_response(&identities))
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
        let _ignored = self.clear();
    }
}

#[cfg(windows)]
struct CandidateCredential<'a> {
    hello: &'a crate::sys::HelloClient,
    name: Option<String>,
}

#[cfg(windows)]
impl Drop for CandidateCredential<'_> {
    fn drop(&mut self) {
        if let Some(name) = self.name.take() {
            let _ignored = self.hello.delete(&name);
        }
    }
}

#[cfg(windows)]
struct DecodedAuthRequest<'a> {
    name: &'a str,
    challenge: crate::enclave_abi::AuthChallenge,
    resealed: &'a [u8],
}

#[cfg(windows)]
fn parse_auth_request<'a>(
    output: &'a [u8],
    expected_op: u32,
    store: crate::hello::StoreBinding,
    owner_id: [u8; 32],
    sign: Option<(&[u8; 32], &[u8])>,
) -> Result<DecodedAuthRequest<'a>> {
    use sha2::{Digest, Sha256};

    let (name, challenge, resealed) = crate::enclave_abi::decode_auth_request(output).ok_or(
        Error::HelloProtocol("malformed enclave authorization request"),
    )?;
    if challenge.op != expected_op
        || challenge.owner_id != owner_id
        || challenge.store_id != store.id()
        || challenge.nonce == [0; 32]
    {
        return Err(Error::HelloProtocol(
            "authorization transcript binding mismatch",
        ));
    }
    match sign {
        Some((public, data)) => {
            let expected_key: [u8; 32] = Sha256::digest(public).into();
            let expected_data: [u8; 32] = Sha256::digest(data).into();
            if challenge.key_id != expected_key
                || challenge.data_id != expected_data
                || challenge.data_len != data.len() as u64
            {
                return Err(Error::HelloProtocol("authorization sign binding mismatch"));
            }
        }
        None if challenge.key_id != [0; 32]
            || challenge.data_id != [0; 32]
            || challenge.data_len != 0 =>
        {
            return Err(Error::HelloProtocol(
                "unexpected key/data authorization binding",
            ));
        }
        None => {}
    }
    Ok(DecodedAuthRequest {
        name,
        challenge,
        resealed,
    })
}

#[cfg(windows)]
fn encode_enrollment(
    store: crate::hello::StoreBinding,
    name: &str,
    public: &[u8],
) -> Result<Vec<u8>> {
    use crate::enclave_abi::*;

    if name.is_empty()
        || name.len() > MAX_CREDENTIAL_NAME
        || public.is_empty()
        || public.len() > MAX_HELLO_PUBLIC
    {
        return Err(Error::HelloProtocol(
            "invalid enrollment public field lengths",
        ));
    }
    let mut output = Vec::with_capacity(32 + 8 + 4 + name.len() + 4 + public.len());
    output.extend_from_slice(store.master());
    push_u64(&mut output, store.opslimit());
    push_u32(&mut output, name.len() as u32);
    output.extend_from_slice(name.as_bytes());
    push_u32(&mut output, public.len() as u32);
    output.extend_from_slice(public);
    Ok(output)
}

#[cfg(windows)]
fn encode_load(sidecar: &crate::hello::Sidecar) -> Result<Vec<u8>> {
    if sidecar.sealed.is_empty() || sidecar.sealed.len() > crate::enclave_abi::MAX_ABI_LEN - 76 {
        return Err(Error::HelloProtocol(
            "sealed enrollment exceeds the ABI bound",
        ));
    }
    let mut output = Vec::with_capacity(76 + sidecar.sealed.len());
    output.extend_from_slice(sidecar.store.master());
    output.extend_from_slice(&sidecar.store.opslimit().to_le_bytes());
    crate::enclave_abi::push_u32(&mut output, sidecar.sealed.len() as u32);
    output.extend_from_slice(&sidecar.sealed);
    output.extend_from_slice(sidecar.manifest_id());
    Ok(output)
}

#[cfg(windows)]
fn credential_name(sid: &str, store: &crate::hello::StoreBinding, candidate: &[u8; 16]) -> String {
    let mut name = format!("{sid}//wsecret-agent//");
    for byte in store.id() {
        use fmt::Write as _;
        let _ignored = write!(name, "{byte:02x}");
    }
    name.push_str("//");
    for byte in candidate {
        use fmt::Write as _;
        let _ignored = write!(name, "{byte:02x}");
    }
    name
}

#[cfg(windows)]
fn expect_status(operation: &'static str, actual: i32, expected: i32) -> Result<()> {
    if actual == expected {
        return Ok(());
    }
    Err(match actual {
        crate::enclave_abi::STATUS_WRONG_STORE => Error::WrongStore,
        crate::enclave_abi::STATUS_STALE => Error::EnrollmentStale,
        crate::enclave_abi::STATUS_MANIFEST => {
            Error::EnrollmentCorrupt("the sealed record does not match the public Hello manifest")
        }
        crate::enclave_abi::STATUS_AUTH_FAILED => {
            Error::HelloProtocol("the enclave rejected the Hello authorization proof")
        }
        crate::enclave_abi::STATUS_REPLAY => {
            Error::HelloProtocol("a Hello authorization proof was replayed")
        }
        crate::enclave_abi::STATUS_SELF_CHECK => {
            Error::EnclaveProtocol("the enclave identity self-check failed")
        }
        _ => Error::HelloProtocol(operation),
    })
}

#[cfg(windows)]
fn error_status(error: &Error) -> i32 {
    match error {
        Error::HelloFailed { status, .. } => *status,
        Error::HelloCancelled => 3,
        Error::HelloSecurityDeviceLocked => 6,
        _ => -1,
    }
}

#[cfg(windows)]
fn lock_manifest(
    manifest: &Arc<Mutex<crate::hello::Sidecar>>,
) -> Result<std::sync::MutexGuard<'_, crate::hello::Sidecar>> {
    manifest.lock().map_err(|_| Error::WorkerTerminated)
}

#[cfg(windows)]
fn lock_region(region: &SharedRegion) -> Result<std::sync::MutexGuard<'_, Option<(usize, usize)>>> {
    region.lock().map_err(|_| Error::WorkerTerminated)
}

#[cfg(windows)]
fn encode_manifest_response(identities: &[Identity]) -> Vec<u8> {
    proto::encode_identities_response(identities).unwrap_or_else(|_| failure())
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
    fn required_hello_needs_configuration_and_never_falls_back() {
        let error = CustodyRouter::new(&CustodyConfig::new(CustodyMode::RequireHello));
        assert!(error.is_err());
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

    #[cfg(windows)]
    #[test]
    fn authorization_rejects_changed_operation_owner_store_key_and_data() {
        use sha2::{Digest, Sha256};

        let store = crate::hello::StoreBinding::new([3; 32], 100_000);
        let owner = [9; 32];
        let public = [7; 32];
        let data = b"exact SSH payload";
        let challenge = crate::enclave_abi::AuthChallenge {
            op: crate::enclave_abi::AUTH_SIGN,
            nonce: [1; 32],
            owner_id: owner,
            store_id: store.id(),
            key_id: Sha256::digest(public).into(),
            data_id: Sha256::digest(data).into(),
            data_len: data.len() as u64,
        };
        let encoded =
            crate::enclave_abi::encode_auth_request("credential", &challenge, &[]).unwrap();
        assert!(parse_auth_request(
            &encoded,
            crate::enclave_abi::AUTH_SIGN,
            store,
            owner,
            Some((&public, data)),
        )
        .is_ok());
        assert!(parse_auth_request(
            &encoded,
            crate::enclave_abi::AUTH_LOAD,
            store,
            owner,
            Some((&public, data)),
        )
        .is_err());
        assert!(parse_auth_request(
            &encoded,
            crate::enclave_abi::AUTH_SIGN,
            crate::hello::StoreBinding::new([4; 32], 100_000),
            owner,
            Some((&public, data)),
        )
        .is_err());
        assert!(parse_auth_request(
            &encoded,
            crate::enclave_abi::AUTH_SIGN,
            store,
            [8; 32],
            Some((&public, data)),
        )
        .is_err());
        assert!(parse_auth_request(
            &encoded,
            crate::enclave_abi::AUTH_SIGN,
            store,
            owner,
            Some((&[6; 32], data)),
        )
        .is_err());
        assert!(parse_auth_request(
            &encoded,
            crate::enclave_abi::AUTH_SIGN,
            store,
            owner,
            Some((&public, b"changed SSH payload")),
        )
        .is_err());

        let mut zero_nonce = challenge.clone();
        zero_nonce.nonce = [0; 32];
        let encoded =
            crate::enclave_abi::encode_auth_request("credential", &zero_nonce, &[]).unwrap();
        assert!(parse_auth_request(
            &encoded,
            crate::enclave_abi::AUTH_SIGN,
            store,
            owner,
            Some((&public, data)),
        )
        .is_err());
    }

    #[cfg(windows)]
    #[test]
    fn dispatch_wait_cancels_promptly_and_discards_late_success() {
        let (response, receiver) = std::sync::mpsc::sync_channel(1);
        let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let worker_cancel = cancel.clone();
        let worker = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(30));
            worker_cancel.store(true, std::sync::atomic::Ordering::Release);
            let _ignored = response.send(success());
        });
        let started = std::time::Instant::now();
        assert_eq!(
            receive_dispatch_response(&receiver, &cancel, None),
            failure()
        );
        assert!(started.elapsed() < std::time::Duration::from_millis(250));
        worker.join().unwrap();

        let (response, receiver) = std::sync::mpsc::sync_channel(1);
        response.send(success()).unwrap();
        assert_eq!(
            receive_dispatch_response(&receiver, &std::sync::atomic::AtomicBool::new(false), None),
            success()
        );
    }

    #[cfg(windows)]
    #[test]
    fn dispatch_wait_observes_server_shutdown_even_with_queued_candidate() {
        let shutdown = crate::sys::Shutdown::new().unwrap();
        let (response, receiver) = std::sync::mpsc::sync_channel(1);
        response.send(success()).unwrap();
        shutdown.request();
        let started = std::time::Instant::now();
        assert_eq!(
            receive_dispatch_response(
                &receiver,
                &std::sync::atomic::AtomicBool::new(false),
                Some(&shutdown)
            ),
            failure()
        );
        assert!(started.elapsed() < std::time::Duration::from_millis(100));
    }
}
