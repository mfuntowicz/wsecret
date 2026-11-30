//! Transport to the Windows OpenSSH agent and a typed client on top of it.
//!
//! The endpoint is **always** `\\.\pipe\openssh-ssh-agent`, the machine-wide pipe
//! served by the `ssh-agent` service. Both environment variables that could move it
//! are deliberately ignored:
//!
//! * `SSH_AUTH_SOCK` — user-writable and inherited by every process, so honouring
//!   it hands the next `ADD_IDENTITY` (whose payload *is* the private key) to any
//!   same-user stealer (SECURITY-R1 H-02).
//! * `WSECRET_SSH_AUTH_SOCK` — the same hole with our own name on it. It was
//!   introduced as an "explicit override", but an environment variable is inherited
//!   by the next login shell, by the logon helper and by every child process, and it
//!   can be set persistently with `setx`; it cannot express consent to hand over a
//!   private key (SECURITY-R4 R4-01, `docs/DEVIATIONS.md` D16). A non-default
//!   endpoint must be asked for **per invocation**, on the command line:
//!   `wsecret ssh load --agent <pipe>` ([`PipeTransport::connect_checked`]).
//!
//! Endpoint guards applied by [`PipeTransport::connect_checked`]:
//!
//! * the `ssh-agent` service must be **running** before using the default pipe:
//!   while it is stopped the well-known name is unowned and any process may
//!   squat it (SECURITY-R1 H-02);
//! * the connected default server PID must resolve to Microsoft's System32
//!   `ssh-agent.exe`; a `wsecret-agent-*` endpoint must be a same-user process
//!   whose image is `wsecret-agent.exe`. Verification happens before any request,
//!   especially ADD_IDENTITY, is written;
//! * an arbitrary explicitly named Pageant/forwarding endpoint remains caller-
//!   trusted. Image-name checking is not cryptographic publisher authentication:
//!   a same-user attacker able to replace or imitate the expected binary remains
//!   a residual risk. Stock OpenSSH clients do not perform these PID checks and
//!   remain exposed to same-user pipe-instance impostors. A malicious agent is
//!   still the key's custodian by design; see `docs/SSH-ON-WINDOWS.md` §6.
//!
//! # Framing and bounds
//!
//! Every request and reply is `uint32 length || payload`; both directions are
//! capped at [`crate::proto::MAX_FRAME_LEN`] (1 MiB) *before* allocating.
//!
//! # Timeouts (and the one honest limitation)
//!
//! Each request gets a deadline (default [`DEFAULT_TIMEOUT`]). Connecting and
//! **reading** honour it: the pipe is polled with `PeekNamedPipe` and
//! `ReadFile` is only issued for bytes that are already buffered, so a silent or
//! hung agent produces [`Error::Timeout`] instead of a hang.
//!
//! **Writes are not deadline-bounded.** `WriteFile` on a byte-mode named pipe
//! blocks when the server's input buffer is full; interrupting it needs overlapped
//! I/O (events + `CancelIoEx`), which v1 does not implement. In practice a
//! request is at most ~1 MiB and the agent drains it immediately; a completely
//! wedged agent that never reads could still block the calling thread inside
//! `WriteFile`. This is documented rather than hidden.
//!
//! # No UI in this crate
//!
//! Errors are returned, never printed and never retried interactively: there is
//! no place here to show a dialog or prompt. The CLI/session layer decides how to
//! surface [`Error::AgentUnavailable`] (typically: "the ssh-agent service is not
//! running") and whether to fall back to another unlock tier.

use core::fmt;
use std::io::{Read, Write};
use std::time::{Duration, Instant};

use wsecret_core::Zeroizing;

use crate::error::{Error, Result};
use crate::key::SshKey;
use crate::proto;
use crate::sys;

/// Default endpoint: the machine-wide OpenSSH agent pipe on Windows.
pub const DEFAULT_PIPE_PATH: &str = r"\\.\pipe\openssh-ssh-agent";

/// The environment variable that used to override the endpoint. **Ignored.**
///
/// Kept as a named constant for two reasons: `docs/DEVIATIONS.md` D16 has to be
/// able to name what is refused, and the tests assert that setting it changes
/// nothing (SECURITY-R4 R4-01). An override is a per-invocation command-line flag
/// (`wsecret ssh load --agent <pipe>`), because an environment variable is
/// inherited by every child process and cannot express consent.
pub const AGENT_PATH_ENV: &str = "WSECRET_SSH_AUTH_SOCK";

/// The variable this crate refuses to honour, kept here so the decision is
/// documented next to the code that used to read it.
const IGNORED_AUTH_SOCK_ENV: &str = "SSH_AUTH_SOCK";

/// Default per-request deadline.
///
/// Generous enough for an agent under load, short enough that a wedged agent
/// cannot freeze a logon helper forever.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

/// The agent endpoint every connection uses: [`DEFAULT_PIPE_PATH`], always.
///
/// Both [`AGENT_PATH_ENV`] and `SSH_AUTH_SOCK` are read (so the decision is
/// testable) and then **ignored** (SECURITY-R4 R4-01). There is no environment
/// variable that moves this: a caller that means it passes an endpoint explicitly
/// to [`PipeTransport::connect_checked`].
pub fn agent_path() -> String {
    resolve_agent_path(|name| std::env::var_os(name))
}

/// [`DEFAULT_PIPE_PATH`], always (the documented "where the agent lives" name).
pub fn default_agent_path() -> String {
    DEFAULT_PIPE_PATH.to_string()
}

fn resolve_agent_path(mut lookup: impl FnMut(&str) -> Option<std::ffi::OsString>) -> String {
    // Read both, use neither: that is what makes "the env cannot move the
    // endpoint" a test rather than a comment.
    let _ignored_ssh_auth_sock = lookup(IGNORED_AUTH_SOCK_ENV);
    let _ignored_override = lookup(AGENT_PATH_ENV);
    DEFAULT_PIPE_PATH.to_string()
}

/// Refuse the default endpoint unless the `ssh-agent` service is running.
///
/// An explicitly configured endpoint (the `--agent` flag) is the user's own
/// per-invocation choice and is not gated on the service — a Pageant bridge or a
/// forwarded socket is not the Windows service. Split out from
/// [`PipeTransport::connect_default`] so the decision can be tested without
/// stopping a service.
fn check_endpoint(path: &str, service: impl FnOnce() -> Result<()>) -> Result<()> {
    if path == DEFAULT_PIPE_PATH {
        service()?;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EndpointTrust {
    StockOpenSsh,
    WsecretAgent,
    Explicit,
}

fn endpoint_trust(path: &str) -> EndpointTrust {
    const PIPE_PREFIX: &str = r"\\.\pipe\";
    const WSECRET_PREFIX: &str = "wsecret-agent-";
    if path == DEFAULT_PIPE_PATH {
        return EndpointTrust::StockOpenSsh;
    }
    if path
        .get(..PIPE_PREFIX.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(PIPE_PREFIX))
        && path.get(PIPE_PREFIX.len()..).is_some_and(|name| {
            name.len() > WSECRET_PREFIX.len()
                && name
                    .get(..WSECRET_PREFIX.len())
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case(WSECRET_PREFIX))
        })
    {
        EndpointTrust::WsecretAgent
    } else {
        EndpointTrust::Explicit
    }
}

/// One framed request/reply exchange with an SSH agent.
///
/// Implementations own their framing; the client only hands them payloads. The
/// trait exists so the protocol logic can be tested against
/// [`FakeAgent`]/[`ScriptedTransport`] without a pipe, and so a future Unix
/// socket or Pageant transport plugs in without touching the client.
pub trait AgentTransport: fmt::Debug {
    /// Send `request` (unframed payload) and return the reply payload.
    ///
    /// `timeout` is the total budget for the exchange. Implementations should
    /// return [`Error::Timeout`] rather than block forever.
    fn exchange(&mut self, request: &[u8], timeout: Duration) -> Result<Vec<u8>>;
}

/// Named-pipe transport for the Windows OpenSSH agent.
#[derive(Debug)]
pub struct PipeTransport {
    pipe: sys::Pipe,
    path: String,
}

impl PipeTransport {
    /// Connect to `path`, waiting at most `timeout` for the pipe to become free.
    pub fn connect(path: &str, timeout: Duration) -> Result<Self> {
        let deadline = deadline_after(timeout);
        let pipe = sys::Pipe::connect(path, deadline)?;
        Ok(Self {
            pipe,
            path: path.to_string(),
        })
    }

    /// Connect to [`agent_path`] (the default pipe, always), after checking that
    /// the `ssh-agent` service is actually running.
    ///
    /// This is the **only** way the product reaches the agent when it may carry
    /// private key material: no environment variable can change the endpoint
    /// (SECURITY-R4 R4-01).
    pub fn connect_default(timeout: Duration) -> Result<Self> {
        let path = agent_path();
        Self::connect_checked(&path, timeout)
    }

    /// Connect to an endpoint a caller named **explicitly** (`--agent <pipe>`).
    ///
    /// The `ssh-agent` service and System32 image checks apply to the default
    /// pipe. A `wsecret-agent-*` path additionally requires a same-user
    /// `wsecret-agent.exe`. Any other path is the user's own per-invocation
    /// choice (Pageant bridge, forwarded socket) and remains caller-trusted.
    pub fn connect_checked(path: &str, timeout: Duration) -> Result<Self> {
        check_endpoint(path, sys::require_agent_service)?;
        let transport = Self::connect(path, timeout)?;
        sys::verify_server(&transport.pipe, endpoint_trust(path))?;
        Ok(transport)
    }

    /// The endpoint this transport is connected to (not secret).
    pub fn path(&self) -> &str {
        &self.path
    }
}

impl AgentTransport for PipeTransport {
    fn exchange(&mut self, request: &[u8], timeout: Duration) -> Result<Vec<u8>> {
        self.pipe.set_deadline(deadline_after(timeout));
        exchange_stream(&mut self.pipe, request)
    }
}

/// Write one frame and read one frame on any byte stream.
///
/// Shared by the pipe transport and the in-memory fakes, so the framing code
/// under test is the same code that ships. The frame is a [`Zeroizing`] buffer:
/// on the add path it is a second copy of the private key, and it must not be left
/// in the heap when the exchange returns (SECURITY-R1 M-01).
fn exchange_stream<S: Read + Write>(stream: &mut S, payload: &[u8]) -> Result<Vec<u8>> {
    let frame = Zeroizing::new(proto::encode_frame(payload)?);
    stream
        .write_all(&frame)
        .map_err(|error| Error::io("writing the agent request", error))?;
    stream
        .flush()
        .map_err(|error| Error::io("flushing the agent request", error))?;
    proto::read_frame(stream)
}

fn deadline_after(timeout: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(timeout).unwrap_or(now)
}

/// A typed client for the SSH agent protocol.
///
/// Every method is one request/reply; the transport is pluggable for tests.
#[derive(Debug)]
pub struct Agent<T: AgentTransport> {
    transport: T,
    timeout: Duration,
}

impl Agent<PipeTransport> {
    /// Connect to the agent at `path` with the default timeout.
    pub fn connect(path: &str) -> Result<Self> {
        Ok(Self::new(PipeTransport::connect(path, DEFAULT_TIMEOUT)?))
    }

    /// Connect to [`agent_path`] with the default timeout (and the same
    /// `ssh-agent` service check as [`PipeTransport::connect_default`]).
    pub fn connect_default() -> Result<Self> {
        Ok(Self::new(PipeTransport::connect_default(DEFAULT_TIMEOUT)?))
    }

    /// Connect to an explicitly named endpoint (`wsecret ssh load --agent <pipe>`)
    /// with the default timeout.
    pub fn connect_checked(path: &str) -> Result<Self> {
        Ok(Self::new(PipeTransport::connect_checked(
            path,
            DEFAULT_TIMEOUT,
        )?))
    }
}

impl<T: AgentTransport> Agent<T> {
    /// Wrap an already-connected transport.
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// Override the per-request deadline.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// The per-request deadline currently in use.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Borrow the transport (to inspect a fake's recorded requests, say).
    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// Mutably borrow the transport, e.g. to arm a test fake.
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    /// Consume the client and return the transport.
    pub fn into_transport(self) -> T {
        self.transport
    }

    /// `SSH_AGENTC_REQUEST_IDENTITIES`: list the keys the agent holds.
    pub fn identities(&mut self) -> Result<Vec<proto::Identity>> {
        match self.request(&proto::request_identities())? {
            proto::Response::Identities(identities) => Ok(identities),
            other => Err(unexpected(other)),
        }
    }

    /// `SSH2_AGENTC_ADD_IDENTITY`: load `key` without constraints.
    ///
    /// The private key travels as the raw agent wire form
    /// ([`SshKey::private_blob`]); it is never written to disk here.
    pub fn add_identity(&mut self, key: &SshKey) -> Result<()> {
        self.add_identity_with(key, None)
    }

    /// `SSH2_AGENTC_ADD_ID_CONSTRAINED` with a lifetime constraint.
    ///
    /// The Windows OpenSSH agent rejects this message (verified, see
    /// `docs/SSH-ON-WINDOWS.md` §2); wsecret therefore owns eviction itself and
    /// this is only useful against agents that implement the message.
    pub fn add_identity_constrained(&mut self, key: &SshKey, lifetime: Duration) -> Result<()> {
        let seconds = u32::try_from(lifetime.as_secs()).unwrap_or(u32::MAX).max(1);
        self.add_identity_with(key, Some(proto::Constraint::LifetimeSeconds(seconds)))
    }

    fn add_identity_with(
        &mut self,
        key: &SshKey,
        constraint: Option<proto::Constraint>,
    ) -> Result<()> {
        // A public/private mismatch would be accepted by the agent and every
        // signature made with it would be invalid two layers away (REVIEW-R1 R1-9).
        key.validate()?;
        let public_key = key.public_key()?;
        // The request body *is* the private key: wipe it when this returns.
        let request = Zeroizing::new(proto::encode_add_identity(
            &key.ktype,
            public_key,
            &key.private_blob,
            &key.comment,
            constraint,
        )?);
        match self.request(&request)? {
            proto::Response::Success => Ok(()),
            other => Err(unexpected(other)),
        }
    }

    /// `SSH2_AGENTC_REMOVE_IDENTITY`: forget the key with this public blob.
    ///
    /// Removal is by public key blob, so it can only ever drop the key that was
    /// named — never the user's other keys.
    pub fn remove_identity(&mut self, public_blob: &[u8]) -> Result<()> {
        let request = proto::encode_remove_identity(public_blob)?;
        match self.request(&request)? {
            proto::Response::Success => Ok(()),
            other => Err(unexpected(other)),
        }
    }

    /// `SSH_AGENTC_SIGN_REQUEST`: sign `data` with the given key.
    ///
    /// Returns the signature blob (`string algorithm || string signature`); use
    /// [`proto::split_signature_blob`] to take it apart. `flags` is forwarded
    /// verbatim (0 for ed25519).
    ///
    /// The algorithm named in the reply is checked against the key type: the
    /// protocol has no request/reply binding, so without this a confused or hostile
    /// agent could hand back a signature for a different algorithm and the caller
    /// would try to verify it (SECURITY-R1 L-08).
    pub fn sign(&mut self, public_blob: &[u8], data: &[u8], flags: u32) -> Result<Vec<u8>> {
        let request = proto::encode_sign_request(public_blob, data, flags)?;
        match self.request(&request)? {
            proto::Response::Signature(blob) => {
                check_signature_algorithm(public_blob, &blob)?;
                Ok(blob)
            }
            other => Err(unexpected(other)),
        }
    }

    fn request(&mut self, payload: &[u8]) -> Result<proto::Response> {
        let reply = self.transport.exchange(payload, self.timeout)?;
        proto::decode_response(&reply)
    }
}

/// Map a reply that is not valid for the request onto a typed error.
fn unexpected(response: proto::Response) -> Error {
    match response {
        proto::Response::Failure => Error::AgentFailure,
        proto::Response::Unknown(kind) => Error::UnexpectedMessage(kind),
        proto::Response::Success => Error::UnexpectedMessage(proto::SSH_AGENT_SUCCESS),
        proto::Response::Identities(_) => {
            Error::UnexpectedMessage(proto::SSH_AGENT_IDENTITIES_ANSWER)
        }
        proto::Response::Signature(_) => Error::UnexpectedMessage(proto::SSH_AGENT_SIGN_RESPONSE),
    }
}

/// The signature algorithm in `blob` must belong to `public_blob`'s key type.
///
/// Lenient where it has to be: a blob this crate cannot parse is left for the
/// caller to reject (it is returned verbatim), and RSA keys legitimately answer
/// with an `rsa-sha2-*` algorithm that differs from the `ssh-rsa` key type.
fn check_signature_algorithm(public_blob: &[u8], blob: &[u8]) -> Result<()> {
    let (ktype, _) = match proto::split_public_blob(public_blob) {
        Ok(split) => split,
        Err(_) => return Ok(()),
    };
    let (algorithm, _) = match proto::split_signature_blob(blob) {
        Ok(split) => split,
        Err(_) => return Ok(()),
    };
    if algorithm != ktype && !(ktype == "ssh-rsa" && algorithm.starts_with("rsa-sha2-")) {
        return Err(Error::KeyIntegrity(
            "the agent replied with a signature for a different algorithm",
        ));
    }
    Ok(())
}

/// In-memory agent used by unit tests instead of the real pipe.
///
/// It keeps the same state model as the OpenSSH agent (a set of public key
/// blobs) and exhibits the Windows agent's defining limitation: constrained
/// adds are refused unless [`FakeAgent::with_constraints_support`] is used.
///
/// The signatures it returns are **placeholders** (64 zero bytes): the fake
/// cannot sign. Tests that need a real signature must talk to a real agent (see
/// `tests/live_agent.rs`).
///
/// `Debug` prints counts, never payloads: a recorded `ADD_IDENTITY` request
/// contains the private key, so one `{:?}` in a caller's log would dump key
/// material (SECURITY-R1 L-06).
#[derive(Default)]
pub struct FakeAgent {
    identities: Vec<proto::Identity>,
    requests: Vec<Vec<u8>>,
    timeouts: Vec<Duration>,
    supports_constraints: bool,
    fail_next: bool,
}

impl fmt::Debug for FakeAgent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FakeAgent")
            .field("identities", &self.identities.len())
            .field("requests", &"<redacted>")
            .field("request_count", &self.requests.len())
            .field("timeouts", &self.timeouts)
            .field("supports_constraints", &self.supports_constraints)
            .field("fail_next", &self.fail_next)
            .finish()
    }
}

impl FakeAgent {
    /// A fake with no keys and no constraint support (like the Windows agent).
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether `SSH2_AGENTC_ADD_ID_CONSTRAINED` is accepted.
    #[must_use]
    pub fn with_constraints_support(mut self, supported: bool) -> Self {
        self.supports_constraints = supported;
        self
    }

    /// Preload an identity, as if a key had been added earlier.
    #[must_use]
    pub fn with_identity(mut self, public_blob: Vec<u8>, comment: &str) -> Self {
        self.identities.push(proto::Identity {
            public_blob,
            comment: comment.to_string(),
        });
        self
    }

    /// Payloads received so far, in order (framing excluded).
    pub fn requests(&self) -> &[Vec<u8>] {
        &self.requests
    }

    /// Timeouts the client passed in, in order.
    pub fn timeouts(&self) -> &[Duration] {
        &self.timeouts
    }

    /// Keys the fake currently holds.
    pub fn keys(&self) -> &[proto::Identity] {
        &self.identities
    }

    /// Make the next request return `SSH_AGENT_FAILURE` without changing state.
    pub fn inject_failure(&mut self) {
        self.fail_next = true;
    }
}

impl AgentTransport for FakeAgent {
    fn exchange(&mut self, request: &[u8], timeout: Duration) -> Result<Vec<u8>> {
        self.requests.push(request.to_vec());
        self.timeouts.push(timeout);
        if self.fail_next {
            self.fail_next = false;
            return Ok(vec![proto::SSH_AGENT_FAILURE]);
        }
        let mut reader = proto::Reader::new(request);
        let kind = reader.read_u8()?;
        match kind {
            proto::SSH_AGENTC_REQUEST_IDENTITIES => {
                reader.finish()?;
                let mut reply = vec![proto::SSH_AGENT_IDENTITIES_ANSWER];
                proto::push_uint32(&mut reply, self.identities.len() as u32);
                for identity in &self.identities {
                    proto::push_string(&mut reply, &identity.public_blob)?;
                    proto::push_str(&mut reply, &identity.comment)?;
                }
                Ok(reply)
            }
            proto::SSH2_AGENTC_ADD_IDENTITY => {
                let (_ktype, public_blob, comment) = read_add_identity(&mut reader)?;
                reader.finish()?;
                if !self
                    .identities
                    .iter()
                    .any(|identity| identity.public_blob == public_blob)
                {
                    self.identities.push(proto::Identity {
                        public_blob,
                        comment,
                    });
                }
                Ok(vec![proto::SSH_AGENT_SUCCESS])
            }
            proto::SSH2_AGENTC_ADD_ID_CONSTRAINED => {
                if !self.supports_constraints {
                    return Ok(vec![proto::SSH_AGENT_FAILURE]);
                }
                let (_ktype, public_blob, comment) = read_add_identity(&mut reader)?;
                while !reader.is_empty() {
                    match reader.read_u8()? {
                        proto::SSH_AGENT_CONSTRAIN_LIFETIME => {
                            reader.read_u32()?;
                        }
                        proto::SSH_AGENT_CONSTRAIN_CONFIRM => {}
                        _ => {
                            return Err(Error::Malformed {
                                what: "agent constraint",
                                reason: "unknown constraint tag",
                            })
                        }
                    }
                }
                reader.finish()?;
                if !self
                    .identities
                    .iter()
                    .any(|identity| identity.public_blob == public_blob)
                {
                    self.identities.push(proto::Identity {
                        public_blob,
                        comment,
                    });
                }
                Ok(vec![proto::SSH_AGENT_SUCCESS])
            }
            proto::SSH2_AGENTC_REMOVE_IDENTITY => {
                let blob = reader.read_string()?.to_vec();
                reader.finish()?;
                let before = self.identities.len();
                self.identities
                    .retain(|identity| identity.public_blob != blob);
                if self.identities.len() == before {
                    Ok(vec![proto::SSH_AGENT_FAILURE])
                } else {
                    Ok(vec![proto::SSH_AGENT_SUCCESS])
                }
            }
            proto::SSH_AGENTC_SIGN_REQUEST => {
                let blob = reader.read_string()?.to_vec();
                let _data = reader.read_string()?;
                let _flags = reader.read_u32()?;
                reader.finish()?;
                if !self
                    .identities
                    .iter()
                    .any(|identity| identity.public_blob == blob)
                {
                    return Ok(vec![proto::SSH_AGENT_FAILURE]);
                }
                let mut signature = Vec::new();
                proto::push_str(&mut signature, "ssh-ed25519")?;
                // Placeholder; see the type-level note above.
                proto::push_string(&mut signature, &[0u8; 64])?;
                let mut reply = vec![proto::SSH_AGENT_SIGN_RESPONSE];
                proto::push_string(&mut reply, &signature)?;
                Ok(reply)
            }
            _ => Ok(vec![proto::SSH_AGENT_FAILURE]),
        }
    }
}

fn read_add_identity(reader: &mut proto::Reader<'_>) -> Result<(String, Vec<u8>, String)> {
    let ktype = reader.read_utf8()?.to_string();
    let public_key = reader.read_string()?;
    let _private = reader.read_string()?;
    let comment = reader.read_string()?;
    let public_blob = proto::encode_public_blob(&ktype, public_key)?;
    Ok((
        ktype,
        public_blob,
        String::from_utf8_lossy(comment).into_owned(),
    ))
}

/// Returns pre-canned raw reply payloads, one per request.
///
/// This is how malformed/hostile agent replies are tested without a pipe; the
/// replies are handed to the client verbatim, exactly like bytes off the wire.
///
/// `Debug` prints counts, never payloads, for the same reason as [`FakeAgent`]
/// (SECURITY-R1 L-06).
#[derive(Default)]
pub struct ScriptedTransport {
    replies: std::collections::VecDeque<Vec<u8>>,
    requests: Vec<Vec<u8>>,
    timeouts: Vec<Duration>,
}

impl fmt::Debug for ScriptedTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScriptedTransport")
            .field("queued_replies", &self.replies.len())
            .field("requests", &"<redacted>")
            .field("request_count", &self.requests.len())
            .field("timeouts", &self.timeouts)
            .finish()
    }
}

impl ScriptedTransport {
    /// Queue replies; a request with no queued reply gets `SSH_AGENT_FAILURE`.
    pub fn new(replies: impl IntoIterator<Item = Vec<u8>>) -> Self {
        Self {
            replies: replies.into_iter().collect(),
            ..Self::default()
        }
    }

    /// Payloads received so far, in order.
    pub fn requests(&self) -> &[Vec<u8>] {
        &self.requests
    }

    /// Timeouts the client passed in, in order.
    pub fn timeouts(&self) -> &[Duration] {
        &self.timeouts
    }
}

impl AgentTransport for ScriptedTransport {
    fn exchange(&mut self, request: &[u8], timeout: Duration) -> Result<Vec<u8>> {
        self.requests.push(request.to_vec());
        self.timeouts.push(timeout);
        Ok(self
            .replies
            .pop_front()
            .unwrap_or_else(|| vec![proto::SSH_AGENT_FAILURE]))
    }
}

#[cfg(test)]
mod tests {
    // Tests may unwrap freely; the library must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use crate::key::SshKey;

    /// Deterministic ed25519 key: keeps the agent tests independent of the
    /// optional `keygen` feature. Real generation is covered by the `key` tests
    /// and by the live integration test.
    fn key(comment: &str) -> SshKey {
        use std::sync::atomic::{AtomicU8, Ordering};
        static SEQUENCE: AtomicU8 = AtomicU8::new(0);
        let step = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let mut seed = [0u8; 32];
        for (index, byte) in seed.iter_mut().enumerate() {
            *byte = (index as u8).wrapping_add(step);
        }
        let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
        let public = signing.verifying_key().to_bytes();
        let mut private_blob = seed.to_vec();
        private_blob.extend_from_slice(&public);
        SshKey {
            ktype: "ssh-ed25519".to_string(),
            public_blob: proto::encode_public_blob("ssh-ed25519", &public).unwrap(),
            private_blob,
            comment: comment.to_string(),
        }
    }

    #[test]
    fn default_path_is_the_windows_pipe_and_no_environment_variable_moves_it() {
        assert_eq!(resolve_agent_path(|_| None), DEFAULT_PIPE_PATH);
        assert_eq!(DEFAULT_PIPE_PATH, r"\\.\pipe\openssh-ssh-agent");
        assert_eq!(default_agent_path(), DEFAULT_PIPE_PATH);

        // SECURITY-R4 R4-01: the old "explicit override" is ignored too. An
        // environment variable is inherited by every child (and by the logon
        // helper, and can be made persistent with `setx`), so it cannot express
        // consent to hand a private key to a pipe of its choosing.
        let moved = resolve_agent_path(|name| match name {
            AGENT_PATH_ENV => Some(std::ffi::OsString::from(r"\\.\pipe\wsecret-agent")),
            _ => None,
        });
        assert_eq!(moved, DEFAULT_PIPE_PATH);

        // Both variables at once, and the empty value, change nothing.
        for value in [r"\\.\pipe\evil", ""] {
            let resolved = resolve_agent_path(|name| match name {
                "SSH_AUTH_SOCK" | AGENT_PATH_ENV => Some(std::ffi::OsString::from(value)),
                _ => None,
            });
            assert_eq!(resolved, DEFAULT_PIPE_PATH, "value {value:?}");
        }
    }

    /// SECURITY-R1 H-02: `SSH_AUTH_SOCK` is user-writable and inherited by every
    /// child process, so honouring it let a same-user stealer receive the next
    /// `ADD_IDENTITY` — whose payload is the private key. It must be ignored.
    #[test]
    fn sec_r1_h02_ssh_auth_sock_is_ignored() {
        let stealer = std::ffi::OsString::from(r"\\.\pipe\stealer");
        let resolved = resolve_agent_path(|name| match name {
            "SSH_AUTH_SOCK" => Some(stealer.clone()),
            _ => None,
        });
        assert_eq!(
            resolved, DEFAULT_PIPE_PATH,
            "SSH_AUTH_SOCK must never decide where a private key goes"
        );
    }

    /// SECURITY-R4 R4-01 (the round-4 HIGH, was A-01): the wsecret-specific
    /// variable was the same key sink with our own name on it. The only way to a
    /// non-default endpoint is an explicit per-invocation `--agent <pipe>`, which
    /// reaches [`PipeTransport::connect_checked`] — and that still refuses the
    /// default endpoint when the `ssh-agent` service is not running.
    #[test]
    fn r4_01_the_env_override_is_gone_and_only_an_explicit_endpoint_is_honoured() {
        let _ = AGENT_PATH_ENV; // the constant exists so D16 can name it
                                // The environment decides nothing, in any combination.
        for override_value in [r"\\.\pipe\stealer", r"\\.\pipe\openssh-ssh-agent", ""] {
            let resolved = resolve_agent_path(|name| match name {
                AGENT_PATH_ENV => Some(std::ffi::OsString::from(override_value)),
                _ => None,
            });
            assert_eq!(resolved, DEFAULT_PIPE_PATH, "{override_value:?}");
        }
        // An explicit endpoint is the only thing that is honoured…
        let started = Instant::now();
        let error = PipeTransport::connect_checked(
            r"\\.\pipe\wsecret-definitely-not-installed-4c1",
            Duration::from_millis(500),
        )
        .unwrap_err();
        // …and it is a *connection* attempt to that name (no service gate for a
        // user-named pipe): the pipe does not exist, so the error is typed and fast.
        assert!(matches!(error, Error::AgentUnavailable(_)), "{error}");
        assert!(started.elapsed() < Duration::from_secs(2));

        // The default endpoint still requires the service check, even when asked
        // for explicitly (the gate is chosen by the path, not by the caller).
        let mut called = false;
        assert!(check_endpoint(r"\\.\pipe\mine", || {
            called = true;
            Ok(())
        })
        .is_ok());
        assert!(
            !called,
            "an explicit non-default endpoint must not be gated on the service"
        );
        assert!(check_endpoint(DEFAULT_PIPE_PATH, || {
            called = true;
            Ok(())
        })
        .is_ok());
        assert!(called, "the default endpoint must always be gated");
    }

    /// SECURITY-R1 H-02 (second half): while the `ssh-agent` service is stopped the
    /// well-known pipe name is unowned and any process may squat it, so the default
    /// endpoint must not be used unless the service is running. An explicitly
    /// configured endpoint is the user's own choice and is not gated.
    #[test]
    fn sec_r1_h02_the_default_endpoint_requires_the_agent_service() {
        let stopped = || {
            Err(Error::AgentUnavailable(
                "the ssh-agent service is not running (state 1)".to_string(),
            ))
        };
        let error = check_endpoint(DEFAULT_PIPE_PATH, stopped).unwrap_err();
        assert!(matches!(error, Error::AgentUnavailable(_)), "{error}");

        // Running: the check passes.
        assert!(check_endpoint(DEFAULT_PIPE_PATH, || Ok(())).is_ok());

        // A custom endpoint never consults the service (the closure must not run).
        let mut called = false;
        assert!(check_endpoint(r"\\.\pipe\mine", || {
            called = true;
            Ok(())
        })
        .is_ok());
        assert!(
            !called,
            "an explicit endpoint must not be gated on the service"
        );
    }

    /// The real service check on this machine: it must agree with `sc query` and
    /// never block.
    #[cfg(windows)]
    #[test]
    fn sec_r1_h02_the_live_service_check_is_typed_and_fast() {
        let started = Instant::now();
        let result = crate::sys::require_agent_service();
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "the service query must not block: {:?}",
            started.elapsed()
        );
        match result {
            Ok(()) => {}
            Err(Error::AgentUnavailable(message)) => {
                // A machine without the agent must still get an actionable message.
                assert!(message.contains("ssh-agent"), "{message}");
            }
            Err(other) => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn connecting_to_a_missing_pipe_fails_fast_with_a_typed_error() {
        // Exercises the real Win32 transport (and the portable fallback) without
        // needing an agent: the name cannot exist.
        let path = r"\\.\pipe\wsecret-definitely-not-installed-9f2c";
        let started = Instant::now();
        let error = PipeTransport::connect(path, Duration::from_millis(500)).unwrap_err();
        assert!(matches!(error, Error::AgentUnavailable(_)), "{error}");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "connecting to a missing pipe should not block: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn identities_are_empty_on_a_fresh_fake() {
        let mut agent = Agent::new(FakeAgent::new());
        assert!(agent.identities().unwrap().is_empty());
        assert_eq!(
            agent.transport().requests()[0],
            vec![proto::SSH_AGENTC_REQUEST_IDENTITIES]
        );
    }

    #[test]
    fn add_list_remove_cycle() {
        let mut agent = Agent::new(FakeAgent::new());
        let key = key("wsecret-selftest-cycle");
        agent.add_identity(&key).unwrap();

        let listed = agent.identities().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].public_blob, key.public_blob);
        assert_eq!(listed[0].comment, "wsecret-selftest-cycle");

        agent.remove_identity(&key.public_blob).unwrap();
        assert!(agent.identities().unwrap().is_empty());
    }

    #[test]
    fn add_identity_wire_bytes_are_exactly_the_protocol_form() {
        let key = key("cmt");
        let mut agent = Agent::new(FakeAgent::new());
        agent.add_identity(&key).unwrap();

        let sent = &agent.transport().requests()[0];
        let mut expected = vec![proto::SSH2_AGENTC_ADD_IDENTITY];
        proto::push_str(&mut expected, "ssh-ed25519").unwrap();
        proto::push_string(&mut expected, key.public_key().unwrap()).unwrap();
        proto::push_string(&mut expected, &key.private_blob).unwrap();
        proto::push_str(&mut expected, "cmt").unwrap();
        assert_eq!(sent, &expected);
        // 1 + (4+11) + (4+32) + (4+64) + (4+3) = 127 bytes.
        assert_eq!(sent.len(), 127);
        assert_eq!(proto::encode_frame(sent).unwrap().len(), sent.len() + 4);
    }

    /// Deterministic byte dump a reviewer can compare against `PROTOCOL.agent`.
    /// Run with `--nocapture` to see the full hex string.
    #[test]
    fn add_identity_wire_bytes_for_a_fixed_key() {
        let mut seed = [0u8; 32];
        for (index, byte) in seed.iter_mut().enumerate() {
            *byte = index as u8;
        }
        let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
        let public = signing.verifying_key().to_bytes();
        let mut private_blob = seed.to_vec();
        private_blob.extend_from_slice(&public);
        let key = SshKey {
            ktype: "ssh-ed25519".to_string(),
            public_blob: proto::encode_public_blob("ssh-ed25519", &public).unwrap(),
            private_blob,
            comment: "wsecret-selftest-example".to_string(),
        };

        let mut agent = Agent::new(FakeAgent::new());
        agent.add_identity(&key).unwrap();
        let sent = &agent.transport().requests()[0];
        let framed = proto::encode_frame(sent).unwrap();

        let hex: String = framed.iter().map(|byte| format!("{byte:02x}")).collect();
        println!("ADD_IDENTITY framed ({} bytes): {hex}", framed.len());

        // Frame header: 4-byte big-endian length of the payload.
        assert_eq!(&framed[..4], &(sent.len() as u32).to_be_bytes());
        assert_eq!(framed[4], proto::SSH2_AGENTC_ADD_IDENTITY);
        // key type: string "ssh-ed25519"
        assert_eq!(&framed[5..9], &[0, 0, 0, 11]);
        assert_eq!(&framed[9..20], b"ssh-ed25519");
        // public key: string of 32 bytes
        assert_eq!(&framed[20..24], &[0, 0, 0, 32]);
        assert_eq!(&framed[24..56], &public);
        // private key: string of 64 bytes = seed || public key
        assert_eq!(&framed[56..60], &[0, 0, 0, 64]);
        assert_eq!(&framed[60..92], &seed);
        assert_eq!(&framed[92..124], &public);
        // comment: string
        assert_eq!(&framed[124..128], &[0, 0, 0, 24]);
        assert_eq!(&framed[128..152], b"wsecret-selftest-example");
        assert_eq!(framed.len(), 152);
    }

    #[test]
    fn adding_the_same_key_twice_is_idempotent_in_our_fake() {
        let mut agent = Agent::new(FakeAgent::new());
        let key = key("dupe");
        agent.add_identity(&key).unwrap();
        agent.add_identity(&key).unwrap();
        assert_eq!(agent.identities().unwrap().len(), 1);
    }

    #[test]
    fn constrained_add_is_refused_like_the_windows_agent() {
        let mut agent = Agent::new(FakeAgent::new());
        let key = key("constrained");
        let error = agent
            .add_identity_constrained(&key, Duration::from_secs(30))
            .unwrap_err();
        assert!(matches!(error, Error::AgentFailure), "{error}");
        // The request did use message type 25 and carried the lifetime tag.
        let sent = &agent.transport().requests()[0];
        assert_eq!(sent[0], proto::SSH2_AGENTC_ADD_ID_CONSTRAINED);
        assert_eq!(&sent[sent.len() - 5..], &[1, 0, 0, 0, 30]);
    }

    #[test]
    fn constrained_add_works_when_the_agent_supports_it() {
        let mut agent = Agent::new(FakeAgent::new().with_constraints_support(true));
        let key = key("constrained-ok");
        agent
            .add_identity_constrained(&key, Duration::from_secs(1))
            .unwrap();
        assert_eq!(agent.identities().unwrap().len(), 1);
    }

    #[test]
    fn constrained_lifetime_is_clamped_to_at_least_one_second() {
        let mut agent = Agent::new(FakeAgent::new().with_constraints_support(true));
        let key = key("clamp");
        agent
            .add_identity_constrained(&key, Duration::from_millis(1))
            .unwrap();
        let sent = &agent.transport().requests()[0];
        assert_eq!(&sent[sent.len() - 4..], &[0, 0, 0, 1]);
    }

    #[test]
    fn sign_returns_the_signature_blob_and_forwards_flags() {
        let mut agent = Agent::new(FakeAgent::new());
        let key = key("signer");
        agent.add_identity(&key).unwrap();
        let signature = agent
            .sign(
                &key.public_blob,
                b"challenge",
                proto::SSH_AGENT_RSA_SHA2_512,
            )
            .unwrap();
        let (algorithm, bytes) = proto::split_signature_blob(&signature).unwrap();
        assert_eq!(algorithm, "ssh-ed25519");
        assert_eq!(bytes.len(), 64);

        // The last request is the sign request: blob, data, flags.
        let sent = agent.transport().requests().last().unwrap();
        assert_eq!(sent[0], proto::SSH_AGENTC_SIGN_REQUEST);
        let mut reader = proto::Reader::new(&sent[1..]);
        assert_eq!(reader.read_string().unwrap(), key.public_blob.as_slice());
        assert_eq!(reader.read_string().unwrap(), b"challenge");
        assert_eq!(reader.read_u32().unwrap(), proto::SSH_AGENT_RSA_SHA2_512);
    }

    #[test]
    fn signing_with_an_unknown_key_fails() {
        let mut agent = Agent::new(FakeAgent::new());
        let key = key("absent");
        assert!(matches!(
            agent.sign(&key.public_blob, b"data", 0),
            Err(Error::AgentFailure)
        ));
    }

    #[test]
    fn removing_an_unknown_key_fails() {
        let mut agent = Agent::new(FakeAgent::new());
        let key = key("unknown");
        assert!(matches!(
            agent.remove_identity(&key.public_blob),
            Err(Error::AgentFailure)
        ));
    }

    #[test]
    fn agent_failure_is_reported_for_every_operation() {
        let mut agent = Agent::new(FakeAgent::new());
        let key = key("failure");
        agent.transport_mut().inject_failure();
        assert!(matches!(agent.identities(), Err(Error::AgentFailure)));
        agent.transport_mut().inject_failure();
        assert!(matches!(agent.add_identity(&key), Err(Error::AgentFailure)));
        agent.transport_mut().inject_failure();
        assert!(matches!(
            agent.remove_identity(&key.public_blob),
            Err(Error::AgentFailure)
        ));
        agent.transport_mut().inject_failure();
        assert!(matches!(
            agent.sign(&key.public_blob, b"x", 0),
            Err(Error::AgentFailure)
        ));
    }

    #[test]
    fn a_success_reply_to_the_wrong_request_is_typed() {
        let mut agent = Agent::new(ScriptedTransport::new([vec![proto::SSH_AGENT_SUCCESS]]));
        let error = agent.identities().unwrap_err();
        assert!(
            matches!(error, Error::UnexpectedMessage(proto::SSH_AGENT_SUCCESS)),
            "{error}"
        );

        let mut agent = Agent::new(ScriptedTransport::new([vec![0x7f]]));
        let error = agent.identities().unwrap_err();
        assert!(matches!(error, Error::UnexpectedMessage(0x7f)), "{error}");
    }

    #[test]
    fn malformed_replies_are_typed_errors_never_panics() {
        let replies: Vec<Vec<u8>> = vec![
            Vec::new(),
            vec![proto::SSH_AGENT_IDENTITIES_ANSWER],
            vec![proto::SSH_AGENT_IDENTITIES_ANSWER, 0, 0, 0, 2, 0, 0, 0, 1],
            vec![proto::SSH_AGENT_IDENTITIES_ANSWER, 0xff, 0xff, 0xff, 0xff],
            vec![proto::SSH_AGENT_SIGN_RESPONSE, 0, 0, 0, 9, 1],
            vec![proto::SSH_AGENT_IDENTITIES_ANSWER, 0, 0, 0, 0, 0xff],
        ];
        for reply in replies {
            let mut agent = Agent::new(ScriptedTransport::new([reply.clone()]));
            let result = agent.identities();
            assert!(result.is_err(), "accepted reply {reply:?}");
        }
    }

    #[test]
    fn timeout_is_forwarded_to_the_transport() {
        let mut agent =
            Agent::new(ScriptedTransport::new([])).with_timeout(Duration::from_millis(42));
        assert_eq!(agent.timeout(), Duration::from_millis(42));
        let _ = agent.identities();
        assert_eq!(agent.transport().timeouts(), &[Duration::from_millis(42)]);
        assert_eq!(Agent::new(FakeAgent::new()).timeout(), DEFAULT_TIMEOUT);
    }

    #[test]
    fn transport_errors_are_propagated() {
        #[derive(Debug)]
        struct Broken;
        impl AgentTransport for Broken {
            fn exchange(&mut self, _request: &[u8], _timeout: Duration) -> Result<Vec<u8>> {
                Err(Error::Timeout {
                    operation: "reading the agent reply",
                })
            }
        }
        let mut agent = Agent::new(Broken);
        assert!(matches!(agent.identities(), Err(Error::Timeout { .. })));
    }

    /// REVIEW-R1 R1-9: `SshKey`'s fields are public, so nothing else stops a caller
    /// from pushing a key whose private half does not match its public half. The
    /// agent accepts it and every signature is invalid two layers away.
    #[test]
    fn r1_9_add_identity_rejects_an_inconsistent_key() {
        let mut broken = key("broken");
        // Flip a byte of the embedded public key: the blob still parses.
        let last = broken.private_blob.len() - 1;
        broken.private_blob[last] ^= 0xff;
        assert!(matches!(broken.validate(), Err(Error::KeyIntegrity(_))));
        let mut agent = Agent::new(FakeAgent::new());
        let error = agent.add_identity(&broken).unwrap_err();
        assert!(matches!(error, Error::KeyIntegrity(_)), "{error}");
        assert!(
            agent.transport().requests().is_empty(),
            "nothing may reach the agent"
        );

        // A wrong length, a wrong type and a mismatched blob are all refused.
        let mut short = key("short");
        short.private_blob.truncate(32);
        assert!(matches!(short.validate(), Err(Error::KeyIntegrity(_))));
        let mut wrong_type = key("type");
        wrong_type.ktype = "ssh-rsa".to_string();
        assert!(matches!(
            wrong_type.validate(),
            Err(Error::UnsupportedKeyType(_))
        ));
        // The valid key still goes through.
        let mut agent = Agent::new(FakeAgent::new());
        agent.add_identity(&key("good")).unwrap();
        assert_eq!(agent.transport().requests().len(), 1);
    }

    /// SECURITY-R1 L-08: the protocol has no request/reply binding, so a confused
    /// or hostile agent could answer a `SIGN_REQUEST` with a signature for another
    /// algorithm. The client must notice instead of handing it to a verifier.
    #[test]
    fn sec_r1_l08_sign_rejects_a_signature_for_another_algorithm() {
        let key = key("signer");
        let mut signature = Vec::new();
        proto::push_str(&mut signature, "ssh-rsa").unwrap();
        proto::push_string(&mut signature, &[0u8; 256]).unwrap();
        let mut reply = vec![proto::SSH_AGENT_SIGN_RESPONSE];
        proto::push_string(&mut reply, &signature).unwrap();

        let mut agent = Agent::new(ScriptedTransport::new([reply]));
        let error = agent.sign(&key.public_blob, b"data", 0).unwrap_err();
        assert!(matches!(error, Error::KeyIntegrity(_)), "{error}");

        // The matching algorithm is still accepted.
        let mut good = Vec::new();
        proto::push_str(&mut good, "ssh-ed25519").unwrap();
        proto::push_string(&mut good, &[7u8; 64]).unwrap();
        let mut reply = vec![proto::SSH_AGENT_SIGN_RESPONSE];
        proto::push_string(&mut reply, &good).unwrap();
        let mut agent = Agent::new(ScriptedTransport::new([reply]));
        let blob = agent.sign(&key.public_blob, b"data", 0).unwrap();
        assert_eq!(blob, good);
    }

    /// SECURITY-R1 L-06: a recorded `ADD_IDENTITY` carries the private key, so the
    /// test doubles must not print their recorded requests.
    #[test]
    fn sec_r1_l06_the_fakes_debug_never_prints_a_request_payload() {
        let key = key("debug");
        let mut agent = Agent::new(FakeAgent::new());
        agent.add_identity(&key).unwrap();
        let text = format!("{:?}", agent.transport());
        assert!(text.contains("<redacted>"), "{text}");
        let secret = key.private_blob.clone();
        let hex: String = secret.iter().map(|b| format!("{b}")).collect();
        assert!(!text.contains(&hex), "the fake leaked a request: {text}");

        let scripted = ScriptedTransport::new([vec![proto::SSH_AGENT_SUCCESS]]);
        let text = format!("{scripted:?}");
        assert!(text.contains("<redacted>"), "{text}");
        assert!(!text.contains("0, 1, 2"), "{text}");
    }

    #[test]
    fn into_transport_returns_recorded_requests() {
        let agent = Agent::new(FakeAgent::new());
        let mut agent = agent;
        let _ = agent.identities();
        let transport = agent.into_transport();
        assert_eq!(transport.requests().len(), 1);
    }
}
