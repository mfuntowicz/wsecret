//! One concrete agent transport, so the command layer is not generic.
//!
//! `wsecret_ssh::Agent<T>` is generic over [`AgentTransport`]. Making every
//! command generic over `T` would infect the whole crate, and a `dyn` transport
//! cannot be plugged into `Agent` (the orphan rule forbids implementing the
//! foreign trait for `Box<dyn …>`). [`Transport`] is a local enum instead:
//!
//! * [`Transport::Pipe`] — the real Windows OpenSSH agent named pipe,
//! * [`Transport::Fake`] — [`SharedFake`], an in-memory agent that tests can
//!   inspect after the command has run.
//!
//! That keeps `Agent<Transport>` a single concrete type everywhere and lets the
//! unit tests drive `ssh load/status/unload` without a real agent.

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use wsecret_ssh::{Agent, AgentTransport, FakeAgent, PipeTransport, Result};

/// The agent endpoint a command talks to.
#[derive(Debug)]
pub enum Transport {
    /// The real agent: `\\.\pipe\openssh-ssh-agent`, or the pipe named by the
    /// per-invocation `--agent` flag (`docs/DEVIATIONS.md` D16).
    Pipe(PipeTransport),
    /// An in-memory agent, for tests.
    Fake(SharedFake),
}

impl AgentTransport for Transport {
    fn exchange(&mut self, request: &[u8], timeout: Duration) -> Result<Vec<u8>> {
        match self {
            Transport::Pipe(transport) => transport.exchange(request, timeout),
            Transport::Fake(transport) => transport.exchange(request, timeout),
        }
    }
}

/// A [`FakeAgent`] that outlives the `Agent` it is plugged into.
///
/// `Agent::new` takes the transport by value, so a test cannot read the fake back
/// afterwards; sharing it through `Rc<RefCell<…>>` makes the recorded state
/// observable after the command has run.
#[derive(Debug, Clone, Default)]
pub struct SharedFake(Rc<RefCell<FakeAgent>>);

impl SharedFake {
    /// An agent with no keys and no constraint support (like the Windows one).
    pub fn new() -> SharedFake {
        SharedFake::default()
    }

    /// Preload an identity, as if the key had been loaded earlier.
    #[must_use]
    pub fn with_identity(self, public_blob: Vec<u8>, comment: &str) -> SharedFake {
        let agent = std::mem::take(&mut *self.0.borrow_mut());
        *self.0.borrow_mut() = agent.with_identity(public_blob, comment);
        self
    }

    /// Public key blobs the fake currently holds, in order.
    pub fn public_blobs(&self) -> Vec<Vec<u8>> {
        self.0
            .borrow()
            .keys()
            .iter()
            .map(|identity| identity.public_blob.clone())
            .collect()
    }

    /// How many requests reached the fake.
    pub fn request_count(&self) -> usize {
        self.0.borrow().requests().len()
    }
}

impl AgentTransport for SharedFake {
    fn exchange(&mut self, request: &[u8], timeout: Duration) -> Result<Vec<u8>> {
        self.0.borrow_mut().exchange(request, timeout)
    }
}

/// Connect to the agent the way the product does.
///
/// * `None` — the machine-wide OpenSSH pipe, and only while the `ssh-agent`
///   service is running. **No environment variable can move this** (SECURITY-R4
///   R4-01, `docs/DEVIATIONS.md` D16).
/// * `Some(pipe)` — an endpoint the user named on this command line
///   (`wsecret ssh load --agent <pipe>`), the only way to a Pageant bridge or a
///   forwarded socket. The service check still applies when the path is the
///   default pipe.
pub fn connect(endpoint: Option<&str>) -> Result<Agent<Transport>> {
    let transport = match endpoint {
        Some(path) => PipeTransport::connect_checked(path, wsecret_ssh::DEFAULT_TIMEOUT)?,
        None => PipeTransport::connect_default(wsecret_ssh::DEFAULT_TIMEOUT)?,
    };
    Ok(Agent::new(Transport::Pipe(transport)))
}

/// A provider of agent connections, injected into [`crate::App`].
///
/// The argument is the explicit endpoint (`--agent`), or `None` for the default
/// pipe. The real one is [`connect`]; tests pass a closure that records the
/// endpoint and hands out a [`Transport::Fake`] or an error.
pub type Connector = Box<dyn Fn(Option<&str>) -> Result<Agent<Transport>>>;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use wsecret_ssh::proto;

    #[test]
    fn a_shared_fake_is_observable_after_the_agent_is_dropped() {
        let fake = SharedFake::new();
        let probe = fake.clone();
        {
            let mut agent = Agent::new(Transport::Fake(fake));
            assert!(agent.identities().unwrap().is_empty());
            let blob = proto::encode_public_blob("ssh-ed25519", &[7u8; 32]).unwrap();
            assert_eq!(
                proto::Identity {
                    public_blob: blob.clone(),
                    comment: "x".to_string(),
                }
                .comment,
                "x"
            );
        }
        assert_eq!(probe.request_count(), 1);
        assert!(probe.public_blobs().is_empty());
    }

    #[test]
    fn a_preloaded_identity_is_listed_and_removable() {
        let blob = proto::encode_public_blob("ssh-ed25519", &[3u8; 32]).unwrap();
        let fake = SharedFake::new().with_identity(blob.clone(), "other-key");
        let probe = fake.clone();
        let mut agent = Agent::new(Transport::Fake(fake));
        let identities = agent.identities().unwrap();
        assert_eq!(identities.len(), 1);
        assert_eq!(identities[0].comment, "other-key");
        agent.remove_identity(&blob).unwrap();
        assert!(probe.public_blobs().is_empty());
    }
}
