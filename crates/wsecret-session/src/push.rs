//! The push/evict engine: load stored keys, then remove **exactly** those keys.
//!
//! `docs/SSH-ON-WINDOWS.md` §2 and `docs/DEVIATIONS.md` D2: the Windows agent has
//! no `ADD_ID_CONSTRAINED`, no lifetime and no per-use consent, so the only thing
//! that bounds how long a key stays usable is this engine removing it again.
//!
//! # The two invariants
//!
//! 1. **We only remove what we added.** [`PushEngine`] records the public blob of
//!    every key it successfully pushed in *this process* and evicts from that list
//!    only. A key that was already in the agent when we started — the user's own,
//!    a key left by `wsecret ssh load`, or one left behind by a helper that was
//!    killed — is never touched. The agent has one global key list and removal is
//!    by public blob, so this list is the only thing standing between "evict our
//!    keys" and "delete the user's keys".
//! 2. **Idempotence.** A second load sees the blob already present and does not add
//!    a second copy; an unload with nothing loaded is a no-op success that does not
//!    even connect to the agent.
//!
//! Everything here is behind [`AgentOps`], so the whole engine is unit-tested
//! against [`FakeAgentOps`] with no pipe, no service and no timing.

use std::fmt;

use wsecret_ssh::{Agent, PipeTransport, SshKey};

use crate::error::{Error, Result};
use crate::keys::StoredKey;
use crate::log::Logger;

/// The three agent operations the engine needs.
///
/// Deliberately tiny: the engine must be testable without a pipe, and a future
/// "our own agent" (`docs/SSH-ON-WINDOWS.md` §6, option B) only has to implement
/// these three.
pub trait AgentOps: fmt::Debug {
    /// Public key blobs the agent currently holds, in the agent's order.
    fn identities(&mut self) -> Result<Vec<Vec<u8>>>;

    /// `SSH2_AGENTC_ADD_IDENTITY` — push one key without constraints.
    fn add(&mut self, key: &SshKey) -> Result<()>;

    /// `SSH2_AGENTC_REMOVE_IDENTITY` — forget one key by public blob.
    fn remove(&mut self, public_blob: &[u8]) -> Result<()>;
}

/// The real agent: the machine-wide OpenSSH pipe, connected on demand.
///
/// The connection is opened lazily and dropped again when a request fails at the
/// transport level, so a helper that outlives an `ssh-agent` service restart
/// reconnects on the next unlock instead of being wedged until logoff.
///
/// Endpoint policy is `wsecret-ssh`'s (`docs/DEVIATIONS.md` D16): the well-known
/// pipe, the `ssh-agent` service must be running, and **no environment variable can
/// move it** — not `SSH_AUTH_SOCK` (SECURITY-R1 H-02) and not
/// `WSECRET_SSH_AUTH_SOCK` either (SECURITY-R4 R4-01: this is the process that pushes
/// private keys unattended, so it must never be redirectable). The
/// per-invocation `wsecret ssh load --agent <pipe>` flag belongs to the CLI only.
#[derive(Debug, Default)]
pub struct PipeAgent {
    agent: Option<Agent<PipeTransport>>,
}

impl PipeAgent {
    /// A disconnected client; the pipe is opened on the first request.
    pub fn new() -> PipeAgent {
        PipeAgent { agent: None }
    }

    /// Whether a connection is currently held (diagnostics only).
    pub fn is_connected(&self) -> bool {
        self.agent.is_some()
    }

    fn with_agent<T>(
        &mut self,
        request: impl FnOnce(&mut Agent<PipeTransport>) -> wsecret_ssh::Result<T>,
    ) -> Result<T> {
        if self.agent.is_none() {
            self.agent = Some(Agent::connect_default()?);
        }
        let Some(agent) = self.agent.as_mut() else {
            // Unreachable: just set above. Reported instead of unwrapped.
            return Err(Error::Unsupported("connecting to the ssh-agent"));
        };
        match request(agent) {
            Ok(value) => Ok(value),
            Err(error) => {
                if is_connection_failure(&error) {
                    // Drop the handle so the next call reconnects.
                    self.agent = None;
                }
                Err(Error::Ssh(error))
            }
        }
    }
}

/// Whether an agent error means "the connection is gone", as opposed to "the agent
/// answered and said no".
fn is_connection_failure(error: &wsecret_ssh::Error) -> bool {
    matches!(
        error,
        wsecret_ssh::Error::Transport { .. }
            | wsecret_ssh::Error::Timeout { .. }
            | wsecret_ssh::Error::UnexpectedEof { .. }
            | wsecret_ssh::Error::AgentUnavailable(_)
    )
}

impl AgentOps for PipeAgent {
    fn identities(&mut self) -> Result<Vec<Vec<u8>>> {
        let identities = self.with_agent(|agent| agent.identities())?;
        Ok(identities
            .into_iter()
            .map(|identity| identity.public_blob)
            .collect())
    }

    fn add(&mut self, key: &SshKey) -> Result<()> {
        self.with_agent(|agent| agent.add_identity(key))
    }

    fn remove(&mut self, public_blob: &[u8]) -> Result<()> {
        self.with_agent(|agent| agent.remove_identity(public_blob))
    }
}

/// The push/evict engine.
///
/// Holds the list of public blobs *this process* added, which is the only thing
/// eviction is ever allowed to remove.
#[derive(Debug, Default)]
pub struct PushEngine {
    pushed: Vec<Vec<u8>>,
}

impl PushEngine {
    /// An engine that has pushed nothing.
    pub fn new() -> PushEngine {
        PushEngine::default()
    }

    /// The public blobs this engine pushed and has not evicted yet.
    pub fn pushed(&self) -> &[Vec<u8>] {
        &self.pushed
    }

    /// How many keys this engine pushed.
    pub fn len(&self) -> usize {
        self.pushed.len()
    }

    /// Whether this engine pushed nothing (so an evict needs no agent at all).
    pub fn is_empty(&self) -> bool {
        self.pushed.is_empty()
    }

    /// Forget the blobs the agent no longer holds (REVIEW-R3 R3-9).
    ///
    /// Used by the idle reconcile: after an `ssh-agent` restart our keys are gone,
    /// so they are not ours to evict any more and the count the tray shows must
    /// drop. Returns how many were dropped.
    pub fn retain_present(&mut self, identities: &[Vec<u8>]) -> usize {
        let before = self.pushed.len();
        self.pushed
            .retain(|blob| identities.iter().any(|held| held == blob));
        before - self.pushed.len()
    }

    /// Push every key the agent does not already hold; return how many were added.
    ///
    /// Keys already present are skipped and **not** recorded, so they survive
    /// eviction: we did not add them, so they are not ours to remove.
    ///
    /// On an agent error the engine stops, keeps what it already pushed (so the
    /// caller can evict it), and returns the error.
    pub fn load(
        &mut self,
        agent: &mut dyn AgentOps,
        keys: &[StoredKey],
        log: &Logger,
    ) -> Result<usize> {
        if keys.is_empty() {
            return Ok(0);
        }
        // One round trip for the whole batch: the agent's key list is what makes
        // the load idempotent.
        let mut held = agent.identities()?;
        let mut added = 0usize;
        for key in keys {
            if held.iter().any(|blob| blob == key.public_blob()) {
                log.verbose(&format!("{}: already in the agent, left alone", key.name()));
                continue;
            }
            // REVIEW-R3 R3-13: after an agent restart the blob is gone from the
            // agent but still recorded here, so "Load keys" would add a second
            // entry for it. The later evict then removes it twice, the second
            // remove is `SSH_AGENT_FAILURE`, and the whole evict reports an error
            // while the key is in fact gone.
            if self.pushed.iter().any(|blob| blob == key.public_blob()) {
                // Still recorded as ours: re-add it to the agent, but do not
                // duplicate the record.
                agent.add(&key.to_ssh_key())?;
                held.push(key.public_blob().to_vec());
                added += 1;
                log.verbose(&format!(
                    "{}: pushed into the agent again (still recorded once)",
                    key.name()
                ));
                continue;
            }
            agent.add(&key.to_ssh_key())?;
            held.push(key.public_blob().to_vec());
            self.pushed.push(key.public_blob().to_vec());
            added += 1;
            log.verbose(&format!("{}: pushed into the agent", key.name()));
        }
        Ok(added)
    }

    /// Remove exactly the keys this engine pushed; return how many were removed.
    ///
    /// * Nothing pushed ⇒ `Ok(0)` **without touching the agent** (an unload with
    ///   nothing loaded is a no-op success, and it must work with the agent
    ///   stopped).
    /// * A key that is already gone from the agent is skipped, not an error
    ///   (somebody else removed it, or the service restarted).
    /// * A failed removal stays in the list so the next eviction retries it; the
    ///   error is returned after the rest of the batch was attempted.
    pub fn evict(&mut self, agent: &mut dyn AgentOps) -> Result<usize> {
        if self.pushed.is_empty() {
            return Ok(0);
        }
        let held = agent.identities()?;
        let mut removed = 0usize;
        let mut failed: Vec<Vec<u8>> = Vec::new();
        let mut first_error: Option<Error> = None;
        // REVIEW-R3 R3-13: a duplicate record would make the second `remove` fail
        // with `SSH_AGENT_FAILURE` against the snapshot taken above, turning a
        // successful eviction into an error. Track what this pass already removed.
        let mut already_removed: Vec<Vec<u8>> = Vec::new();
        for blob in std::mem::take(&mut self.pushed) {
            if !held.iter().any(|held| held == &blob)
                || already_removed.iter().any(|gone| gone == &blob)
            {
                // Already gone: nothing to remove, and not a failure.
                continue;
            }
            match agent.remove(&blob) {
                Ok(()) => {
                    removed += 1;
                    already_removed.push(blob);
                }
                Err(error) => {
                    failed.push(blob);
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
            }
        }
        self.pushed = failed;
        match first_error {
            Some(error) => Err(error),
            None => Ok(removed),
        }
    }
}

/// An in-memory agent for tests: the same state model as the OpenSSH agent (a set
/// of public blobs) plus the failure switches a test needs.
///
/// Public because the integration tests in `tests/` use it too; it never touches
/// the real pipe.
#[derive(Debug, Default)]
pub struct FakeAgentOps {
    /// Public blobs the fake "agent" holds.
    held: Vec<Vec<u8>>,
    /// Every `add` that succeeded, in order.
    added: Vec<Vec<u8>>,
    /// Every `remove` that succeeded, in order.
    removed: Vec<Vec<u8>>,
    /// Fail every operation, as if the service were stopped.
    unavailable: bool,
    /// Fail `add` from the n-th call onwards (1-based); `0` disables.
    fail_add_after: usize,
    /// Fail `remove` for good.
    fail_remove: bool,
    /// Fail `identities` only (a pipe blip on the status path).
    fail_identities: bool,
}

impl FakeAgentOps {
    /// An agent holding no keys.
    pub fn new() -> FakeAgentOps {
        FakeAgentOps::default()
    }

    /// Preload a key, as if the user had loaded it before the helper started.
    #[must_use]
    pub fn with_identity(mut self, public_blob: Vec<u8>) -> FakeAgentOps {
        self.held.push(public_blob);
        self
    }

    /// Make every operation fail (`Error::Ssh(AgentUnavailable)`).
    #[must_use]
    pub fn unavailable(mut self) -> FakeAgentOps {
        self.unavailable = true;
        self
    }

    /// Fail every `add` after `count` successes.
    #[must_use]
    pub fn failing_add_after(mut self, count: usize) -> FakeAgentOps {
        self.fail_add_after = count + 1;
        self
    }

    /// Fail every `remove`.
    #[must_use]
    pub fn failing_remove(mut self) -> FakeAgentOps {
        self.fail_remove = true;
        self
    }

    /// Turn the "every `remove` fails" switch on or off at runtime, so a test can
    /// model a transient agent error and then a working agent.
    pub fn set_failing_remove(&mut self, failing: bool) {
        self.fail_remove = failing;
    }

    /// Turn the "the agent is unreachable" switch on or off at runtime.
    pub fn set_unavailable(&mut self, unavailable: bool) {
        self.unavailable = unavailable;
    }

    /// Forget every held key, as an `ssh-agent` service restart does.
    pub fn restart(&mut self) {
        self.held.clear();
        self.added.clear();
        self.removed.clear();
    }

    /// Fail only `identities`, so a test can model a pipe blip that leaves the
    /// agent usable (REVIEW-R3 R3-3).
    pub fn set_failing_identities(&mut self, failing: bool) {
        self.fail_identities = failing;
    }

    /// Let `count` adds through and fail the rest (REVIEW-R3 R3-14).
    pub fn set_failing_add_after(&mut self, count: usize) {
        self.fail_add_after = count + 1;
    }

    /// Public blobs the fake agent currently holds.
    pub fn held(&self) -> &[Vec<u8>] {
        &self.held
    }

    /// Every successful `add`, in order.
    pub fn added(&self) -> &[Vec<u8>] {
        &self.added
    }

    /// Every successful `remove`, in order.
    pub fn removed(&self) -> &[Vec<u8>] {
        &self.removed
    }

    /// Forget the recorded `add`/`remove` history (keeps the held keys).
    pub fn clear_history(&mut self) {
        self.added.clear();
        self.removed.clear();
    }

    fn unavailable_error() -> Error {
        Error::Ssh(wsecret_ssh::Error::AgentUnavailable(
            "the fake agent is unavailable".to_string(),
        ))
    }
}

impl AgentOps for FakeAgentOps {
    fn identities(&mut self) -> Result<Vec<Vec<u8>>> {
        if self.unavailable || self.fail_identities {
            return Err(FakeAgentOps::unavailable_error());
        }
        Ok(self.held.clone())
    }

    fn add(&mut self, key: &SshKey) -> Result<()> {
        if self.unavailable {
            return Err(FakeAgentOps::unavailable_error());
        }
        if self.fail_add_after > 0 && self.added.len() + 1 >= self.fail_add_after {
            return Err(FakeAgentOps::unavailable_error());
        }
        if !self.held.iter().any(|blob| blob == &key.public_blob) {
            self.held.push(key.public_blob.clone());
        }
        self.added.push(key.public_blob.clone());
        Ok(())
    }

    fn remove(&mut self, public_blob: &[u8]) -> Result<()> {
        if self.unavailable || self.fail_remove {
            return Err(FakeAgentOps::unavailable_error());
        }
        self.held.retain(|blob| blob != public_blob);
        self.removed.push(public_blob.to_vec());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use wsecret_ssh::proto;

    /// A `StoredKey` built from a real generated key, without a store.
    fn stored(name: &str) -> StoredKey {
        let key = SshKey::generate_ed25519(name).unwrap();
        let public_key = key.public_key().unwrap();
        let mut body = proto::encode_add_identity(
            &key.ktype,
            public_key,
            &key.private_blob,
            &key.comment,
            None,
        )
        .unwrap();
        body.remove(0);
        StoredKey::parse(name.as_bytes(), &body).unwrap()
    }

    /// Two `StoredKey`s holding the **same** key under different names.
    fn stored_twice() -> (StoredKey, StoredKey) {
        let key = SshKey::generate_ed25519("same").unwrap();
        let public_key = key.public_key().unwrap();
        let mut body = proto::encode_add_identity(
            &key.ktype,
            public_key,
            &key.private_blob,
            &key.comment,
            None,
        )
        .unwrap();
        body.remove(0);
        (
            StoredKey::parse(b"one", &body).unwrap(),
            StoredKey::parse(b"two", &body).unwrap(),
        )
    }

    fn blob(seed: u8) -> Vec<u8> {
        proto::encode_public_blob("ssh-ed25519", &[seed; 32]).unwrap()
    }

    #[test]
    fn load_pushes_every_key_and_records_what_it_pushed() {
        let keys = vec![stored("a"), stored("b")];
        let mut agent = FakeAgentOps::new();
        let mut engine = PushEngine::new();
        assert_eq!(engine.load(&mut agent, &keys, &Logger::quiet()).unwrap(), 2);
        assert_eq!(agent.held().len(), 2);
        assert_eq!(engine.len(), 2);
        assert_eq!(engine.pushed()[0], keys[0].public_blob());
        assert_eq!(engine.pushed()[1], keys[1].public_blob());
    }

    #[test]
    fn a_second_load_does_not_duplicate() {
        let keys = vec![stored("a"), stored("b")];
        let mut agent = FakeAgentOps::new();
        let mut engine = PushEngine::new();
        assert_eq!(engine.load(&mut agent, &keys, &Logger::quiet()).unwrap(), 2);
        agent.clear_history();
        // Same engine, same keys: nothing is added again.
        assert_eq!(engine.load(&mut agent, &keys, &Logger::quiet()).unwrap(), 0);
        assert!(agent.added().is_empty(), "no duplicate ADD_IDENTITY");
        assert_eq!(agent.held().len(), 2);
        assert_eq!(engine.len(), 2, "the record of what we pushed is kept");
    }

    #[test]
    fn a_key_the_agent_already_holds_is_never_claimed_and_never_evicted() {
        let keys = vec![stored("ours")];
        let foreign = blob(0x42);
        let mut agent = FakeAgentOps::new().with_identity(foreign.clone());
        let mut engine = PushEngine::new();
        assert_eq!(engine.load(&mut agent, &keys, &Logger::quiet()).unwrap(), 1);
        assert_eq!(engine.evict(&mut agent).unwrap(), 1);
        assert_eq!(
            agent.held().to_vec(),
            vec![foreign],
            "the pre-existing key must survive eviction"
        );
        assert_eq!(
            agent.removed().to_vec(),
            vec![keys[0].public_blob().to_vec()]
        );
    }

    #[test]
    fn a_stored_key_already_in_the_agent_is_not_claimed() {
        // E.g. the user ran `wsecret ssh load` themselves: we did not add it, so we
        // must not remove it either.
        let keys = vec![stored("already")];
        let mut agent = FakeAgentOps::new().with_identity(keys[0].public_blob().to_vec());
        let mut engine = PushEngine::new();
        assert_eq!(engine.load(&mut agent, &keys, &Logger::quiet()).unwrap(), 0);
        assert!(engine.is_empty());
        assert_eq!(engine.evict(&mut agent).unwrap(), 0);
        assert_eq!(agent.held().len(), 1, "still there");
        assert!(agent.removed().is_empty());
    }

    #[test]
    fn evict_removes_exactly_what_was_pushed() {
        let keys = vec![stored("a"), stored("b")];
        let foreign = blob(0x11);
        let mut agent = FakeAgentOps::new().with_identity(foreign.clone());
        let mut engine = PushEngine::new();
        engine.load(&mut agent, &keys, &Logger::quiet()).unwrap();
        assert_eq!(engine.evict(&mut agent).unwrap(), 2);
        assert_eq!(agent.held().to_vec(), vec![foreign]);
        assert!(engine.is_empty(), "the record is cleared");
        // A second evict is a no-op success and touches nothing.
        agent.clear_history();
        assert_eq!(engine.evict(&mut agent).unwrap(), 0);
        assert!(agent.removed().is_empty());
    }

    #[test]
    fn an_unload_with_nothing_loaded_never_contacts_the_agent() {
        // An unavailable agent proves no round trip happened.
        let mut agent = FakeAgentOps::new().unavailable();
        let mut engine = PushEngine::new();
        assert_eq!(engine.evict(&mut agent).unwrap(), 0);
    }

    #[test]
    fn evict_with_partially_loaded_keys_removes_the_ones_that_are_there() {
        let keys = vec![stored("a"), stored("b")];
        let mut agent = FakeAgentOps::new();
        let mut engine = PushEngine::new();
        engine.load(&mut agent, &keys, &Logger::quiet()).unwrap();
        // Somebody (or an agent restart) removed one of them behind our back.
        agent.held.retain(|blob| blob != keys[0].public_blob());
        assert_eq!(engine.evict(&mut agent).unwrap(), 1);
        assert!(agent.held().is_empty());
        assert!(engine.is_empty());
    }

    #[test]
    fn a_failed_push_stops_the_batch_and_keeps_what_was_pushed() {
        let keys = vec![stored("a"), stored("b"), stored("c")];
        let mut agent = FakeAgentOps::new().failing_add_after(1);
        let mut engine = PushEngine::new();
        assert!(engine.load(&mut agent, &keys, &Logger::quiet()).is_err());
        assert_eq!(engine.len(), 1, "the first key stays recorded for eviction");
        assert_eq!(agent.held().len(), 1);
        // The driver evicts the partial load.
        assert_eq!(engine.evict(&mut agent).unwrap(), 1);
        assert!(agent.held().is_empty());
    }

    #[test]
    fn a_failed_removal_is_retried_on_the_next_evict() {
        let keys = vec![stored("a")];
        let mut agent = FakeAgentOps::new();
        let mut engine = PushEngine::new();
        engine.load(&mut agent, &keys, &Logger::quiet()).unwrap();

        let mut broken = FakeAgentOps::new()
            .with_identity(keys[0].public_blob().to_vec())
            .failing_remove();
        assert!(engine.evict(&mut broken).is_err());
        assert_eq!(engine.len(), 1, "the blob is kept for a retry");

        // Now the agent works again.
        let mut working = FakeAgentOps::new().with_identity(keys[0].public_blob().to_vec());
        assert_eq!(engine.evict(&mut working).unwrap(), 1);
        assert!(engine.is_empty());
        assert!(working.held().is_empty());
    }

    #[test]
    fn an_unreachable_agent_is_an_error_not_a_silent_success() {
        let keys = vec![stored("a")];
        let mut agent = FakeAgentOps::new().unavailable();
        let mut engine = PushEngine::new();
        assert!(engine.load(&mut agent, &keys, &Logger::quiet()).is_err());
        assert!(engine.is_empty());
    }

    #[test]
    fn loading_no_keys_does_not_contact_the_agent() {
        let mut agent = FakeAgentOps::new().unavailable();
        let mut engine = PushEngine::new();
        assert_eq!(engine.load(&mut agent, &[], &Logger::quiet()).unwrap(), 0);
    }

    #[test]
    fn the_same_key_stored_under_two_names_is_pushed_once() {
        let (one, two) = stored_twice();
        assert_eq!(one.public_blob(), two.public_blob());
        let keys = vec![one, two];
        let mut agent = FakeAgentOps::new();
        let mut engine = PushEngine::new();
        assert_eq!(
            engine.load(&mut agent, &keys, &Logger::quiet()).unwrap(),
            1,
            "the agent holds one copy, so only one ADD_IDENTITY is sent"
        );
        assert_eq!(agent.held().len(), 1);
        assert_eq!(engine.len(), 1);
    }

    /// REVIEW-R3 R3-13: an agent restart plus "Load keys" used to record the same
    /// blob twice, which made the next evict fail spuriously (`SSH_AGENT_FAILURE`
    /// for a key that was already gone) and kept a stale record.
    #[test]
    fn r3_13_an_agent_restart_and_reload_does_not_duplicate_the_record() {
        let keys = vec![stored("a")];
        let mut agent = FakeAgentOps::new();
        let mut engine = PushEngine::new();
        assert_eq!(engine.load(&mut agent, &keys, &Logger::quiet()).unwrap(), 1);
        // The service restarts and forgets everything.
        agent.restart();
        assert!(agent.held().is_empty());
        // "Load keys" pushes it again and must not record it twice.
        assert_eq!(engine.load(&mut agent, &keys, &Logger::quiet()).unwrap(), 1);
        assert_eq!(engine.len(), 1, "one record, not two");
        // The evict therefore succeeds and removes it once.
        assert_eq!(engine.evict(&mut agent).unwrap(), 1);
        assert!(agent.held().is_empty());
        assert!(engine.is_empty());
        assert_eq!(agent.removed().len(), 1);
    }

    #[test]
    fn connection_level_errors_drop_the_connection_and_protocol_errors_do_not() {
        assert!(is_connection_failure(
            &wsecret_ssh::Error::AgentUnavailable("stopped".to_string())
        ));
        assert!(is_connection_failure(&wsecret_ssh::Error::Timeout {
            operation: "read"
        }));
        assert!(is_connection_failure(&wsecret_ssh::Error::UnexpectedEof {
            what: "reply"
        }));
        assert!(!is_connection_failure(&wsecret_ssh::Error::AgentFailure));
        assert!(!is_connection_failure(&wsecret_ssh::Error::KeyIntegrity(
            "x"
        )));
    }
}
