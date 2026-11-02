//! SSH-agent client and OpenSSH key material for `wsecret`.
//!
//! This crate is the *key custodian plumbing* and nothing else:
//!
//! * [`proto`] — hand-written `PROTOCOL.agent` codec (framing, strict parsing,
//!   bounded and panic-free).
//! * [`agent`] — talks to the Windows OpenSSH agent over
//!   `\\.\pipe\openssh-ssh-agent` using raw Win32 calls (no environment variable
//!   may move that endpoint: SECURITY-R4 R4-01), behind the [`agent::AgentTransport`]
//!   trait so tests can substitute an in-memory agent.
//! * [`key`] — the `openssh-key-v1` container (PEM and binary), ed25519 only in
//!   v1, plus in-memory generation behind the `keygen` feature.
//! * [`error`] — typed errors that never contain secret bytes.
//!
//! It depends on `wsecret-core` for exactly one thing: [`wsecret_core::Zeroizing`],
//! the reviewed volatile-wipe wrapper, so every private-key buffer in this crate is
//! wiped with `hydro_memzero` instead of an elidable `fill(0)`
//! (SECURITY-R1 M-01/M-02). It never touches the store file.
//!
//! # Example
//!
//! ```
//! use wsecret_ssh::{Agent, FakeAgent};
//!
//! let mut agent = Agent::new(FakeAgent::new());
//! assert!(agent.identities().unwrap().is_empty());
//! ```
//!
//! # Safety and lints
//!
//! The crate denies `unsafe` everywhere except the private `sys` module, which
//! holds the Win32 declarations (each block carries a `// SAFETY:` comment).
//! Library paths never `unwrap`, `expect` or panic; the workspace lints enforce
//! it, and only test modules opt out locally.

#![deny(unsafe_code)]
#![warn(missing_docs)]
#![warn(missing_debug_implementations)]

pub mod agent;
pub mod error;
pub mod key;
pub mod proto;

mod b64;
#[allow(unsafe_code)]
mod sys;

pub use agent::{
    agent_path, default_agent_path, Agent, AgentTransport, FakeAgent, PipeTransport,
    ScriptedTransport, AGENT_PATH_ENV, DEFAULT_PIPE_PATH, DEFAULT_TIMEOUT,
};
pub use error::{Error, Result};
pub use key::SshKey;

#[cfg(feature = "keygen")]
pub use key::generate_ed25519;
