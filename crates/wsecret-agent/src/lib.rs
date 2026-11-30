//! `wsecret-agent`: the L1, ordinary-Windows OpenSSH agent.
//!
//! The headless server speaks the stock `PROTOCOL.agent` framing over a
//! per-user named pipe and implements Ed25519 add, list, remove and sign. It
//! reuses `wsecret-ssh`'s client, key and wire codecs. No Windows Hello, VBS,
//! TPM, key store file, new cryptographic algorithm or new key format is used.
//!
//! # Endpoint and stock OpenSSH
//!
//! The default endpoint contains the current user's SID and its protected DACL
//! grants that SID only; it does **not** grant `Authenticated Users`, `Everyone`
//! or `Users`. A custom endpoint is selected explicitly with `--pipe`, never by
//! an inherited environment variable. Stock Win32-OpenSSH clients use the same
//! path with forward slashes, for example:
//!
//! ```text
//! ssh -o IdentityAgent=//./pipe/wsecret-agent-USER-SID ...
//! ```
//!
//! `ssh-add` uses its own `SSH_AUTH_SOCK` setting in the child process. Wsecret's
//! client deliberately continues to ignore that variable; callers use
//! `wsecret_ssh::Agent::connect` with the explicit pipe path.
//!
//! # Ordinary-process memory risk (L1)
//!
//! This level works without Hello, VBS or administrative setup, but private keys
//! are plaintext in this ordinary user process while loaded. A same-user process
//! can list, remove and **silently request signatures** through the protocol; a
//! same-user debugger, an administrator, a crash dump, the page file or
//! hibernation can expose process memory. Owner ACLs do not protect against any
//! of those same-user/admin paths. Request buffers are wrapped in
//! `wsecret_core::Zeroizing`, `SshKey` wipes its private blob, and
//! `ed25519_dalek::SigningKey` zeroizes its secret on drop. Those measures remove
//! ordinary dropped-buffer residue; they do not turn L1 into hardware-backed or
//! enclave-backed custody. L1 also has no per-use authorization or confirmation.
//!
//! # Robustness
//!
//! Frames are bounded before allocation, every request is parsed exactly,
//! malformed and unsupported messages receive `SSH_AGENT_FAILURE`, and framing
//! failures close only that client. Reads, writes, connection acceptance and
//! shutdown use overlapped Win32 handles plus a shared cancellation event. The
//! only `unsafe` code is the private `sys` module; diagnostics contain operation
//! names and public endpoints, never request payloads or key material.

#![cfg_attr(not(windows), forbid(unsafe_code))]
#![deny(unsafe_code)]
#![warn(missing_docs)]
#![warn(missing_debug_implementations)]

mod custody;
mod error;
mod server;
#[allow(unsafe_code)]
mod sys;

pub use custody::KeyStore;
pub use error::{Error, Result};
pub use server::{AgentServer, RunningAgent, ServerConfig, DEFAULT_REQUEST_TIMEOUT};
pub use sys::{default_pipe_path, ConsoleGuard, Shutdown};

/// Crate version reported by the binary.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
