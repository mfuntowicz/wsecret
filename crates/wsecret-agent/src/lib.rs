//! `wsecret-agent`: L1 host-memory, L2 VBS and L3 Hello-bound OpenSSH custody.
//!
//! The headless server speaks stock `PROTOCOL.agent` framing over a per-user
//! named pipe and implements Ed25519 add, list, remove and sign. L1 remains the
//! compatible default. Explicit L2 selection loads a signed, volatile VBS
//! enclave; private seeds cross its provisioning ABI once and only public
//! identity data and signatures return. No Hello, persistence, ECDH, new key
//! format or new SSH algorithm is used.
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
//! `wsecret_ssh::Agent::connect_checked` with the explicit pipe path so its PID,
//! image and same-user checks run before ADD_IDENTITY. Stock OpenSSH clients do
//! not perform those checks: a same-user process can still create a pipe instance
//! and race for their connections. L2 therefore protects a seed only after it
//! reaches the genuine enclave, not against same-user interception by stock
//! `ssh-add`; image-name verification is not publisher authentication.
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
//! # Volatile VBS custody (L2)
//!
//! `--custody enclave` requires a signed, non-debug primary image and fails
//! before binding the agent pipe if VBS, image deployment or the identity
//! self-check fails. `--custody auto` makes the L1 fallback explicitly visible
//! in [`CustodyStatus`]. An L2 private seed crosses the VTL0 provisioning buffer
//! once and all host copies are zeroized after dispatch; only public identities
//! and Ed25519 signatures cross back. Keys disappear on shutdown. L2 has no
//! per-use Hello authorization, so the owner pipe still permits same-user silent
//! signing, but ordinary host-memory scans cannot retrieve the enclave-resident
//! seed after provisioning. Production isolation requires a production-signed
//! image; a rejected test signature never selects a simulated or L1 backend in
//! required-enclave mode.
//!
//! # Hello-bound persistent custody (L3)
//!
//! [`HelloAgent::enroll`] provisions a candidate with the exact `GetSecureId`
//! owner and a separate sign-only RSA-2048 `KeyCredential`. The candidate must
//! prove enrollment, clear, reload and authorize before an owner-only sidecar is
//! atomically replaced. [`HelloAgent::open`] verifies the private sidecar DACL,
//! owner and sealed manifest binding in a transient enclave, clears it, and then
//! serves the verified public manifest without a Hello prompt. Each load/signature
//! has a fresh enclave nonce and exact
//! store/key/payload binding, and the RSA-PSS/SHA-256 proof is verified in VTL1
//! before Ed25519 signing. No ECDH, RSA private-key export/wrapping, host-trusted
//! consent boolean or vault `.unlock.hello` format is involved. `RequireHello`
//! never falls back to L1/L2; cancellation, stale enrollment and proof failure
//! emit `SSH_AGENT_FAILURE` and discard the loaded candidate.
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

extern crate alloc;

mod backend;
mod custody;
mod enclave_abi;
mod error;
mod hello;
mod server;
#[allow(unsafe_code)]
mod sys;

pub use backend::{probe_custody, CustodyBackendKind, CustodyConfig, CustodyMode, CustodyStatus};
pub use custody::KeyStore;
pub use error::{Error, Result};
pub use hello::{
    probe_hello, CredentialRemoval, HelloAgent, HelloCapability, HelloRemoval, HelloStoreConfig,
    StoreBinding,
};
pub use server::{AgentServer, RunningAgent, ServerConfig, DEFAULT_REQUEST_TIMEOUT};
pub use sys::{default_pipe_path, ConsoleGuard, Shutdown};

/// Crate version reported by the binary.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
