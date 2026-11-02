//! Typed errors for the SSH agent client and for OpenSSH key handling.
//!
//! No variant carries secret bytes. Messages name the operation and, at most,
//! public metadata (an algorithm name, a frame length, a wire offset). The
//! OpenSSH algorithm name is attacker-controllable in the sense that it comes
//! from a key file, but it is public information and appears in
//! `authorized_keys`; it is never key material.

use core::fmt;
use std::io;

/// Result alias used throughout the crate.
pub type Result<T> = core::result::Result<T, Error>;

/// Everything that can go wrong in `wsecret-ssh`.
///
/// The enum is `#[non_exhaustive]`: callers must keep a catch-all arm so new
/// failure modes stay additive.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// No SSH agent is reachable at the configured endpoint.
    ///
    /// The payload is an actionable explanation (service stopped, wrong path,
    /// access denied) and contains only the pipe path, never key material.
    AgentUnavailable(String),

    /// The transport failed before a complete reply arrived.
    Transport {
        /// What we were doing, e.g. `"reading the agent reply"`.
        context: &'static str,
        /// The underlying [`io::ErrorKind`].
        kind: io::ErrorKind,
        /// The underlying OS error text (no key material).
        detail: String,
    },

    /// A deadline expired before the operation completed.
    Timeout {
        /// The operation that timed out.
        operation: &'static str,
    },

    /// The peer announced a frame larger than [`crate::proto::MAX_FRAME_LEN`].
    ///
    /// Requests and replies are refused before any buffer is allocated, so a
    /// hostile or confused peer cannot make us reserve gigabytes.
    FrameTooLarge {
        /// The length the peer announced.
        declared: u64,
        /// Our hard limit, in bytes.
        limit: usize,
    },

    /// A length-prefixed field ended before the bytes it announced.
    Truncated {
        /// The field or structure being parsed.
        what: &'static str,
        /// Bytes the field still needed.
        needed: usize,
        /// Bytes that were actually left.
        remaining: usize,
    },

    /// The peer closed the connection in the middle of a frame.
    UnexpectedEof {
        /// What we were reading.
        what: &'static str,
    },

    /// The bytes were well-formed enough to read but structurally wrong.
    Malformed {
        /// What was being parsed.
        what: &'static str,
        /// Why it was rejected (a fixed, secret-free reason).
        reason: &'static str,
    },

    /// A field that must be UTF-8 was not.
    InvalidUtf8 {
        /// The field name.
        what: &'static str,
    },

    /// The agent answered `SSH_AGENT_FAILURE`.
    ///
    /// Typical causes: the key is already loaded, the agent refuses the key
    /// type, or the key is not known to the agent.
    AgentFailure,

    /// The agent answered with a message type that is not valid for the request.
    UnexpectedMessage(u8),

    /// The key type is valid SSH but not supported by this crate in v1.
    ///
    /// The payload is the algorithm name from the key file (e.g. `"ssh-rsa"`).
    UnsupportedKeyType(String),

    /// The container is passphrase-protected (`ciphername != "none"`).
    ///
    /// The payload is the cipher name from the container header.
    EncryptedKey(String),

    /// The container parsed but its contents are inconsistent.
    ///
    /// The payload is a fixed, secret-free explanation.
    KeyIntegrity(&'static str),

    /// A cargo feature this API needs is not enabled.
    FeatureDisabled(&'static str),

    /// This platform cannot do what was asked (the host has no OpenSSH agent
    /// named pipe, for example).
    UnsupportedPlatform(&'static str),
}

impl Error {
    /// Wrap an [`io::Error`], promoting timeouts to a dedicated variant.
    pub(crate) fn io(context: &'static str, error: io::Error) -> Self {
        if error.kind() == io::ErrorKind::TimedOut {
            Self::Timeout { operation: context }
        } else {
            Self::Transport {
                context,
                kind: error.kind(),
                detail: error.to_string(),
            }
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AgentUnavailable(detail) => {
                write!(f, "no SSH agent available: {detail}")
            }
            Self::Transport {
                context,
                kind,
                detail,
            } => write!(f, "{context} failed ({kind:?}): {detail}"),
            Self::Timeout { operation } => {
                write!(f, "timed out while {operation}; is the SSH agent responsive?")
            }
            Self::FrameTooLarge { declared, limit } => write!(
                f,
                "agent frame of {declared} bytes exceeds the {limit}-byte limit"
            ),
            Self::Truncated {
                what,
                needed,
                remaining,
            } => write!(
                f,
                "truncated {what}: needed {needed} more byte(s), {remaining} available"
            ),
            Self::UnexpectedEof { what } => {
                write!(f, "the SSH agent closed the connection while reading {what}")
            }
            Self::Malformed { what, reason } => write!(f, "malformed {what}: {reason}"),
            Self::InvalidUtf8 { what } => write!(f, "{what} is not valid UTF-8"),
            Self::AgentFailure => write!(
                f,
                "the SSH agent rejected the request (SSH_AGENT_FAILURE); the key may already be loaded, \
                 or the agent does not support this operation"
            ),
            Self::UnexpectedMessage(kind) => write!(
                f,
                "the SSH agent replied with unexpected message type {kind}"
            ),
            Self::UnsupportedKeyType(ktype) if ktype.starts_with("sk-") => write!(
                f,
                "unsupported SSH key type '{ktype}': FIDO/security-key keys live in hardware \
                 and cannot be imported; v1 supports ssh-ed25519 only"
            ),
            Self::UnsupportedKeyType(ktype) => write!(
                f,
                "unsupported SSH key type '{ktype}': v1 supports ssh-ed25519 only \
                 (RSA and ECDSA keys are not implemented)"
            ),
            Self::EncryptedKey(cipher) => write!(
                f,
                "this OpenSSH private key is encrypted with '{cipher}'; only unencrypted \
                 ('none') keys can be imported. Decrypt a copy with \
                 `ssh-keygen -p -f <file>` and import that"
            ),
            Self::KeyIntegrity(reason) => write!(f, "invalid OpenSSH private key: {reason}"),
            Self::FeatureDisabled(feature) => {
                write!(f, "this build of wsecret-ssh was compiled without the '{feature}' feature")
            }
            Self::UnsupportedPlatform(what) => write!(f, "unsupported on this platform: {what}"),
        }
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    // Tests may unwrap freely; the library must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::Error;
    use std::io;

    #[test]
    fn display_never_mentions_key_material() {
        let error = Error::EncryptedKey("aes256-ctr".to_string());
        let text = error.to_string();
        assert!(text.contains("encrypted"));
        assert!(text.contains("aes256-ctr"));
    }

    #[test]
    fn io_timeouts_are_promoted() {
        let error = Error::io("reading", io::Error::new(io::ErrorKind::TimedOut, "slow"));
        assert!(matches!(error, Error::Timeout { .. }));
        let error = Error::io("reading", io::Error::other("boom"));
        assert!(matches!(error, Error::Transport { .. }));
    }

    #[test]
    fn errors_implement_std_error() {
        fn assert_error<E: std::error::Error>(_: &E) {}
        assert_error(&Error::AgentFailure);
    }
}
