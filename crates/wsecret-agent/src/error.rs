//! Agent errors. No variant owns a request, comment, signature or private key.

use core::fmt;
use std::io;

/// Result alias for the agent server.
pub type Result<T, E = Error> = core::result::Result<T, E>;

/// Failures at the native server or protocol boundary.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// A Win32 or thread operation failed.
    Io {
        /// Secret-free operation name.
        operation: &'static str,
        /// Underlying operating-system error.
        source: io::Error,
    },
    /// The shared wire/key codec rejected input or could not encode a reply.
    Ssh(wsecret_ssh::Error),
    /// VBS enclaves are not functionally supported on this device.
    VbsUnsupported,
    /// A supported VBS device could not deploy or invoke the signed image.
    EnclaveDeployment {
        /// Secret-free lifecycle operation.
        operation: &'static str,
        /// Underlying operating-system error.
        source: io::Error,
    },
    /// The loaded image violated the versioned public/signature-only ABI.
    EnclaveProtocol(&'static str),
    /// An agent worker panicked; no worker payload is included in this error.
    WorkerTerminated,
    /// This OS does not expose the secure Hello/enclave owner binding.
    HelloBindingUnsupported,
    /// The secure owner ID was empty or not the required 32 bytes.
    HelloBindingUnavailable,
    /// Windows Hello cannot provision a credential for this user/device.
    HelloNotConfigured,
    /// A Hello prompt or outstanding operation was cancelled; never retried.
    HelloCancelled,
    /// The user selected a password instead of the required Hello gesture.
    HelloUserPrefersPassword,
    /// The enrolled Hello credential or sealed owner binding is no longer valid.
    EnrollmentStale,
    /// FailIfExists found an existing candidate credential; nothing was replaced.
    EnrollmentConflict,
    /// The Hello security device is temporarily locked.
    HelloSecurityDeviceLocked,
    /// The public sidecar is malformed or its sealed record was rejected.
    EnrollmentCorrupt(&'static str),
    /// The sidecar belongs to a different master/opslimit store binding.
    WrongStore,
    /// A required Hello sidecar or store binding was not configured.
    HelloConfiguration(&'static str),
    /// A secret-free WinRT operation failed with an HRESULT or credential status.
    HelloFailed {
        /// Secret-free operation name.
        operation: &'static str,
        /// Raw HRESULT or public KeyCredentialStatus value.
        status: i32,
    },
    /// The Hello/enclave public ABI returned an invalid shape or state.
    HelloProtocol(&'static str),
    /// This build cannot serve a native Windows named pipe.
    UnsupportedPlatform(&'static str),
}

impl Error {
    pub(crate) fn io(operation: &'static str, source: io::Error) -> Self {
        Self::Io { operation, source }
    }

    pub(crate) fn enclave(operation: &'static str, source: io::Error) -> Self {
        Self::EnclaveDeployment { operation, source }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { operation, source } => write!(f, "{operation}: {source}"),
            Self::Ssh(error) => write!(f, "SSH agent protocol: {error}"),
            Self::VbsUnsupported => f.write_str("VBS enclaves are unavailable on this device"),
            Self::EnclaveDeployment { operation, source } => {
                write!(
                    f,
                    "VBS enclave deployment failed while {operation}: {source}"
                )
            }
            Self::EnclaveProtocol(reason) => write!(f, "VBS enclave ABI failure: {reason}"),
            Self::WorkerTerminated => f.write_str("an agent worker terminated unexpectedly"),
            Self::HelloBindingUnsupported => f.write_str(
                "Windows Hello secure owner binding (KeyCredentialManager.GetSecureId) is unavailable",
            ),
            Self::HelloBindingUnavailable => {
                f.write_str("Windows Hello returned no valid 32-byte secure owner ID")
            }
            Self::HelloNotConfigured => {
                f.write_str("Windows Hello is not configured for this user and device")
            }
            Self::HelloCancelled => f.write_str("the Windows Hello operation was cancelled"),
            Self::HelloUserPrefersPassword => f.write_str(
                "Windows Hello authorization requires a gesture; the user selected a password",
            ),
            Self::EnrollmentStale => f.write_str(
                "the agent Hello enrollment is stale; explicit re-enrollment is required",
            ),
            Self::EnrollmentConflict => f.write_str(
                "the candidate Hello credential already exists; no credential was replaced",
            ),
            Self::HelloSecurityDeviceLocked => {
                f.write_str("the Windows Hello security device is locked")
            }
            Self::EnrollmentCorrupt(reason) => {
                write!(f, "the agent Hello sidecar is unusable: {reason}")
            }
            Self::WrongStore => {
                f.write_str("the agent Hello sidecar belongs to a different store")
            }
            Self::HelloConfiguration(reason) => write!(f, "Hello custody is not configured: {reason}"),
            Self::HelloFailed { operation, status } => {
                write!(f, "{operation} failed (status {status:#010x})")
            }
            Self::HelloProtocol(reason) => write!(f, "Hello authorization ABI failure: {reason}"),
            Self::UnsupportedPlatform(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } | Self::EnclaveDeployment { source, .. } => Some(source),
            Self::Ssh(error) => Some(error),
            _ => None,
        }
    }
}

impl From<wsecret_ssh::Error> for Error {
    fn from(error: wsecret_ssh::Error) -> Self {
        Self::Ssh(error)
    }
}
