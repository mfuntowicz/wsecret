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
    /// An agent worker panicked; no worker payload is included in this error.
    WorkerTerminated,
    /// This build cannot serve a native Windows named pipe.
    UnsupportedPlatform(&'static str),
}

impl Error {
    pub(crate) fn io(operation: &'static str, source: io::Error) -> Self {
        Self::Io { operation, source }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { operation, source } => write!(f, "{operation}: {source}"),
            Self::Ssh(error) => write!(f, "SSH agent protocol: {error}"),
            Self::WorkerTerminated => f.write_str("an agent worker terminated unexpectedly"),
            Self::UnsupportedPlatform(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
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
