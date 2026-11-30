//! Non-Windows placeholder: the v1 transport only speaks to the Windows
//! OpenSSH named pipe.
//!
//! The crate must stay portable (it is a library other crates link against), so
//! this module compiles everywhere and fails at *runtime* with a clear
//! [`Error::UnsupportedPlatform`] instead of at build time. A Unix
//! `$SSH_AUTH_SOCK` transport can be added later behind the same
//! [`crate::agent::AgentTransport`] trait.

use core::fmt;
use std::io::{self, Read, Write};
use std::time::Instant;

use crate::error::{Error, Result};

/// Unreachable on this platform: [`Pipe::connect`] always fails.
pub(crate) struct Pipe(());

impl fmt::Debug for Pipe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Pipe(unsupported)")
    }
}

impl Pipe {
    pub(crate) fn connect(path: &str, _deadline: Instant) -> Result<Self> {
        Err(Error::AgentUnavailable(format!(
            "cannot open {path}: the wsecret-ssh agent transport is Windows-only in v1 \
             (it speaks the OpenSSH named-pipe protocol)"
        )))
    }

    pub(crate) fn set_deadline(&mut self, _deadline: Instant) {}
}

impl Read for Pipe {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            Error::UnsupportedPlatform("the SSH agent named pipe exists only on Windows"),
        ))
    }
}

impl Write for Pipe {
    fn write(&mut self, _buffer: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            Error::UnsupportedPlatform("the SSH agent named pipe exists only on Windows"),
        ))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The `ssh-agent` service does not exist here, so the check is a typed failure
/// rather than a silent pass: the default endpoint is unreachable anyway.
pub(crate) fn require_agent_service() -> Result<()> {
    Err(Error::UnsupportedPlatform(
        "the Windows OpenSSH agent service check exists only on Windows",
    ))
}

pub(crate) fn verify_server(_pipe: &Pipe, _trust: crate::agent::EndpointTrust) -> Result<()> {
    Err(Error::UnsupportedPlatform(
        "Windows named-pipe server verification exists only on Windows",
    ))
}

/// Fill `buffer` from `/dev/urandom` so key generation still works off Windows
/// (tests, CI, and future ports).
pub(crate) fn fill_random(buffer: &mut [u8]) -> Result<()> {
    let mut source = std::fs::File::open("/dev/urandom").map_err(|error| Error::Transport {
        context: "opening /dev/urandom",
        kind: error.kind(),
        detail: error.to_string(),
    })?;
    source.read_exact(buffer).map_err(|error| Error::Transport {
        context: "reading /dev/urandom",
        kind: error.kind(),
        detail: error.to_string(),
    })
}
