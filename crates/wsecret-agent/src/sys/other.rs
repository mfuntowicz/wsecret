//! Portable protocol builds; native serving remains Windows-only at L1.

use core::fmt;
use std::io::{self, Read, Write};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Instant;

/// Cooperative shutdown token (native waits are unsupported on this target).
#[derive(Clone, Debug)]
pub struct Shutdown(Arc<AtomicBool>);

impl Shutdown {
    /// Create a token in the running state.
    pub fn new() -> io::Result<Self> {
        Ok(Self(Arc::new(AtomicBool::new(false))))
    }

    /// Request shutdown.
    pub fn request(&self) {
        self.0.store(true, Ordering::Release);
    }

    /// Whether shutdown was requested.
    pub fn is_requested(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// A listener type that always reports the honest platform limitation.
pub struct Listener;

impl fmt::Debug for Listener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Listener(unsupported)")
    }
}

impl Listener {
    pub(crate) fn bind(_path: &str, _first: bool) -> io::Result<Self> {
        Err(unsupported())
    }

    pub(crate) fn accept(self, _shutdown: &Shutdown) -> io::Result<Accept> {
        Err(unsupported())
    }
}

/// Result of accepting a native connection.
pub enum Accept {
    /// An accepted byte stream.
    Connected(PipeStream),
    /// Shutdown interrupted acceptance.
    Shutdown,
}

/// A native stream type.
pub struct PipeStream;

impl fmt::Debug for PipeStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PipeStream(unsupported)")
    }
}

impl PipeStream {
    pub(crate) fn set_deadline(&mut self, _deadline: Instant) {}

    pub(crate) fn allow_final_response(&mut self) {}
}

impl Read for PipeStream {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(unsupported())
    }
}

impl Write for PipeStream {
    fn write(&mut self, _buffer: &[u8]) -> io::Result<usize> {
        Err(unsupported())
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(unsupported())
    }
}

/// Console handler type.
#[derive(Debug)]
pub struct ConsoleGuard;

impl ConsoleGuard {
    /// Report that native console handlers are unavailable off Windows.
    pub fn install(_shutdown: &Shutdown) -> io::Result<Self> {
        Err(unsupported())
    }
}

/// The per-user native pipe name is unavailable off Windows.
pub fn default_pipe_path() -> crate::Result<String> {
    Err(crate::Error::UnsupportedPlatform(
        "wsecret-agent's L1 named-pipe server requires Windows",
    ))
}

fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "wsecret-agent's native named-pipe server requires Windows",
    )
}
