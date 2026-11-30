//! Platform boundary. Every unsafe Win32 call lives in `windows.rs`.

#[cfg(windows)]
mod enclave;
#[cfg(windows)]
mod hello;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) use enclave::{vbs_supported, VbsEnclave};
#[cfg(windows)]
pub(crate) use hello::{random_candidate_id, HelloClient};
#[cfg(windows)]
pub(crate) use windows::current_user_sid;
#[cfg(windows)]
pub use windows::{default_pipe_path, Accept, ConsoleGuard, Listener, PipeStream, Shutdown};

#[cfg(not(windows))]
mod other;
#[cfg(not(windows))]
pub use other::{default_pipe_path, Accept, ConsoleGuard, Listener, PipeStream, Shutdown};
