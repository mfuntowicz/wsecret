//! Platform layer: raw Win32 named-pipe I/O and OS randomness.
//!
//! This is the **only** module in the crate that may contain `unsafe` code.
//! Every FFI call carries a `// SAFETY:` comment stating its invariant, and
//! the declarations mirror the documented Win32 signatures exactly. The
//! `windows` crate is deliberately not used: three Win32 functions plus a
//! single RNG call do not justify a large generated binding surface in the
//! process that holds key material (see `docs/SSH-ON-WINDOWS.md`).

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) use windows::{fill_random, require_agent_service, verify_server, Pipe};

#[cfg(not(windows))]
mod other;
#[cfg(not(windows))]
pub(crate) use other::{fill_random, require_agent_service, verify_server, Pipe};
