//! `wsecret-import` — bring an existing password manager's export into a store.
//!
//! The only format so far is 1Password's `.1pux` (`docs/DEVIATIONS.md` D27/D28).
//! The pieces, bottom up:
//!
//! * [`inflate`] — DEFLATE decompression, hand-written, no dependency.
//! * [`zip`] — just enough ZIP to read named members out of an archive, with the
//!   CRC-32 check the format provides.
//! * [`pux`] — the 1PUX JSON tree, mapped onto this store's `name -> secret`
//!   model (which is the interesting design decision, documented there).
//!
//! # Plaintext
//!
//! A `.1pux` file is **unencrypted**. Everything here works on buffers the
//! caller owns and returns [`pux::Plan`] values; nothing is logged, nothing is
//! formatted with `Debug`, and no value is ever written to disk by this crate.
//! The CLI layer is responsible for the `--dry-run` default and the reminder to
//! destroy the export file.

#![deny(unsafe_code)]
#![warn(missing_debug_implementations, missing_docs)]

pub mod inflate;
pub mod pux;
pub mod zip;

/// Re-exported so the CLI can build entries without another import.
pub use wsecret_core;

#[cfg(test)]
mod fixtures;
#[cfg(test)]
mod inflate_fixtures;
