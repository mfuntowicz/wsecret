//! `wsecret-ops` — the operations both binaries do, written once.
//!
//! `wsecret-app` (the WinUI window) and `wsecret-session` (the logon helper and its
//! tray flyout) are deliberately **separate processes** (`docs/DEVIATIONS.md` D24,
//! `PROJECT.md` §2.1), but two rules were implemented twice in both:
//!
//! * the **verified-clear clipboard**: put the secret there, clear it after 30 s only
//!   if the clipboard still holds *our* text ([`clipboard`]);
//! * the two **store reads** the UI layers do: list entry names, read one entry
//!   ([`store`]);
//! * the **Windows Hello tier** — wrapping the store key behind a per-use Hello
//!   gesture ([`hello`], `docs/WINDOWS-HELLO-PLAN.md` §2, `docs/DEVIATIONS.md` D40).
//!
//! This crate owns them with **no third-party dependencies** (Win32 is declared by
//! hand, like the session does), so the key-holding processes gain no toolkit and
//! the two copies can no longer drift apart.
//!
//! # Safety
//!
//! The crate root denies `unsafe`, exactly like every other crate in this
//! workspace (SECURITY-AUDIT-R5 **W-7** — it was the only one that declared no
//! policy at all). The single `#[allow(unsafe_code)]` sits on the modules that
//! declare their Win32 entry points by hand — [`clipboard`], [`tray_icon`] and
//! [`hello`]'s `ncrypt.dll` layer — and it is `cfg(windows)` only: each module's
//! `#[cfg(not(windows))]` stub contains no `unsafe` at all. Every `unsafe` block
//! behind that allow carries a `// SAFETY:` comment naming its invariant.

#![deny(unsafe_code)]
#![cfg_attr(not(windows), allow(dead_code))]

#[cfg_attr(windows, allow(unsafe_code))]
pub mod clipboard;
#[cfg_attr(windows, allow(unsafe_code))]
pub mod hello;
#[cfg_attr(windows, allow(unsafe_code))]
pub mod preferences;
#[cfg_attr(windows, allow(unsafe_code))]
pub mod private_file;
pub mod store;
#[cfg_attr(windows, allow(unsafe_code))]
pub mod tray_icon;
