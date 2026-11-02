//! The WinUI 3 front end — the only module that knows `windows-reactor` exists.
//!
//! `PROJECT.md` §2.1 pins the toolkit here on purpose: if 0.101 breaks us, or the
//! crate stalls, the blast radius is this directory. Everything else in the crate
//! (store access, clipboard policy, Win32 shims, argument parsing) compiles without
//! the UI toolkit at all.
//!
//! | file | contents |
//! |---|---|
//! | `shell.rs` | the `Shell` component: state, messages, background tasks |
//! | `views.rs` | the four screens as pure functions of that state |
//! | `reveal.rs` | the separate reveal window and its capture guard |

mod reveal;
mod shell;
mod views;

pub use shell::run;
