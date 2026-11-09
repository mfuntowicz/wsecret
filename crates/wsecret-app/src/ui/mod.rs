//! The WinUI 3 front end — the only module that knows `windows-reactor` exists.
//!
//! `PROJECT.md` §2.1 pins the toolkit here on purpose: if 0.101 breaks us, or the
//! crate stalls, the blast radius is this directory. Everything else in the crate
//! (store access, clipboard policy, Win32 shims, argument parsing) compiles without
//! the UI toolkit at all.
//!
//! | file | contents |
//! |---|---|
//! | `tokens.rs` | the design tokens: type/spacing/radius scales, motion, colour |
//! | `widgets.rs` | hand-rolled building blocks + the pure mapping/formatting logic |
//! | `shell.rs` | the `Shell` component: state, messages, background tasks |
//! | `grouping.rs` | the two-level group/member presentation over flat names |
//! | `views.rs` | the four screens as pure functions of that state |
//! | `reveal.rs` | the separate reveal window and its capture guard |

mod grouping;
mod passwords;
mod reveal;
mod shell;
pub(crate) mod tokens;
mod views;
mod widgets;

pub use passwords::{DemoState, PrototypeOptions};

/// Run either the isolated fictional prototype or the production store UI.
pub fn run(options: crate::cli::Options) -> Result<u8, String> {
    shell::run(options)
}
