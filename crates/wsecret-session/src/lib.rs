//! `wsecret-session` — the headless per-user logon helper and tray icon.
//!
//! Its whole job is the lifecycle the Windows OpenSSH agent refuses to give us
//! (`docs/SSH-ON-WINDOWS.md` §2, `docs/DEVIATIONS.md` D2): unlock the store,
//! push the stored SSH keys into the agent, watch the session, and **evict
//! exactly those keys** on lock, logoff, disconnect, idle timeout or an explicit
//! "lock".
//!
//! ```text
//! wsecret-session [--store PATH] [--passphrase] [--idle-timeout SECS]
//!                 [--verbose] [--no-tray] [--once] [--enrol-dpapi]
//!                 [--install-autostart | --uninstall-autostart | --autostart-status]
//! ```
//!
//! # Design in one page
//!
//! | layer | module | Win32? |
//! |---|---|---|
//! | session state machine | [`machine`] | no |
//! | push/evict engine | [`push`] | no (behind [`push::AgentOps`]) |
//! | unlock tiers | [`unlock`] | DPAPI/prompt behind [`sys`] |
//! | tray model (labels, tooltip) | [`tray`] | no |
//! | autostart command line | [`autostart`] | registry behind [`sys`] |
//! | the driver that wires them | [`helper`] | no |
//! | every `extern "system"` | [`sys`] | **all of it** |
//!
//! The state machine, the push engine, the tray model and the autostart command
//! line are pure and unit-tested with fakes ([`clock::FakeClock`],
//! [`push::FakeAgentOps`], [`notifier::RecordingNotifier`]); everything that
//! touches the operating system sits behind a small trait so a test never needs a
//! console, an agent, a registry or a window.
//!
//! # Unlock tiers (`docs/SSH-ON-WINDOWS.md` §4, `docs/DEVIATIONS.md` D3)
//!
//! * [`unlock::DpapiProvider`] — silent at logon. `CryptProtectData` wraps the
//!   32-byte store key **together with the store header's master key and
//!   `opslimit`**, so a swapped store cannot be unlocked with another store's
//!   blob. Per-user, local-machine scope off (the default), UI forbidden. The
//!   wrapped file is `<store>.unlock.dpapi` and is created with the owner-only
//!   DACL from `docs/DEVIATIONS.md` D14.
//! * [`unlock::PassphraseProvider`] — the parity path, prompting on `CONIN$`
//!   with echo disabled, share mode 0, the mode restored in a `Drop` guard and
//!   Ctrl-C ignored while the prompt is up (the same discipline as
//!   `crates/wsecret-cli/src/sys.rs`).
//!
//! Selection: DPAPI when `<store>.unlock.dpapi` exists, passphrase otherwise;
//! `--passphrase` forces the prompt. See [`unlock::select`].
//!
//! # Security rules this crate obeys (`PROJECT.md` §3)
//!
//! * No secret is ever logged, formatted, or put in an error. Key *names* appear
//!   in the log only at `--verbose`.
//! * The raw store key is never written: only the DPAPI ciphertext is.
//! * Key material lives in [`wsecret_core::Zeroizing`] buffers.
//! * `#![deny(unsafe_code)]` at the root; the single `#[allow(unsafe_code)]` is
//!   on [`sys`], and every `unsafe` block there carries a `// SAFETY:` comment
//!   naming its invariant.
//! * No files are written except `<store>.unlock.dpapi` (on `--enrol-dpapi`) and
//!   the `HKCU\…\Run` value (on `--install-autostart`). No telemetry, no logs on
//!   disk.

#![deny(unsafe_code)]
#![warn(missing_docs)]
#![warn(missing_debug_implementations)]

pub mod autostart;
pub mod clock;
pub mod error;
pub mod helper;
pub mod keys;
pub mod log;
pub mod machine;
pub mod notifier;
pub mod panel;
pub mod push;
#[allow(unsafe_code)]
pub mod sys;
pub mod tray;
pub mod unlock;

pub use clock::{Clock, FakeClock, SystemClock};
pub use error::{Error, Result};
pub use helper::Helper;
pub use keys::StoredKey;
pub use log::Logger;
pub use machine::{Effect, Event, Policy, SessionMachine, SessionState, DEFAULT_IDLE_TIMEOUT};
pub use notifier::{Notifier, NullNotifier, RecordingNotifier};
pub use push::{AgentOps, FakeAgentOps, PipeAgent, PushEngine};
pub use tray::{MenuItem, TrayStatus};
pub use unlock::{DpapiProvider, PassphraseProvider, Sealed, UnlockProvider};

/// Name of the single-instance mutex (`Local\` scope: one helper per session).
pub const MUTEX_NAME: &str = r"Local\wsecret-session";

/// Suffix appended to the store path for the DPAPI-wrapped store key.
pub const DPAPI_SUFFIX: &str = ".unlock.dpapi";
