//! Full-window Passwords UI used by normal `wsecret-app.exe` launches.
//!
//! Real mode starts locked and unlocks the same encrypted store as `wsecret.exe`.
//! `--prototype` explicitly selects isolated fictional fixtures; the two modes
//! never share credential data. The old tray shell is retained only for legacy
//! smoke automation.

#![deny(unsafe_code)]
#![warn(missing_debug_implementations)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

mod app;
mod codes;
mod contracts;
mod design;
mod hierarchy;
mod mapping;
mod quick_search;
mod services;
mod shell;
mod supporting;
#[allow(unsafe_code)]
mod sys;
mod vault;

pub use app::{DemoState, PasswordsApp, PrototypeOptions};
