#![allow(dead_code)]
// Public draft/dialog APIs are shared with focused state-machine tests.

//! Editor, settings, lock, and passkey interaction support.
//!
//! Integration: call [`SupportingModel::open`] for each shared `DialogRequest`
//! with `store.items()`, route root `Msg::Supporting` through
//! [`SupportingModel::update`], and apply every returned [`Effect`]. Compose
//! [`view::dialog_view`] once at the window root. While locked, render only
//! [`view::lock_view`] (and omit vault/shell content); call `on_lock` before that
//! publication so native dialogs close and their drafts are dropped.

mod model;
mod view;

pub use model::{Effect, Msg, SupportingModel};
