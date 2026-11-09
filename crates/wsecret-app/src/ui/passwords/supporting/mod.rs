#![allow(dead_code)]
// Public draft/dialog APIs are shared with focused state-machine tests.

//! Editor, settings, lock, and passkey interaction support.
//!
//! Integration: call [`SupportingModel::open`] for each shared `DialogRequest`
//! with `store.items()`, route root `Msg::Supporting` through
//! [`SupportingModel::update`], and apply every returned [`Effect`]. Compose
//! [`dialog_view`] once at the window root. While locked, render only
//! [`lock_view`] (and omit vault/shell content); call `on_lock` before that
//! publication so native dialogs close and their drafts are dropped.

mod model;
mod view;

pub use model::{material_index, Effect, Msg, SupportingModel};
pub use view::{dialog_view, lock_view, settings_view};
