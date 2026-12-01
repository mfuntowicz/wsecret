#![allow(dead_code)]
// Store/reducer APIs are shared with pure behavior tests and root integration.

//! In-memory vault store, reducer, queries and native list/detail views.
//!
//! Integration owns a [`VaultModel`] and the root [`SharedState`]. Route root
//! `app::Msg::Vault` messages through [`VaultModel::update`], execute returned
//! [`model::Effect`] values with coordinator services, drain store events after every
//! command, and re-render from this model. Editor Save should call
//! [`VaultModel::save_draft`] so new items become selected coherently.

mod codes_grid;
mod detail;
mod list;
mod model;
mod store;
mod view;

pub use model::{Msg, VaultModel};
