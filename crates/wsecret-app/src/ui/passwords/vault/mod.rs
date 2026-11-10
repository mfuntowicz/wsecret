#![allow(dead_code)]
// Store/reducer APIs are shared with pure behavior tests and root integration.

//! In-memory vault store, reducer, queries and native list/detail views.
//!
//! Integration owns a [`VaultModel`] and the root [`SharedState`]. Route root
//! `app::Msg::Vault` messages through [`VaultModel::update`], execute returned
//! [`Effect`] values with coordinator services, drain store events after every
//! command, and re-render from this model. Editor Save should call
//! [`VaultModel::save_draft`] so new items become selected coherently.

mod detail;
mod codes_grid;
pub use codes_grid::codes_grid;
mod list;
mod model;
mod store;
mod view;

pub use detail::{detail_view, restore_dialog_focus, restore_overflow_focus};
pub use list::{list_view, restore_list_focus};
pub use model::{Effect, Msg, VaultModel};
#[allow(unused_imports)]
pub use view::auto_lock_footer;
