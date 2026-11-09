#![allow(dead_code)]
// This reusable visual contract intentionally includes resources used only by
// tests or by one of the independent shell/vault/supporting compositions.

//! Theme-aware visual system for the full-window Passwords app.
//!
//! The modules in this directory depend only on `windows-reactor`: no app state,
//! store model, reducer, or sibling view module crosses this boundary. Shell,
//! vault, and supporting screens compose these tokens and controls and supply
//! their own typed callbacks.
//!
//! Theme is a content decision; material is a *window* decision. Use
//! [`Palette::for_theme`] for content and [`Palette::window_backdrop`] once at
//! the native window boundary. Navigation/title surfaces may use a smoky tint
//! over that backdrop; list, detail, panels, fields, and tiles remain opaque.
//! No text container is made translucent. ContrastSafe always retains the
//! deterministic light high-contrast fallback, regardless of the requested theme.

pub mod controls;
pub mod glyphs;
pub mod motion;
pub mod palette;
pub mod tokens;
pub mod typography;

pub use motion::Motion;
pub use palette::{MaterialPreference, Palette, ThemePreference};
