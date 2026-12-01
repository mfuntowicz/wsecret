//! Segoe Fluent Icons / Segoe MDL2 Assets code points. Always render these with
//! `FontIcon`; a `TextBlock` or an emoji substitute is not an equivalent glyph.

use windows_reactor::{FontIcon, HorizontalAlignment, LayoutControl, VerticalAlignment, View};

use super::tokens;

pub const ALL_ITEMS: &str = "\u{E8FD}"; // BulletedList
pub const FAVORITE: &str = "\u{E734}"; // FavoriteStar
pub const FAVORITE_FILLED: &str = "\u{E735}"; // FavoriteStarFill
pub const PASSKEY: &str = "\u{E8D7}"; // Permissions/key
pub const PASSWORD: &str = "\u{E72E}"; // Lock
pub const SECURE_NOTE: &str = "\u{E8A6}"; // ProtectedDocument
pub const DOCUMENT: &str = "\u{E8A5}"; // Document
pub const PERSONAL: &str = "\u{E77B}"; // Contact
pub const PROFILE: &str = PERSONAL;
pub const WORK: &str = "\u{E821}"; // Work
pub const VAULT: &str = "\u{EA18}"; // Shield
pub const HEALTH: &str = "\u{E95E}"; // Health
pub const SETTINGS: &str = "\u{E713}"; // Setting
pub const SEARCH: &str = "\u{E721}"; // Search
pub const ADD: &str = "\u{E710}"; // Add
pub const MORE: &str = "\u{E712}"; // More
pub const EDIT: &str = "\u{E70F}"; // Edit
pub const WEBSITE: &str = "\u{E774}"; // Globe
pub const OPEN_IN_NEW_WINDOW: &str = "\u{E8A7}"; // OpenInNewWindow
pub const COPY: &str = "\u{E8C8}"; // Copy
pub const SHOW: &str = "\u{E890}"; // View
pub const HIDE: &str = "\u{ED1A}"; // Hide
pub const BACK: &str = "\u{E72B}"; // Back
pub const SAVE: &str = "\u{E74E}"; // Save
pub const CANCEL: &str = "\u{E711}"; // Cancel
pub const CLOSE: &str = CANCEL;
pub const MINIMIZE: &str = "\u{E921}"; // ChromeMinimize
pub const MAXIMIZE: &str = "\u{E922}"; // ChromeMaximize
pub const DELETE: &str = "\u{E74D}"; // Delete
pub const LOCK: &str = "\u{E72E}"; // Lock
pub const UNLOCK: &str = "\u{E785}"; // Unlock
pub const CHEVRON_DOWN: &str = "\u{E70D}"; // ChevronDown
pub const CHEVRON_RIGHT: &str = "\u{E76C}"; // ChevronRight
pub const CHECK: &str = "\u{E73E}"; // CheckMark
pub const INFO: &str = "\u{E946}"; // Info
pub const WARNING: &str = "\u{E7BA}"; // Warning
pub const ERROR: &str = "\u{E783}"; // Error
pub const FILTER: &str = "\u{E71C}"; // Filter
pub const SORT: &str = "\u{E8CB}"; // Sort
pub const REFRESH: &str = "\u{E72C}"; // Refresh
pub const MAIL: &str = "\u{E715}"; // Mail
pub const CLOUD: &str = "\u{E753}"; // Cloud
pub const CODE: &str = "\u{E943}"; // Code
pub const WIFI: &str = "\u{E701}"; // WiFi
pub const AIRPLANE: &str = "\u{E709}"; // Airplane
pub const HOME: &str = "\u{E80F}"; // Home
pub const SIGN_IN: &str = "\u{E8AC}"; // SignIn
pub const SWITCH: &str = "\u{E8AB}"; // Switch
pub const CLOCK: &str = "\u{E917}"; // Clock
pub const HISTORY: &str = "\u{E81C}"; // History
pub const FOLDER: &str = "\u{E8B7}"; // Folder

/// Fixed layout boxes for glyphs. The pinned `FontIcon` has glyph and layout
/// properties but no font-size or foreground setter; the native glyph metrics
/// remain unchanged inside the centered box.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum GlyphSize {
    Action,
    Tile,
    Hero,
}

impl GlyphSize {
    pub const fn dip(self) -> f64 {
        match self {
            Self::Action => tokens::ACTION_GLYPH_BOX,
            Self::Tile => tokens::TILE_GLYPH_BOX,
            Self::Hero => tokens::HERO_GLYPH_BOX,
        }
    }
}

/// Produces a native `FontIcon` centered in one of the three standard boxes.
pub fn icon(code: &str, size: GlyphSize) -> View {
    let box_size = size.dip();
    FontIcon::new()
        .glyph(code)
        .width(box_size)
        .height(box_size)
        .horizontal_alignment(HorizontalAlignment::Center)
        .vertical_alignment(VerticalAlignment::Center)
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glyph_constants_are_single_private_use_characters() {
        let codes = [
            ALL_ITEMS,
            FAVORITE,
            FAVORITE_FILLED,
            PASSKEY,
            PASSWORD,
            SECURE_NOTE,
            DOCUMENT,
            PERSONAL,
            WORK,
            VAULT,
            HEALTH,
            SETTINGS,
            SEARCH,
            ADD,
            MORE,
            EDIT,
            WEBSITE,
            OPEN_IN_NEW_WINDOW,
            COPY,
            SHOW,
            HIDE,
            BACK,
            SAVE,
            CANCEL,
            DELETE,
            LOCK,
            UNLOCK,
            CHEVRON_DOWN,
            CHEVRON_RIGHT,
            CHECK,
            INFO,
            WARNING,
            ERROR,
            FILTER,
            SORT,
            REFRESH,
            MAIL,
            CLOUD,
            CODE,
            WIFI,
            AIRPLANE,
            HOME,
            SIGN_IN,
            SWITCH,
            CLOCK,
            HISTORY,
            FOLDER,
        ];
        assert!(codes.iter().all(|code| {
            let mut chars = code.chars();
            chars
                .next()
                .is_some_and(|character| ('\u{E000}'..='\u{F8FF}').contains(&character))
                && chars.next().is_none()
        }));
    }
}
