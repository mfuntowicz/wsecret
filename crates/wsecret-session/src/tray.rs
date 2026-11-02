//! The tray model: status text, tooltip and the context menu — **no Win32**.
//!
//! `docs/V1-ACCEPTANCE.md` F6 asks for "tray icon with state (locked/unlocked/keys
//! loaded) and menu actions". The *content* of that icon is decided here, in a pure
//! module, so the wording, the enabled/checked flags and the menu ids are unit
//! tested; [`crate::sys`] only turns [`MenuItem`]s into `AppendMenuW` calls and
//! `szTip` bytes.
//!
//! Menu layout (top to bottom), exactly as specified:
//!
//! ```text
//!   Locked / Unlocked (2 keys)      <- read-only status line
//!   ─────────────────────────────
//!   Unlock
//!   Lock (evict keys)
//!   Load keys
//!   Unload keys
//!   ─────────────────────────────
//!   Autostart: on|off               <- checkable
//!   Open wsecret-app
//!   ─────────────────────────────
//!   Quit
//! ```

use crate::machine::SessionState;

/// Longest tooltip Windows accepts (`szTip` is 128 UTF-16 units, NUL included).
pub const TOOLTIP_MAX: usize = 127;

/// Window message the tray icon sends for mouse events (`WM_APP`).
pub const WM_APP_TRAY: u32 = 0x8000;
/// Window message the helper posts to ask the window to refresh its tooltip.
pub const WM_APP_STATUS: u32 = 0x8001;
/// `WM_WTSSESSION_CHANGE` (`wtsapi32.h`).
pub const WM_WTSSESSION_CHANGE: u32 = 0x02B1;
/// `WM_TIMER`.
pub const WM_TIMER: u32 = 0x0113;
/// Identifier of the idle-check timer.
pub const TIMER_IDLE: usize = 1;
/// How often the idle check runs, in milliseconds.
pub const IDLE_TICK_MS: u32 = 30_000;
/// Identifier of the notification-area icon.
pub const TRAY_ICON_ID: u32 = 1;

/// Menu item identifiers. `1` is the read-only status line.
pub const MENU_STATUS: u32 = 1;
/// Menu item: unlock the store and push the keys.
pub const MENU_UNLOCK: u32 = 2;
/// Menu item: evict the keys we pushed.
pub const MENU_LOCK: u32 = 3;
/// Menu item: push the stored keys (already unlocked).
pub const MENU_LOAD: u32 = 4;
/// Menu item: remove the keys we pushed, stay unlocked.
pub const MENU_UNLOAD: u32 = 5;
/// Menu item: install/remove the `HKCU\…\Run` autostart value.
pub const MENU_AUTOSTART: u32 = 6;
/// Menu item: launch `wsecret-app.exe`.
pub const MENU_OPEN_APP: u32 = 7;
/// Menu item: quit the helper (evicting first).
pub const MENU_QUIT: u32 = 8;

/// A menu separator (not a command).
pub const MENU_SEPARATOR: u32 = 0;

/// What the tray shows: locked or unlocked, and how many keys this helper loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrayStatus {
    /// Whether the store is unlocked.
    pub state: SessionState,
    /// How many keys this helper pushed into the agent.
    pub keys: usize,
}

impl TrayStatus {
    /// A locked status with no keys.
    pub fn locked() -> TrayStatus {
        TrayStatus {
            state: SessionState::Locked,
            keys: 0,
        }
    }

    /// An unlocked status with `keys` keys loaded.
    pub fn unlocked(keys: usize) -> TrayStatus {
        TrayStatus {
            state: SessionState::Unlocked,
            keys,
        }
    }

    /// Whether the store is unlocked.
    pub fn is_unlocked(&self) -> bool {
        self.state.is_unlocked()
    }

    /// The tooltip: `wsecret — locked` or `wsecret — unlocked, 2 keys`.
    ///
    /// Truncated to [`TOOLTIP_MAX`] UTF-16 units so it always fits `szTip`; with
    /// counts below 10^18 that never happens, but a tooltip that Windows silently
    /// drops would be a silent UI failure.
    pub fn tooltip(&self) -> String {
        let text = if self.is_unlocked() {
            format!(
                "wsecret \u{2014} unlocked, {} {}",
                self.keys,
                plural(self.keys)
            )
        } else {
            "wsecret \u{2014} locked".to_string()
        };
        truncate_units(&text, TOOLTIP_MAX)
    }

    /// The read-only status line at the top of the menu.
    pub fn status_line(&self) -> String {
        if self.is_unlocked() {
            format!("Unlocked, {} {}", self.keys, plural(self.keys))
        } else {
            "Locked".to_string()
        }
    }
}

fn plural(count: usize) -> &'static str {
    if count == 1 {
        "key"
    } else {
        "keys"
    }
}

/// Truncate to at most `max` UTF-16 code units without splitting a surrogate pair.
fn truncate_units(text: &str, max: usize) -> String {
    let units: Vec<u16> = text.encode_utf16().collect();
    if units.len() <= max {
        return text.to_string();
    }
    let mut cut = max;
    // Do not end on a lone high surrogate.
    if cut > 0 && (0xD800..0xDC00).contains(&units[cut - 1]) {
        cut -= 1;
    }
    String::from_utf16_lossy(&units[..cut])
}

/// One row of the context menu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MenuItem {
    /// Command id, or [`MENU_SEPARATOR`] for a separator.
    pub id: u32,
    /// Label shown to the user (empty for a separator).
    pub label: String,
    /// Whether the row can be clicked.
    pub enabled: bool,
    /// Whether the row shows a check mark.
    pub checked: bool,
}

impl MenuItem {
    /// A clickable row.
    pub fn command(id: u32, label: impl Into<String>) -> MenuItem {
        MenuItem {
            id,
            label: label.into(),
            enabled: true,
            checked: false,
        }
    }

    /// A separator.
    pub fn separator() -> MenuItem {
        MenuItem {
            id: MENU_SEPARATOR,
            label: String::new(),
            enabled: false,
            checked: false,
        }
    }

    /// A row that is shown but cannot be clicked (the status line).
    #[must_use]
    pub fn disabled(mut self) -> MenuItem {
        self.enabled = false;
        self
    }

    /// A row with a check mark.
    #[must_use]
    pub fn checked(mut self, checked: bool) -> MenuItem {
        self.checked = checked;
        self
    }

    /// Whether this row is a separator.
    pub fn is_separator(&self) -> bool {
        self.id == MENU_SEPARATOR
    }

    /// Keep the row but make it clickable only when `enabled`.
    #[must_use]
    pub fn enabled_if(mut self, enabled: bool) -> MenuItem {
        self.enabled = enabled;
        self
    }
}

/// The whole context menu for a status and an autostart state.
///
/// The enabled flags are the user-facing expression of the state machine:
///
/// * "Unlock" only when locked, "Lock"/"Load keys" only when unlocked,
/// * "Unload keys" only when this helper actually loaded something,
/// * "Autostart" always, with a check mark when the value is installed.
pub fn menu_items(status: &TrayStatus, autostart: bool) -> Vec<MenuItem> {
    vec![
        MenuItem::command(MENU_STATUS, status.status_line()).disabled(),
        MenuItem::separator(),
        MenuItem::command(MENU_UNLOCK, "Unlock").enabled_if(!status.is_unlocked()),
        MenuItem::command(MENU_LOCK, "Lock (evict keys)").enabled_if(status.is_unlocked()),
        MenuItem::command(MENU_LOAD, "Load keys").enabled_if(status.is_unlocked()),
        MenuItem::command(MENU_UNLOAD, "Unload keys").enabled_if(status.keys > 0),
        MenuItem::separator(),
        MenuItem::command(
            MENU_AUTOSTART,
            if autostart {
                "Autostart: on"
            } else {
                "Autostart: off"
            },
        )
        .checked(autostart),
        MenuItem::command(MENU_OPEN_APP, "Open wsecret-app"),
        MenuItem::separator(),
        MenuItem::command(MENU_QUIT, "Quit"),
    ]
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn the_tooltip_says_locked_or_unlocked_with_a_key_count() {
        assert_eq!(TrayStatus::locked().tooltip(), "wsecret \u{2014} locked");
        assert_eq!(
            TrayStatus::unlocked(2).tooltip(),
            "wsecret \u{2014} unlocked, 2 keys"
        );
        assert_eq!(
            TrayStatus::unlocked(1).tooltip(),
            "wsecret \u{2014} unlocked, 1 key",
            "singular"
        );
        assert_eq!(
            TrayStatus::unlocked(0).tooltip(),
            "wsecret \u{2014} unlocked, 0 keys"
        );
    }

    #[test]
    fn the_status_line_is_the_first_menu_row() {
        assert_eq!(TrayStatus::locked().status_line(), "Locked");
        assert_eq!(TrayStatus::unlocked(3).status_line(), "Unlocked, 3 keys");
        let items = menu_items(&TrayStatus::unlocked(3), false);
        assert_eq!(items[0].id, MENU_STATUS);
        assert_eq!(items[0].label, "Unlocked, 3 keys");
        assert!(!items[0].enabled, "the status line is read-only");
    }

    #[test]
    fn the_tooltip_always_fits_the_windows_limit() {
        let status = TrayStatus::unlocked(usize::MAX);
        let tooltip = status.tooltip();
        assert!(tooltip.encode_utf16().count() <= TOOLTIP_MAX);
        // A short tooltip is untouched.
        assert_eq!(TrayStatus::locked().tooltip().encode_utf16().count(), 16);
        // Truncation never splits a surrogate pair.
        let emoji = "\u{1F512}\u{1F512}\u{1F512}";
        let cut = truncate_units(emoji, 3);
        assert_eq!(cut, "\u{1F512}", "one whole pair, not half of the second");
    }

    #[test]
    fn the_menu_has_the_documented_rows_in_order() {
        let items = menu_items(&TrayStatus::locked(), false);
        let labels: Vec<&str> = items
            .iter()
            .filter(|item| !item.is_separator())
            .map(|item| item.label.as_str())
            .collect();
        assert_eq!(
            labels,
            vec![
                "Locked",
                "Unlock",
                "Lock (evict keys)",
                "Load keys",
                "Unload keys",
                "Autostart: off",
                "Open wsecret-app",
                "Quit",
            ]
        );
        // Three separators, in the documented places.
        let separators: Vec<usize> = items
            .iter()
            .enumerate()
            .filter(|(_, item)| item.is_separator())
            .map(|(index, _)| index)
            .collect();
        assert_eq!(separators, vec![1, 6, 9]);
    }

    #[test]
    fn the_enabled_flags_follow_the_state() {
        let locked = menu_items(&TrayStatus::locked(), false);
        let find = |items: &[MenuItem], id: u32| {
            items
                .iter()
                .find(|item| item.id == id)
                .map(|item| item.enabled)
        };
        assert_eq!(find(&locked, MENU_UNLOCK), Some(true));
        assert_eq!(find(&locked, MENU_LOCK), Some(false));
        assert_eq!(find(&locked, MENU_LOAD), Some(false));
        assert_eq!(find(&locked, MENU_UNLOAD), Some(false));
        assert_eq!(find(&locked, MENU_QUIT), Some(true));

        let unlocked = menu_items(&TrayStatus::unlocked(0), false);
        assert_eq!(find(&unlocked, MENU_UNLOCK), Some(false));
        assert_eq!(find(&unlocked, MENU_LOCK), Some(true));
        assert_eq!(find(&unlocked, MENU_LOAD), Some(true));
        assert_eq!(
            find(&unlocked, MENU_UNLOAD),
            Some(false),
            "nothing loaded, nothing to unload"
        );

        let loaded = menu_items(&TrayStatus::unlocked(2), false);
        assert_eq!(find(&loaded, MENU_UNLOAD), Some(true));
    }

    #[test]
    fn the_autostart_row_reflects_and_reports_the_state() {
        let off = menu_items(&TrayStatus::locked(), false);
        let row = off.iter().find(|item| item.id == MENU_AUTOSTART).unwrap();
        assert_eq!(row.label, "Autostart: off");
        assert!(!row.checked);

        let on = menu_items(&TrayStatus::locked(), true);
        let row = on.iter().find(|item| item.id == MENU_AUTOSTART).unwrap();
        assert_eq!(row.label, "Autostart: on");
        assert!(row.checked);
    }

    #[test]
    fn every_command_id_is_unique_and_no_separator_is_clickable() {
        let items = menu_items(&TrayStatus::unlocked(1), true);
        let mut ids: Vec<u32> = items
            .iter()
            .filter(|item| !item.is_separator())
            .map(|item| item.id)
            .collect();
        let count = ids.len();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), count, "duplicate menu id");
        for item in &items {
            if item.is_separator() {
                assert!(!item.enabled);
                assert!(item.label.is_empty());
            }
        }
        // The eight documented commands are all present.
        for id in [
            MENU_STATUS,
            MENU_UNLOCK,
            MENU_LOCK,
            MENU_LOAD,
            MENU_UNLOAD,
            MENU_AUTOSTART,
            MENU_OPEN_APP,
            MENU_QUIT,
        ] {
            assert!(items.iter().any(|item| item.id == id), "missing {id}");
        }
    }

    #[test]
    fn the_window_message_constants_are_the_documented_ones() {
        assert_eq!(WM_APP_TRAY, 0x8000);
        assert_eq!(WM_APP_STATUS, 0x8001);
        assert_eq!(WM_WTSSESSION_CHANGE, 0x02B1);
        assert_eq!(WM_TIMER, 0x0113);
        assert_eq!(IDLE_TICK_MS, 30_000);
        assert_eq!(TRAY_ICON_ID, 1);
    }
}
