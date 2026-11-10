//! Small, store-derived presentation helpers shared by the list and detail.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::ui::passwords::contracts::{VaultFilter, VaultItem, VaultItemType};
use crate::ui::passwords::design::glyphs;

/// Presentation only: source paths and backend identity remain unchanged.
pub(crate) fn display_name(raw: &str) -> String {
    raw.replace('_', " ")
}

pub(crate) fn filter_title(filter: VaultFilter) -> &'static str {
    match filter {
        VaultFilter::AllItems => "All items",
        VaultFilter::Favorites => "Favorites",
        VaultFilter::Passkeys => "Passkeys",
        VaultFilter::Passwords => "Secrets",
        VaultFilter::Codes => "Codes",
        VaultFilter::SecureNotes => "Secure notes",
        VaultFilter::Collection(collection) => collection.label(),
    }
}

pub(crate) fn item_type_label(item_type: VaultItemType) -> &'static str {
    match item_type {
        VaultItemType::Password => "Password",
        VaultItemType::Passkey => "Passkey",
        VaultItemType::SecureNote => "Secure note",
        VaultItemType::Secret => "Secret",
    }
}

pub(crate) fn item_glyph(item: &VaultItem) -> &'static str {
    match item.item_type {
        VaultItemType::Password | VaultItemType::Secret => glyphs::PASSWORD,
        VaultItemType::Passkey => glyphs::PASSKEY,
        VaultItemType::SecureNote => glyphs::SECURE_NOTE,
    }
}

/// Presentation-only split of a slash-delimited title. The original title stays
/// authoritative for identity, search and editing. Ambiguous slash placement is
/// left intact rather than being normalized into a different name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TitleParts<'a> {
    pub parent: Option<&'a str>,
    pub leaf: &'a str,
}

pub fn title_parts(title: &str) -> TitleParts<'_> {
    let raw = TitleParts {
        parent: None,
        leaf: title,
    };
    let Some((parent, leaf)) = title.rsplit_once('/') else {
        return raw;
    };
    if parent.is_empty() || leaf.is_empty() || parent.split('/').any(str::is_empty) {
        raw
    } else {
        TitleParts {
            parent: Some(parent),
            leaf,
        }
    }
}

pub fn auto_lock_footer(timeout: Duration) -> String {
    let seconds = timeout.as_secs();
    if seconds.is_multiple_of(60) {
        let minutes = seconds / 60;
        if minutes == 1 {
            "Auto-lock: 1 minute.".to_string()
        } else {
            format!("Auto-lock: {minutes} minutes.")
        }
    } else if seconds == 1 {
        "Auto-lock: 1 second.".to_string()
    } else {
        format!("Auto-lock: {seconds} seconds.")
    }
}

/// Local short-date metadata with a dependency-free UTC fallback. Knowledge
/// flags are checked by the caller so an unknown placeholder is never printed.
pub(crate) fn timestamp_date(timestamp: SystemTime) -> String {
    crate::ui::passwords::sys::format_local_date(timestamp)
        .unwrap_or_else(|| utc_timestamp_date(timestamp))
}

fn utc_timestamp_date(timestamp: SystemTime) -> String {
    let Ok(elapsed) = timestamp.duration_since(UNIX_EPOCH) else {
        return "before 1970".to_string();
    };
    let days = (elapsed.as_secs() / 86_400) as i64;
    let shifted = days + 719_468;
    let era = if shifted >= 0 {
        shifted
    } else {
        shifted - 146_096
    } / 146_097;
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    year += if month <= 2 { 1 } else { 0 };
    format!("{year:04}-{month:02}-{day:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn footer_reflects_the_configured_timeout() {
        assert_eq!(
            auto_lock_footer(Duration::from_secs(300)),
            "Auto-lock: 5 minutes."
        );
        assert_eq!(
            auto_lock_footer(Duration::from_secs(60)),
            "Auto-lock: 1 minute."
        );
        assert_eq!(
            auto_lock_footer(Duration::from_secs(45)),
            "Auto-lock: 45 seconds."
        );
    }

    #[test]
    fn utc_fallback_preserves_a_known_epoch_date() {
        assert_eq!(utc_timestamp_date(UNIX_EPOCH), "1970-01-01");
        assert_eq!(
            utc_timestamp_date(UNIX_EPOCH + Duration::from_secs(86_400)),
            "1970-01-02"
        );
    }

    #[test]
    fn title_parts_split_only_unambiguous_paths() {
        assert_eq!(
            title_parts("Work/Accounts/Émilie"),
            TitleParts {
                parent: Some("Work/Accounts"),
                leaf: "Émilie",
            }
        );
        assert_eq!(
            title_parts("Émilie"),
            TitleParts {
                parent: None,
                leaf: "Émilie",
            }
        );
        for raw in ["/leading", "trailing/", "repeated//separator", "/", ""] {
            assert_eq!(
                title_parts(raw),
                TitleParts {
                    parent: None,
                    leaf: raw,
                }
            );
        }
    }
}
