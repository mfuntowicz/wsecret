//! Small, store-derived presentation helpers shared by the list and detail.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::ui::passwords::contracts::{VaultFilter, VaultItem, VaultItemType};
use crate::ui::passwords::design::glyphs;
use crate::ui::passwords::services::website_host;

/// Presentation only: source paths and backend identity remain unchanged.
pub(crate) fn display_name(raw: &str) -> String {
    raw.replace('_', " ")
}

/// Request only the site's public icon: credentials, paths and queries never leave the app.
pub(crate) fn favicon_url(value: &str) -> Option<String> {
    let host = website_host(value)?;
    let (_, suffix) = host.rsplit_once('.')?;
    // This is an automatic network request. Do not fetch IP literals
    // (including alternate numeric IPv4 spellings) or private-use names.
    let dns_suffix = (suffix.len() >= 2 && suffix.bytes().all(|c| c.is_ascii_alphabetic()))
        || suffix
            .get(..4)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("xn--"));
    if !dns_suffix
        || [
            "arpa",
            "corp",
            "example",
            "home",
            "internal",
            "invalid",
            "lan",
            "local",
            "localdomain",
            "localhost",
            "onion",
            "test",
        ]
        .iter()
        .any(|private| suffix.eq_ignore_ascii_case(private))
    {
        return None;
    }
    Some(format!("https://{host}/favicon.ico"))
}

pub(crate) fn website_icon(
    value: &str,
    palette: &crate::ui::passwords::design::Palette,
) -> windows_reactor::View {
    use windows_reactor::{
        Border, ChildrenControl, ContentControl, Grid, HorizontalAlignment, Image, LayoutControl,
        Stretch, VerticalAlignment,
    };
    let fallback = glyphs::icon(glyphs::WEBSITE, glyphs::GlyphSize::Tile);
    let Some(url) = favicon_url(value) else {
        return fallback;
    };
    let Ok(image) = Image::new().source(url) else {
        return fallback;
    };
    Border::new()
        .width(40.0)
        .height(40.0)
        .corner_radius(10.0)
        .background(palette.icon_tile)
        .content(
            Grid::new().children((
                fallback,
                image
                    .width(28.0)
                    .height(28.0)
                    .stretch(Some(Stretch::Uniform))
                    .horizontal_alignment(HorizontalAlignment::Center)
                    .vertical_alignment(VerticalAlignment::Center)
                    .on_failed(|| {}),
            )),
        )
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
    fn icons_only_request_origin_and_never_url_credentials_or_parameters() {
        assert_eq!(
            favicon_url("https://example.com/private?token=secret#fragment"),
            Some("https://example.com/favicon.ico".to_string())
        );
        assert_eq!(
            favicon_url("example.com/login"),
            Some("https://example.com/favicon.ico".to_string())
        );
        assert_eq!(
            favicon_url("HTTP://Example.com:8443/path@other.example?token=secret"),
            Some("https://Example.com/favicon.ico".to_string())
        );
        for value in [
            "https://user:password@example.com",
            "file:///secret",
            "javascript:alert(1)",
            "bad host.com",
            "https://example.com\\@other.com",
            "ssh://example.com/",
            "https://%31%32%37.0.0.1",
            "https://127.0.0.1/",
            "https://10.2.3.4:8443",
            "https://127.1",
            "http://0x7f.0x0.0x0.0x1/",
            "https://[::1]:8443",
            "https://localhost",
            "https://website.LocalHost",
            "http://printer.local",
            "http://router.home.arpa",
            "https://dev.internal/",
        ] {
            assert_eq!(favicon_url(value), None);
        }
    }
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
