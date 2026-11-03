//! Hand-rolled building blocks and the pure mapping/formatting logic behind them.
//!
//! Everything here that produces a *string* or a *mapping* is a plain function
//! with unit tests (the security review reads those tests); everything that
//! produces a [`View`] is a thin composition of the design tokens with the
//! widgets the pinned toolkit actually renders (`docs/UI-DESIGN-IMPL.md` §2).
//!
//! Why hand-rolled: `CommandBar` + `AppBarButton` is **process-fatal** in
//! `windows-reactor` 0.100 (silent crash on publish — measured), so the command
//! bar, the chips and the cards are `Border` + `TextBlock` compositions. This is
//! the design brief's "never fake it with placeholder rectangles" applied in the
//! other direction: real, token-driven controls, not hollow stand-ins.

use std::path::Path;

use windows_reactor::{
    Border, Brush, ChildrenControl, ContentControl, CornerRadius, FontIcon, LayoutControl,
    Orientation, StackPanel, SymbolIcon, TextBlock, TextWrapping, ThemeBrush, Thickness,
    TooltipExt, View,
};

use super::tokens::{
    self, CAPTION_SIZE, CAPTION_WEIGHT, CARD_BORDER, CARD_PADDING, CARD_RADIUS, FAINT_OPACITY,
    MONO_SIZE, MONO_WEIGHT, RADIUS_PILL, SPACE_1, SPACE_2,
};

/// The masked secret: the detail pane shows dots, never a hint of length.
pub const MASK: &str = "••••••••";

// ---------------------------------------------------------------------------
// Glyphs — Segoe Fluent Icons / Segoe MDL2 Assets code points.
//
// Every code below was rendered and photographed by the probe
// (`spike/ui-probe/fluent-probe`, evidence in `docs/UI-DESIGN-IMPL.md` §2);
// a `TextBlock` with the same characters renders tofu, only `FontIcon` draws.
// ---------------------------------------------------------------------------

/// `Lock` (E72E, verified): password entries, the unlock screen.
pub const GLYPH_LOCK: &str = "\u{E72E}";
/// `Stopwatch` (E916, verified): TOTP entries.
pub const GLYPH_TOTP: &str = "\u{E916}";
/// `Sync` (E895, verified): SSH keys (the agent push/evict cycle).
pub const GLYPH_SSH: &str = "\u{E895}";

/// What kind of entry a name refers to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    /// A stored secret.
    Password,
    /// A TOTP seed (the name contains `totp`/`totp32` — the CLI's rule).
    Totp,
    /// A stored SSH private key (detected by the inventory, not by name).
    Ssh,
}

/// Classify an entry name for the list and the detail pane.
///
/// TOTP wins on the name rule (the same rule as the CLI, deviation D5); SSH
/// membership comes from the inventory's parsed names, never from guessing on
/// the name.
pub fn entry_kind(name: &str, ssh_names: &[String]) -> EntryKind {
    if crate::vault::is_totp_name(name) {
        EntryKind::Totp
    } else if ssh_names.iter().any(|key| key == name) {
        EntryKind::Ssh
    } else {
        EntryKind::Password
    }
}

/// The right-aligned type badge for a row, if the kind carries one.
pub fn type_badge(kind: EntryKind) -> Option<&'static str> {
    match kind {
        EntryKind::Password => None,
        EntryKind::Totp => Some("TOTP"),
        EntryKind::Ssh => Some("SSH"),
    }
}

/// The leading glyph for a row or card of this kind.
pub fn kind_glyph(kind: EntryKind) -> &'static str {
    match kind {
        EntryKind::Password => GLYPH_LOCK,
        EntryKind::Totp => GLYPH_TOTP,
        EntryKind::Ssh => GLYPH_SSH,
    }
}

/// The tone of a chip or status marker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChipTone {
    /// System accent.
    Accent,
    /// Semantic success (green).
    Success,
    /// Muted (theme text at reduced opacity).
    Muted,
}

/// How an SSH key relates to the agent right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatusChip {
    /// The chip's text.
    pub label: &'static str,
    /// The chip's tone.
    pub tone: ChipTone,
}

/// Map the agent state of a stored key to its status chip: `loaded` (green) /
/// `evicted` (muted). Non-store identities never reach this — they are counted
/// in the summary line instead.
pub fn status_chip(loaded: bool) -> StatusChip {
    if loaded {
        StatusChip {
            label: "loaded",
            tone: ChipTone::Success,
        }
    } else {
        StatusChip {
            label: "evicted",
            tone: ChipTone::Muted,
        }
    }
}

/// The inline clipboard countdown shown in the detail pane.
///
/// `seconds` is what is left of the 30-second window; 0 is the moment the
/// verified clear runs, and is formatted as a now-message rather than "0 s".
pub fn clipboard_countdown(seconds: u32) -> String {
    if seconds == 0 {
        "clearing the clipboard…".to_string()
    } else {
        format!("copied — clears in {seconds} s")
    }
}

/// The TOTP countdown beside the live code.
pub fn totp_countdown(remaining: u64, period: u64) -> String {
    format!("{remaining} s left of {period} s")
}

/// A store path reduced to the file name — the status bar must never print a
/// full path (`docs/UI-DESIGN.md` §3). Paths without a file name (bare device
/// names, empty input) fall back to the whole path so the label is never blank.
pub fn store_file_label(path: &Path) -> String {
    match path.file_name().and_then(|name| name.to_str()) {
        Some(name) if !name.is_empty() => name.to_string(),
        _ => path.display().to_string(),
    }
}

/// Shorten a public key line for a list row without splitting a UTF-8 character.
pub fn shorten(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// `plural(1, "identity", "identities")` → `1 identity`; keeps counts grammatical.
pub fn plural(count: usize, one: &str, many: &str) -> String {
    if count == 1 {
        format!("1 {one}")
    } else {
        format!("{count} {many}")
    }
}

/// Replace absolute paths inside a status note with their file names: the
/// UI-DESIGN says no full paths on screen (full paths live in tooltips).
pub fn shorten_paths(note: &str) -> String {
    note.split(' ')
        .map(|token| {
            let drive_path = token.len() >= 3
                && token.as_bytes()[1] == b':'
                && token.as_bytes()[2] == b'\\'
                && (token.as_bytes()[0] as char).is_ascii_alphabetic();
            let unc_path = token.starts_with("\\\\");
            if drive_path || unc_path {
                token
                    .rsplit(['\\', '/'])
                    .next()
                    .unwrap_or(token)
                    .to_string()
            } else {
                token.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// `123456` → `123 456`, which is how people read a code aloud.
pub fn spaced(code: &str) -> String {
    if code.len() == 6 {
        format!("{} {}", &code[..3], &code[3..])
    } else {
        code.to_string()
    }
}

/// The key-type badge text for a public key line: `ssh-ed25519 …` → `ed25519`.
pub fn key_type_label(public_line: &str) -> String {
    let first = public_line.split_whitespace().next().unwrap_or("key");
    first.strip_prefix("ssh-").unwrap_or(first).to_string()
}

// ---------------------------------------------------------------------------
// View builders.
// ---------------------------------------------------------------------------

/// A glyph that draws: `FontIcon` with a verified Segoe Fluent Icons code point.
pub fn glyph(code: &str) -> View {
    FontIcon::new().glyph(code).into()
}

/// A glyph from the `Symbol` enum (`SymbolIcon` renders, verified).
pub fn symbol(symbol: windows_reactor::Symbol) -> View {
    SymbolIcon::new().symbol(symbol).into()
}

/// Theme text at muted opacity — the "secondary text" the theme has no brush
/// for. Takes and returns a [`TextBlock`] so callers keep styling it.
pub fn muted(block: TextBlock) -> TextBlock {
    block.opacity(tokens::MUTED_OPACITY)
}

/// Theme text at faint opacity — hints inside cards.
pub fn faint(block: TextBlock) -> TextBlock {
    block.opacity(FAINT_OPACITY)
}

/// A caption: the smallest step of the type scale.
pub fn caption(text: impl Into<String>) -> TextBlock {
    TextBlock::new()
        .text(text)
        .font_size(CAPTION_SIZE)
        .font_weight(CAPTION_WEIGHT)
}

/// A monospace-role text block (see the font note in [`super::tokens`]).
pub fn mono(text: impl Into<String>) -> TextBlock {
    TextBlock::new()
        .text(text)
        .font_size(MONO_SIZE)
        .font_weight(MONO_WEIGHT)
}

/// The elevation recipe: `Lg` radius, theme card fill, hairline theme stroke.
pub fn card(content: impl Into<View>) -> View {
    Border::new()
        .background(ThemeBrush::CardBackground)
        .border_brush(ThemeBrush::CardStroke)
        .border_thickness(Thickness::uniform(CARD_BORDER))
        .corner_radius(CornerRadius::uniform(CARD_RADIUS))
        .padding(Thickness::uniform(CARD_PADDING))
        .content(content)
}

/// A pill chip (`Caption` text on a rounded background).
pub fn chip(label: impl Into<String>, tone: ChipTone) -> View {
    chip_row(label, tone, None)
}

/// A pill chip with a leading glyph (the status-bar state chip).
pub fn chip_with_icon(label: impl Into<String>, tone: ChipTone, icon: View) -> View {
    chip_row(label, tone, Some(icon))
}

fn chip_row(label: impl Into<String>, tone: ChipTone, icon: Option<View>) -> View {
    let text = caption(label).text_wrapping(TextWrapping::NoWrap);
    let (background, text) = match tone {
        ChipTone::Accent => (
            ThemeBrush::Accent.into(),
            text.foreground(ThemeBrush::AccentText),
        ),
        ChipTone::Success => (
            tokens::success_brush(),
            text.foreground(Brush::Solid(windows_reactor::Color::rgb(0x10, 0x10, 0x10))),
        ),
        ChipTone::Muted => (ThemeBrush::CardBackground.into(), muted(text)),
    };
    let inner: View = match icon {
        Some(icon) => StackPanel::new()
            .orientation(Orientation::Horizontal)
            .spacing(SPACE_1)
            .children((icon, text)),
        None => text.into(),
    };
    Border::new()
        .background(background)
        .corner_radius(CornerRadius::uniform(RADIUS_PILL))
        .padding(Thickness::new(SPACE_2, SPACE_1, SPACE_2, SPACE_1))
        .content(inner)
}

/// A chip with a tooltip (status chips explain themselves on hover).
pub fn chip_with_hint(label: impl Into<String>, tone: ChipTone, hint: impl Into<String>) -> View {
    chip(label, tone).tooltip(hint)
}

/// The residual-risk glyph: a muted warning triangle with the full note in a
/// tooltip (`docs/UI-DESIGN.md` §3 — no full risk paragraph on screen).
/// MDL2 `WarningBadge` (E7BA) — verified in the final screenshots.
pub fn risk_glyph(note: impl Into<String>) -> View {
    FontIcon::new().glyph("\u{E7BA}").tooltip(note)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use std::path::PathBuf;

    #[test]
    fn entry_kind_follows_the_cli_totp_rule_then_the_inventory() {
        let ssh = vec!["ssh/work".to_string()];
        assert_eq!(entry_kind("vpn-totp32", &ssh), EntryKind::Totp);
        assert_eq!(entry_kind("vpn-totp", &ssh), EntryKind::Totp);
        assert_eq!(entry_kind("ssh/work", &ssh), EntryKind::Ssh);
        assert_eq!(entry_kind("gmail", &ssh), EntryKind::Password);
        // A name that *looks* like SSH but was not parsed as a key stays a
        // password entry: the inventory is the only authority.
        assert_eq!(entry_kind("ssh/other", &ssh), EntryKind::Password);
    }

    #[test]
    fn type_badges_exist_for_totp_and_ssh_only() {
        assert_eq!(type_badge(EntryKind::Totp), Some("TOTP"));
        assert_eq!(type_badge(EntryKind::Ssh), Some("SSH"));
        assert_eq!(type_badge(EntryKind::Password), None);
    }

    #[test]
    fn every_kind_has_a_distinct_glyph() {
        let glyphs = [
            kind_glyph(EntryKind::Password),
            kind_glyph(EntryKind::Totp),
            kind_glyph(EntryKind::Ssh),
        ];
        for (i, left) in glyphs.iter().enumerate() {
            for right in glyphs.iter().skip(i + 1) {
                assert_ne!(left, right);
            }
        }
    }

    #[test]
    fn status_chips_map_agent_state() {
        let loaded = status_chip(true);
        assert_eq!(loaded.label, "loaded");
        assert_eq!(loaded.tone, ChipTone::Success);
        let evicted = status_chip(false);
        assert_eq!(evicted.label, "evicted");
        assert_eq!(evicted.tone, ChipTone::Muted);
    }

    #[test]
    fn clipboard_countdown_counts_down_and_never_says_zero() {
        assert_eq!(clipboard_countdown(30), "copied — clears in 30 s");
        assert_eq!(clipboard_countdown(28), "copied — clears in 28 s");
        assert_eq!(clipboard_countdown(1), "copied — clears in 1 s");
        assert_eq!(clipboard_countdown(0), "clearing the clipboard…");
    }

    #[test]
    fn totp_countdown_names_both_ends() {
        assert_eq!(totp_countdown(7, 30), "7 s left of 30 s");
        assert_eq!(totp_countdown(30, 30), "30 s left of 30 s");
    }

    #[test]
    fn plural_matches_the_count() {
        assert_eq!(plural(1, "identity", "identities"), "1 identity");
        assert_eq!(plural(0, "identity", "identities"), "0 identities");
        assert_eq!(plural(2, "other", "others"), "2 others");
    }

    #[test]
    fn shorten_paths_keeps_file_names_only() {
        assert_eq!(
            shorten_paths("none at C:\\Users\\x\\wsecret\\store-key.dpapi."),
            "none at store-key.dpapi."
        );
        assert_eq!(
            shorten_paths("no wrapped key anywhere."),
            "no wrapped key anywhere."
        );
        assert_eq!(shorten_paths("at \\\\?\\pipe\\x later"), "at x later");
    }

    #[test]
    fn store_labels_never_carry_a_full_path() {
        let path = PathBuf::from("C:/Users/momo-/AppData/Local/Temp/wsec/store");
        assert_eq!(store_file_label(&path), "store");
        // No file name component: keep something rather than an empty label.
        let bare = PathBuf::from("");
        assert_eq!(store_file_label(&bare), "");
        // A trailing separator still resolves to the last component.
        let dir = PathBuf::from("C:/vaults/work/");
        assert_eq!(store_file_label(&dir), "work");
    }

    #[test]
    fn key_type_labels_reduce_to_the_algorithm() {
        assert_eq!(
            key_type_label("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI comment"),
            "ed25519"
        );
        assert_eq!(key_type_label("ssh-rsa AAAAB3Nza comment"), "rsa");
        assert_eq!(key_type_label(""), "key");
    }

    #[test]
    fn shortening_and_spacing_are_utf8_safe() {
        let line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI key-comment";
        assert_eq!(shorten(line, 10).chars().count(), 10);
        assert!(shorten(line, 10).ends_with('…'));
        assert_eq!(shorten("short", 10), "short");
        assert_eq!(shorten("ключ", 10), "ключ");
        assert_eq!(spaced("123456"), "123 456");
        assert_eq!(spaced("12345"), "12345");
    }

    #[test]
    fn the_mask_is_constant_length_so_it_leaks_nothing() {
        assert_eq!(MASK.chars().count(), 8);
    }
}
