//! Hand-rolled building blocks and the pure mapping/formatting logic behind them.
//!
//! Everything here that produces a *string* or a *mapping* is a plain function
//! with unit tests (the security review reads those tests); everything that
//! produces a [`View`] is a thin composition of the design tokens with the
//! widgets the pinned toolkit actually renders (`docs/UI-DESIGN-IMPL.md` §2).
//!
//! Why hand-rolled: `CommandBar` + `AppBarButton` is **process-fatal** in
//! `windows-reactor` 0.100 (silent crash on publish — measured), and
//! `resource_overrides` — the only way to recolour a control — exists on `Button`
//! alone, so every other surface is a `Border`. `docs/UI-REDESIGN.md` §1 lists the
//! measured landmines this file is shaped around.

use std::path::Path;

use windows_reactor::{
    Border, Brush, ChildrenControl, Color, ColorScheme, ContentControl, CornerRadius, EncodedImage,
    FontIcon, Grid, GridChildExt, GridLength, HorizontalAlignment, Image, KeyedView, LayoutControl,
    Orientation, Rectangle, StackPanel, Stretch, TextBlock, TextWrapping, VerticalAlignment, View,
};

use super::tokens::{
    self, BODY_SIZE, BODY_STRONG_SIZE, BODY_STRONG_WEIGHT, BODY_WEIGHT, CAPTION_SIZE,
    CAPTION_WEIGHT, CARD_BORDER, CARD_PADDING, CARD_PADDING_COMPACT, CONTROL_H, ICON, PRESS_SCALE,
    R_CONTROL, R_SURFACE, SUBTITLE_SIZE, SUBTITLE_WEIGHT, TITLE_SIZE, TITLE_WEIGHT, TOTP_PLATE_H,
    TRACK_H,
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

/// `Lock` (E72E, verified): the empty-state glyph and the reveal window.
pub const GLYPH_LOCK: &str = "\u{E72E}";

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

/// The vault segment of a store name, and the rest of it (`docs/DEVIATIONS.md`
/// D28): the first path segment is the 1Password vault, and a TOTP entry carries
/// one extra `totp32/` segment in front of it.
///
/// ```text
/// Private/Notion/notes        -> (Some("Private"), "Notion/notes")
/// totp32/Private/LinkedIn     -> (Some("Private"), "LinkedIn")
/// vpn-totp32                  -> (None, "vpn-totp32")
/// ```
pub fn split_vault(name: &str) -> (Option<&str>, &str) {
    let rest = name.strip_prefix("totp32/").unwrap_or(name);
    match rest.split_once('/') {
        Some((vault, tail)) if !vault.is_empty() => (Some(vault), tail),
        _ => (None, rest),
    }
}

/// The one-word badge a detail card carries (`docs/UI-REDESIGN.md` §3), and
/// only for the kinds the masked well cannot say: the `password`/`note` plates
/// are deleted (`docs/UI-CRITIQUE-R6.md` §2 item 7 — the well already says
/// "secret", and a `password` plate on a `Username` entry names the wrong
/// thing), so the default kind carries no plate at all (`docs/DEVIATIONS.md` D39).
pub fn badge_label(kind: EntryKind) -> Option<&'static str> {
    match kind {
        EntryKind::Totp => Some("TOTP"),
        EntryKind::Ssh => Some("SSH"),
        EntryKind::Password => None,
    }
}

/// How an SSH key relates to the agent right now, as the card's plate says it.
///
/// `not loaded`, not `evicted`: Win11 names the state, never the mechanism
/// (`docs/UI-CRITIQUE-R6.md` §2 item 1).
pub fn status_chip(loaded: bool) -> &'static str {
    if loaded {
        "loaded"
    } else {
        "not loaded"
    }
}

/// The clipboard countdown shown in the 28 DIP status bar.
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

/// A store path reduced to the file name — the UI must never print a full path
/// (`docs/UI-DESIGN.md` §3). Paths without a file name (bare device names, empty
/// input) fall back to the whole path so the label is never blank.
pub fn store_file_label(path: &Path) -> String {
    match path.file_name().and_then(|name| name.to_str()) {
        Some(name) if !name.is_empty() => name.to_string(),
        _ => path.display().to_string(),
    }
}

/// The caption bar's subtitle: the store's file name, and **only** when the open
/// store is not the default one (`%USERPROFILE%\.secret`, or whatever the user
/// pointed `SECRET_STORE` at).
///
/// Win11 apps put their own name in the title bar; a `wsecret · store` label on
/// the default vault is noise, so nothing is shown there
/// (`docs/UI-CRITIQUE-R6.md` §3 item 2).
pub fn caption_subtitle(unlocked: bool, is_default: bool, path: &Path) -> Option<String> {
    if !unlocked || is_default {
        return None;
    }
    Some(store_file_label(path))
}

/// The `Passphrase` label's tooltip: the lock screen's standing note, verbatim.
///
/// It used to be three `Caption` lines under the only form on the first screen
/// (`DPAPI round-trip: works; no wrapped key at …`). What it carries now is the
/// probed reality (`DEVIATIONS.md` D41): Hello available, a stale DPAPI sidecar
/// named honestly, or the standing fact that the passphrase is always required.
/// Until the probe answers, the fallback below stands (`docs/UI-CRITIQUE-R6.md`
/// §3 item 1 keeps the tooltip as the long form).
pub fn unlock_note(probed: &str) -> String {
    if probed.is_empty() {
        // The probe has not answered yet (or there is none): the standing fact
        // must never be missing from the tooltip.
        "Not probed yet: the passphrase is always required.".to_string()
    } else {
        probed.to_string()
    }
}

/// The "Unlock with Windows Hello" plate's tooltip (`DEVIATIONS.md` D41): what
/// the plate does, and the command that (re-)enrols — enrolment is
/// `wsecret-session`'s job (owner decision 4), never this window's.
pub fn hello_note() -> String {
    "Unlocks this vault with the Windows Hello gesture, once per unlock. Enrolment is a terminal \
     job, not this window's: wsecret-session --enrol-hello — run it again if the key is gone \
     (TPM clear or a PIN reset)."
        .to_string()
}

/// Shorten a filesystem path to the part that identifies it: the last **two**
/// components, prefixed with `…` when more were dropped.
///
/// The "no vault on this PC" state names the path it looked for
/// (`docs/UI-REDESIGN.md` §3). `shorten_paths` would leave only the file name, so
/// `…\ui-vaults\store` is used instead: enough to tell two stores apart, short
/// enough for a 388 DIP column, and never the whole `C:\Users\…`.
pub fn shorten_store_path(path: &Path) -> String {
    let parts: Vec<String> = path
        .components()
        .filter_map(|component| match component {
            std::path::Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    // A drive or a UNC root is not an identifier: `C:` alone says nothing about
    // which store the app looked for, so it is dropped like any other prefix.
    match parts.len() {
        0 => path.display().to_string(),
        1 => parts[0].clone(),
        len => {
            let tail = format!("{}{SEP}{}", parts[len - 2], parts[len - 1]);
            if path.is_absolute() {
                format!("…{SEP}{tail}")
            } else {
                tail
            }
        }
    }
}

/// The separator `shorten_store_path` uses. A literal, because the app is
/// `#[cfg(windows)]` and the user reads Windows paths.
const SEP: char = '\\';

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

/// The label a vault gets, in a chip and in a row's trailing caption: the vault
/// name shortened to 12 characters, or `Other` for a name with no vault segment
/// (`docs/DEVIATIONS.md` D28).
pub fn vault_label(vault: &str) -> String {
    if vault.is_empty() {
        "Other".to_string()
    } else {
        shorten(vault, 12)
    }
}

/// The tooltip behind a row's trailing vault caption: the vault the entry
/// actually lives in, spelled out for the one case the caption cannot (`Other`
/// means "no vault segment in the name", not a vault called "Other").
pub fn vault_tooltip(vault: &str) -> String {
    if vault.is_empty() {
        "this entry has no vault — it sits at the store root".to_string()
    } else {
        vault.to_string()
    }
}

/// Replace absolute paths inside a status note with their file names: the
/// UI-DESIGN says no full paths on screen (full paths live in tooltips).
pub fn shorten_paths(note: &str) -> String {
    note.split(' ')
        .map(|token| {
            let bytes = token.as_bytes();
            // A token is a path when it is drive-rooted (`C:\x` or `C:/x`) or
            // UNC-rooted (`\\srv\x`). Both separators are accepted: messages
            // reach us from `std::path` (backslash) and from `%TEMP%`/`--smoke`
            // output (forward slash), and a path that escaped this filter leaked
            // verbatim to the screen (`docs/UI-AUDIT-R2.md` item 3).
            let drive_rooted = bytes.len() >= 3
                && bytes[1] == b':'
                && (bytes[2] == b'\\' || bytes[2] == b'/')
                && (bytes[0] as char).is_ascii_alphabetic();
            let unc_rooted = token.starts_with("\\\\") || token.starts_with("//");
            if drive_rooted || unc_rooted {
                // Last non-empty component, so a trailing separator still yields
                // a name rather than an empty string.
                token
                    .rsplit(['\\', '/'])
                    .find(|part| !part.is_empty())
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
// Text helpers (`docs/UI-REDESIGN.md` §2's ramp, one helper per step).
// ---------------------------------------------------------------------------

/// Caption — 12 / regular. Badges, status bar, hints.
pub fn caption(text: impl Into<String>) -> TextBlock {
    TextBlock::new()
        .text(text)
        .font_size(CAPTION_SIZE)
        .font_weight(CAPTION_WEIGHT)
}

/// Caption — 12 / semibold. The same step with a weight, so a selected chip or
/// page segment carries its state in something other than tint (§4).
pub fn caption_strong(text: impl Into<String>) -> TextBlock {
    TextBlock::new()
        .text(text)
        .font_size(CAPTION_SIZE)
        .font_weight(tokens::CAPTION_STRONG_WEIGHT)
}

/// Body — 14 / regular. Row names and sentences.
pub fn body(text: impl Into<String>) -> TextBlock {
    TextBlock::new()
        .text(text)
        .font_size(BODY_SIZE)
        .font_weight(BODY_WEIGHT)
}

/// BodyStrong — 14 / semibold. The agent headline, field labels.
pub fn body_strong(text: impl Into<String>) -> TextBlock {
    TextBlock::new()
        .text(text)
        .font_size(BODY_STRONG_SIZE)
        .font_weight(BODY_STRONG_WEIGHT)
}

/// Subtitle — 20 / semibold. Card titles, empty-state headings.
pub fn subtitle(text: impl Into<String>) -> TextBlock {
    TextBlock::new()
        .text(text)
        .font_size(SUBTITLE_SIZE)
        .font_weight(SUBTITLE_WEIGHT)
}

/// Title — 28 / semibold. The live TOTP code.
pub fn title(text: impl Into<String>) -> TextBlock {
    TextBlock::new()
        .text(text)
        .font_size(TITLE_SIZE)
        .font_weight(TITLE_WEIGHT)
}

/// Theme text at the one muted opacity — the "secondary text" the theme has no
/// brush for. Takes and returns a [`TextBlock`] so callers keep styling it.
pub fn muted(block: TextBlock) -> TextBlock {
    block.opacity(tokens::MUTED_OPACITY)
}

/// A glyph that draws: `FontIcon` with a verified Segoe Fluent Icons code point,
/// centred in the ICON box.
pub fn glyph(code: &str) -> View {
    FontIcon::new()
        .glyph(code)
        .width(ICON)
        .height(ICON)
        .horizontal_alignment(HorizontalAlignment::Center)
        .vertical_alignment(VerticalAlignment::Center)
        .into()
}

// ---------------------------------------------------------------------------
// The header logo (`docs/LOGO-HEADER.md`): symbol + lowercase wordmark,
// embedded in the exe and swapped in place when the theme flips.
// ---------------------------------------------------------------------------

/// The black header — ink for a light UI (`assets/README.txt`). Embedded with
/// `include_bytes!`, so the single exe `scripts/dist.sh` ships carries its own
/// mark and nothing can go missing at run time (`docs/LOGO-HEADER.md` §2).
static HEADER_BLACK_PNG: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../assets/wsecret-header-black.png"
));

/// The white header — ink for a dark UI, never white-on-white
/// (`assets/README.txt`).
static HEADER_WHITE_PNG: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../assets/wsecret-header-white.png"
));

/// The header's source bytes and display box for one scheme — the whole swap
/// rule (`docs/LOGO-HEADER.md` §4): `ColorScheme::Light` takes the black mark,
/// `Dark` the white one, keyed on the scheme **only**, never on the backdrop.
/// The box heights differ (46 vs 52) so the ink stays the same size across the
/// swap (the spec's R3 pixel-stable remedy); the widths carry each PNG's ratio.
fn header_fit(scheme: ColorScheme) -> (&'static [u8], f64, f64) {
    match scheme {
        ColorScheme::Light => (
            HEADER_BLACK_PNG,
            tokens::HEADER_W_BLACK,
            tokens::HEADER_H_BLACK,
        ),
        ColorScheme::Dark => (
            HEADER_WHITE_PNG,
            tokens::HEADER_W_WHITE,
            tokens::HEADER_H_WHITE,
        ),
    }
}

/// Symbol + wordmark header: black ink for the light UI, white ink for the dark
/// one (`assets/README.txt` — "ne pas utiliser une version blanche sur un fond
/// blanc"). The image is stretched **uniformly** inside an explicit box, so
/// every PNG keeps its own ratio (the README's rule); the per-theme display
/// heights make the ink pixel-stable across a theme flip
/// (`docs/LOGO-HEADER.md` R3). A source that fails to decode leaves the element
/// empty — no crash, no fallback art.
pub fn header(scheme: ColorScheme) -> View {
    let (bytes, width, height) = header_fit(scheme);
    Image::new()
        .source_data(EncodedImage::from_static(bytes))
        .stretch(Some(Stretch::Uniform))
        .width(width)
        .height(height)
        .horizontal_alignment(HorizontalAlignment::Center)
        .vertical_alignment(VerticalAlignment::Center)
        // The toolkit reports a failed decode here and renders the element
        // empty (`docs/LOGO-HEADER.md` §2); acknowledging it keeps the failure
        // a blank mark, never a crash. Unreachable with compile-time bytes.
        .on_failed(|| {})
        .into()
}

// ---------------------------------------------------------------------------
// The depth vocabulary (`docs/UI-REDESIGN.md` §1 decisions 1–4): a card is fill
// + one hairline + (dark only) one 1 DIP top rim, radius 8. No halo, no shadow.
// ---------------------------------------------------------------------------

/// The card recipe at the standard 16 DIP padding.
pub fn card(scheme: ColorScheme, content: impl Into<View>) -> View {
    card_padded(scheme, CARD_PADDING, content)
}

/// The card recipe at the compact 12 DIP padding (SSH key cards).
pub fn compact_card(scheme: ColorScheme, content: impl Into<View>) -> View {
    card_padded(scheme, CARD_PADDING_COMPACT, content)
}

fn card_padded(scheme: ColorScheme, padding: f64, content: impl Into<View>) -> View {
    // The rim is a second, inner border on the top edge *outside* the padding, so
    // it reads as the card's top edge and not as an underline under its title. The
    // fill and the hairline stay on the outer border, so the radius is drawn once.
    let padded = Border::new()
        .padding(windows_reactor::Thickness::uniform(padding))
        .content(content);
    let inner: View = match tokens::rim(scheme) {
        Some(rim) => Border::new()
            .border_brush(rim)
            .border_thickness(windows_reactor::Thickness::new(0.0, CARD_BORDER, 0.0, 0.0))
            .corner_radius(CornerRadius::uniform(R_SURFACE))
            .content(padded),
        None => padded,
    };
    Border::new()
        .background(tokens::card_fill(scheme))
        .border_brush(tokens::card_line(scheme))
        .border_thickness(windows_reactor::Thickness::uniform(CARD_BORDER))
        .corner_radius(CornerRadius::uniform(R_SURFACE))
        .content(inner)
}

/// The recess a value sits in: **opaque** well fill, one hairline, 4 DIP radius,
/// one control tall. Never scales and never takes an overlay
/// (`docs/UI-REDESIGN.md` §4: "a well never lifts").
pub fn well(scheme: ColorScheme, content: impl Into<View>) -> View {
    Border::new()
        .background(tokens::well(scheme))
        .border_brush(tokens::well_line(scheme))
        .border_thickness(windows_reactor::Thickness::uniform(CARD_BORDER))
        .corner_radius(CornerRadius::uniform(R_CONTROL))
        .height(CONTROL_H)
        .padding(windows_reactor::Thickness::new(
            tokens::SPACE_2,
            0.0,
            tokens::SPACE_2,
            0.0,
        ))
        .content(content)
}

/// The TOTP plate: the code, the countdown and the track, on one opaque well.
pub fn totp_plate(scheme: ColorScheme, content: impl Into<View>) -> View {
    Border::new()
        .background(tokens::well(scheme))
        .border_brush(tokens::well_line(scheme))
        .border_thickness(windows_reactor::Thickness::uniform(CARD_BORDER))
        .corner_radius(CornerRadius::uniform(R_SURFACE))
        // A floor, not a cap: the code (28 SB) + the 4 DIP track + the caption
        // need a little more than 56 DIP and must never be clipped.
        .min_height(TOTP_PLATE_H)
        .padding(windows_reactor::Thickness::uniform(tokens::SPACE_2))
        .content(content)
}

/// The TOTP countdown track: a 4 DIP `Rectangle` pair — no `ProgressRing` and no
/// `ProgressBar`, both of which are accent-only in this build with no foreground
/// setter (`docs/UI-REDESIGN.md` §1 decision 14).
///
/// `remaining` of `period` seconds is filled from the left; the fill collapses to
/// nothing at the boundary and the code changes in the same second.
pub fn track(scheme: ColorScheme, remaining: u64, period: u64) -> View {
    let period = period.max(1);
    let left = remaining.min(period) as f64 / period as f64;
    let fill: View = Rectangle::new()
        .fill(tokens::primary_fill(scheme))
        .radius_x(TRACK_H / 2.0)
        .radius_y(TRACK_H / 2.0)
        .height(TRACK_H)
        .into();
    let lanes: Vec<KeyedView> = vec![
        KeyedView::new("left", Border::new().grid_column(0).content(fill)),
        KeyedView::new("right", Border::new().grid_column(1)),
    ];
    let bar = Grid::new()
        .columns([GridLength::Star(left), GridLength::Star(1.0 - left)])
        .height(TRACK_H)
        .keyed_children(lanes);
    Border::new()
        .background(tokens::track(scheme))
        .corner_radius(CornerRadius::uniform(TRACK_H / 2.0))
        .height(TRACK_H)
        .content(bar)
}

/// A small r4 plate that names a kind (`password`, `TOTP`, `note`, `loaded`) or a
/// state (`loaded` / `not loaded`). It sits on the card, so it takes the card's
/// own fill rather than inventing a seventh tone.
pub fn badge(scheme: ColorScheme, label: impl Into<String>) -> View {
    Border::new()
        .background(tokens::card_fill(scheme))
        .border_brush(tokens::card_line(scheme))
        .border_thickness(windows_reactor::Thickness::uniform(CARD_BORDER))
        .corner_radius(CornerRadius::uniform(R_CONTROL))
        .padding(windows_reactor::Thickness::new(
            tokens::SPACE_1,
            0.0,
            tokens::SPACE_1,
            0.0,
        ))
        .content(caption(label).text_wrapping(TextWrapping::NoWrap))
}

// ---------------------------------------------------------------------------
// Surface plates — the chrome of rows and chips (`docs/UI-REDESIGN.md` §4).
//
// A row is *ground*: no rest fill at all. Hover is one 6 % overlay, press one
// 10 % overlay plus a 0.985 scale, and the selected state is left entirely to the
// native `ListView` chrome (fill + accent rail) — deleting our duplicate fill.
// ---------------------------------------------------------------------------

/// Which surface phase a hoverable plate is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SurfacePhase {
    /// Plain ground — no fill at all.
    Rest,
    /// Pointer over the plate.
    Hover,
    /// Pointer down: one step stronger, and the plate scales.
    Press,
    /// The row is selected: the plate goes invisible and lets the native
    /// selection chrome carry the state.
    Selected,
}

/// The phase of a plate from its pointer/selection state. Selection wins (the
/// native chrome draws it), then press, then hover, then rest.
pub fn surface_phase(hover: bool, press: bool, selected: bool) -> SurfacePhase {
    if selected {
        SurfacePhase::Selected
    } else if press {
        SurfacePhase::Press
    } else if hover {
        SurfacePhase::Hover
    } else {
        SurfacePhase::Rest
    }
}

/// The chrome of a plate: a 4 DIP rounded `Border` whose fill is *nothing* at
/// rest (rows are ground, not elevation) and one overlay step under the pointer.
///
/// The overlay sits on **this** border, not on an inner one: the plate is the
/// element that stretches to the row pitch, so the hover/press tone covers the
/// full 36 DIP plate (a nested overlay only ever filled the text's line box —
/// measured 19 DIP high, which read as a floating text highlight and did not
/// match the native selection fill).
///
/// Under [`SurfacePhase::Selected`] the chrome is invisible but still
/// hit-testable (a transparent brush, not a missing one), so pointer chrome keeps
/// working while the native selection paints underneath.
pub fn plate_chrome(phase: SurfacePhase, scheme: ColorScheme) -> Border {
    let fill = match phase {
        SurfacePhase::Hover => tokens::hover(scheme),
        SurfacePhase::Press => tokens::press(scheme),
        SurfacePhase::Rest | SurfacePhase::Selected => Brush::Solid(Color::transparent()),
    };
    Border::new()
        .corner_radius(CornerRadius::uniform(R_CONTROL))
        .scale(if phase == SurfacePhase::Press {
            PRESS_SCALE
        } else {
            1.0
        })
        .scale_transition(tokens::press_transition())
        .background(fill)
}

/// The inside of a plate: the caller's content in the plate's own padding.
pub fn plate_stack(padding: windows_reactor::Thickness, content: impl Into<View>) -> View {
    Border::new().padding(padding).content(content)
}

/// A centred empty state: one glyph, one heading (20 SB) and one muted hint (14),
/// never a box (`docs/UI-REDESIGN.md` §3).
pub fn empty_state(heading: &str, hint: &str) -> View {
    StackPanel::new()
        .spacing(tokens::SPACE_2)
        .horizontal_alignment(HorizontalAlignment::Center)
        .vertical_alignment(VerticalAlignment::Center)
        .children((
            glyph(GLYPH_LOCK),
            subtitle(heading),
            muted(body(hint).text_wrapping(TextWrapping::Wrap)),
        ))
}

/// The empty state of a query that matched nothing: the same centred heading +
/// hint **without** the padlock — nothing is locked, the query simply matched
/// nothing (`docs/DEVIATIONS.md` D39).
pub fn no_result(heading: &str, hint: &str) -> View {
    StackPanel::new()
        .spacing(tokens::SPACE_2)
        .horizontal_alignment(HorizontalAlignment::Center)
        .vertical_alignment(VerticalAlignment::Center)
        .children((
            subtitle(heading),
            muted(body(hint).text_wrapping(TextWrapping::Wrap)),
        ))
}

/// A horizontal action row: 32 DIP controls, 8 DIP apart.
pub fn action_row(children: Vec<KeyedView>) -> View {
    StackPanel::new()
        .orientation(Orientation::Horizontal)
        .spacing(tokens::SPACE_2)
        .keyed_children(children)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use std::path::PathBuf;

    /// `shorten_paths` must drop every path separator flavour to its last
    /// component. A forward-slash path once slipped through because the detector
    /// only accepted `X:\\` (`docs/UI-AUDIT-R2.md` item 3).
    #[test]
    fn shorten_paths_drops_both_separators_to_the_file_name() {
        for (raw, name) in [
            ("no store at C:\\Users\\momo-\\store", "store"),
            ("no store at C:/Users/momo-/store", "store"),
            ("could not read C:/Temp/tmp.abc/id_ed25519", "id_ed25519"),
            ("no store at \\\\srv\\share\\store", "store"),
            ("no store at //srv/share/store", "store"),
        ] {
            let shown = shorten_paths(raw);
            assert!(
                !shown.contains('\\') && !shown.contains('/'),
                "{raw} -> {shown}"
            );
            assert!(
                shown.contains(name),
                "{raw} -> {shown} (lost the file name)"
            );
        }
    }

    /// Non-paths must survive untouched, including tokens that merely contain a
    /// separator (dates, slashes in prose) and a trailing separator.
    #[test]
    fn shorten_paths_leaves_non_paths_alone() {
        for raw in [
            "no matching entries",
            "updated 2026/11/02 fine",
            "1/2 of the store",
            "and/or nothing",
            "locked, 3 entries",
        ] {
            assert_eq!(shorten_paths(raw), raw, "{raw} was mangled");
        }
        // A trailing separator must not produce an empty replacement.
        assert_eq!(shorten_paths("see C:/Temp/"), "see Temp");
        assert_eq!(shorten_paths("see C:\\Temp\\"), "see Temp");
    }

    /// The message stays actionable: the file name survives even when the rest
    /// of the path is gone.
    #[test]
    fn shorten_paths_keeps_the_file_name_for_actionability() {
        let shown = shorten_paths("could not read C:/Users/momo-/AppData/Local/Temp/w/id_ed25519");
        assert!(shown.contains("id_ed25519"), "{shown}");
        assert!(!shown.contains("AppData"), "{shown}");
    }

    #[test]
    fn the_vault_is_the_first_segment_after_an_optional_totp32() {
        assert_eq!(
            split_vault("Private/Notion/notes"),
            (Some("Private"), "Notion/notes")
        );
        assert_eq!(split_vault("totp32/Dev/GitHub"), (Some("Dev"), "GitHub"));
        // No vault segment: the whole name is the label.
        assert_eq!(split_vault("vpn-totp32"), (None, "vpn-totp32"));
        assert_eq!(split_vault("gmail"), (None, "gmail"));
        // A leading slash is not a vault.
        assert_eq!(split_vault("/x/y"), (None, "/x/y"));
    }

    /// One name column (`docs/UI-CRITIQUE-R6.md` §2 items 3/4): the row is
    /// `name` on the left and the vault as a **trailing** caption on the right, so
    /// the label the chip uses is the label the row uses, and it never leads.
    #[test]
    fn a_row_puts_its_vault_in_a_trailing_caption() {
        assert_eq!(vault_label("Dev"), "Dev");
        assert_eq!(vault_label(""), "Other");
        // Long vaults are shortened exactly like their chip.
        assert_eq!(
            vault_label("A-very-long-vault-name"),
            shorten("A-very-long-vault-name", 12)
        );
        assert_eq!(vault_label("A-very-long-vault-name").chars().count(), 12);
        // The name never carries the vault: the card title is `split_vault`'s
        // rest, which strips it (`docs/DEVIATIONS.md` D39).
        let (vault, rest) = split_vault("Dev/github");
        assert_eq!(vault, Some("Dev"));
        assert_eq!(rest, "github");
        assert!(!rest.contains("Dev"));
    }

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

    /// `docs/UI-REDESIGN.md` S4: the detail card has no "kind" sentence — one
    /// r4 plate, and since `docs/UI-CRITIQUE-R6.md` §2 item 7 only for the kinds
    /// the masked well cannot say (`docs/DEVIATIONS.md` D39). The name rules stay
    /// in `entry_kind` (TOTP over the suffix, tested above).
    #[test]
    fn the_badge_is_only_for_the_special_kinds() {
        assert_eq!(badge_label(EntryKind::Password), None);
        assert_eq!(badge_label(EntryKind::Totp), Some("TOTP"));
        assert_eq!(badge_label(EntryKind::Ssh), Some("SSH"));
    }

    #[test]
    fn status_chips_are_one_word_and_monochrome() {
        assert_eq!(status_chip(true), "loaded");
        // Not `evicted`: the plate says the state, not the eviction machinery.
        assert_eq!(status_chip(false), "not loaded");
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

    /// The "no vault on this PC" state names the path it looked for, but never the
    /// whole `C:\Users\...` (`docs/UI-REDESIGN.md` §3): the last two components
    /// survive, so two stores stay distinguishable.
    #[test]
    fn the_store_path_shortens_to_its_last_two_components() {
        for (full, expected) in [
            (
                r"C:\Users\momo-\AppData\Local\Temp\ui-vaults\store",
                r"…\ui-vaults\store",
            ),
            (r"C:\Temp\store", r"…\Temp\store"),
            (r"ui-vaults\store", r"ui-vaults\store"),
            (r"store", "store"),
        ] {
            let shown = shorten_store_path(Path::new(full));
            assert_eq!(shown, expected, "{full}");
            // Never a drive or a root: no `C:` and no leading separator.
            assert!(!shown.starts_with("C:"), "{shown}");
            assert!(!shown.starts_with('\\'), "{shown}");
            assert!(
                shown.split('\\').count() <= 3,
                "{shown} kept more than the tail"
            );
        }
    }

    /// The lock screen's standing note is a tooltip on `Passphrase`, and the one
    /// fact it must never lose is that the passphrase is always required
    /// (`docs/UI-CRITIQUE-R6.md` §3 item 1, `DEVIATIONS.md` D41).
    #[test]
    fn the_unlock_note_is_always_discoverable() {
        let probe = "Unlock with Windows Hello is available.";
        assert_eq!(unlock_note(probe), probe);
        let standing = unlock_note("");
        assert!(standing.contains("always required"), "{standing}");
        assert!(standing.contains("passphrase"), "{standing}");
    }

    /// D41: the Hello plate's tooltip tells the user the command to enrol —
    /// enrolment is `wsecret-session`'s job (owner decision 4), not the app's.
    #[test]
    fn the_hello_plate_tooltip_names_the_enrol_command() {
        let note = hello_note();
        assert!(note.contains("wsecret-session --enrol-hello"), "{note}");
        assert!(note.contains("Windows Hello"), "{note}");
    }

    /// The caption names the store only when it is **not** the default one
    /// (`docs/UI-CRITIQUE-R6.md` §3 item 2): `%USERPROFILE%\.secret` shows
    /// `wsecret` alone, any other store shows `wsecret · <name>`.
    #[test]
    fn the_caption_names_a_store_only_when_it_is_not_the_default_one() {
        let default = PathBuf::from(r"C:\Users\momo-\.secret");
        assert_eq!(caption_subtitle(true, true, &default), None);
        let other = PathBuf::from(r"C:\Users\momo-\AppData\Local\Temp\ui-vaults\store");
        assert_eq!(
            caption_subtitle(true, false, &other),
            Some("store".to_string())
        );
        // Locked: there is no open store to name, default or not.
        assert_eq!(caption_subtitle(false, false, &other), None);
        assert_eq!(caption_subtitle(false, true, &default), None);
    }

    #[test]
    fn the_mask_is_constant_length_so_it_leaks_nothing() {
        assert_eq!(MASK.chars().count(), 8);
    }

    /// The surface state machine — selection carries the native chrome (accent
    /// rail + filled background, unchanged), then press, then hover, then ground.
    #[test]
    fn surface_phase_prefers_selection_then_press_then_hover() {
        assert_eq!(surface_phase(false, false, false), SurfacePhase::Rest);
        assert_eq!(surface_phase(true, false, false), SurfacePhase::Hover);
        assert_eq!(surface_phase(true, true, false), SurfacePhase::Press);
        assert_eq!(surface_phase(false, true, false), SurfacePhase::Press);
        // Selection wins over the pointer states: the plate goes invisible and
        // the native selection chrome paints the state.
        assert_eq!(surface_phase(true, true, true), SurfacePhase::Selected);
        assert_eq!(surface_phase(false, false, true), SurfacePhase::Selected);
    }

    // -- the header logo (`docs/LOGO-HEADER.md`) ---------------------------

    /// A PNG's pixel size, read from the IHDR chunk (bytes 16..24, big-endian).
    /// The stdlib has no image decoder and the repo takes no dependency for two
    /// constants — the same stdlib trick `docs/LOGO-HEADER.md` §1 measured the
    /// assets with, kept here so the numbers stay reproducible.
    fn png_size(bytes: &[u8]) -> (u32, u32) {
        let word = |at: usize| {
            bytes[at..at + 4]
                .iter()
                .fold(0u32, |acc, byte| (acc << 8) | u32::from(*byte))
        };
        (word(16), word(20))
    }

    /// The swap rule (`docs/LOGO-HEADER.md` §4): light takes the **black**
    /// source, dark the **white** one, never the other way round — pinned to the
    /// real asset pixels (2172×724 black, 2048×768 white), not to a filename.
    /// The two sources are distinct statics (the "no cross" half), and the box
    /// follows the scheme's display height.
    #[test]
    fn the_theme_swap_picks_one_header_and_never_the_other() {
        for (scheme, want_pixels, want_box) in [
            (ColorScheme::Light, (2172, 724), (156.0, 46.0)),
            (ColorScheme::Dark, (2048, 768), (138.7, 52.0)),
        ] {
            let (bytes, width, height) = header_fit(scheme);
            assert_eq!(
                png_size(bytes),
                want_pixels,
                "{scheme:?} must take its own asset"
            );
            assert_eq!((width, height), want_box, "{scheme:?} display box");
        }
        let (light, ..) = header_fit(ColorScheme::Light);
        let (dark, ..) = header_fit(ColorScheme::Dark);
        assert_ne!(
            light.as_ptr(),
            dark.as_ptr(),
            "one source per theme — never both, never swapped"
        );
    }

    /// The README rule ("préserver le ratio des images") enforced from the
    /// **real header pixels**: each box width is that PNG's own ratio at the row
    /// height (2172/724 × 52 = 156.0; 2048/768 × 52 = 138.7, rounded to the
    /// tenth as `docs/LOGO-HEADER.md` §3 pins it). And the 46/52 display-height
    /// step is what makes the swap pixel-stable: both ink boxes render the same
    /// ≈ 26 DIP height despite the inconsistent transparent padding (§1's
    /// measured ink: 413/724 and 383/768 of the canvas — the R3 remedy).
    #[test]
    fn the_display_boxes_follow_the_real_header_pixels() {
        for (bytes, want, name) in [
            (HEADER_BLACK_PNG, tokens::HEADER_W_BLACK, "black"),
            (HEADER_WHITE_PNG, tokens::HEADER_W_WHITE, "white"),
        ] {
            let (pixels_w, pixels_h) = png_size(bytes);
            let expected = f64::from(pixels_w) / f64::from(pixels_h) * tokens::HEADER_H;
            assert!(
                (want - expected).abs() < 0.05,
                "{name}: box width {want} vs the PNG's own ratio at 52 DIP: {expected}"
            );
        }
        let ink_black = tokens::HEADER_H_BLACK * 413.0 / 724.0;
        let ink_white = tokens::HEADER_H_WHITE * 383.0 / 768.0;
        assert!(
            (ink_black - ink_white).abs() < 0.5,
            "the ink resizes on a theme flip: {ink_black} vs {ink_white} DIP"
        );
        assert_eq!(tokens::HEADER_GAP, tokens::SPACE_2);
    }

    /// The ratio rule is structural, not a convention: the header image must be
    /// stretched uniformly (any other stretch would crop or letterbox the mark),
    /// pinned by source scan the way `wsecret-core::totp` pins its buffers. The
    /// needles are assembled at run time so this test's own text cannot satisfy
    /// (or trip) the scan. `views.rs` is scanned from the other side: it must
    /// route the mark through this module's builder, keyed on the scheme, and
    /// never build or stretch an image of its own.
    #[test]
    fn the_header_source_scan_pins_uniform_stretch() {
        const HERE: &str = include_str!("widgets.rs");
        const VIEWS: &str = include_str!("views.rs");
        let uniform = format!("stretch(Some({}{}))", "Stretch::", "Uniform");
        assert!(
            HERE.contains(&uniform),
            "the header must keep its ratio: {uniform}"
        );
        for variant in ["Fill", "UniformToFill", "None"] {
            let forbidden = format!("Stretch::{}", variant);
            assert!(
                !HERE.contains(&forbidden),
                "a forbidden stretch would distort the mark: {forbidden}"
            );
        }
        assert!(
            VIEWS.contains("w::header(self.scheme)"),
            "the header comes from the one builder, keyed on the scheme"
        );
        assert!(
            !VIEWS.contains("Stretch::"),
            "no stretch outside the builder (assets/README.txt ratio rule)"
        );
        assert!(
            !VIEWS.contains("Image::"),
            "no image construction outside the builder"
        );
    }
}
