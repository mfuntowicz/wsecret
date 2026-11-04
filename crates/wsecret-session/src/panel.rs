//! The tray panel model: a narrow, tall flyout with the vault's entry names.
//!
//! **No Win32 here.** The geometry, the row hit-testing, the selection and the
//! footer wording are decided in this pure module so they can be unit tested;
//! [`crate::sys`] only paints what [`PanelModel`] says and forwards clicks.
//!
//! Shape (owner request): bottom-right of the screen, **taller than wide** —
//! [`PANEL_W`] × [`PANEL_H`] DIP — a header, a list of names, a footer. A row reads
//! like the window's row: the name without its vault on the left (with `· TOTP` for a
//! TOTP entry) and the vault as a muted trailing caption, because a raw
//! `totp32/Dev/github` is a wire name, not a label (`docs/DEVIATIONS.md` D38). Rows are
//! **names only**, like the window (`docs/DEVIATIONS.md` D22): a click copies.
//!
//! Only the *rendering* changes: [`PanelModel::names`] keeps the full store name, so
//! the hit-test and the copy gate still hand the store exactly the name it holds.

use wsecret_core::totp;

/// Panel width in DIP — narrow on purpose.
pub const PANEL_W: i32 = 300;
/// Panel height in DIP — taller than [`PANEL_W`], anchored above the taskbar.
pub const PANEL_H: i32 = 460;
/// Header height in DIP (title + state line).
pub const HEADER_H: i32 = 64;
/// The gap between the header and the footer while locked: the locked panel says
/// one sentence, so it is content-sized instead of leaving ~360 DIP of empty
/// (`docs/UI-CRITIQUE-R6.md` §2 item 3).
const LOCKED_GAP: i32 = 20;
/// Height of the flyout while locked: header + one line of breathing room +
/// footer. Nothing is reserved for rows that cannot exist.
pub const LOCKED_H: i32 = HEADER_H + LOCKED_GAP + FOOTER_H;
/// One row's height in DIP.
pub const ROW_H: i32 = 36;
/// Footer height in DIP (count / feedback).
pub const FOOTER_H: i32 = 36;
/// Horizontal text inset in DIP.
pub const PAD: i32 = 16;

/// How many rows fit between the header and the footer.
pub const VISIBLE_ROWS: i32 = (PANEL_H - HEADER_H - FOOTER_H) / ROW_H;

/// The flyout's size in DIP for a state: the tall list while unlocked, a
/// content-sized plate while locked.
///
/// The locked panel used to be the same 300 × 460 DIP as the list, 78 % of it
/// empty with one line at the bottom (`docs/UI-CRITIQUE-R6.md` §4).
pub fn panel_size(state: PanelState) -> (i32, i32) {
    match state {
        PanelState::Unlocked => (PANEL_W, PANEL_H),
        PanelState::Locked => (PANEL_W, LOCKED_H),
    }
}

/// Whether the name carries the CLI's TOTP marker (`totp`/`totp32` anywhere in it,
/// the same rule `wsecret_core::totp::kind_for_name` gives the CLI and the app).
fn is_totp_name(name: &str) -> bool {
    totp::kind_for_name(name.as_bytes()).is_some()
}

/// The vault segment of a store name and the rest of it — the window's rule
/// (`docs/DEVIATIONS.md` D28): one optional `totp32/` in front, then the vault.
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

/// The left cell of a row: the name without its vault, marked `· TOTP` when the
/// name says it is one (two entries of one item share the rest of the name).
pub fn row_label(name: &str) -> String {
    let (_, rest) = split_vault(name);
    if is_totp_name(name) {
        format!("{rest} · TOTP")
    } else {
        rest.to_string()
    }
}

/// The right cell of a row: the vault, shortened exactly like the window's chip
/// and trailing caption (`wsecret_app::ui::widgets::vault_label`/`shorten`: 12
/// characters with an ellipsis), or `Other` for a name with no vault segment.
pub fn vault_label(vault: Option<&str>) -> String {
    match vault {
        Some(vault) if !vault.is_empty() => {
            if vault.chars().count() <= VAULT_LABEL_MAX {
                vault.to_string()
            } else {
                let mut out: String = vault.chars().take(VAULT_LABEL_MAX - 1).collect();
                out.push('…');
                out
            }
        }
        _ => "Other".to_string(),
    }
}

/// The longest vault label a row's trailing caption shows (`R_CONTROL`-sized
/// caption; the window uses the same 12).
pub const VAULT_LABEL_MAX: usize = 12;

/// Whether the flyout may act on a copy request (SECURITY-R5 SA-1 = W-2).
///
/// Win32 has no message authentication: any same-user process can `PostMessage` a
/// `WM_LBUTTONUP` or `WM_KEYDOWN`/`VK_RETURN` to the flyout, with attacker-chosen
/// coordinates. The click/Enter is therefore not a gesture by itself. A copy runs
/// only when all three hold:
///
/// * the panel is genuinely visible (`IsWindowVisible`);
/// * it owns the foreground (`GetForegroundWindow` returns it);
/// * the pointer/keyboard activation names a real row (a hit-test on the *actual*
///   cursor position, never `lParam`).
///
/// A posted message moves no pointer, so a hidden or background flyout can no
/// longer be made to put an entry on the clipboard.
pub fn should_copy(visible: bool, foreground: bool, row_hit: bool) -> bool {
    visible && foreground && row_hit
}

/// What the panel is showing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PanelState {
    /// The store is unlocked: `names` are listed and a click copies.
    Unlocked,
    /// No unlock tier is available right now (or the unlock failed).
    Locked,
}

/// One panel frame: state, the (filtered) names, and the transient bits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PanelModel {
    /// Whether the store is unlocked for this frame.
    pub state: PanelState,
    /// Entry names, in store order (never secrets).
    pub names: Vec<String>,
    /// Keyboard/click selection, an index into [`Self::names`].
    pub selected: Option<usize>,
    /// Pointer-over row, an index into [`Self::names`].
    pub hover: Option<usize>,
    /// The first visible row (wheel scrolling).
    pub first: usize,
    /// One-line feedback in the footer (`✓ copied`, an error, the count).
    pub note: Option<String>,
}

impl Default for PanelModel {
    fn default() -> Self {
        Self::locked()
    }
}

impl PanelModel {
    /// A locked, empty panel.
    pub fn locked() -> Self {
        Self {
            state: PanelState::Locked,
            names: Vec::new(),
            selected: None,
            hover: None,
            first: 0,
            note: None,
        }
    }

    /// An unlocked panel over `names`.
    pub fn unlocked(names: Vec<String>) -> Self {
        let mut panel = Self {
            state: PanelState::Unlocked,
            names,
            selected: None,
            hover: None,
            first: 0,
            note: None,
        };
        panel.clamp_first();
        panel
    }

    /// The row under a client-area y coordinate, if any (DIP → row).
    pub fn row_at(&self, y: i32) -> Option<usize> {
        if !(HEADER_H..HEADER_H + VISIBLE_ROWS * ROW_H).contains(&y) {
            return None;
        }
        let row = ((y - HEADER_H) / ROW_H) as usize;
        let index = self.first + row;
        (index < self.names.len()).then_some(index)
    }

    /// The row's client-area rect, `(top, bottom)`, for painting.
    pub fn row_band(&self, index: usize) -> Option<(i32, i32)> {
        let row = index.checked_sub(self.first)?;
        if row >= VISIBLE_ROWS as usize {
            return None;
        }
        let top = HEADER_H + row as i32 * ROW_H;
        Some((top, top + ROW_H))
    }

    /// Move the selection by one row, clamped to the list, and scroll it into
    /// view. A panel with no selection selects the first row.
    pub fn move_selection(&mut self, delta: i32) {
        if self.names.is_empty() {
            self.selected = None;
            return;
        }
        let last = self.names.len().saturating_sub(1) as i32;
        let next = match self.selected {
            Some(current) => (current as i32 + delta).clamp(0, last),
            None => 0,
        };
        self.selected = Some(next as usize);
        self.reveal_selection();
    }

    /// Scroll so the selected row is visible.
    pub fn reveal_selection(&mut self) {
        if let Some(selected) = self.selected {
            if selected < self.first {
                self.first = selected;
            } else if selected >= self.first + VISIBLE_ROWS as usize {
                self.first = selected + 1 - VISIBLE_ROWS as usize;
            }
            self.clamp_first();
        }
    }

    /// Wheel scrolling by `rows` (positive scrolls down).
    pub fn scroll(&mut self, rows: i32) {
        if rows >= 0 {
            self.first = self.first.saturating_add(rows as usize);
        } else {
            self.first = self.first.saturating_sub(rows.unsigned_abs() as usize);
        }
        self.clamp_first();
    }

    /// The left cell of a row (name without the vault, `· TOTP` when it is one).
    /// The full store name stays in [`Self::names`] for the copy path.
    pub fn row_label(&self, index: usize) -> Option<String> {
        self.names.get(index).map(|name| row_label(name))
    }

    /// The muted trailing caption of a row (its vault, or `Other`).
    pub fn vault_caption(&self, index: usize) -> Option<String> {
        self.names
            .get(index)
            .map(|name| vault_label(split_vault(name).0))
    }

    /// Keep `first` inside the list.
    pub fn clamp_first(&mut self) {
        let max = self.names.len().saturating_sub(VISIBLE_ROWS as usize);
        if self.first > max {
            self.first = max;
        }
    }

    /// The state line under the title.
    pub fn state_line(&self) -> String {
        match self.state {
            PanelState::Unlocked => format!("unlocked · {} entries", self.names.len()),
            PanelState::Locked => "locked".to_string(),
        }
    }

    /// The footer: the transient note, else the hint or the count.
    pub fn footer(&self) -> String {
        if let Some(note) = &self.note {
            return note.clone();
        }
        match self.state {
            PanelState::Unlocked if self.names.is_empty() => "no entries".to_string(),
            PanelState::Unlocked => "click a name to copy".to_string(),
            PanelState::Locked => "open wsecret to unlock".to_string(),
        }
    }

    /// The full store name a click/keyboard activation should copy, if any.
    ///
    /// Deliberately **not** [`Self::row_label`]: the flyout *shows* `github · TOTP`
    /// with `Dev` as a caption, but the store must be asked for
    /// `totp32/Dev/github` — the rendering never changes what is copied.
    pub fn activated(&self) -> Option<&str> {
        let index = self.selected?;
        self.names.get(index).map(String::as_str)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    fn names(n: usize) -> Vec<String> {
        (0..n).map(|i| format!("entry-{i}")).collect()
    }

    #[test]
    fn a_copy_needs_visibility_foreground_and_a_real_row() {
        // The one accepted combination: the user really clicked/activated a row.
        assert!(should_copy(true, true, true));
        // A posted message to a hidden flyout (SA-1's executed exploit).
        assert!(!should_copy(false, true, true));
        // A visible flyout that another window owns the foreground of.
        assert!(!should_copy(true, false, true));
        // A click outside every row (header/footer/empty list).
        assert!(!should_copy(true, true, false));
        assert!(!should_copy(false, false, false));
    }

    /// The locked flyout is **content-sized**: header, one line, footer. It used
    /// to be a 460 DIP void with a single sentence at the bottom
    /// (`docs/UI-CRITIQUE-R6.md` §2 item 3).
    #[test]
    fn the_locked_panel_is_content_sized_and_the_list_is_not() {
        let (width, height) = panel_size(PanelState::Locked);
        assert_eq!(width, PANEL_W);
        assert_eq!(height, LOCKED_H);
        assert!(
            height < PANEL_H / 2,
            "the locked plate is not a void: {height}"
        );
        // It still has room for the header (title + state) and the footer line.
        assert!(height >= HEADER_H + FOOTER_H);
        // An unlocked panel is the full list — the rows are the content.
        assert_eq!(panel_size(PanelState::Unlocked), (PANEL_W, PANEL_H));
        // A locked panel offers no row to hit-test, whatever its height.
        assert_eq!(PanelModel::locked().row_at(HEADER_H), None);
        assert_eq!(PanelModel::locked().row_at(LOCKED_H - FOOTER_H), None);
    }

    #[test]
    fn the_panel_is_taller_than_wider() {
        const { assert!(PANEL_H > PANEL_W) };
        // Header + a whole number of rows + footer, nothing clipped.
        const { assert!(PANEL_H == HEADER_H + VISIBLE_ROWS * ROW_H + FOOTER_H) };
        const { assert!(VISIBLE_ROWS >= 8) };
    }

    #[test]
    fn rows_hit_test_only_inside_the_list() {
        let panel = PanelModel::unlocked(names(3));
        assert_eq!(panel.row_at(0), None, "the header is not a row");
        assert_eq!(panel.row_at(HEADER_H - 1), None);
        assert_eq!(panel.row_at(HEADER_H), Some(0));
        assert_eq!(panel.row_at(HEADER_H + ROW_H - 1), Some(0));
        assert_eq!(panel.row_at(HEADER_H + ROW_H), Some(1));
        assert_eq!(
            panel.row_at(HEADER_H + 3 * ROW_H),
            None,
            "past the last name"
        );
        assert_eq!(
            panel.row_at(PANEL_H - FOOTER_H),
            None,
            "the footer is not a row"
        );
    }

    #[test]
    fn row_bands_follow_the_first_visible_row() {
        let mut panel = PanelModel::unlocked(names(20));
        panel.first = 5;
        assert_eq!(panel.row_band(4), None, "scrolled out above");
        assert_eq!(panel.row_band(5), Some((HEADER_H, HEADER_H + ROW_H)));
        assert_eq!(panel.row_band(6).unwrap().0, HEADER_H + ROW_H);
        assert_eq!(panel.row_band(15), None, "below the window");
    }

    #[test]
    fn selection_moves_clamped_and_scrolls_into_view() {
        let mut panel = PanelModel::unlocked(names(30));
        panel.move_selection(1);
        assert_eq!(panel.selected, Some(0), "no selection selects the first");
        panel.move_selection(-1);
        assert_eq!(panel.selected, Some(0), "clamped at the top");
        panel.selected = Some(29);
        panel.reveal_selection();
        assert_eq!(panel.first, 30 - VISIBLE_ROWS as usize);
        panel.move_selection(1);
        assert_eq!(panel.selected, Some(29), "clamped at the bottom");
        assert_eq!(panel.activated(), Some("entry-29"));
    }

    #[test]
    fn the_wheel_scrolls_and_clamps() {
        let mut panel = PanelModel::unlocked(names(30));
        panel.scroll(5);
        assert_eq!(panel.first, 5);
        panel.scroll(1000);
        assert_eq!(panel.first, 30 - VISIBLE_ROWS as usize);
        panel.scroll(-1000);
        assert_eq!(panel.first, 0);
    }

    #[test]
    fn an_empty_or_short_list_never_scrolls() {
        let mut panel = PanelModel::unlocked(names(3));
        panel.scroll(10);
        assert_eq!(panel.first, 0);
        panel.move_selection(1);
        assert_eq!(panel.selected, Some(0));
    }

    #[test]
    fn a_locked_panel_lists_nothing_and_says_how_to_unlock() {
        let panel = PanelModel::locked();
        assert_eq!(panel.state_line(), "locked");
        assert_eq!(panel.footer(), "open wsecret to unlock");
        assert_eq!(panel.row_at(HEADER_H), None);
        assert_eq!(panel.activated(), None);
    }

    #[test]
    fn the_footer_shows_the_note_before_the_hint() {
        let mut panel = PanelModel::unlocked(names(2));
        assert_eq!(panel.footer(), "click a name to copy");
        panel.note = Some("✓ copied".to_string());
        assert_eq!(panel.footer(), "✓ copied");
        assert_eq!(panel.state_line(), "unlocked · 2 entries");
        let empty = PanelModel::unlocked(Vec::new());
        assert_eq!(empty.footer(), "no entries");
    }

    /// The flyout renders a name the way the window does (`docs/DEVIATIONS.md` D38):
    /// an optional `totp32/` in front is stripped, the first segment is the vault, and
    /// a TOTP entry is marked. The raw wire name was what the flyout used to print.
    #[test]
    fn a_row_reads_like_the_window_and_not_like_the_store_key() {
        assert_eq!(
            split_vault("Private/Notion/notes"),
            (Some("Private"), "Notion/notes")
        );
        assert_eq!(split_vault("totp32/Dev/github"), (Some("Dev"), "github"));
        assert_eq!(split_vault("vpn-totp32"), (None, "vpn-totp32"));
        assert_eq!(split_vault("gmail"), (None, "gmail"));
        // A leading slash is not a vault (same rule as the window's `split_vault`).
        assert_eq!(split_vault("/x/y"), (None, "/x/y"));

        assert_eq!(row_label("Private/gmail"), "gmail");
        assert_eq!(row_label("Private/gmail/notes"), "gmail/notes");
        assert_eq!(row_label("totp32/Dev/github"), "github · TOTP");
        assert_eq!(row_label("vpn-totp32"), "vpn-totp32 · TOTP");
        assert_eq!(row_label("work"), "work");

        assert_eq!(vault_label(Some("Dev")), "Dev");
        assert_eq!(vault_label(None), "Other");
        assert_eq!(vault_label(Some("")), "Other");
        // Long vaults shorten like the window's chip, not by cutting a glyph in half.
        assert_eq!(vault_label(Some("A-very-long-vault-name")), "A-very-long…");
        assert_eq!(
            vault_label(Some("A-very-long-vault-name")).chars().count(),
            VAULT_LABEL_MAX
        );
    }

    /// The three fixture rows, as the flyout paints them.
    #[test]
    fn the_fixture_rows_render_with_a_trailing_vault_caption() {
        let panel = PanelModel::unlocked(vec![
            "Private/gmail".to_string(),
            "totp32/Dev/github".to_string(),
            "work".to_string(),
        ]);
        assert_eq!(panel.row_label(0).as_deref(), Some("gmail"));
        assert_eq!(panel.vault_caption(0).as_deref(), Some("Private"));
        assert_eq!(panel.row_label(1).as_deref(), Some("github · TOTP"));
        assert_eq!(panel.vault_caption(1).as_deref(), Some("Dev"));
        assert_eq!(panel.row_label(2).as_deref(), Some("work"));
        assert_eq!(panel.vault_caption(2).as_deref(), Some("Other"));
        assert_eq!(panel.row_label(3), None);
        assert_eq!(panel.vault_caption(3), None);
    }

    /// The copy gate and the hit-test are untouched by the cosmetic change: a copy
    /// hands the store the **full** name (`totp32/Dev/github`), never the label.
    #[test]
    fn a_copy_still_uses_the_full_store_name() {
        let mut panel = PanelModel::unlocked(vec![
            "Private/gmail".to_string(),
            "totp32/Dev/github".to_string(),
        ]);
        panel.move_selection(1);
        assert_eq!(panel.selected, Some(0));
        panel.move_selection(1);
        assert_eq!(panel.selected, Some(1));
        assert_eq!(panel.row_label(1).as_deref(), Some("github · TOTP"));
        assert_eq!(panel.activated(), Some("totp32/Dev/github"));
        // Hit-testing still addresses the same row of the same list.
        assert_eq!(panel.row_at(HEADER_H + ROW_H), Some(1));
        assert!(should_copy(
            true,
            true,
            panel.row_at(HEADER_H + ROW_H).is_some()
        ));
    }
}
