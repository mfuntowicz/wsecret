//! The four screens, written as pure functions of [`Shell`]'s state.
//!
//! Nothing here performs I/O or cryptography: a screen is a function from state to
//! a [`View`], and every interaction is a callback that queues a [`Msg`]. That is
//! the whole reason the toolkit is quarantined in this module — replacing WinUI
//! means rewriting this file and `shell.rs`, not the store or the agent code.
//!
//! Every number comes from [`super::tokens`] and every repeated shape from
//! [`super::widgets`]; what the pinned toolkit can and cannot draw is recorded
//! in `docs/UI-DESIGN-IMPL.md`. The screens are the ASCII specs of
//! `docs/UI-REDESIGN.md` §3 at 420 DIP (388 DIP of content).

use windows_reactor::*;

use super::grouping as g;
use super::shell::{HelloPlate, Msg, Page, Shell, SshAction, Surface, SurfaceEvent};
use super::tokens as t;
use super::widgets as w;
use crate::secret::Redacted;
use crate::sshkeys::PublicKeyRow;

/// The residual risk every SSH screen carries (`docs/SECURITY-R1.md` §4.1). It
/// lives in the agent card now — the 420 DIP bar has no room for a chip
/// (`docs/UI-REDESIGN.md` §1 decision 12).
const RISK_NOTE: &str = "note: same-user processes can use the agent silently";

/// The detail card's copy/reveal policy: the `Copy` button's tooltip, not a
/// paragraph (the card is capped at 200 DIP).
const COPY_NOTE: &str =
    "Copy places the value on the clipboard and clears it after 30 s if it is still there. Reveal \
     opens a capture-excluded window that hides as soon as it loses focus.";

/// §3's first-run state: no store on this PC. Two lines and the path, never a box
/// (`docs/UI-REDESIGN.md` §3, `docs/UI-QA-R5.md` D-3).
const MISSING_STORE_HEADING: &str = "No vault on this PC";
/// What to do about it. The re-probe makes the second sentence true: creating the
/// store in a terminal turns this state back into the unlock form on its own
/// (`docs/DEVIATIONS.md` D34).
const MISSING_STORE_HINT: &str =
    "Create one in Windows Terminal: wsecret init. Then click the tray icon again.";
/// The hint's wrap width: narrower than the 388 DIP column, so the two lines read
/// as a centred block instead of a full-width paragraph.
const MISSING_STORE_HINT_W: f64 = 340.0;

/// The one muted line under the add-a-key form.
const ADD_KEY_HINT: &str =
    "Generate creates an ed25519 key in memory; Import reads the ed25519 file you name. Neither \
     writes the private key anywhere but the encrypted store.";

/// A click handler that builds its message on demand.
///
/// `ViewContext::message` would need `Msg: Clone`, and a `Msg` can carry a
/// decrypted secret (`Msg::Revealed`), so messages are built, never cloned.
fn click(context: &ViewContext<Shell>, make: impl Fn() -> Msg + 'static) -> Callback<()> {
    context.callback(move |()| make())
}

/// The `Enter` accelerator of the passphrase field — bound to **Unlock** and
/// nothing else.
///
/// `Enter` must never copy a secret (`docs/UI-DESIGN.md` §11). The binding is
/// structural, not a convention: this helper takes no message, so there is no way
/// to ask this module for an `Enter` accelerator that reaches a copy.
fn unlock_enter_accelerator(context: &ViewContext<Shell>) -> KeyAccelerators {
    KeyAccelerators::new([KeyAccelerator::new(
        AcceleratorKey::Enter,
        AcceleratorModifiers::None,
        click(context, || Msg::Unlock),
    )])
}

/// The `Enter` accelerator of the search field.
///
/// This is the keyboard path `docs/UI-REDESIGN.md` §5 names: `Enter` with a
/// non-empty query moves the *selection* (so the card follows the arrow keys and
/// the mouse) and never touches the clipboard. At the group level `Enter` opens
/// a group instead ([`Msg::EnterGroup`] — the highlighted one, else the first
/// that answers, `docs/UI-GROUPING-NOTES.md` item 3). Like the unlock binding it
/// is structural — the closures build messages that cannot copy.
fn select_first_accelerator(
    context: &ViewContext<Shell>,
    enter_group: Option<String>,
) -> KeyAccelerators {
    KeyAccelerators::new([KeyAccelerator::new(
        AcceleratorKey::Enter,
        AcceleratorModifiers::None,
        click(context, move || match &enter_group {
            Some(key) => Msg::EnterGroup(key.clone()),
            None => Msg::SelectFirstMatch,
        }),
    )])
}

/// The `Ctrl+R` accelerator (redundant with refresh-on-show, kept for scripts).
fn refresh_accelerator(context: &ViewContext<Shell>) -> KeyAccelerators {
    KeyAccelerators::new([KeyAccelerator::new(
        AcceleratorKey::R,
        AcceleratorModifiers::Control,
        click(context, || Msg::Refresh),
    )])
}

/// A hoverable surface plate: no fill at rest (rows are ground), one overlay step
/// under the pointer, a `0.985` scale on press, and invisible-but-hit-testable
/// chrome where the native selection already paints the accent rail.
///
/// The plate is given the row height explicitly: `ListViewItem` centres its
/// content (`VerticalContentAlignment`), so a content-sized plate was only as
/// tall as the text's line box and the hover/press tone read as a floating text
/// highlight instead of the 36 DIP row plate of `docs/UI-REDESIGN.md` §4.
#[allow(clippy::too_many_arguments)]
fn surface_plate(
    context: &ViewContext<Shell>,
    surface: Surface,
    phase: w::SurfacePhase,
    scheme: ColorScheme,
    vertical: VerticalAlignment,
    padding: Thickness,
    content: impl Into<View>,
) -> View {
    w::plate_chrome(phase, scheme)
        // Grown onto the native selection rectangle: hover, press and selection
        // must be the same rectangle (`docs/UI-QA-R5.md` D-2/D-10).
        .margin(t::row_plate_inset_margin())
        .height(t::ROW_PLATE)
        .vertical_alignment(vertical)
        .on_pointer_entered(
            context.callback(move |_: PointerEventInfo| Msg::Pointer(SurfaceEvent::Over(surface))),
        )
        .on_pointer_exited(
            context.callback(move |_: PointerEventInfo| Msg::Pointer(SurfaceEvent::Left(surface))),
        )
        .on_pointer_pressed(
            context.callback(move |_: PointerEventInfo| Msg::Pointer(SurfaceEvent::Down(surface))),
        )
        .on_pointer_released(
            context.callback(move |_: PointerEventInfo| Msg::Pointer(SurfaceEvent::Up(surface))),
        )
        .content(w::plate_stack(padding, content))
}

impl Shell {
    /// The window's root: the caption identity, the header mark, one screen,
    /// the status bar.
    pub(super) fn root(&self, context: &mut ViewContext<Self>) -> View {
        let screen = if self.session.is_some() {
            self.workspace(context)
        } else if self.store_missing() {
            // §3's "no vault on this PC" state, decided **before** a passphrase is
            // asked for: the form used to appear and only fail after the attempt
            // (`docs/UI-QA-R5.md` D-3).
            self.missing_store_screen()
        } else {
            self.unlock_screen(context)
        };
        Grid::new()
            .rows([
                GridLength::Auto,
                GridLength::Auto,
                GridLength::STAR,
                GridLength::Auto,
            ])
            .children((
                Border::new().grid_row(0).content(self.caption_bar()),
                // The header row (`docs/LOGO-HEADER.md` §3): one fixed 52 DIP
                // box under the caption band and above the screen, at the same
                // place on the locked screen and the unlocked workspace (one
                // insertion point covers every screen). The row's height is
                // pinned to box + gap so a theme swap — which exchanges the
                // mark's bitmap in place — cannot move anything below it; the
                // black mark centres in the box at 46 DIP and the white one
                // fills it at 52, so the ink itself never changes size
                // (`docs/LOGO-HEADER.md` R3/R4).
                Border::new()
                    .grid_row(1)
                    .height(t::HEADER_H + t::HEADER_GAP)
                    .padding(Thickness::new(0.0, 0.0, 0.0, t::HEADER_GAP))
                    .content(w::header(self.scheme)),
                Border::new().grid_row(2).content(screen),
                Border::new().grid_row(3).content(self.status_bar()),
            ))
    }

    /// The caption area: app identity plus the unlocked store, drawn by the
    /// `TitleBar` control so content extends into the window caption. The Win32
    /// window title stays exactly `wsecret` — the capture-exclusion guard looks
    /// its window up by that exact title (`docs/UI-REDESIGN.md` §8 C3).
    fn caption_bar(&self) -> View {
        // `wsecret` alone for the default store, `wsecret · <name>` otherwise: a
        // title bar names the app, not the path (`docs/UI-CRITIQUE-R6.md` §3 item
        // 2). The Win32 window title is untouched — see above.
        let subtitle = w::caption_subtitle(
            self.session.is_some(),
            self.store_is_default(),
            &self.store_path,
        );
        let bar = TitleBar::new()
            .title("wsecret")
            .preferred_height(WindowTitleBarHeight::Tall);
        match subtitle {
            Some(subtitle) => bar.subtitle(subtitle).into(),
            None => bar.into(),
        }
    }

    // -- no store -------------------------------------------------------------

    /// `docs/UI-REDESIGN.md` §3's first-run state: one heading, the store path it
    /// looked for (shortened, full path in the tooltip), and what to do. No form,
    /// no box, no passphrase field — there is nothing to unlock.
    ///
    /// The composition is the stock empty state (glyph + 20 SB heading + muted
    /// hint) with the looked-for path between the two lines. The hint is a centred
    /// 340 DIP block because it is the one line long enough to wrap, and this
    /// toolkit's `TextBlock` has no `TextAlignment` (`docs/UI-DESIGN-IMPL.md` §1).
    fn missing_store_screen(&self) -> View {
        let shown = w::shorten_store_path(&self.store_path);
        let full = self.store_path.display().to_string();
        let path_line: View = w::muted(w::caption(shown.clone()))
            .horizontal_alignment(HorizontalAlignment::Center)
            .into();
        Border::new()
            .padding(Thickness::uniform(t::GUTTER))
            .content(
                StackPanel::new()
                    .spacing(t::SPACE_2)
                    .horizontal_alignment(HorizontalAlignment::Center)
                    .vertical_alignment(VerticalAlignment::Center)
                    .children((
                        w::glyph(w::GLYPH_LOCK),
                        w::subtitle(MISSING_STORE_HEADING)
                            .horizontal_alignment(HorizontalAlignment::Center),
                        if shown == full {
                            path_line
                        } else {
                            path_line.tooltip(full)
                        },
                        w::muted(w::body(MISSING_STORE_HINT))
                            .horizontal_alignment(HorizontalAlignment::Center)
                            .max_width(MISSING_STORE_HINT_W)
                            .text_wrapping(TextWrapping::Wrap),
                    )),
            )
    }

    // -- lock screen ---------------------------------------------------------

    /// The locked face: one optional Hello plate, one label, one opaque well,
    /// one failure line, one `Unlock`, one caption note — 388 DIP wide, no card,
    /// no 330 DIP cap (`docs/UI-REDESIGN.md` §3, `DEVIATIONS.md` D41).
    fn unlock_screen(&self, context: &mut ViewContext<Self>) -> View {
        let mut form: Vec<KeyedView> = Vec::new();
        // The "Unlock with Windows Hello" plate (D41) — only when the start-up
        // probe says the tier is usable; otherwise the form stays exactly as it
        // is. Quiet, not primary: `Unlock` is this screen's one primary plate
        // (D36), and a second white plate would make neither primary. Its
        // tooltip names the enrol command — enrolment is `wsecret-session`'s job
        // (owner decision 4), never this window's.
        if self.hello == HelloPlate::Usable {
            form.push(KeyedView::new(
                "hello",
                Button::new()
                    .resource_overrides(t::subtle_overrides(self.scheme))
                    .is_enabled(!self.unlocking)
                    .on_click(click(context, || Msg::HelloUnlock))
                    .height(t::CONTROL_H)
                    .horizontal_alignment(HorizontalAlignment::Stretch)
                    .automation_name("Unlock with Windows Hello")
                    .content("Unlock with Windows Hello")
                    .tooltip(w::hello_note()),
            ));
        }
        // `Caption 12` (§3): the one step a field label takes in this ramp. The
        // paragraph that used to sit under the form is this tooltip: the fact that
        // there is no silent unlock — so the passphrase is always required —
        // stays discoverable without three engineering lines on the first screen
        // (`docs/UI-CRITIQUE-R6.md` §3 item 1).
        form.push(KeyedView::new(
            "label",
            w::caption("Passphrase").tooltip(w::unlock_note(&self.silent)),
        ));
        form.push(KeyedView::new(
            "passphrase",
            Button::new()
                .resource_overrides(t::input_overrides(self.scheme))
                .horizontal_alignment(HorizontalAlignment::Stretch)
                .horizontal_content_alignment(HorizontalAlignment::Stretch)
                .content(
                    PasswordBox::new()
                        // The `Button` presenter insets a text input by 12 DIP;
                        // pull it back so the well starts on the same column as
                        // `Unlock` (`docs/UI-QA-R5.md` D-2).
                        .margin(t::input_inset_margin())
                        .placeholder_text("Passphrase")
                        .password_reveal_mode(PasswordRevealMode::Hidden)
                        // Two-way, and deliberately so (`docs/DEVIATIONS.md` D29):
                        // `on_password_changed` keeps the model equal to the box's
                        // text, so every planned write is value-equal and XAML drops
                        // it before it can touch the caret. Writing a value that is
                        // *not* the box's text (`password_optional(None)` = the
                        // toolkit's ClearProperty) is what wipes the field.
                        .password(self.passphrase.to_string())
                        // SECURITY-R3 R3-L-02: the passphrase travels in a wrapper
                        // whose `Debug` is redacted, so it cannot reach a log.
                        .on_password_changed(
                            context
                                .callback(|value: String| Msg::PassphraseChanged(Redacted(value))),
                        )
                        .automation_name("Passphrase")
                        .horizontal_alignment(HorizontalAlignment::Stretch)
                        .height(t::CONTROL_H),
                ),
        ));
        if let Some(error) = self.unlock_error.as_ref() {
            // No raw paths on screen: the message is shortened to file names, the
            // full text a tooltip away. `DANGER` is the one chromatic exception
            // (`docs/UI-REDESIGN.md` §1 decision 11).
            let shown = w::shorten_paths(error);
            let line: View = w::caption(shown.clone())
                .foreground(t::danger(self.scheme))
                .text_wrapping(TextWrapping::Wrap)
                .into();
            form.push(KeyedView::new(
                "error",
                if shown == *error {
                    line
                } else {
                    line.tooltip(error.clone())
                },
            ));
        }
        form.push(KeyedView::new(
            "unlock",
            Button::new()
                .resource_overrides(t::primary_overrides(self.scheme))
                .is_enabled(!self.unlocking)
                .key_accelerators(unlock_enter_accelerator(context))
                .on_click(click(context, || Msg::Unlock))
                .height(t::CONTROL_H)
                .horizontal_alignment(HorizontalAlignment::Stretch)
                .automation_name("Unlock")
                .content(if self.unlocking {
                    "Unlocking…"
                } else {
                    "Unlock"
                }),
        ));

        // The column is the gutter's job: a pinned `CONTENT_W` (388 DIP) is wider
        // than the page (375 DIP at this client size) and clipped at the right.
        Border::new()
            .padding(Thickness::uniform(t::GUTTER))
            .content(
                StackPanel::new()
                    .spacing(t::SPACE_2)
                    .vertical_alignment(VerticalAlignment::Center)
                    .keyed_children(form),
            )
    }

    // -- workspace -----------------------------------------------------------

    /// The full-bleed `CHROME` bar (page switch + `Lock`) over the page body.
    fn workspace(&self, context: &mut ViewContext<Self>) -> View {
        // `Lock` is a quiet button: closing the vault is not the action the user
        // came for, and a second white plate on the screen made neither primary
        // (`docs/UI-CRITIQUE-R6.md` §2 item 2).
        let lock: View = Button::new()
            .resource_overrides(t::subtle_overrides(self.scheme))
            .height(t::CONTROL_H)
            .is_enabled(!self.locking)
            .on_click(click(context, || Msg::Lock))
            .automation_name("Lock the vault")
            .content(if self.locking { "Locking…" } else { "Lock" })
            .tooltip("Lock the vault");
        let bar = Grid::new()
            .columns([
                GridLength::Auto,
                GridLength::Auto,
                GridLength::STAR,
                GridLength::Auto,
            ])
            .column_spacing(t::SPACE_2)
            .keyed_children([
                KeyedView::new(
                    "vault-segment",
                    Border::new().grid_column(0).content(self.segment(
                        "Vault",
                        Page::Vault,
                        context,
                    )),
                ),
                KeyedView::new(
                    "ssh-segment",
                    Border::new().grid_column(1).content(self.segment(
                        "SSH keys",
                        Page::Ssh,
                        context,
                    )),
                ),
                KeyedView::new("lock", Border::new().grid_column(3).content(lock)),
            ]);
        let body = match self.page {
            Page::Vault => self.vault_page(context),
            Page::Ssh => self.ssh_page(context),
        };
        Grid::new()
            .rows([GridLength::Auto, GridLength::STAR])
            // `Ctrl+R` lives on the page grid (accelerators attach to a Button or
            // a Grid) and only re-scans; showing the page already refreshed once.
            .key_accelerators(refresh_accelerator(context))
            .children((
                Border::new()
                    .grid_row(0)
                    .background(t::chrome(self.scheme))
                    .border_brush(t::seam(self.scheme))
                    .border_thickness(Thickness::new(0.0, 0.0, 0.0, 1.0))
                    .padding(Thickness::new(t::GUTTER, t::SPACE_2, t::GUTTER, t::SPACE_2))
                    .content(bar),
                Border::new()
                    .grid_row(1)
                    .padding(Thickness::new(t::GUTTER, t::SPACE_3, t::GUTTER, t::GUTTER))
                    .content(body),
            ))
    }

    /// One page-switch segment: a 32 DIP r4 plate. Selected is the `HOVER` plate
    /// with a 1 DIP `WELL_LINE` hairline (`selected_overrides`), not the white
    /// primary plate — that belongs to the action (`docs/UI-CRITIQUE-R6.md` §2 item
    /// 2).
    fn segment(&self, label: &str, page: Page, context: &mut ViewContext<Self>) -> View {
        let selected = self.page == page;
        let overrides = if selected {
            t::selected_overrides(self.scheme)
        } else {
            t::subtle_overrides(self.scheme)
        };
        let text = self.chip_label(label, selected);
        Button::new()
            .resource_overrides(overrides)
            .height(t::CONTROL_H)
            .on_click(click(context, move || Msg::Page(page)))
            .automation_name(label)
            .content(text)
    }

    /// The label of a page segment or a vault chip: muted caption at rest,
    /// full-strength ink **and** a weight when selected — never the tint alone
    /// (§4, `docs/UI-QA-R5.md` D-6).
    fn chip_label(&self, label: &str, selected: bool) -> TextBlock {
        if selected {
            w::caption_strong(label)
        } else {
            w::muted(w::caption(label))
        }
    }

    // -- vault page ----------------------------------------------------------

    fn vault_page(&self, context: &mut ViewContext<Self>) -> View {
        // One column (`DEVIATIONS.md` D26): the window is a tall, narrow tray bar,
        // so the list gets the height and the detail card sits under it. The card
        // only exists while a row is selected — nothing selected means the list
        // takes the height (`docs/UI-REDESIGN.md` §1 decision 6).
        let mut rows: Vec<GridLength> = Vec::new();
        let mut children: Vec<KeyedView> = Vec::new();
        let mut index = 0i32;
        // The vault filter is a group-level control: inside a group the vault is
        // already fixed (`docs/UI-GROUPING-NOTES.md` D39).
        if self.group.is_none() && self.vaults.len() > 1 {
            children.push(KeyedView::new(
                "vaults",
                Border::new()
                    .grid_row(index)
                    .content(self.vault_chips(context)),
            ));
            rows.push(GridLength::Auto);
            index += 1;
        }
        if self.group.is_some() {
            // The entry level's back affordance (item 3): one 32 DIP monochrome
            // `← groups` button in its own row. `Esc` cannot be bound — the
            // pinned `AcceleratorKey` enum has no Escape variant (D39).
            children.push(KeyedView::new(
                "back",
                Border::new()
                    .grid_row(index)
                    .content(self.back_row(context)),
            ));
            rows.push(GridLength::Auto);
            index += 1;
        }
        children.push(KeyedView::new(
            "search",
            Border::new()
                .grid_row(index)
                .content(self.search_box(context)),
        ));
        rows.push(GridLength::Auto);
        index += 1;
        children.push(KeyedView::new(
            "count",
            Border::new()
                .grid_row(index)
                .content(w::muted(w::caption(self.count_line()))),
        ));
        rows.push(GridLength::Auto);
        index += 1;
        children.push(KeyedView::new(
            "rows",
            Border::new()
                .grid_row(index)
                .content(self.level_list(context)),
        ));
        rows.push(GridLength::Star(1.0));
        index += 1;
        if let Some(detail) = self.entry_detail(context) {
            children.push(KeyedView::new(
                "detail",
                Border::new().grid_row(index).content(
                    // Capped and scrollable: the tallest card composes to 190 DIP,
                    // so 200 never clips and the list keeps its rows.
                    ScrollViewer::new()
                        .max_height(t::DETAIL_MAX_HEIGHT)
                        .vertical_scroll_bar_visibility(ScrollBarVisibility::Auto)
                        .content(detail),
                ),
            ));
            rows.push(GridLength::Auto);
        }
        Grid::new()
            .rows(rows)
            .row_spacing(t::SPACE_2)
            .keyed_children(children)
    }

    /// The list of the current level (items 2/3): groups at the group level,
    /// one group's entries at the entry level. Both keep the existing flush row
    /// and native selection style.
    fn level_list(&self, context: &ViewContext<Self>) -> View {
        if self.names.is_empty() {
            return w::empty_state(
                "Nothing stored yet",
                "Add one with wsecret set in Windows Terminal.",
            );
        }
        if self.group.is_none() {
            let groups = self.visible_groups();
            if groups.is_empty() {
                return self.no_match_state(true);
            }
            let items = groups
                .iter()
                .enumerate()
                .map(|(index, group)| self.group_row(context, index, group))
                .collect();
            self.rows_list(context, items, self.group_selected, true)
        } else {
            let members = self.visible_members();
            if members.is_empty() {
                return self.no_match_state(false);
            }
            let items = members
                .iter()
                .enumerate()
                .map(|(index, (name, role))| self.entry_row(context, index, name, role))
                .collect();
            self.rows_list(context, items, self.selected, false)
        }
    }

    /// The empty state of a query that matched nothing, at whichever level the
    /// search is on (`docs/UI-GROUPING-NOTES.md` item 5).
    fn no_match_state(&self, groups_level: bool) -> View {
        let total = if groups_level {
            self.groups().len()
        } else {
            self.entered_group()
                .map(|group| group.members.len())
                .unwrap_or(0)
        };
        let noun = if groups_level { "group" } else { "entry" };
        let all = if groups_level {
            w::plural(total, "group", "groups")
        } else {
            w::plural(total, "entry", "entries")
        };
        w::no_result(
            &format!("No {noun} matches “{}”", self.search.trim()),
            &format!("Clear the search box to see all {all}."),
        )
    }

    /// The `ListView` both levels share: the native selection rectangle (fill +
    /// accent rail, D-2/D-10) over the content column, and the row reserve
    /// (`docs/UI-QA-R5.md` D-10a) — one pitch of bottom padding so a partial
    /// row never butts against the detail card.
    fn rows_list(
        &self,
        context: &ViewContext<Self>,
        items: Vec<KeyedView>,
        selected: Option<usize>,
        groups_level: bool,
    ) -> View {
        let list = ListView::new()
            .margin(t::selection_inset_margin())
            .selection_mode(ListViewSelectionMode::Single)
            .selected_index(selected)
            // The two levels keep their selection in two fields, and the
            // messages are built per level: a selection event that was queued
            // before a group was entered can never land on an entry row.
            .on_selection_changed(if groups_level {
                context.callback(Msg::SelectGroup)
            } else {
                context.callback(Msg::Select)
            })
            .collection_slot(ListViewSlot::Items, items);
        Border::new()
            .padding(Thickness::new(0.0, 0.0, 0.0, t::ROW_PITCH))
            .content(list)
    }

    /// The entry level's back affordance (item 3): one 32 DIP monochrome
    /// `← groups` button in its own row — the only way out of a group, since
    /// `Esc` cannot be bound (`AcceleratorKey` has no Escape variant, D39).
    fn back_row(&self, context: &ViewContext<Self>) -> View {
        // Wrapped in a one-child stack so the plate hugs its label — a
        // left `horizontal_alignment` is banned file-wide (`fix4` in
        // `tests/ui-fixes.rs`).
        StackPanel::new().children((Button::new()
            .resource_overrides(t::subtle_overrides(self.scheme))
            .height(t::CONTROL_H)
            .on_click(click(context, || Msg::LeaveGroup))
            .automation_name("Back to the groups")
            .content(w::body("← groups"))
            .tooltip("Back to the group list"),))
    }

    /// One caption of a row's right cell: full-strength ink on the selected row
    /// (the muted tone over the light selection fill measures 4.44:1, just
    /// under the floor — `docs/UI-QA-R5.md` D-6), the muted tone elsewhere.
    fn row_caption(&self, text: String, selected: bool, muted_at_rest: bool) -> TextBlock {
        let label = w::caption(text);
        if selected || !muted_at_rest {
            label
        } else {
            w::muted(label)
        }
    }

    /// One group row (item 2): `Grid[Star, Auto, Auto]` — name left; the muted
    /// member count and the `TOTP` marker as one cluster; the vault caption in
    /// its own trailing cell when `All` is selected (hidden inside a vault, where
    /// it would be redundant). The vault cell keeps the row's own 8 DIP column
    /// gap, so the caption reads as a separate trailing label instead of a third
    /// token glued to `3 · TOTP` (`docs/UI-QA-R6.md` §6).
    fn group_row(&self, context: &ViewContext<Self>, index: usize, group: &g::Group) -> KeyedView {
        let selected = self.group_selected == Some(index);
        let phase = w::surface_phase(
            self.hover == Some(Surface::Row(index)),
            self.press == Some(Surface::Row(index)),
            selected,
        );
        let mut cols: Vec<GridLength> = vec![GridLength::STAR, GridLength::Auto];
        let mut row_parts: Vec<KeyedView> = Vec::new();
        row_parts.push(KeyedView::new(
            "name",
            Border::new()
                .grid_column(0)
                .vertical_alignment(VerticalAlignment::Center)
                .content(
                    w::body(group.name.clone())
                        .vertical_alignment(VerticalAlignment::Center)
                        .text_trimming(TextTrimming::CharacterEllipsis),
                ),
        ));
        let mut cluster: Vec<KeyedView> = vec![KeyedView::new(
            "count",
            Border::new()
                .vertical_alignment(VerticalAlignment::Center)
                .content(self.row_caption(group.members.len().to_string(), selected, true)),
        )];
        if group.has_totp() {
            cluster.push(KeyedView::new(
                "totp",
                Border::new()
                    .vertical_alignment(VerticalAlignment::Center)
                    .content(self.row_caption("· TOTP".to_string(), selected, false)),
            ));
        }
        row_parts.push(KeyedView::new(
            "right",
            Border::new()
                .grid_column(1)
                .vertical_alignment(VerticalAlignment::Center)
                .content(
                    StackPanel::new()
                        .orientation(Orientation::Horizontal)
                        .spacing(t::SPACE_1)
                        .keyed_children(cluster),
                ),
        ));
        if self.vault_filter.is_none() {
            // Always present on every row when shown, `Other` included: the
            // trailing column is either on every row or on none (`D36`).
            cols.push(GridLength::Auto);
            let vault = group.vault.as_deref().unwrap_or("");
            let label = self.row_caption(w::vault_label(vault), selected, true);
            row_parts.push(KeyedView::new(
                "vault",
                Border::new()
                    .grid_column(2)
                    .vertical_alignment(VerticalAlignment::Center)
                    .content(label.tooltip(w::vault_tooltip(vault))),
            ));
        }
        self.row_item(
            context,
            index,
            phase,
            group.key(),
            Grid::new()
                .columns(cols)
                .column_spacing(t::SPACE_2)
                .keyed_children(row_parts),
        )
    }

    /// One entry row (item 3): the entry is labelled by its role — the canonical
    /// word (`Password`, `One-time password`, …) or the field title as-is.
    fn entry_row(
        &self,
        context: &ViewContext<Self>,
        index: usize,
        name: &str,
        role: &g::Role,
    ) -> KeyedView {
        let phase = w::surface_phase(
            self.hover == Some(Surface::Row(index)),
            self.press == Some(Surface::Row(index)),
            self.selected == Some(index),
        );
        self.row_item(
            context,
            index,
            phase,
            name.to_string(),
            w::body(role.label())
                .vertical_alignment(VerticalAlignment::Center)
                .text_trimming(TextTrimming::CharacterEllipsis),
        )
    }

    /// The row shell both levels share: the 36 DIP plate on a 40 DIP pitch
    /// (`docs/UI-REDESIGN.md` §4), keyed by the row's store identity.
    fn row_item(
        &self,
        context: &ViewContext<Self>,
        index: usize,
        phase: w::SurfacePhase,
        key: String,
        content: impl Into<View>,
    ) -> KeyedView {
        let plate = surface_plate(
            context,
            Surface::Row(index),
            phase,
            self.scheme,
            VerticalAlignment::Stretch,
            Thickness::new(t::ROW_PADDING_H, 0.0, t::ROW_PADDING_H, 0.0),
            content,
        );
        KeyedView::new(
            key,
            ListViewItem::new().height(t::ROW_PITCH).content(
                Border::new()
                    .padding(Thickness::new(0.0, 0.0, 0.0, t::ROW_GAP))
                    .content(plate),
            ),
        )
    }

    /// The vault selector: one chip per vault plus `All`, on the same 32 DIP r4
    /// plate as the page switch. Horizontally scrollable, so a store with many
    /// vaults still works in a 420 DIP window. Kept hand-built on purpose — the
    /// crate has a `SelectorBar`, but `CommandBar` also existed
    /// (`docs/UI-REDESIGN.md` §1 decision 5).
    fn vault_chips(&self, context: &mut ViewContext<Self>) -> View {
        let chip = |label: String, value: Option<String>, selected: bool| -> View {
            let overrides = if selected {
                t::selected_overrides(self.scheme)
            } else {
                t::subtle_overrides(self.scheme)
            };
            let text = self.chip_label(&label, selected);
            Button::new()
                .resource_overrides(overrides)
                .height(t::CONTROL_H)
                .on_click(click(context, move || Msg::VaultFilter(value.clone())))
                .automation_name(label.clone())
                .content(text)
        };
        let mut chips: Vec<KeyedView> = vec![KeyedView::new(
            "all",
            chip("All".to_string(), None, self.vault_filter.is_none()),
        )];
        for vault in &self.vaults {
            // The chip and the row's trailing caption share one label
            // (`w::vault_label`), so the filter and the list can never disagree.
            let label = w::vault_label(vault);
            chips.push(KeyedView::new(
                format!("vault:{vault}"),
                chip(
                    label,
                    Some(vault.clone()),
                    self.vault_filter.as_deref() == Some(vault.as_str()),
                ),
            ));
        }
        ScrollViewer::new()
            .horizontal_scroll_bar_visibility(ScrollBarVisibility::Hidden)
            .vertical_scroll_bar_visibility(ScrollBarVisibility::Disabled)
            .content(
                StackPanel::new()
                    .orientation(Orientation::Horizontal)
                    .spacing(t::SPACE_1)
                    .keyed_children(chips),
            )
    }

    /// The live-search input: the toolkit's `AutoSuggestBox` in the opaque well.
    /// The placeholder names the level and the count line carries the counts
    /// (`docs/UI-GROUPING-NOTES.md` item 5).
    fn search_box(&self, context: &mut ViewContext<Self>) -> View {
        // What `Enter` will open at the group level: the highlighted group,
        // else the first that answers. `None` at the entry level, where `Enter`
        // selects the first match.
        let enter_group = if self.group.is_none() {
            let groups = self.visible_groups();
            let index = self
                .group_selected
                .filter(|index| *index < groups.len())
                .unwrap_or(0);
            groups.get(index).map(|group| group.key())
        } else {
            None
        };
        Button::new()
            .resource_overrides(t::input_overrides(self.scheme))
            .horizontal_alignment(HorizontalAlignment::Stretch)
            .horizontal_content_alignment(HorizontalAlignment::Stretch)
            .key_accelerators(select_first_accelerator(context, enter_group))
            .content(
                AutoSuggestBox::new()
                    // The same presenter inset as the passphrase well (D-2).
                    .margin(t::input_inset_margin())
                    .placeholder_text(self.search_placeholder())
                    .text(self.search.clone())
                    .on_text_changed(context.callback(Msg::SearchChanged))
                    .element_ref(&self.search_focus)
                    .automation_name(self.search_placeholder())
                    // The tooltip names what `Enter` does **at this level**:
                    // it opens a group at the group level and selects the first
                    // match at the entry level (`docs/APP-UX.md` §2).
                    .tooltip(if self.group.is_none() {
                        "Type to filter — Enter opens the highlighted group, else the first match"
                    } else {
                        "Type to filter — Enter selects the first match"
                    }),
            )
    }

    /// The detail card, or `None` when nothing is selected.
    fn entry_detail(&self, context: &mut ViewContext<Self>) -> Option<View> {
        let name = self.selected_name()?;
        let kind = self.entry_kind_of(&name);
        let totp_kind = kind == w::EntryKind::Totp;
        let copy_label = if totp_kind {
            "Copy code"
        } else {
            "Copy secret"
        };
        let mut items: Vec<KeyedView> = Vec::new();
        // The head names the entry by its store-name remainder (`gmail`,
        // `gmail/notes`) and carries a plate **only** for the kinds the masked
        // well cannot say (`TOTP`/`SSH`) — the `password`/`note` plates and the
        // flat list's `· TOTP` title suffix are deleted
        // (`docs/UI-CRITIQUE-R6.md` §2 item 7, `docs/DEVIATIONS.md` D39).
        let mut head: Vec<KeyedView> = vec![KeyedView::new(
            "title",
            Border::new()
                .grid_column(0)
                .content(w::subtitle(w::split_vault(&name).1).text_wrapping(TextWrapping::Wrap)),
        )];
        if let Some(plate) = w::badge_label(kind) {
            head.push(KeyedView::new(
                "badge",
                Border::new()
                    .grid_column(1)
                    .vertical_alignment(VerticalAlignment::Center)
                    .content(w::badge(self.scheme, plate)),
            ));
        }
        items.push(KeyedView::new(
            "head",
            Grid::new()
                .columns([GridLength::STAR, GridLength::Auto])
                .column_spacing(t::SPACE_2)
                .keyed_children(head),
        ));

        let snapshot = self
            .totp
            .as_ref()
            .filter(|_| self.totp_name.as_deref() == Some(name.as_str()));
        // A selected TOTP entry either has a live snapshot or a reason it cannot
        // have one (`docs/UI-QA-R5.md` D-9). `Copy code` is enabled only in the
        // first case: an enabled button that copies nothing is a lie.
        let failure = self
            .totp_error
            .as_ref()
            .filter(|_| totp_kind && self.totp_name.as_deref() == Some(name.as_str()));
        if totp_kind {
            let body: View = match (snapshot, failure) {
                (Some(snapshot), _) => StackPanel::new().spacing(t::SPACE_1).children((
                    w::title(w::spaced(&snapshot.code))
                        .is_text_selection_enabled(false)
                        .vertical_alignment(VerticalAlignment::Center),
                    // A `Rectangle` pair, not a `ProgressRing`/`ProgressBar`:
                    // both are accent-only with no foreground setter
                    // (`docs/UI-REDESIGN.md` §1 decision 14).
                    w::track(self.scheme, snapshot.remaining, snapshot.period),
                    // Full-strength caption: muted ink inside the well measures
                    // 4.25:1 in the light theme (`D31` deviation 9).
                    w::caption(w::totp_countdown(snapshot.remaining, snapshot.period)),
                )),
                // §3: the failure sentence **in the well**, never the endless
                // "computing" line. The sentence names the state; the cause stays
                // in the tooltip, path-free like every other on-screen message
                // (`docs/UI-CRITIQUE-R6.md` §2 item 1).
                (None, Some(reason)) => StackPanel::new().spacing(t::SPACE_1).children((
                    w::caption("This entry's key is not a TOTP secret.")
                        .text_wrapping(TextWrapping::Wrap)
                        .tooltip(w::shorten_paths(reason)),
                )),
                (None, None) => StackPanel::new().spacing(t::SPACE_1).children((
                    w::title("—— ——").is_text_selection_enabled(false),
                    w::track(self.scheme, 0, 30),
                    w::caption("computing the next code…"),
                )),
            };
            items.push(KeyedView::new("code", w::totp_plate(self.scheme, body)));
        } else {
            // A note is one secret whose value is prose (D28); it gets the same
            // opaque well and the same fixed 8-dot mask.
            items.push(KeyedView::new(
                "secret",
                w::well(
                    self.scheme,
                    w::body(w::MASK)
                        .is_text_selection_enabled(false)
                        .vertical_alignment(VerticalAlignment::Center),
                ),
            ));
        }

        items.push(KeyedView::new(
            "actions",
            w::action_row(vec![
                KeyedView::new(
                    "copy",
                    // Deliberately no key accelerator: Copy is a deliberate click
                    // (`docs/APP-UX.md` §2). The policy note is its tooltip.
                    Button::new()
                        .resource_overrides(t::primary_overrides(self.scheme))
                        .height(t::CONTROL_H)
                        .is_enabled(!totp_kind || snapshot.is_some())
                        .on_click(click(context, || Msg::Copy))
                        .automation_name(copy_label)
                        .content(copy_label)
                        .tooltip(COPY_NOTE),
                ),
                KeyedView::new(
                    "reveal",
                    Button::new()
                        .resource_overrides(t::subtle_overrides(self.scheme))
                        .height(t::CONTROL_H)
                        .is_enabled(!super::reveal::reveal_window_open())
                        .on_click(click(context, || Msg::Reveal))
                        .automation_name("Reveal the secret in a separate window")
                        .content("Reveal…"),
                ),
            ]),
        ));
        Some(w::card(
            self.scheme,
            StackPanel::new().spacing(t::SPACE_3).keyed_children(items),
        ))
    }

    // -- ssh page ------------------------------------------------------------

    fn ssh_page(&self, context: &mut ViewContext<Self>) -> View {
        let mut items: Vec<KeyedView> = Vec::new();

        // The agent card carries the residual risk as one muted line: the sentence
        // is important enough to keep, and a 420 DIP bar cannot afford a chip.
        // The headline is the state in four words; the census ("3 identities — 1
        // from this store, 2 others") is the tooltip (`docs/UI-CRITIQUE-R6.md` §2
        // item 1). The not-running state keeps its two lines: it is an instruction.
        let (headline, census, detail) = if self.ssh.agent_ok {
            (
                format!(
                    "Agent running · {}",
                    w::plural(self.ssh.identities, "key", "keys")
                ),
                Some(format!(
                    "{} — {} from this store, {}",
                    w::plural(self.ssh.identities, "identity", "identities"),
                    self.ssh.loaded_count(),
                    w::plural(self.ssh.others, "other", "others")
                )),
                None,
            )
        } else {
            (
                "The OpenSSH agent is not running.".to_string(),
                None,
                Some(self.ssh.agent_error.clone().unwrap_or_else(|| {
                    "start it once with Start-Service ssh-agent (admin), then press Ctrl+R"
                        .to_string()
                })),
            )
        };
        let endpoint = w::shorten(&self.ssh.agent_path, 40);
        items.push(KeyedView::new(
            "agent",
            w::card(
                self.scheme,
                StackPanel::new().spacing(t::SPACE_1).keyed_children(vec![
                    // `Body 14`, not `BodyStrong`: §3's table gives the headline
                    // the plain step (`docs/UI-QA-R5.md` D-8).
                    KeyedView::new(
                        "headline",
                        if let Some(census) = census {
                            w::body(headline).tooltip(census)
                        } else {
                            View::from(w::body(headline))
                        },
                    ),
                    KeyedView::new(
                        "endpoint",
                        w::muted(w::caption(endpoint.clone()))
                            .text_trimming(TextTrimming::CharacterEllipsis)
                            .tooltip(self.ssh.agent_path.clone()),
                    ),
                    KeyedView::new(
                        "risk",
                        w::caption(RISK_NOTE)
                            .opacity(t::MUTED_OPACITY)
                            .text_wrapping(TextWrapping::Wrap)
                            .tooltip(RISK_NOTE),
                    ),
                    if let Some(detail) = detail {
                        KeyedView::new(
                            "agent-hint",
                            // The state table's second line is 14, not a caption.
                            w::muted(
                                w::body(w::shorten_paths(&detail))
                                    .text_wrapping(TextWrapping::Wrap),
                            ),
                        )
                    } else {
                        KeyedView::new("agent-hint", Border::new())
                    },
                ]),
            ),
        ));

        // `Last action` as an InfoBar was 60 DIP of the bar for something the
        // status line already says (`docs/UI-REDESIGN.md` §3).
        if self.ssh.keys.is_empty() {
            items.push(KeyedView::new(
                "no-keys",
                w::empty_state(
                    "No SSH key here yet",
                    "Generate one below, or import an ed25519 key — wsecret stores the agent wire \
                     form, encrypted.",
                ),
            ));
        } else {
            let cards: Vec<KeyedView> = self
                .ssh
                .keys
                .iter()
                .enumerate()
                .map(|(index, row)| {
                    KeyedView::new(row.name.clone(), self.ssh_card(context, index, row))
                })
                .collect();
            items.push(KeyedView::new(
                "keys",
                StackPanel::new().spacing(t::SPACE_2).keyed_children(cards),
            ));
        }
        items.push(KeyedView::new("add", self.ssh_add_key(context)));

        let row_count = items.len();
        let filled: Vec<KeyedView> = items
            .into_iter()
            .enumerate()
            .map(|(row, item)| {
                KeyedView::new(
                    item.key().clone(),
                    Border::new()
                        .grid_row(row as i32)
                        .horizontal_alignment(HorizontalAlignment::Stretch)
                        .content(item.view().clone()),
                )
            })
            .collect();
        Grid::new()
            .columns([GridLength::STAR])
            .rows((0..row_count).map(|_| GridLength::Auto))
            .row_spacing(t::SPACE_3)
            .horizontal_alignment(HorizontalAlignment::Stretch)
            .keyed_children(filled)
    }

    /// One stored key: name, state plate, selectable public line, and the three
    /// agent actions. The buttons act on *this* card — no separate selection step.
    fn ssh_card(&self, context: &mut ViewContext<Self>, index: usize, row: &PublicKeyRow) -> View {
        let busy = self.ssh.busy;
        let agent = self.ssh.agent_ok;
        w::compact_card(
            self.scheme,
            StackPanel::new().spacing(t::SPACE_2).keyed_children(vec![
                KeyedView::new(
                    "head",
                    Grid::new()
                        .columns([GridLength::STAR, GridLength::Auto])
                        .column_spacing(t::SPACE_2)
                        .children((
                            Border::new().grid_column(0).content(
                                w::subtitle(row.name.clone())
                                    .text_trimming(TextTrimming::CharacterEllipsis),
                            ),
                            Border::new()
                                .grid_column(1)
                                .vertical_alignment(VerticalAlignment::Center)
                                .content(w::badge(self.scheme, w::status_chip(row.loaded)))
                                .tooltip(agent_state_hint(row.loaded)),
                        )),
                ),
                KeyedView::new(
                    "public",
                    StackPanel::new()
                        .orientation(Orientation::Horizontal)
                        .spacing(t::SPACE_2)
                        .children((
                            w::muted(w::caption(w::key_type_label(&row.public_line))),
                            // Public by definition, and the user pastes it into
                            // `authorized_keys`, so this line *is* selectable.
                            w::muted(w::caption(w::shorten(&row.public_line, 40)))
                                .is_text_selection_enabled(true)
                                .tooltip("public key line — safe to paste into authorized_keys"),
                        )),
                ),
                KeyedView::new(
                    "actions",
                    w::action_row(vec![
                        KeyedView::new(
                            "load",
                            Button::new()
                                .resource_overrides(if row.loaded {
                                    t::subtle_overrides(self.scheme)
                                } else {
                                    t::primary_overrides(self.scheme)
                                })
                                .height(t::CONTROL_H)
                                .is_enabled(!busy && agent)
                                .on_click(click(context, move || {
                                    Msg::SshSelectAnd(index, SshAction::Load)
                                }))
                                .automation_name("Load the key into the agent")
                                .content("Load"),
                        ),
                        KeyedView::new(
                            "unload",
                            Button::new()
                                .resource_overrides(t::subtle_overrides(self.scheme))
                                .height(t::CONTROL_H)
                                .is_enabled(!busy && agent)
                                .on_click(click(context, move || {
                                    Msg::SshSelectAnd(index, SshAction::Unload)
                                }))
                                .automation_name("Unload the key from the agent")
                                .content("Unload"),
                        ),
                        KeyedView::new(
                            "export",
                            Button::new()
                                .resource_overrides(t::subtle_overrides(self.scheme))
                                .height(t::CONTROL_H)
                                .is_enabled(!busy)
                                .on_click(click(context, move || {
                                    Msg::SshSelectAnd(index, SshAction::Export)
                                }))
                                .automation_name("Export the public key line")
                                .content("Export public"),
                        ),
                    ]),
                ),
            ]),
        )
    }

    /// Generate / Import, collapsed into an `Expander` with real labels above the
    /// fields and one muted line instead of a paragraph.
    fn ssh_add_key(&self, context: &mut ViewContext<Self>) -> View {
        Expander::new()
            .horizontal_alignment(HorizontalAlignment::Stretch)
            .slots([
                SlotView::new(ExpanderSlot::Header, w::body_strong("Add a key")),
                SlotView::new(
                    ExpanderSlot::Content,
                    StackPanel::new().spacing(t::SPACE_2).keyed_children(vec![
                        KeyedView::new("name-label", w::muted(w::caption("Name"))),
                        KeyedView::new(
                            "name",
                            Button::new()
                                .resource_overrides(t::input_overrides(self.scheme))
                                .horizontal_alignment(HorizontalAlignment::Stretch)
                                .horizontal_content_alignment(HorizontalAlignment::Stretch)
                                .content(
                                    TextBox::new()
                                        .placeholder_text("e.g. ssh-work")
                                        .text(self.ssh.name_input.clone())
                                        .on_text_changed(context.callback(Msg::SshNameChanged))
                                        .automation_name("Name for the new key")
                                        .height(t::CONTROL_H),
                                ),
                        ),
                        KeyedView::new(
                            "path-label",
                            w::muted(w::caption("Path to an OpenSSH ed25519 key file (Import)")),
                        ),
                        KeyedView::new(
                            "path",
                            Button::new()
                                .resource_overrides(t::input_overrides(self.scheme))
                                .horizontal_alignment(HorizontalAlignment::Stretch)
                                .horizontal_content_alignment(HorizontalAlignment::Stretch)
                                .content(
                                    TextBox::new()
                                        .placeholder_text("C:\\Users\\…\\.ssh\\id_ed25519")
                                        .text(self.ssh.path_input.clone())
                                        .on_text_changed(context.callback(Msg::SshPathChanged))
                                        .automation_name("Path to the key file")
                                        .height(t::CONTROL_H),
                                ),
                        ),
                        KeyedView::new(
                            "actions",
                            w::action_row(vec![
                                KeyedView::new(
                                    "generate",
                                    Button::new()
                                        .resource_overrides(t::primary_overrides(self.scheme))
                                        .height(t::CONTROL_H)
                                        .is_enabled(!self.ssh.busy)
                                        .on_click(click(context, || {
                                            Msg::SshAct(SshAction::Generate)
                                        }))
                                        .automation_name("Generate a key")
                                        .content("Generate"),
                                ),
                                KeyedView::new(
                                    "import",
                                    Button::new()
                                        .resource_overrides(t::subtle_overrides(self.scheme))
                                        .height(t::CONTROL_H)
                                        .is_enabled(!self.ssh.busy)
                                        .on_click(click(context, || Msg::SshAct(SshAction::Import)))
                                        .automation_name("Import a key file")
                                        .content("Import"),
                                ),
                            ]),
                        ),
                        KeyedView::new(
                            "hint",
                            w::muted(w::caption(ADD_KEY_HINT).text_wrapping(TextWrapping::Wrap)),
                        ),
                    ]),
                ),
            ])
    }

    // -- status bar ----------------------------------------------------------

    /// The 28 DIP footer: the clipboard countdown while one runs, else the last
    /// operation's status. Renders **nothing** when it has nothing to say
    /// (`docs/UI-REDESIGN.md` §3) — no empty grey strip.
    fn status_bar(&self) -> View {
        let status = match self.clipboard_left {
            Some(left) => w::clipboard_countdown(left),
            None => self.status.clone(),
        };
        if status.is_empty() {
            return View::empty();
        }
        let shown = w::shorten_paths(&status);
        let line = w::muted(
            w::caption(shown.clone())
                .text_trimming(TextTrimming::CharacterEllipsis)
                // The 150 ms exit fade is the one motion the status line has.
                .exit_transition(ExitTransition::fade(t::fade_transition())),
        );
        let line: View = if shown == status {
            line.into()
        } else {
            line.tooltip(status.clone())
        };
        Border::new()
            .height(t::STATUS_H)
            .padding(Thickness::new(t::GUTTER, 0.0, t::GUTTER, 0.0))
            .content(line)
    }
}

/// The tooltip of a status plate.
fn agent_state_hint(loaded: bool) -> &'static str {
    if loaded {
        "in the Windows OpenSSH agent right now"
    } else {
        "not in the agent — Load pushes it in"
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use std::path::{Path, PathBuf};

    fn scratch(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("wsecret-app-views-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Whether one whitespace-separated token is still a drive or UNC path.
    /// Deliberately written *independently* of `w::shorten_paths` so the
    /// assertion cannot become tautological. Both separators count: an earlier
    /// version only checked `\\`, so a forward-slash path passed the check while
    /// leaking to the screen (`docs/UI-AUDIT-R2.md` item 3).
    fn still_a_path(token: &str) -> bool {
        let bytes = token.as_bytes();
        let drive = bytes.len() >= 3
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/')
            && (bytes[0] as char).is_ascii_alphabetic();
        drive || token.starts_with("\\\\") || token.starts_with("//")
    }

    /// Post-audit fix 3 (`docs/UI-DESIGN.md` §11): **no raw paths on screen.**
    /// The audit measured full paths from `vault.rs` reaching the status bar and
    /// the InfoBars (`describe_open` → "no store at C:\\…", `ssh_import` →
    /// "could not read C:\\…"). Every on-screen message goes through
    /// `w::shorten_paths` (file names only, full text in a tooltip), so the real
    /// `vault.rs` messages must come out path-free yet still actionable.
    #[test]
    fn fix3_on_screen_messages_never_carry_a_full_path() {
        let dir = scratch("paths");

        // The unlock message for a missing store (carries the path).
        let missing = dir.join("no-such-store");
        let open_error = crate::vault::unlock(Path::new(&missing), b"x").unwrap_err();
        assert!(open_error.contains("no store at"), "{open_error}");

        // The SSH "last action" / status message for an unreadable import.
        let store_path = dir.join("store");
        let mut store =
            wsecret_core::Store::create(&store_path, wsecret_core::format::MIN_OPSLIMIT).unwrap();
        let key = store.unlock(b"passphrase");
        store
            .insert(
                &key,
                &wsecret_core::Entry::new(b"gmail", b"hunter2").unwrap(),
            )
            .unwrap();
        drop(store);
        let session = crate::vault::unlock(&store_path, b"passphrase").unwrap();
        let import_error =
            crate::vault::ssh_import(&session, "ssh/x", &dir.join("id_ed25519")).unwrap_err();
        assert!(import_error.contains("could not read"), "{import_error}");

        for (message, file_name) in [
            (&open_error, "no-such-store"),
            (&import_error, "id_ed25519"),
        ] {
            let shown = w::shorten_paths(message);
            assert!(
                !shown.split(' ').any(still_a_path),
                "still a path on screen: {shown}"
            );
            assert!(
                shown.contains(file_name),
                "the file name must survive so the note stays actionable: {shown}"
            );
            // The same message rendered with forward slashes must come out clean
            // too: `--smoke` and `%TEMP%` messages reach us that way.
            let forward = message.replace('\\', "/");
            let shown_forward = w::shorten_paths(&forward);
            assert!(
                !shown_forward.split(' ').any(still_a_path),
                "forward-slash path still on screen: {shown_forward}"
            );
            assert!(
                shown_forward.contains(file_name),
                "the file name must survive with forward slashes: {shown_forward}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
