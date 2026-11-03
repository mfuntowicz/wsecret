//! The four screens, written as pure functions of [`Shell`]'s state.
//!
//! Nothing here performs I/O or cryptography: a screen is a function from state to
//! a [`View`], and every interaction is a callback that queues a [`Msg`]. That is
//! the whole reason the toolkit is quarantined in this module — replacing WinUI
//! means rewriting this file and `shell.rs`, not the store or the agent code.
//!
//! Every number comes from [`super::tokens`] and every repeated shape from
//! [`super::widgets`]; what the pinned toolkit can and cannot draw is recorded
//! in `docs/UI-DESIGN-IMPL.md`.

use windows_reactor::*;

use super::shell::{Msg, Page, Shell, SshAction};
use super::tokens as t;
use super::widgets as w;
use crate::secret::Redacted;
use crate::sshkeys::PublicKeyRow;

/// The one-line residual risk every screen carries (`docs/SECURITY-R1.md` §4.1).
const RISK_NOTE: &str = "note: same-user processes can use the agent silently";

/// The muted one-line explanation under the SSH page (`docs/UI-DESIGN.md` §5).
const SSH_HINT: &str =
    "Load pushes the key into the Windows OpenSSH agent, where any process of this user can use it \
     without asking.";

/// The detail-pane copy/reveal policy note (`docs/UI-DESIGN.md` §4).
const COPY_NOTE: &str =
    "Copy places the value on the clipboard and clears it after 30 s if it is still there. Reveal \
     opens a capture-excluded window that hides as soon as it loses focus.";

/// A click handler that builds its message on demand.
///
/// `ViewContext::message` would need `Msg: Clone`, and a `Msg` can carry a
/// decrypted secret (`Msg::Revealed`), so messages are built, never cloned.
fn click(context: &ViewContext<Shell>, make: impl Fn() -> Msg + 'static) -> Callback<()> {
    context.callback(move |()| make())
}

/// The `Enter` accelerator — bound to **Unlock** and nothing else.
///
/// Post-audit fix 2 (`docs/UI-DESIGN.md` §11): `Enter` must never copy a
/// secret. The binding is structural, not a convention: this helper takes no
/// message, so there is no way to ask this module for an `Enter` accelerator
/// on anything but [`Msg::Unlock`]. Copy is a deliberate click
/// (`docs/APP-UX.md` §2) — a keystroke that silently writes secret material to
/// the clipboard is an accidental-leak vector, and a password manager must not
/// make secret exfiltration cheap.
fn unlock_enter_accelerator(context: &ViewContext<Shell>) -> KeyAccelerators {
    KeyAccelerators::new([KeyAccelerator::new(
        AcceleratorKey::Enter,
        AcceleratorModifiers::None,
        click(context, || Msg::Unlock),
    )])
}

/// The `Ctrl+R` accelerator.
fn refresh_accelerator(context: &ViewContext<Shell>) -> KeyAccelerators {
    KeyAccelerators::new([KeyAccelerator::new(
        AcceleratorKey::R,
        AcceleratorModifiers::Control,
        click(context, || Msg::Refresh),
    )])
}

impl Shell {
    /// The window's root: the caption identity, one screen, the status bar.
    pub(super) fn root(&self, context: &mut ViewContext<Self>) -> View {
        let screen = if self.session.is_some() {
            self.workspace(context)
        } else {
            self.unlock_screen(context)
        };
        Grid::new()
            .rows([GridLength::Auto, GridLength::STAR, GridLength::Auto])
            .children((
                Border::new().grid_row(0).content(self.caption_bar()),
                Border::new().grid_row(1).content(screen),
                Border::new().grid_row(2).content(self.status_bar()),
            ))
    }

    /// The caption area: app identity plus the unlocked store, drawn by the
    /// `TitleBar` control so content extends into the window caption
    /// (`docs/UI-DESIGN.md` §3). The Win32 window title stays exactly `wsecret`
    /// — the capture-exclusion guard looks its window up by that exact title.
    fn caption_bar(&self) -> View {
        let subtitle = if self.session.is_some() {
            w::store_file_label(&self.store_path)
        } else {
            String::new()
        };
        let bar = TitleBar::new()
            .title("wsecret")
            .preferred_height(WindowTitleBarHeight::Tall);
        if subtitle.is_empty() {
            bar.into()
        } else {
            bar.subtitle(subtitle).into()
        }
    }

    // -- lock screen ---------------------------------------------------------

    fn unlock_screen(&self, context: &mut ViewContext<Self>) -> View {
        let mut items: Vec<KeyedView> = vec![
            KeyedView::new("glyph", w::glyph(w::GLYPH_LOCK)),
            KeyedView::new(
                "title",
                TextBlock::new()
                    .text("Unlock your vault")
                    .font_size(t::DISPLAY_SIZE)
                    .font_weight(t::DISPLAY_WEIGHT),
            ),
            KeyedView::new(
                "store",
                w::muted(
                    TextBlock::new()
                        .text(w::store_file_label(&self.store_path))
                        .font_size(t::BODY_SMALL_SIZE)
                        .font_weight(t::BODY_SMALL_WEIGHT),
                )
                .tooltip(self.store_label()),
            ),
            KeyedView::new(
                "passphrase",
                PasswordBox::new()
                    .placeholder_text("Passphrase")
                    .password_reveal_mode(PasswordRevealMode::Hidden)
                    .password(self.passphrase.to_string())
                    // SECURITY-R3 R3-L-02: the passphrase travels in a wrapper whose
                    // `Debug` is redacted, so it cannot end up in a diagnostic log.
                    .on_password_changed(
                        context.callback(|value: String| Msg::PassphraseChanged(Redacted(value))),
                    ),
            ),
        ];
        if let Some(error) = self.unlock_error.as_ref() {
            // Fix 3 (`docs/UI-DESIGN.md` §11): no raw paths on screen — the
            // message is shortened to file names, the full text in a tooltip.
            let shown = w::shorten_paths(error);
            let bar = InfoBar::new()
                .severity(InfoBarSeverity::Error)
                .is_open(true)
                .is_closable(true)
                .on_closed(click(context, || Msg::DismissUnlockError))
                .title("Could not unlock")
                .message(shown.clone());
            let bar: View = if shown == *error {
                bar.into()
            } else {
                bar.tooltip(error.clone())
            };
            items.push(KeyedView::new("error", bar));
        }
        items.push(KeyedView::new(
            "unlock",
            Button::new()
                .style(ButtonStyle::Accent)
                .is_enabled(!self.unlocking)
                .key_accelerators(unlock_enter_accelerator(context))
                .on_click(click(context, || Msg::Unlock))
                .content(if self.unlocking {
                    "Unlocking…"
                } else {
                    "Unlock"
                }),
        ));
        items.push(KeyedView::new(
            "silent",
            // `docs/UI-AUDIT-R2.md` item 2: the probe output reads like a build
            // log, so the card shows a one-line footnote and the detail goes to
            // the tooltip.
            w::footnote(&self.silent),
        ));
        items.push(KeyedView::new(
            "risk",
            // The chip carries its own label now, so it is never a bare glyph.
            w::risk_glyph(RISK_NOTE),
        ));

        Border::new()
            .padding(Thickness::uniform(t::SPACE_8))
            .content(
                Border::new()
                    .max_width(420.0)
                    .horizontal_alignment(HorizontalAlignment::Center)
                    .vertical_alignment(VerticalAlignment::Center)
                    .content(w::card(
                        StackPanel::new().spacing(t::SPACE_3).keyed_children(items),
                    )),
            )
    }

    // -- workspace -----------------------------------------------------------

    fn workspace(&self, context: &mut ViewContext<Self>) -> View {
        let nav_item = |tag: &str, label: &str, icon: View, selected: bool| {
            KeyedView::new(
                tag,
                NavigationViewItem::new()
                    .tag(tag)
                    .is_selected(selected)
                    .slots([
                        SlotView::new(NavigationViewItemSlot::Icon, icon),
                        SlotView::new(
                            NavigationViewItemSlot::Content,
                            TextBlock::new().text(label),
                        ),
                    ]),
            )
        };
        let settings = KeyedView::new(
            "settings",
            NavigationViewItem::new()
                .tag("settings")
                .is_selected(false)
                .slots([
                    SlotView::new(NavigationViewItemSlot::Icon, w::symbol(Symbol::Setting)),
                    SlotView::new(
                        NavigationViewItemSlot::Content,
                        w::muted(TextBlock::new().text("Settings")).tooltip("coming soon"),
                    ),
                ]),
        );
        NavigationView::new()
            .pane_display_mode(NavigationViewPaneDisplayMode::Left)
            .open_pane_length(200.0)
            .is_back_button_visible(NavigationViewBackButtonVisible::Collapsed)
            .is_pane_toggle_button_visible(false)
            .is_settings_visible(false)
            .on_selected_tag_changed(
                context.callback(|tag: Option<String>| match tag.as_deref() {
                    Some("vault") => Msg::Page(Page::Vault),
                    Some("ssh") => Msg::Page(Page::Ssh),
                    _ => Msg::ComingSoon,
                }),
            )
            .slots([
                SlotView::collection(
                    NavigationViewSlot::MenuItems,
                    [
                        nav_item(
                            "vault",
                            "Vault",
                            w::glyph(w::GLYPH_LOCK),
                            self.page == Page::Vault,
                        ),
                        nav_item(
                            "ssh",
                            "SSH keys",
                            w::glyph(w::GLYPH_SSH),
                            self.page == Page::Ssh,
                        ),
                        settings,
                    ],
                ),
                SlotView::new(NavigationViewSlot::Content, self.page_body(context)),
            ])
    }

    /// The command bar: right-aligned at the top of the content area
    /// (`docs/UI-DESIGN.md` §3). Hand-rolled — `CommandBar` + `AppBarButton` is
    /// process-fatal in the pinned toolkit (`docs/UI-DESIGN-IMPL.md` §2).
    fn command_bar(&self, context: &mut ViewContext<Self>) -> View {
        let mut buttons: Vec<KeyedView> = Vec::new();
        if self.page == Page::Vault {
            buttons.push(KeyedView::new(
                "search",
                Button::new()
                    .style(ButtonStyle::Subtle)
                    .height(t::BUTTON_HEIGHT)
                    .on_click(click(context, || Msg::SearchFocus))
                    // Polish (audit §4): a fixed-size, centred glyph — the
                    // free-floating icon sat outside the button's fill.
                    .content(w::symbol_sized(Symbol::Find, t::ICON_SIZE))
                    .tooltip("Search"),
            ));
        }
        buttons.push(KeyedView::new(
            "refresh",
            Button::new()
                .style(ButtonStyle::Subtle)
                .height(t::BUTTON_HEIGHT)
                .on_click(click(context, || Msg::Refresh))
                .content(
                    StackPanel::new()
                        .orientation(Orientation::Horizontal)
                        .spacing(t::SPACE_1)
                        .vertical_alignment(VerticalAlignment::Center)
                        .children((
                            w::symbol_sized(Symbol::Refresh, t::ICON_SIZE),
                            TextBlock::new()
                                .text("Refresh")
                                .vertical_alignment(VerticalAlignment::Center),
                        )),
                )
                .tooltip("Refresh (Ctrl+R)"),
        ));
        buttons.push(KeyedView::new(
            "lock",
            Button::new()
                .style(ButtonStyle::Accent)
                .height(t::BUTTON_HEIGHT)
                .is_enabled(!self.locking)
                .on_click(click(context, || Msg::Lock))
                .content(if self.locking {
                    "Locking…"
                } else {
                    "Lock vault"
                }),
        ));
        StackPanel::new()
            .orientation(Orientation::Horizontal)
            .spacing(t::SPACE_2)
            .horizontal_alignment(HorizontalAlignment::Right)
            .keyed_children(buttons)
    }

    fn page_body(&self, context: &mut ViewContext<Self>) -> View {
        // `Ctrl+R` lives on the page grid (accelerators attach to Button or Grid).
        let body = match self.page {
            Page::Vault => self.vault_page(context),
            Page::Ssh => self.ssh_page(context),
        };
        Grid::new()
            .rows([GridLength::Auto, GridLength::STAR])
            .key_accelerators(refresh_accelerator(context))
            .children((
                Border::new()
                    .grid_row(0)
                    .padding(Thickness::new(t::SPACE_4, t::SPACE_3, t::SPACE_4, 0.0))
                    .content(self.command_bar(context)),
                Border::new().grid_row(1).content(body),
            ))
    }

    // -- vault page ----------------------------------------------------------

    fn vault_page(&self, context: &mut ViewContext<Self>) -> View {
        let grid = Grid::new()
            .columns([GridLength::Star(2.0), GridLength::Star(3.0)])
            .column_spacing(t::SPACE_4)
            .children((
                Border::new()
                    .grid_column(0)
                    .content(self.vault_list(context)),
                Border::new()
                    .grid_column(1)
                    // A selected entry's card hugs its content; the empty-state
                    // card stays full height with the state centred inside it.
                    .vertical_alignment(if self.selected_name().is_some() {
                        VerticalAlignment::Top
                    } else {
                        VerticalAlignment::Stretch
                    })
                    .content(self.entry_detail(context)),
            ));
        Border::new()
            .padding(Thickness::new(
                t::SPACE_4,
                t::SPACE_3,
                t::SPACE_4,
                t::SPACE_4,
            ))
            .content(grid)
    }

    fn vault_list(&self, context: &mut ViewContext<Self>) -> View {
        let header = Grid::new()
            .columns([GridLength::STAR, GridLength::Auto])
            .column_spacing(t::SPACE_2)
            .children((
                Border::new().grid_column(0).content(
                    TextBlock::new()
                        .text("Vault")
                        .font_size(t::TITLE_SIZE)
                        .font_weight(t::TITLE_WEIGHT),
                ),
                Border::new()
                    .grid_column(1)
                    .content(w::chip(self.count_label(), w::ChipTone::Muted)),
            ));

        let mut children: Vec<KeyedView> = vec![
            KeyedView::new("header", header),
            KeyedView::new("search", self.search_box(context)),
        ];
        if self.corrupt > 0 {
            let note = format!("{} entries decrypted but could not be read", self.corrupt);
            children.push(KeyedView::new(
                "corrupt",
                StackPanel::new()
                    .orientation(Orientation::Horizontal)
                    .spacing(t::SPACE_1)
                    .children((
                        w::risk_glyph(note.clone()),
                        w::muted(w::caption(note).text_wrapping(TextWrapping::Wrap)),
                    )),
            ));
        }

        let rows: View = if self.names.is_empty() {
            self.empty_state("No secrets yet", "Add a secret with `wsecret-cli set`.")
        } else {
            let visible = self.visible_names();
            if visible.is_empty() {
                self.empty_state("No matches", "Clear the search to see every entry.")
            } else {
                let items: Vec<KeyedView> = visible
                    .iter()
                    .map(|name| {
                        let kind = self.entry_kind_of(name);
                        let badge = match w::type_badge(kind) {
                            Some(label) => Border::new()
                                .grid_column(2)
                                .content(w::chip(label, w::ChipTone::Muted)),
                            None => Border::new().grid_column(2).content(View::empty()),
                        };
                        KeyedView::new(
                            (*name).clone(),
                            ListViewItem::new().height(36.0).content(
                                Grid::new()
                                    .columns([GridLength::Auto, GridLength::STAR, GridLength::Auto])
                                    .column_spacing(t::SPACE_2)
                                    .children((
                                        Border::new()
                                            .grid_column(0)
                                            .content(w::glyph(w::kind_glyph(kind))),
                                        Border::new().grid_column(1).content(
                                            TextBlock::new()
                                                .text((*name).clone())
                                                .font_size(t::BODY_SIZE)
                                                .font_weight(t::BODY_WEIGHT)
                                                .vertical_alignment(VerticalAlignment::Center)
                                                .text_trimming(TextTrimming::CharacterEllipsis),
                                        ),
                                        badge,
                                    )),
                            ),
                        )
                    })
                    .collect();
                ListView::new()
                    .selection_mode(ListViewSelectionMode::Single)
                    .selected_index(self.selected)
                    .on_selection_changed(context.callback(Msg::Select))
                    .collection_slot(ListViewSlot::Items, items)
            }
        };
        children.push(KeyedView::new("rows", rows));
        StackPanel::new()
            .spacing(t::SPACE_2)
            .keyed_children(children)
    }

    /// A centred empty state: a glyph, a heading, a hint — never a grey box.
    fn empty_state(&self, heading: &str, hint: &str) -> View {
        StackPanel::new()
            .spacing(t::SPACE_2)
            .horizontal_alignment(HorizontalAlignment::Center)
            .vertical_alignment(VerticalAlignment::Center)
            .children((
                w::glyph(w::GLYPH_LOCK),
                TextBlock::new()
                    .text(heading)
                    .font_size(t::SUBTITLE_SIZE)
                    .font_weight(t::SUBTITLE_WEIGHT),
                w::muted(
                    TextBlock::new()
                        .text(hint)
                        .font_size(t::BODY_SMALL_SIZE)
                        .text_wrapping(TextWrapping::Wrap),
                ),
            ))
    }

    /// The live-search input: the toolkit's `AutoSuggestBox` (search glyph,
    /// rounded chrome, clear button). It filters on every keystroke and nothing
    /// else (`docs/UI-DESIGN-IMPL.md` §3).
    fn search_box(&self, context: &mut ViewContext<Self>) -> View {
        AutoSuggestBox::new()
            .placeholder_text("Search key names")
            .text(self.search.clone())
            .on_text_changed(context.callback(Msg::SearchChanged))
            .element_ref(&self.search_focus)
            .height(32.0)
            .tooltip("Type to filter — the clear button resets the list")
    }

    fn entry_detail(&self, context: &mut ViewContext<Self>) -> View {
        let Some(name) = self.selected_name() else {
            return w::card(self.empty_state(
                "Select an entry",
                "Pick a row to copy it, reveal it, or see its TOTP code.",
            ));
        };
        let kind = self.entry_kind_of(&name);
        let totp_kind = kind == w::EntryKind::Totp;
        let mut items: Vec<KeyedView> = Vec::new();

        items.push(KeyedView::new(
            "head",
            Grid::new()
                .columns([GridLength::STAR, GridLength::Auto])
                .column_spacing(t::SPACE_2)
                .children((
                    Border::new().grid_column(0).content(
                        TextBlock::new()
                            .text(name.clone())
                            .font_size(t::SUBTITLE_SIZE)
                            .font_weight(t::SUBTITLE_WEIGHT)
                            .text_wrapping(TextWrapping::Wrap),
                    ),
                    Border::new().grid_column(1).content(w::chip(
                        w::type_badge(kind).unwrap_or("password"),
                        w::ChipTone::Muted,
                    )),
                )),
        ));
        items.push(KeyedView::new(
            "meta",
            w::muted(
                TextBlock::new()
                    .text(if totp_kind {
                        "TOTP entry — the code below is recomputed every second"
                    } else {
                        "Password entry"
                    })
                    .font_size(t::BODY_SMALL_SIZE)
                    .text_wrapping(TextWrapping::Wrap),
            ),
        ));

        if totp_kind {
            match self
                .totp
                .as_ref()
                .filter(|_| self.totp_name.as_deref() == Some(name.as_str()))
            {
                Some(snapshot) => {
                    items.push(KeyedView::new(
                        "code",
                        TextBlock::new()
                            .text(w::spaced(&snapshot.code))
                            .font_size(t::MONO_LARGE_SIZE)
                            .font_weight(t::MONO_LARGE_WEIGHT)
                            .is_text_selection_enabled(false),
                    ));
                    items.push(KeyedView::new(
                        "countdown",
                        StackPanel::new()
                            .orientation(Orientation::Horizontal)
                            .spacing(t::SPACE_2)
                            .children((
                                // Polish (audit §4): the 20 DIP ring drew a
                                // 3-px arc that read as decoration. Sized to
                                // the `MonoLarge` rhythm so the countdown arc
                                // is a real indicator beside the code.
                                ProgressRing::new()
                                    .minimum(0.0)
                                    .maximum(snapshot.period as f64)
                                    .value(snapshot.remaining as f64)
                                    .width(t::MONO_LARGE_SIZE)
                                    .height(t::MONO_LARGE_SIZE),
                                w::muted(
                                    TextBlock::new()
                                        .text(w::totp_countdown(
                                            snapshot.remaining,
                                            snapshot.period,
                                        ))
                                        .font_size(t::BODY_SMALL_SIZE),
                                ),
                            )),
                    ));
                }
                None => {
                    items.push(KeyedView::new(
                        "code",
                        TextBlock::new()
                            .text("—— ——")
                            .font_size(t::MONO_LARGE_SIZE)
                            .font_weight(t::MONO_LARGE_WEIGHT)
                            .is_text_selection_enabled(false),
                    ));
                    items.push(KeyedView::new(
                        "countdown",
                        w::muted(
                            TextBlock::new()
                                .text("computing the next code…")
                                .font_size(t::BODY_SMALL_SIZE),
                        ),
                    ));
                }
            }
        } else {
            items.push(KeyedView::new(
                "secret",
                w::mono(w::MASK)
                    .is_text_selection_enabled(false)
                    .tooltip("the value is never shown here — use Reveal"),
            ));
        }

        if let Some(left) = self.clipboard_left {
            items.push(KeyedView::new(
                "toast",
                w::muted(
                    TextBlock::new()
                        .text(w::clipboard_countdown(left))
                        .font_size(t::CAPTION_SIZE),
                )
                .exit_transition(ExitTransition::fade(
                    std::time::Duration::from_millis(t::MOTION_SLOW_MS),
                )),
            ));
        }

        let copy_label = if totp_kind {
            "Copy code"
        } else {
            "Copy secret"
        };
        items.push(KeyedView::new(
            "actions",
            StackPanel::new()
                .orientation(Orientation::Horizontal)
                .spacing(t::SPACE_2)
                .keyed_children(vec![
                    KeyedView::new(
                        "copy",
                        // Fix 2 (`docs/UI-DESIGN.md` §11): deliberately no key
                        // accelerator — Copy is a mouse-only action by design
                        // (`docs/APP-UX.md` §2), never an accidental keypress.
                        Button::new()
                            .style(ButtonStyle::Accent)
                            .on_click(click(context, || Msg::Copy))
                            .content(copy_label),
                    ),
                    KeyedView::new(
                        "reveal",
                        Button::new()
                            .is_enabled(!super::reveal::reveal_window_open())
                            .on_click(click(context, || Msg::Reveal))
                            .content("Reveal…"),
                    ),
                ]),
        ));
        items.push(KeyedView::new(
            "notes",
            w::faint(
                TextBlock::new()
                    .text(COPY_NOTE)
                    .text_wrapping(TextWrapping::Wrap)
                    .font_size(t::CAPTION_SIZE),
            ),
        ));

        w::card(StackPanel::new().spacing(t::SPACE_3).keyed_children(items))
    }

    // -- ssh page ------------------------------------------------------------

    fn ssh_page(&self, context: &mut ViewContext<Self>) -> View {
        let mut items: Vec<KeyedView> = Vec::new();
        items.push(KeyedView::new(
            "title",
            TextBlock::new()
                .text("SSH keys")
                .font_size(t::TITLE_SIZE)
                .font_weight(t::TITLE_WEIGHT),
        ));

        // Agent summary: an InfoBar-style row — endpoint (truncated), counts,
        // and the residual risk as a muted glyph with the full note in a tooltip.
        let (headline, endpoint) = if self.ssh.agent_ok {
            (
                format!(
                    "{} — {} from this store, {}",
                    w::plural(self.ssh.identities, "identity", "identities"),
                    self.ssh.loaded_count(),
                    w::plural(self.ssh.others, "other", "others")
                ),
                w::shorten(&self.ssh.agent_path, 48),
            )
        } else {
            (
                format!(
                    "agent unreachable: {}",
                    self.ssh
                        .agent_error
                        .clone()
                        .unwrap_or_else(|| "no reply".to_string())
                ),
                w::shorten(&self.ssh.agent_path, 48),
            )
        };
        items.push(KeyedView::new(
            "agent",
            Border::new()
                .background(ThemeBrush::CardBackground)
                .corner_radius(CornerRadius::uniform(t::RADIUS_MD))
                .padding(Thickness::uniform(t::SPACE_3))
                .content(
                    Grid::new()
                        .columns([GridLength::Auto, GridLength::STAR, GridLength::Auto])
                        .column_spacing(t::SPACE_2)
                        .children((
                            Border::new().grid_column(0).content(w::glyph(w::GLYPH_SSH)),
                            Border::new().grid_column(1).content(
                                StackPanel::new().spacing(t::SPACE_1).children((
                                    TextBlock::new()
                                        .text(headline)
                                        .font_size(t::BODY_SMALL_SIZE)
                                        .text_wrapping(TextWrapping::Wrap),
                                    w::muted(w::caption(endpoint.clone())).tooltip(endpoint),
                                )),
                            ),
                            Border::new()
                                .grid_column(2)
                                .content(w::risk_glyph(RISK_NOTE)),
                        )),
                ),
        ));

        if let Some(last) = self.ssh.last.as_ref() {
            // Fix 3 (`docs/UI-DESIGN.md` §11): vault.rs action messages can
            // carry paths (`could not read C:\…`) — shortened on screen, the
            // full note in a tooltip.
            let shown = w::shorten_paths(last);
            let bar = InfoBar::new()
                .severity(InfoBarSeverity::Informational)
                .is_open(true)
                .is_closable(false)
                .title("Last action")
                .message(shown.clone());
            let bar: View = if shown == *last {
                bar.into()
            } else {
                bar.tooltip(last.clone())
            };
            items.push(KeyedView::new("last", bar));
        }

        if self.ssh.keys.is_empty() {
            items.push(KeyedView::new(
                "no-keys",
                self.empty_state(
                    "No SSH keys in this store yet",
                    "Generate one below, or import an existing ed25519 key — wsecret stores the \
                     agent wire form, encrypted.",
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
        items.push(KeyedView::new(
            "hint",
            w::faint(w::caption(SSH_HINT).text_wrapping(TextWrapping::Wrap)).tooltip(SSH_HINT),
        ));

        // Fix 4 (`docs/UI-DESIGN.md` §11): content width = column width. The
        // old page stack hugged its content (audit measurement: cards 554 DIP
        // in a 790 DIP column, the expander 137 DIP — three blocks ending at
        // three x positions, ~30 % dead space). The blocks are now rows of a
        // single `Grid` STAR column, each row explicitly stretched, so every
        // block fills the column (capped at 860 DIP); the card recipe and the
        // reading order are unchanged.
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
        Border::new()
            .padding(Thickness::new(
                t::SPACE_4,
                t::SPACE_3,
                t::SPACE_4,
                t::SPACE_4,
            ))
            .content(
                Grid::new()
                    .columns([GridLength::STAR])
                    .rows((0..row_count).map(|_| GridLength::Auto))
                    .row_spacing(t::SPACE_3)
                    .max_width(860.0)
                    .horizontal_alignment(HorizontalAlignment::Stretch)
                    .keyed_children(filled),
            )
    }

    /// One stored key: name, type badge, fingerprint in mono, status chip, and
    /// one primary action (`docs/UI-DESIGN.md` §5). The buttons act on *this*
    /// card — no separate selection step.
    fn ssh_card(&self, context: &mut ViewContext<Self>, index: usize, row: &PublicKeyRow) -> View {
        let chip = w::status_chip(row.loaded);
        let busy = self.ssh.busy;
        w::card(StackPanel::new().spacing(t::SPACE_2).keyed_children(vec![
                    KeyedView::new(
                        "head",
                        Grid::new()
                            .columns([GridLength::STAR, GridLength::Auto])
                            .column_spacing(t::SPACE_2)
                            .children((
                                Border::new().grid_column(0).content(
                                    TextBlock::new()
                                        .text(row.name.clone())
                                        .font_size(t::SUBTITLE_SIZE)
                                        .font_weight(t::SUBTITLE_WEIGHT)
                                        .text_trimming(TextTrimming::CharacterEllipsis),
                                ),
                                Border::new().grid_column(1).content(w::chip_with_hint(
                                    chip.label,
                                    chip.tone,
                                    agent_state_hint(row.loaded),
                                )),
                            )),
                    ),
                    KeyedView::new(
                        "badges",
                        StackPanel::new()
                            .orientation(Orientation::Horizontal)
                            .spacing(t::SPACE_2)
                            .children((
                                w::chip(w::key_type_label(&row.public_line), w::ChipTone::Muted),
                                w::muted(w::caption(w::shorten(&row.public_line, 64))).tooltip(
                                    "public key line — safe to paste into authorized_keys",
                                ),
                            )),
                    ),
                    KeyedView::new(
                        "actions",
                        StackPanel::new()
                            .orientation(Orientation::Horizontal)
                            .spacing(t::SPACE_2)
                            .keyed_children(vec![
                                KeyedView::new(
                                    "load",
                                    Button::new()
                                        .style(if row.loaded {
                                            ButtonStyle::Default
                                        } else {
                                            ButtonStyle::Accent
                                        })
                                        .is_enabled(!busy)
                                        .on_click(click(context, move || {
                                            Msg::SshSelectAnd(index, SshAction::Load)
                                        }))
                                        .content("Load"),
                                ),
                                KeyedView::new(
                                    "unload",
                                    Button::new()
                                        .is_enabled(!busy)
                                        .on_click(click(context, move || {
                                            Msg::SshSelectAnd(index, SshAction::Unload)
                                        }))
                                        .content("Unload"),
                                ),
                                KeyedView::new(
                                    "export",
                                    Button::new()
                                        .is_enabled(!busy)
                                        .on_click(click(context, move || {
                                            Msg::SshSelectAnd(index, SshAction::Export)
                                        }))
                                        .content("Export public"),
                                ),
                            ]),
                    ),
                ]))
    }

    /// Generate / Import, collapsed into an `Expander` with real labels
    /// (`docs/UI-DESIGN.md` §5).
    fn ssh_add_key(&self, context: &mut ViewContext<Self>) -> View {
        Expander::new()
            // Fix 4: the expander filled only its header (137 DIP measured) —
            // stretch it to the column like every other block.
            .horizontal_alignment(HorizontalAlignment::Stretch)
            .slots([
                SlotView::new(
                    ExpanderSlot::Header,
                    TextBlock::new()
                        .text("Add a key")
                        .font_size(t::SUBTITLE_SIZE)
                        .font_weight(t::SUBTITLE_WEIGHT),
                ),
                SlotView::new(
                    ExpanderSlot::Content,
                    StackPanel::new().spacing(t::SPACE_2).keyed_children(vec![
                        KeyedView::new("name-label", w::muted(w::caption("Name"))),
                        KeyedView::new(
                            "name",
                            TextBox::new()
                                .placeholder_text("e.g. ssh-work")
                                .text(self.ssh.name_input.clone())
                                .on_text_changed(context.callback(Msg::SshNameChanged)),
                        ),
                        KeyedView::new(
                            "path-label",
                            w::muted(w::caption("Path to an OpenSSH ed25519 key file (Import)")),
                        ),
                        KeyedView::new(
                            "path",
                            TextBox::new()
                                .placeholder_text("C:\\Users\\…\\.ssh\\id_ed25519")
                                .text(self.ssh.path_input.clone())
                                .on_text_changed(context.callback(Msg::SshPathChanged)),
                        ),
                        KeyedView::new(
                            "actions",
                            StackPanel::new()
                                .orientation(Orientation::Horizontal)
                                .spacing(t::SPACE_2)
                                .keyed_children(vec![
                                    KeyedView::new(
                                        "generate",
                                        Button::new()
                                            .style(ButtonStyle::Accent)
                                            .is_enabled(!self.ssh.busy)
                                            .on_click(click(context, || {
                                                Msg::SshAct(SshAction::Generate)
                                            }))
                                            .content("Generate"),
                                    ),
                                    KeyedView::new(
                                        "import",
                                        Button::new()
                                            .is_enabled(!self.ssh.busy)
                                            .on_click(click(context, || {
                                                Msg::SshAct(SshAction::Import)
                                            }))
                                            .content("Import"),
                                    ),
                                ]),
                        ),
                        KeyedView::new(
                            "hint",
                            w::faint(
                                w::caption(
                                    "Generate creates an ed25519 key in memory; Import reads the \
                                     file you name. Neither writes the private key anywhere but \
                                     the encrypted store.",
                                )
                                .text_wrapping(TextWrapping::Wrap),
                            ),
                        ),
                    ]),
                ),
            ])
    }

    // -- status bar ----------------------------------------------------------

    /// A single 28 px footer row (`docs/UI-DESIGN.md` §3): state chip, counts,
    /// the store **file name** (full path in a tooltip), and the residual risk
    /// as a muted glyph.
    fn status_bar(&self) -> View {
        let (state_label, state_tone) = if self.session.is_some() {
            if self.locking {
                ("locking…", w::ChipTone::Accent)
            } else {
                ("unlocked", w::ChipTone::Success)
            }
        } else if self.unlocking {
            ("unlocking…", w::ChipTone::Accent)
        } else {
            ("locked", w::ChipTone::Muted)
        };
        let entries = if self.session.is_some() {
            format!("{} entries", self.names.len())
        } else {
            "no session".to_string()
        };
        let loaded = if self.session.is_some() {
            format!("{} key(s) loaded", self.ssh.loaded_count())
        } else {
            String::new()
        };
        let status = if self.status.is_empty() {
            self.clipboard_note.clone().unwrap_or_default()
        } else {
            self.status.clone()
        };
        // Fix 3 (`docs/UI-DESIGN.md` §11): vault.rs status messages can carry
        // full paths — the status bar shows file names only, the full note is
        // a tooltip away.
        let status_shown = w::shorten_paths(&status);
        let status_block = w::muted(
            w::caption(status_shown.clone()).text_trimming(TextTrimming::CharacterEllipsis),
        );
        let status_block: View = if status_shown == status {
            status_block.into()
        } else {
            status_block.tooltip(status.clone())
        };
        let grid = Grid::new()
            .columns([
                GridLength::Auto,
                GridLength::Auto,
                GridLength::Auto,
                GridLength::STAR,
                GridLength::Auto,
                GridLength::Auto,
            ])
            .column_spacing(t::SPACE_3)
            .children((
                Border::new().grid_column(0).content(w::chip_with_icon(
                    state_label,
                    state_tone,
                    w::glyph(w::GLYPH_LOCK),
                )),
                Border::new()
                    .grid_column(1)
                    .content(w::muted(w::caption(entries))),
                Border::new()
                    .grid_column(2)
                    .content(w::muted(w::caption(loaded))),
                Border::new().grid_column(3).content(status_block),
                Border::new().grid_column(4).content(
                    w::muted(w::caption(w::store_file_label(&self.store_path)))
                        .tooltip(format!("store: {}", self.store_label())),
                ),
                Border::new()
                    .grid_column(5)
                    .content(w::risk_glyph(RISK_NOTE)),
            ));
        Border::new()
            .height(28.0)
            .padding(Thickness::new(t::SPACE_4, 0.0, t::SPACE_4, 0.0))
            .content(grid)
    }
}

/// The tooltip of a status chip.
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

        // The unlock InfoBar message for a missing store (carries the path).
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
