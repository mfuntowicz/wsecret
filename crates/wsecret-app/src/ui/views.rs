//! The four screens, written as pure functions of [`Shell`]'s state.
//!
//! Nothing here performs I/O or cryptography: a screen is a function from state to
//! a [`View`], and every interaction is a callback that queues a [`Msg`]. That is
//! the whole reason the toolkit is quarantined in this module — replacing WinUI
//! means rewriting this file and `shell.rs`, not the store or the agent code.

use windows_reactor::*;

use super::shell::{Msg, Page, Shell, SshAction};
use crate::vault;

/// The one-line residual risk every screen carries (`docs/SECURITY-R1.md` §4.1).
const RISK_NOTE: &str = "note: same-user processes can use the agent silently";

/// A click handler that builds its message on demand.
///
/// `ViewContext::message` would need `Msg: Clone`, and a `Msg` can carry a
/// decrypted secret (`Msg::Revealed`), so messages are built, never cloned.
fn click(context: &ViewContext<Shell>, make: impl Fn() -> Msg + 'static) -> Callback<()> {
    context.callback(move |()| make())
}

impl Shell {
    /// The window's root: one screen plus the always-visible status bar.
    pub(super) fn root(&self, context: &mut ViewContext<Self>) -> View {
        let screen = if self.session.is_some() {
            self.workspace(context)
        } else {
            self.unlock_screen(context)
        };
        Grid::new()
            .rows([GridLength::STAR, GridLength::Auto])
            .children((
                Border::new().grid_row(0).content(screen),
                Border::new().grid_row(1).content(self.status_bar()),
            ))
    }

    // -- lock screen ---------------------------------------------------------

    fn unlock_screen(&self, context: &mut ViewContext<Self>) -> View {
        let mut items: Vec<KeyedView> = Vec::new();
        items.push(KeyedView::new(
            "title",
            TextBlock::new()
                .text("wsecret")
                .font_size(34.0)
                .font_weight(FontWeight::SEMI_BOLD),
        ));
        items.push(KeyedView::new(
            "subtitle",
            TextBlock::new()
                .text("Unlock your vault")
                .font_size(16.0)
                .foreground(ThemeBrush::PrimaryText),
        ));
        items.push(KeyedView::new(
            "passphrase",
            PasswordBox::new()
                .placeholder_text("Passphrase")
                .password_reveal_mode(PasswordRevealMode::Hidden)
                .password(self.passphrase.to_string())
                .on_password_changed(context.callback(Msg::PassphraseChanged)),
        ));
        items.push(KeyedView::new(
            "unlock",
            Button::new()
                .style(ButtonStyle::Accent)
                .is_enabled(!self.unlocking)
                .on_click(click(context, || Msg::Unlock))
                .key_accelerators(KeyAccelerators::new([KeyAccelerator::new(
                    AcceleratorKey::Enter,
                    AcceleratorModifiers::None,
                    click(context, || Msg::Unlock),
                )]))
                .content(if self.unlocking {
                    "Unlocking…"
                } else {
                    "Unlock"
                }),
        ));
        if let Some(error) = self.unlock_error.as_ref() {
            items.push(KeyedView::new(
                "error",
                InfoBar::new()
                    .severity(InfoBarSeverity::Error)
                    .is_open(true)
                    .is_closable(false)
                    .title("Could not unlock")
                    .message(error.clone()),
            ));
        }
        items.push(KeyedView::new(
            "store",
            TextBlock::new()
                .text(format!("store: {}", self.store_label()))
                .text_wrapping(TextWrapping::Wrap)
                .font_size(12.0)
                .foreground(ThemeBrush::PrimaryText),
        ));
        items.push(KeyedView::new(
            "silent",
            TextBlock::new()
                .text(self.silent.clone())
                .text_wrapping(TextWrapping::Wrap)
                .font_size(12.0)
                .foreground(ThemeBrush::PrimaryText),
        ));
        items.push(KeyedView::new(
            "risk",
            TextBlock::new()
                .text(RISK_NOTE)
                .text_wrapping(TextWrapping::Wrap)
                .font_size(12.0)
                .foreground(ThemeBrush::SystemCritical),
        ));

        Border::new().padding(Thickness::uniform(32.0)).content(
            StackPanel::new()
                .spacing(12.0)
                .max_width(560.0)
                .horizontal_alignment(HorizontalAlignment::Center)
                .vertical_alignment(VerticalAlignment::Center)
                .keyed_children(items),
        )
    }

    // -- workspace -----------------------------------------------------------

    fn workspace(&self, context: &mut ViewContext<Self>) -> View {
        Grid::new()
            .rows([GridLength::Auto, GridLength::STAR])
            .children((
                Border::new().grid_row(0).content(self.top_bar(context)),
                Border::new().grid_row(1).content(self.page_body(context)),
            ))
    }

    fn top_bar(&self, context: &mut ViewContext<Self>) -> View {
        let page_button = |page: Page, label: &str, context: &mut ViewContext<Self>| {
            let active = self.page == page;
            Button::new()
                .style(if active {
                    ButtonStyle::Accent
                } else {
                    ButtonStyle::Subtle
                })
                .on_click(click(context, move || Msg::Page(page)))
                .content(label)
        };
        let grid = Grid::new()
            .columns([
                GridLength::Auto,
                GridLength::Auto,
                GridLength::STAR,
                GridLength::Auto,
                GridLength::Auto,
            ])
            .children((
                TextBlock::new()
                    .text("wsecret")
                    .font_size(20.0)
                    .font_weight(FontWeight::SEMI_BOLD)
                    .vertical_alignment(VerticalAlignment::Center)
                    .grid_column(0),
                StackPanel::new()
                    .orientation(Orientation::Horizontal)
                    .spacing(8.0)
                    .grid_column(1)
                    .keyed_children(vec![
                        KeyedView::new("vault", page_button(Page::Vault, "Vault", context)),
                        KeyedView::new("ssh", page_button(Page::Ssh, "SSH keys", context)),
                    ]),
                Button::new()
                    .style(ButtonStyle::Subtle)
                    .grid_column(3)
                    .on_click(click(context, || Msg::Refresh))
                    .key_accelerators(KeyAccelerators::new([KeyAccelerator::new(
                        AcceleratorKey::R,
                        AcceleratorModifiers::Control,
                        click(context, || Msg::Refresh),
                    )]))
                    .content("Refresh (Ctrl+R)"),
                Button::new()
                    .grid_column(4)
                    .on_click(click(context, || Msg::Lock))
                    .is_enabled(!self.locking)
                    .content(if self.locking {
                        "Locking…"
                    } else {
                        "Lock vault"
                    }),
            ));
        Border::new()
            .padding(Thickness::new(16.0, 12.0, 16.0, 8.0))
            .content(grid)
    }

    fn page_body(&self, context: &mut ViewContext<Self>) -> View {
        match self.page {
            Page::Vault => self.vault_page(context),
            Page::Ssh => self.ssh_page(context),
        }
    }

    // -- vault page ----------------------------------------------------------

    fn vault_page(&self, context: &mut ViewContext<Self>) -> View {
        let grid = Grid::new()
            .columns([GridLength::Star(2.0), GridLength::Star(3.0)])
            .column_spacing(16.0)
            .children((
                Border::new()
                    .grid_column(0)
                    .content(self.vault_list(context)),
                Border::new()
                    .grid_column(1)
                    .content(self.entry_detail(context)),
            ));
        Border::new()
            .padding(Thickness::new(16.0, 8.0, 16.0, 8.0))
            .content(grid)
    }

    fn vault_list(&self, context: &mut ViewContext<Self>) -> View {
        let visible = self.visible_names();
        let items: Vec<KeyedView> = visible
            .iter()
            .map(|name| {
                KeyedView::new(
                    (*name).clone(),
                    ListViewItem::new().content(
                        TextBlock::new()
                            .text((*name).clone())
                            .text_trimming(TextTrimming::CharacterEllipsis),
                    ),
                )
            })
            .collect();
        let count = if self.search.trim().is_empty() {
            format!("{} entries", self.names.len())
        } else {
            format!("{} of {} entries", visible.len(), self.names.len())
        };
        let mut children: Vec<KeyedView> = vec![
            KeyedView::new(
                "search",
                TextBox::new()
                    .placeholder_text("Search key names")
                    .text(self.search.clone())
                    .on_text_changed(context.callback(Msg::SearchChanged)),
            ),
            KeyedView::new(
                "count",
                TextBlock::new()
                    .text(count)
                    .font_size(12.0)
                    .foreground(ThemeBrush::PrimaryText),
            ),
            KeyedView::new(
                "list",
                ListView::new()
                    .selection_mode(ListViewSelectionMode::Single)
                    .selected_index(self.selected)
                    .on_selection_changed(context.callback(Msg::Select))
                    .collection_slot(ListViewSlot::Items, items),
            ),
        ];
        if self.corrupt > 0 {
            children.push(KeyedView::new(
                "corrupt",
                TextBlock::new()
                    .text(format!(
                        "{} entries decrypted but could not be read",
                        self.corrupt
                    ))
                    .font_size(12.0)
                    .text_wrapping(TextWrapping::Wrap)
                    .foreground(ThemeBrush::SystemCritical),
            ));
        }
        StackPanel::new().spacing(8.0).keyed_children(children)
    }

    fn entry_detail(&self, context: &mut ViewContext<Self>) -> View {
        let mut items: Vec<KeyedView> = Vec::new();
        match self.selected_name() {
            None => {
                items.push(KeyedView::new(
                    "empty",
                    TextBlock::new()
                        .text("Select an entry to copy it, reveal it, or see its TOTP code.")
                        .text_wrapping(TextWrapping::Wrap)
                        .foreground(ThemeBrush::PrimaryText),
                ));
            }
            Some(name) => {
                items.push(KeyedView::new(
                    "name",
                    TextBlock::new()
                        .text(name.clone())
                        .font_size(22.0)
                        .font_weight(FontWeight::SEMI_BOLD)
                        .text_wrapping(TextWrapping::Wrap),
                ));
                let totp_kind = vault::is_totp_name(&name);
                items.push(KeyedView::new(
                    "kind",
                    TextBlock::new()
                        .text(if totp_kind {
                            "TOTP entry — the code below is recomputed every second"
                        } else {
                            "Password entry"
                        })
                        .font_size(12.0)
                        .foreground(ThemeBrush::PrimaryText),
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
                                    .text(spaced(&snapshot.code))
                                    .font_size(40.0)
                                    .font_weight(FontWeight::SEMI_BOLD)
                                    .is_text_selection_enabled(false),
                            ));
                            items.push(KeyedView::new(
                                "countdown",
                                ProgressBar::new()
                                    .minimum(0.0)
                                    .maximum(snapshot.period as f64)
                                    .value(snapshot.remaining as f64),
                            ));
                            items.push(KeyedView::new(
                                "remaining",
                                TextBlock::new()
                                    .text(format!(
                                        "{} s left of {} s",
                                        snapshot.remaining, snapshot.period
                                    ))
                                    .font_size(12.0)
                                    .foreground(ThemeBrush::PrimaryText),
                            ));
                        }
                        None => {
                            items.push(KeyedView::new(
                                "code",
                                TextBlock::new()
                                    .text("------")
                                    .font_size(40.0)
                                    .font_weight(FontWeight::SEMI_BOLD)
                                    .is_text_selection_enabled(false),
                            ));
                            items.push(KeyedView::new(
                                "remaining",
                                TextBlock::new()
                                    .text("computing the next code…")
                                    .font_size(12.0)
                                    .foreground(ThemeBrush::PrimaryText),
                            ));
                        }
                    }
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
                        .spacing(8.0)
                        .keyed_children(vec![
                            KeyedView::new(
                                "copy",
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
                    TextBlock::new()
                        .text(
                            "Copy places the value on the clipboard and clears it after 30 s if it \
                             is still there. Reveal opens a capture-excluded window that hides as \
                             soon as it loses focus.",
                        )
                        .text_wrapping(TextWrapping::Wrap)
                        .font_size(12.0)
                        .foreground(ThemeBrush::PrimaryText),
                ));
            }
        }
        Border::new()
            .background(ThemeBrush::CardBackground)
            .corner_radius(CornerRadius::uniform(8.0))
            .padding(Thickness::uniform(16.0))
            .content(StackPanel::new().spacing(12.0).keyed_children(items))
    }

    // -- ssh page ------------------------------------------------------------

    fn ssh_page(&self, context: &mut ViewContext<Self>) -> View {
        let mut items: Vec<KeyedView> = Vec::new();
        let agent_line = if self.ssh.agent_ok {
            format!(
                "agent {} — {} identities, {} from this store, {} other",
                self.ssh.agent_path,
                self.ssh.identities,
                self.ssh.loaded_count(),
                self.ssh.others
            )
        } else {
            format!(
                "agent {} — unreachable: {}",
                self.ssh.agent_path,
                self.ssh
                    .agent_error
                    .clone()
                    .unwrap_or_else(|| "no reply".to_string())
            )
        };
        items.push(KeyedView::new(
            "agent",
            TextBlock::new()
                .text(agent_line)
                .text_wrapping(TextWrapping::Wrap)
                .font_size(12.0)
                .foreground(if self.ssh.agent_ok {
                    ThemeBrush::PrimaryText
                } else {
                    ThemeBrush::SystemCritical
                }),
        ));

        let rows: Vec<KeyedView> = self
            .ssh
            .keys
            .iter()
            .map(|row| {
                let state = if row.loaded {
                    "loaded in the agent"
                } else {
                    "evicted"
                };
                KeyedView::new(
                    row.name.clone(),
                    ListViewItem::new().content(StackPanel::new().spacing(2.0).keyed_children(
                        vec![
                            KeyedView::new(
                                "name",
                                TextBlock::new()
                                    .text(format!("{} — {}", row.name, state))
                                    .font_weight(if row.loaded {
                                        FontWeight::SEMI_BOLD
                                    } else {
                                        FontWeight::NORMAL
                                    }),
                            ),
                            KeyedView::new(
                                "key",
                                TextBlock::new()
                                    .text(shorten(&row.public_line, 72))
                                    .font_size(11.0)
                                    .foreground(ThemeBrush::PrimaryText)
                                    .text_trimming(TextTrimming::CharacterEllipsis),
                            ),
                        ],
                    )),
                )
            })
            .collect();
        items.push(KeyedView::new(
            "keys",
            ListView::new()
                .selection_mode(ListViewSelectionMode::Single)
                .selected_index(self.ssh.selected)
                .on_selection_changed(context.callback(Msg::SshSelect))
                .collection_slot(ListViewSlot::Items, rows),
        ));
        if self.ssh.keys.is_empty() {
            items.push(KeyedView::new(
                "no-keys",
                TextBlock::new()
                    .text(
                        "No SSH keys in this store yet. Generate one, or import an existing \
                         ed25519 key — wsecret stores the agent wire form, encrypted.",
                    )
                    .text_wrapping(TextWrapping::Wrap)
                    .font_size(12.0)
                    .foreground(ThemeBrush::PrimaryText),
            ));
        }

        let busy = self.ssh.busy;
        let has_selection = self.ssh.selected_name().is_some();
        items.push(KeyedView::new(
            "actions",
            StackPanel::new()
                .orientation(Orientation::Horizontal)
                .spacing(8.0)
                .keyed_children(vec![
                    KeyedView::new(
                        "load",
                        Button::new()
                            .style(ButtonStyle::Accent)
                            .is_enabled(has_selection && !busy)
                            .on_click(click(context, || Msg::SshAct(SshAction::Load)))
                            .content("Load"),
                    ),
                    KeyedView::new(
                        "unload",
                        Button::new()
                            .is_enabled(has_selection && !busy)
                            .on_click(click(context, || Msg::SshAct(SshAction::Unload)))
                            .content("Unload"),
                    ),
                    KeyedView::new(
                        "export",
                        Button::new()
                            .is_enabled(has_selection && !busy)
                            .on_click(click(context, || Msg::SshAct(SshAction::Export)))
                            .content("Export public"),
                    ),
                ]),
        ));

        items.push(KeyedView::new(
            "new-name",
            TextBox::new()
                .placeholder_text("New key name (e.g. ssh-work)")
                .text(self.ssh.name_input.clone())
                .on_text_changed(context.callback(Msg::SshNameChanged)),
        ));
        items.push(KeyedView::new(
            "new-path",
            TextBox::new()
                .placeholder_text("Path to an OpenSSH ed25519 key, for Import")
                .text(self.ssh.path_input.clone())
                .on_text_changed(context.callback(Msg::SshPathChanged)),
        ));
        items.push(KeyedView::new(
            "create",
            StackPanel::new()
                .orientation(Orientation::Horizontal)
                .spacing(8.0)
                .keyed_children(vec![
                    KeyedView::new(
                        "generate",
                        Button::new()
                            .is_enabled(!busy)
                            .on_click(click(context, || Msg::SshAct(SshAction::Generate)))
                            .content("Generate"),
                    ),
                    KeyedView::new(
                        "import",
                        Button::new()
                            .is_enabled(!busy)
                            .on_click(click(context, || Msg::SshAct(SshAction::Import)))
                            .content("Import"),
                    ),
                ]),
        ));
        if let Some(last) = self.ssh.last.as_ref() {
            items.push(KeyedView::new(
                "last",
                InfoBar::new()
                    .severity(InfoBarSeverity::Informational)
                    .is_open(true)
                    .is_closable(false)
                    .title("Last action")
                    .message(last.clone()),
            ));
        }
        items.push(KeyedView::new(
            "warn",
            TextBlock::new()
                .text(
                    "Load pushes the key into the Windows OpenSSH agent, where any process of this \
                     user can use it without asking. Unload (and Lock vault) takes it back out. \
                     The agent holds the key in cleartext; wsecret never writes it to disk.",
                )
                .text_wrapping(TextWrapping::Wrap)
                .font_size(12.0)
                .foreground(ThemeBrush::PrimaryText),
        ));

        Border::new()
            .padding(Thickness::new(16.0, 8.0, 16.0, 8.0))
            .content(
                StackPanel::new()
                    .spacing(10.0)
                    .max_width(760.0)
                    .horizontal_alignment(HorizontalAlignment::Left)
                    .keyed_children(items),
            )
    }

    // -- status bar ----------------------------------------------------------

    fn status_bar(&self) -> View {
        let lock_state = if self.session.is_some() {
            if self.locking {
                "locking…"
            } else {
                "unlocked"
            }
        } else if self.unlocking {
            "unlocking…"
        } else {
            "locked"
        };
        let loaded = if self.session.is_some() {
            format!("{} key(s) loaded", self.ssh.loaded_count())
        } else {
            "no session".to_string()
        };
        let status = if self.status.is_empty() {
            self.clipboard_note.clone().unwrap_or_default()
        } else {
            self.status.clone()
        };
        let grid = Grid::new()
            .columns([
                GridLength::Auto,
                GridLength::Auto,
                GridLength::Auto,
                GridLength::STAR,
                GridLength::Auto,
            ])
            .column_spacing(12.0)
            .background(ThemeBrush::CardBackground)
            .children((
                TextBlock::new()
                    .text(format!("store: {}", self.store_label()))
                    .font_size(11.0)
                    .text_trimming(TextTrimming::CharacterEllipsis)
                    .grid_column(0),
                TextBlock::new()
                    .text(lock_state)
                    .font_size(11.0)
                    .font_weight(FontWeight::SEMI_BOLD)
                    .grid_column(1),
                TextBlock::new().text(loaded).font_size(11.0).grid_column(2),
                TextBlock::new()
                    .text(status)
                    .font_size(11.0)
                    .text_trimming(TextTrimming::CharacterEllipsis)
                    .grid_column(3),
                TextBlock::new()
                    .text(RISK_NOTE)
                    .font_size(11.0)
                    .foreground(ThemeBrush::SystemCritical)
                    .grid_column(4),
            ));
        Border::new()
            .padding(Thickness::new(16.0, 6.0, 16.0, 6.0))
            .content(grid)
    }
}

/// `123456` → `123 456`, which is how people read a code aloud.
fn spaced(code: &str) -> String {
    if code.len() == 6 {
        format!("{} {}", &code[..3], &code[3..])
    } else {
        code.to_string()
    }
}

/// Shorten a public key line for a list row without splitting a UTF-8 character.
fn shorten(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn codes_are_grouped_for_reading() {
        assert_eq!(spaced("123456"), "123 456");
        assert_eq!(spaced("12345"), "12345");
    }

    #[test]
    fn long_key_lines_are_shortened_at_a_character_boundary() {
        let line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI key-comment";
        assert_eq!(shorten(line, 10).chars().count(), 10);
        assert!(shorten(line, 10).ends_with('…'));
        assert_eq!(shorten("short", 10), "short");
        assert_eq!(shorten("ключ", 10), "ключ");
    }
}
