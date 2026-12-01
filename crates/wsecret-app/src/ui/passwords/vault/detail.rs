//! Independent scrolling detail with credential, passkey and secure-note layouts.

use windows_reactor::{
    AutomationExt, Border, Button, ChildrenControl, ContentControl, CornerRadius, ElementRef, Grid,
    GridChildExt, GridLength, HorizontalAlignment, KeyedView, LayoutControl, Orientation,
    ScrollBarVisibility, ScrollViewer, StackPanel, TextTrimming, TextWrapping, Thickness,
    VerticalAlignment, View, ViewContext,
};

use crate::ui::passwords::app::{self, PasswordsApp};
use crate::ui::passwords::codes::{CodeDisplay, CodeView};
use crate::ui::passwords::contracts::{
    DialogRequest, SharedState, VaultFilter, VaultItem, VaultItemId, VaultItemType,
};
use crate::ui::passwords::design::{controls, glyphs, tokens, typography, Motion, Palette};
use crate::ui::passwords::hierarchy::{HierarchyNode, NodeId, RecordId, VaultChoice, VaultKey};
use crate::ui::passwords::shell;

use super::model::{Msg, VaultModel};
use super::view::{
    auto_lock_footer, display_name, item_glyph, item_type_label, timestamp_date, title_parts,
};

thread_local! {
    static EDIT_ITEM_FOCUS: ElementRef<Button> = ElementRef::new();
    static PASSKEY_FOCUS: ElementRef<Button> = ElementRef::new();
    static MORE_ACTION_FOCUS: ElementRef<Button> = ElementRef::new();
    static OVERFLOW_FIRST_FOCUS: ElementRef<Button> = ElementRef::new();
}

pub fn restore_dialog_focus(request: DialogRequest) {
    let accepted = match request {
        DialogRequest::NewItem => {
            super::list::restore_new_item_focus();
            true
        }
        DialogRequest::EditItem(_) => EDIT_ITEM_FOCUS.with(|reference| reference.request_focus()),
        DialogRequest::PasskeyDemo(_) => PASSKEY_FOCUS.with(|reference| reference.request_focus()),
        DialogRequest::Profile | DialogRequest::VaultSwitcher => false,
    };
    let _ = accepted;
}

pub fn restore_overflow_focus() {
    let _ = MORE_ACTION_FOCUS.with(|reference| reference.request_focus());
}

pub fn detail_view(
    model: &VaultModel,
    shared: &SharedState,
    palette: &Palette,
    motion: Motion,
    context: &mut ViewContext<PasswordsApp>,
) -> View {
    let breadcrumbs = model.breadcrumbs(shared);
    let current_container = breadcrumbs.last();
    let entries = model.container_entries(shared);
    let folders = model.child_containers(shared);
    let code = model.code_panel(shared);
    let selected = model.selected_item(shared);
    let payload_item = current_container
        .and_then(|node| node.record)
        .and_then(|record| {
            selected
                .filter(|item| item.id == record)
                .or_else(|| entries.iter().copied().find(|item| item.id == record))
        });
    // A selected record inside a container remains in the container view: its
    // row actions and the optional code panel must not replace navigation.
    let container_mode = current_container.is_some() || selected.is_none();
    let mut overflow_item = None;
    let mut sections = Vec::new();
    sections.push(KeyedView::new(
        "new-entry",
        Border::new()
            .horizontal_alignment(HorizontalAlignment::Right)
            .content(controls::primary_action(
                palette,
                "New entry",
                true,
                context.callback(|()| app::Msg::Vault(Msg::NewItem)),
            )),
    ));

    if let Some(notice) = model.notice() {
        sections.push(KeyedView::new(
            format!("copy-notice-{}", notice.id),
            status_notice(palette, motion, notice.message(), false),
        ));
    }
    if let Some(error) = model.action_error() {
        sections.push(KeyedView::new(
            "action-error",
            status_notice(palette, motion, error, true),
        ));
    }

    if container_mode {
        let vault_choices = model.vault_choices();
        let active_vault_label = vault_label(&vault_choices, shared.active_vault.as_ref());
        sections.push(KeyedView::new(
            "breadcrumbs",
            breadcrumb_strip(palette, shared, &breadcrumbs, &active_vault_label, context),
        ));
        sections.push(KeyedView::new(
            "container-heading",
            container_heading(palette, current_container, &active_vault_label),
        ));

        if let Some(record) = current_container.and_then(|node| node.record) {
            if let Some(item) = payload_item {
                overflow_item = Some(item);
                sections.push(KeyedView::new(
                    format!("item-toolbar-{}", item.id),
                    item_toolbar(palette, context),
                ));
                sections.push(KeyedView::new(
                    format!("hero-{}", item.id),
                    item_hero(item, palette, context),
                ));
                let is_code = model.is_code_record(item.id);
                if !is_code {
                    if item.item_type == VaultItemType::SecureNote {
                        sections.push(KeyedView::new(
                            format!("container-note-{}", item.id),
                            masked_note_payload(palette),
                        ));
                    } else if let Some(card) = credential_card(model, item, palette, context) {
                        sections.push(KeyedView::new(format!("credentials-{}", item.id), card));
                    }
                }
            } else {
                sections.push(KeyedView::new(
                    format!("container-payload-{record}"),
                    masked_container_payload(record, model, palette, context),
                ));
            }
        }

        if let Some(view) = code
            .as_ref()
            .filter(|view| !entries.iter().any(|item| item.id == view.record))
        {
            sections.push(KeyedView::new(
                format!("code-panel-{}", view.record),
                code_panel(view, palette, context),
            ));
        }
        if !entries.is_empty() {
            sections.push(KeyedView::new(
                "container-entries",
                container_entries(model, shared, palette, &entries, context),
            ));
        }
        if !folders.is_empty() {
            sections.push(KeyedView::new(
                "container-folders",
                child_folders(palette, shared, &folders, &vault_choices, context),
            ));
        }
        if current_container.and_then(|node| node.record).is_none()
            && code.is_none()
            && entries.is_empty()
            && folders.is_empty()
        {
            sections.push(KeyedView::new(
                "empty-container",
                empty_container(
                    palette,
                    shared,
                    current_container.is_some(),
                    current_container.is_none() && !model.visible_containers(shared).is_empty(),
                    context,
                ),
            ));
        }
    } else if let Some(item) = selected {
        overflow_item = Some(item);
        sections.push(KeyedView::new(
            format!("item-toolbar-{}", item.id),
            item_toolbar(palette, context),
        ));
        sections.push(KeyedView::new(
            format!("hero-{}", item.id),
            item_hero(item, palette, context),
        ));
        let is_code = model.is_code_record(item.id);
        if !is_code {
            if let Some(card) = credential_card(model, item, palette, context) {
                sections.push(KeyedView::new(format!("credentials-{}", item.id), card));
            }
        }
        if let Some(view) = code.as_ref().filter(|view| view.record == item.id) {
            sections.push(KeyedView::new(
                format!("code-panel-{}", view.record),
                code_panel(view, palette, context),
            ));
        }
        if !is_code && item.item_type != VaultItemType::SecureNote && item.supports_passkey() {
            sections.push(KeyedView::new(
                format!("passkey-{}", item.id),
                passkey_card(item.id, palette, context),
            ));
        }
        if !is_code && (!item.notes.is_empty() || item.item_type == VaultItemType::SecureNote) {
            sections.push(KeyedView::new(
                format!("notes-{}", item.id),
                notes_card(item, palette),
            ));
        }
        if let Some(metadata) = metadata(item, palette) {
            sections.push(KeyedView::new(format!("metadata-{}", item.id), metadata));
        }
    }

    sections.push(KeyedView::new(
        "auto-lock-footer",
        typography::metadata(palette, auto_lock_footer(shared.auto_lock_timeout))
            .automation_name(auto_lock_footer(shared.auto_lock_timeout)),
    ));

    let content = controls::detail_surface(
        palette,
        StackPanel::new()
            .spacing(tokens::SPACE_5)
            .keyed_children(sections),
    );
    let content = ScrollViewer::new()
        .vertical_scroll_bar_visibility(ScrollBarVisibility::Auto)
        .horizontal_scroll_bar_visibility(ScrollBarVisibility::Disabled)
        .content(content);
    let overflow_is_code = overflow_item.is_some_and(|item| model.is_code_record(item.id));
    Grid::new().children((
        content,
        overflow_menu(
            overflow_item,
            overflow_is_code,
            palette,
            context,
            model.overflow_open(),
        ),
    ))
}

enum BreadcrumbTarget {
    Current,
    AllVaults,
    OpenVaultRoot,
    OpenContainer(NodeId),
}

fn breadcrumb_strip(
    palette: &Palette,
    shared: &SharedState,
    path: &[HierarchyNode],
    active_vault_label: &str,
    context: &mut ViewContext<PasswordsApp>,
) -> View {
    let mut crumbs = Vec::with_capacity(path.len() + 2);
    if shared.active_vault.is_some() {
        crumbs.push(("All vaults".to_string(), BreadcrumbTarget::AllVaults));
    }
    crumbs.push((
        active_vault_label.to_string(),
        if path.is_empty() {
            BreadcrumbTarget::Current
        } else {
            BreadcrumbTarget::OpenVaultRoot
        },
    ));
    let last = path.len().checked_sub(1);
    crumbs.extend(path.iter().enumerate().map(|(index, node)| {
        (
            node.label.clone(),
            if last == Some(index) {
                BreadcrumbTarget::Current
            } else {
                BreadcrumbTarget::OpenContainer(node.id.clone())
            },
        )
    }));

    let mut children = Vec::with_capacity(crumbs.len() * 2);
    for (index, (label, target)) in crumbs.into_iter().enumerate() {
        let label = display_name(&label);
        if index > 0 {
            children.push(KeyedView::new(
                format!("separator-{index}"),
                glyphs::icon(glyphs::CHEVRON_RIGHT, glyphs::GlyphSize::Action),
            ));
        }
        let view = match target {
            BreadcrumbTarget::Current => Border::new()
                .height(tokens::CONTROL_HEIGHT)
                .max_width(240.0)
                .content(
                    typography::body_strong(palette, &label)
                        .text_trimming(TextTrimming::CharacterEllipsis)
                        .vertical_alignment(VerticalAlignment::Center),
                ),
            BreadcrumbTarget::AllVaults => controls::breadcrumb_action(
                palette,
                &label,
                context.callback(|()| app::Msg::Shell(shell::Msg::VaultSelected(None))),
            ),
            BreadcrumbTarget::OpenVaultRoot => controls::breadcrumb_action(
                palette,
                &label,
                context.callback(|()| app::Msg::Vault(Msg::OpenVaultRoot)),
            ),
            BreadcrumbTarget::OpenContainer(id) => controls::breadcrumb_action(
                palette,
                &label,
                context.callback(move |()| app::Msg::Vault(Msg::OpenContainer(id.clone()))),
            ),
        };
        children.push(KeyedView::new(format!("crumb-{index}"), view));
    }

    ScrollViewer::new()
        .horizontal_scroll_bar_visibility(ScrollBarVisibility::Auto)
        .vertical_scroll_bar_visibility(ScrollBarVisibility::Disabled)
        .content(
            StackPanel::new()
                .orientation(Orientation::Horizontal)
                .spacing(tokens::SPACE_1)
                .keyed_children(children),
        )
}

fn vault_label(choices: &[VaultChoice], key: Option<&VaultKey>) -> String {
    if let Some(choice) = choices.iter().find(|choice| choice.key.as_ref() == key) {
        return choice.label.clone();
    }
    match key {
        None => "All vaults".to_string(),
        Some(VaultKey::Default) => "Default".to_string(),
        Some(VaultKey::Named(name)) => name.clone(),
    }
}

fn count_label(count: usize, singular: &str, plural: &str) -> String {
    if count == 1 {
        format!("1 {singular}")
    } else {
        format!("{count} {plural}")
    }
}

fn container_summary(node: &HierarchyNode) -> String {
    format!(
        "{} · {}",
        count_label(node.recursive_records, "record", "records"),
        count_label(node.direct_folders, "folder", "folders")
    )
}

fn container_heading(
    palette: &Palette,
    container: Option<&HierarchyNode>,
    active_vault_label: &str,
) -> View {
    let title = container.map_or(active_vault_label, |node| node.label.as_str());
    let summary = container.map_or_else(|| "Vault contents".to_string(), container_summary);
    Grid::new()
        .columns([GridLength::Auto, GridLength::STAR])
        .column_spacing(tokens::SPACE_4)
        .children((
            Border::new().grid_column(0).content(controls::icon_tile(
                palette,
                controls::IconTileSize::Compact,
                glyphs::FOLDER,
                &format!("{title} folder"),
            )),
            Border::new().grid_column(1).content(
                StackPanel::new().spacing(tokens::SPACE_1).children((
                    typography::pane_heading(palette, display_name(title))
                        .text_trimming(TextTrimming::CharacterEllipsis)
                        .automation_name(title),
                    typography::secondary(palette, summary).text_wrapping(TextWrapping::Wrap),
                )),
            ),
        ))
}

fn masked_note_payload(palette: &Palette) -> View {
    controls::porcelain_panel(
        palette,
        StackPanel::new().spacing(tokens::SPACE_4).children((
            typography::section_heading(palette, "Secure note"),
            read_only_field(palette, "Value", "", false, None),
            typography::secondary(
                palette,
                "This note stays hidden while its folder is selected. Choose Edit to open it.",
            )
            .text_wrapping(TextWrapping::Wrap),
        )),
    )
}

fn masked_container_payload(
    record: RecordId,
    model: &VaultModel,
    palette: &Palette,
    context: &mut ViewContext<PasswordsApp>,
) -> View {
    let is_code = model.is_code_record(record);
    let copy_enabled = !is_code
        || model
            .code_view(record)
            .as_ref()
            .is_some_and(|view| matches!(&view.display, CodeDisplay::Ready(_)));
    let copy_label = if is_code {
        "Copy container code"
    } else {
        "Copy container value"
    };
    let copy = controls::icon_action(
        palette,
        glyphs::COPY,
        copy_label,
        copy_label,
        copy_enabled,
        context.callback(move |()| {
            app::Msg::Vault(if is_code {
                Msg::CopyCode(record)
            } else {
                Msg::CopyPassword(record)
            })
        }),
    );
    let mut action_views = vec![copy];
    action_views.push(controls::icon_action(
        palette,
        glyphs::EDIT,
        "Edit container item",
        "Edit",
        true,
        context.callback(move |()| app::Msg::Vault(Msg::EditItem(record))),
    ));
    let actions = StackPanel::new()
        .orientation(Orientation::Horizontal)
        .spacing(tokens::SPACE_2)
        .keyed_children(action_views.into_iter().enumerate());
    controls::porcelain_panel(
        palette,
        StackPanel::new().spacing(tokens::SPACE_4).children((
            typography::section_heading(palette, "Folder item"),
            // The item snapshot is not available in this fallback, so keep the
            // fixed mask even if another row previously requested a reveal.
            read_only_field(palette, "Value", "", false, Some(actions)),
        )),
    )
}

pub(super) fn countdown_color(seconds: u64) -> windows_reactor::Color {
    use windows_reactor::Color;
    if seconds > 20 {
        Color::rgb(84, 200, 115)
    } else if seconds > 10 {
        Color::rgb(245, 172, 66)
    } else {
        Color::rgb(244, 92, 103)
    }
}

fn code_countdown(remaining_seconds: u64) -> String {
    match remaining_seconds {
        0 => "Refreshing now".to_string(),
        1 => "Refreshes in 1 second".to_string(),
        seconds => format!("Refreshes in {seconds} seconds"),
    }
}

fn code_panel(view: &CodeView, palette: &Palette, context: &mut ViewContext<PasswordsApp>) -> View {
    let record = view.record;
    let copy = matches!(&view.display, CodeDisplay::Ready(_)).then(|| {
        controls::icon_action(
            palette,
            glyphs::COPY,
            &format!("Copy code: {}", view.label),
            "Copy code",
            true,
            context.callback(move |()| app::Msg::Vault(Msg::CopyCode(record))),
        )
    });
    let heading = Grid::new()
        .columns([GridLength::STAR, GridLength::Auto])
        .column_spacing(tokens::SPACE_3)
        .children((
            Border::new().grid_column(0).content(
                StackPanel::new().spacing(tokens::SPACE_1).children((
                    typography::section_heading(palette, "One-time code"),
                    typography::secondary(palette, display_name(&view.label))
                        .text_wrapping(TextWrapping::Wrap),
                )),
            ),
            Border::new()
                .grid_column(1)
                .vertical_alignment(VerticalAlignment::Center)
                .content(copy.unwrap_or_else(View::empty)),
        ));
    let mut children = vec![KeyedView::new("heading", heading)];
    match &view.display {
        CodeDisplay::Ready(snapshot) => {
            let remaining = snapshot.remaining_seconds.min(view.period) as f64;
            let elapsed = view.period.saturating_sub(snapshot.remaining_seconds) as f64;
            children.push(KeyedView::new(
                "progress",
                Border::new()
                    .height(6.0)
                    .corner_radius(3.0)
                    .background(palette.divider)
                    .automation_name(format!("{} seconds remaining", snapshot.remaining_seconds))
                    .content(
                        Grid::new()
                            .columns([
                                GridLength::Star(remaining.max(0.001)),
                                GridLength::Star(elapsed.max(0.001)),
                            ])
                            .children((Border::new()
                                .grid_column(0)
                                .height(6.0)
                                .corner_radius(3.0)
                                .background(countdown_color(snapshot.remaining_seconds)),)),
                    ),
            ));
            children.push(KeyedView::new(
                "code",
                typography::detail_title(
                    palette,
                    snapshot
                        .code
                        .as_bytes()
                        .chunks(3)
                        .map(|part| String::from_utf8_lossy(part))
                        .collect::<Vec<_>>()
                        .join(" "),
                )
                .font_size(40.0)
                .automation_name(format!("One-time code {}", snapshot.code))
                .text_wrapping(TextWrapping::Wrap),
            ));
            children.push(KeyedView::new(
                "countdown",
                StackPanel::new()
                    .orientation(Orientation::Horizontal)
                    .spacing(tokens::SPACE_2)
                    .children((
                        glyphs::icon(glyphs::CLOCK, glyphs::GlyphSize::Action),
                        typography::secondary(palette, code_countdown(snapshot.remaining_seconds))
                            .vertical_alignment(VerticalAlignment::Center),
                    )),
            ));
        }
        CodeDisplay::Invalid(message) => {
            children.push(KeyedView::new(
                "invalid",
                typography::error(palette, format!("Code unavailable: {message}"))
                    .text_wrapping(TextWrapping::Wrap),
            ));
        }
    }
    if !view.context.is_empty() {
        children.push(KeyedView::new(
            "context",
            typography::secondary(palette, format!("Context: {}", view.context))
                .text_wrapping(TextWrapping::Wrap),
        ));
    }
    if !view.source_path.is_empty() {
        children.push(KeyedView::new(
            "source",
            typography::metadata(palette, format!("Source: {}", view.source_path))
                .text_wrapping(TextWrapping::Wrap),
        ));
    }
    children.push(KeyedView::new(
        "source-action",
        controls::secondary_action(
            palette,
            "Show in vault",
            true,
            context.callback(move |()| app::Msg::Vault(Msg::OpenCodeSource(record))),
        ),
    ));
    controls::porcelain_panel(
        palette,
        StackPanel::new()
            .spacing(tokens::SPACE_4)
            .keyed_children(children),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RowCopy {
    Code,
    Password,
    Secret,
    Username,
    Unavailable,
}

impl RowCopy {
    fn for_item(item: &VaultItem, is_code: bool) -> Self {
        if is_code {
            Self::Code
        } else if item.item_type.is_secret_value() && !item.dummy_password.is_empty() {
            if item.item_type == VaultItemType::Secret {
                Self::Secret
            } else {
                Self::Password
            }
        } else if !item.username.is_empty() {
            Self::Username
        } else {
            Self::Unavailable
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Code => "Copy code",
            Self::Password => "Copy password",
            Self::Secret => "Copy secret",
            Self::Username => "Copy username",
            Self::Unavailable => "Copy unavailable",
        }
    }

    fn message(self, id: RecordId) -> Msg {
        match self {
            Self::Code => Msg::CopyCode(id),
            Self::Username => Msg::CopyUsername(id),
            Self::Password | Self::Secret | Self::Unavailable => Msg::CopyPassword(id),
        }
    }
}

fn entry_context(item: &VaultItem) -> String {
    let context = if !item.username.is_empty() {
        item.username.as_str()
    } else if !item.website.is_empty() {
        item.website.as_str()
    } else {
        item_type_label(item.item_type)
    };
    match title_parts(&item.title).parent {
        Some(parent) => format!("{parent} · {context}"),
        None => context.to_string(),
    }
}

fn masks_value(item: &VaultItem) -> bool {
    item.item_type.is_secret_value()
}

fn entry_has_revealable_value(item: &VaultItem, is_code: bool) -> bool {
    !is_code
        && masks_value(item)
        && item.item_type.is_secret_value()
        && !item.dummy_password.is_empty()
}

fn entry_subtitle(item: &VaultItem, is_code: bool, revealed: bool) -> String {
    let context = entry_context(item);
    if entry_has_revealable_value(item, is_code) {
        let value = if revealed {
            item.dummy_password.as_str()
        } else {
            tokens::MASKED_VALUE
        };
        format!("{context} · {value}")
    } else {
        context
    }
}

fn entry_subtitle_accessibility(item: &VaultItem, is_code: bool, revealed: bool) -> String {
    let context = entry_context(item);
    if entry_has_revealable_value(item, is_code) {
        let label = if item.item_type == VaultItemType::Secret {
            "Secret"
        } else {
            "Password"
        };
        if revealed {
            format!("{context}; {label}: {}", item.dummy_password)
        } else {
            format!("{context}; {label}: value hidden")
        }
    } else {
        context
    }
}

#[allow(clippy::too_many_arguments)]
fn entry_row(
    model: &VaultModel,
    shared: &SharedState,
    item: &VaultItem,
    palette: &Palette,
    context: &mut ViewContext<PasswordsApp>,
) -> View {
    let id = item.id;
    let is_code = model.is_code_record(id);
    let code_view = if is_code { model.code_view(id) } else { None };
    let revealed = model.is_password_revealed(id) && entry_has_revealable_value(item, is_code);
    let parts = title_parts(&item.title);
    let kind_label = if is_code {
        "One-time code"
    } else {
        item_type_label(item.item_type)
    };
    let leading = View::empty();
    let value = if !is_code && item.item_type.is_secret_value() && !item.dummy_password.is_empty() {
        if revealed || !masks_value(item) {
            item.dummy_password.as_str()
        } else {
            tokens::MASKED_VALUE
        }
    } else if !item.username.is_empty() {
        item.username.as_str()
    } else {
        kind_label
    };
    let content = StackPanel::new().spacing(tokens::SPACE_1).children((
        typography::secondary(palette, display_name(parts.leaf))
            .text_trimming(TextTrimming::CharacterEllipsis),
        typography::body(palette, value)
            .text_trimming(TextTrimming::CharacterEllipsis)
            .automation_name(if masks_value(item) {
                entry_subtitle_accessibility(item, is_code, revealed)
            } else {
                value.to_string()
            }),
    ));
    let copy_kind = RowCopy::for_item(item, is_code);
    let copy_available = if is_code {
        code_view
            .as_ref()
            .is_some_and(|view| matches!(&view.display, CodeDisplay::Ready(_)))
    } else {
        copy_kind != RowCopy::Unavailable
    };
    let copy_label = format!("{}: {}", copy_kind.label(), item.title);
    let copy = controls::icon_action(
        palette,
        glyphs::COPY,
        &copy_label,
        copy_kind.label(),
        copy_available,
        context.callback(move |()| app::Msg::Vault(copy_kind.message(id))),
    );
    let mut actions = vec![copy];
    if entry_has_revealable_value(item, is_code) {
        let action = if item.item_type == VaultItemType::Secret {
            if revealed {
                "Hide secret"
            } else {
                "Show secret"
            }
        } else if revealed {
            "Hide password"
        } else {
            "Show password"
        };
        let accessible_name = format!("{action}: {}", item.title);
        actions.push(controls::icon_action(
            palette,
            if revealed { glyphs::HIDE } else { glyphs::SHOW },
            &accessible_name,
            action,
            true,
            context.callback(move |()| {
                app::Msg::Vault(if revealed {
                    Msg::HidePassword
                } else {
                    Msg::RevealPassword(id)
                })
            }),
        ));
    }
    let edit_label = format!("Edit: {}", item.title);
    actions.push(controls::icon_action(
        palette,
        glyphs::EDIT,
        &edit_label,
        "Edit",
        true,
        context.callback(move |()| app::Msg::Vault(Msg::EditItem(id))),
    ));
    let favorite_label = if item.is_favorite {
        format!("Remove {} from favorites", item.title)
    } else {
        format!("Add {} to favorites", item.title)
    };
    let next_favorite = !item.is_favorite;
    actions.push(controls::icon_action(
        palette,
        if item.is_favorite {
            glyphs::FAVORITE_FILLED
        } else {
            glyphs::FAVORITE
        },
        &favorite_label,
        &favorite_label,
        true,
        context.callback(move |()| {
            app::Msg::Vault(Msg::SetFavorite {
                id,
                is_favorite: next_favorite,
            })
        }),
    ));
    let trailing = StackPanel::new()
        .orientation(Orientation::Horizontal)
        .spacing(tokens::SPACE_1)
        .keyed_children(actions.into_iter().enumerate());
    let accessible_name = format!(
        "{}, {}, {}, {}{}",
        item.title,
        kind_label,
        entry_subtitle_accessibility(item, is_code, false),
        item.collection.label(),
        if item.is_favorite { ", favorite" } else { "" }
    );
    controls::compact_action_row(
        palette,
        leading,
        content,
        Some(trailing),
        shared.selected_id == Some(id),
        true,
        &accessible_name,
        context.callback(move |()| app::Msg::Vault(Msg::SelectItem(id))),
    )
}

fn container_entries(
    model: &VaultModel,
    shared: &SharedState,
    palette: &Palette,
    entries: &[&VaultItem],
    context: &mut ViewContext<PasswordsApp>,
) -> View {
    let rows = entries.iter().map(|item| {
        KeyedView::new(
            format!("container-entry-{}", item.id),
            if let Some(code) = model.code_view(item.id) {
                code_panel(&code, palette, context)
            } else {
                Border::new()
                    .border_brush(palette.divider)
                    .border_thickness(Thickness::new(0.0, 0.0, 0.0, 1.0))
                    .padding(Thickness::new(0.0, 4.0, 0.0, 8.0))
                    .content(entry_row(model, shared, item, palette, context))
            },
        )
    });
    controls::porcelain_panel(
        palette,
        StackPanel::new().spacing(tokens::SPACE_3).children((
            typography::section_heading(palette, "Group details"),
            StackPanel::new()
                .spacing(tokens::SPACE_2)
                .keyed_children(rows),
        )),
    )
}

fn child_folders(
    palette: &Palette,
    shared: &SharedState,
    folders: &[HierarchyNode],
    vault_choices: &[VaultChoice],
    context: &mut ViewContext<PasswordsApp>,
) -> View {
    let rows = folders.iter().map(|node| {
        let id = node.id.clone();
        let summary = if shared.active_vault.is_none() {
            format!(
                "{} · {}",
                vault_label(vault_choices, Some(&node.vault)),
                container_summary(node)
            )
        } else {
            container_summary(node)
        };
        let leading = controls::icon_tile(
            palette,
            controls::IconTileSize::Compact,
            glyphs::FOLDER,
            &format!("{} folder", node.label),
        );
        let content = StackPanel::new().spacing(tokens::SPACE_1).children((
            typography::body_strong(palette, display_name(&node.label))
                .text_trimming(TextTrimming::CharacterEllipsis),
            typography::secondary(palette, &summary).text_trimming(TextTrimming::CharacterEllipsis),
        ));
        let row = controls::compact_row(
            palette,
            leading,
            content,
            Some(glyphs::icon(
                glyphs::CHEVRON_RIGHT,
                glyphs::GlyphSize::Action,
            )),
            false,
            true,
            &format!("{}, folder, {summary}", node.label),
            context.callback(move |()| app::Msg::Vault(Msg::OpenContainer(id.clone()))),
        );
        KeyedView::new(format!("container-folder-{}", node.id.0), row)
    });
    StackPanel::new().spacing(tokens::SPACE_3).children((
        typography::section_heading(palette, "Groups"),
        StackPanel::new()
            .spacing(tokens::SPACE_2)
            .keyed_children(rows),
    ))
}

fn empty_container(
    palette: &Palette,
    shared: &SharedState,
    container_selected: bool,
    container_available: bool,
    context: &mut ViewContext<PasswordsApp>,
) -> View {
    let filtered = !shared.search_query.trim().is_empty() || shared.filter != VaultFilter::AllItems;
    let (glyph, title, guidance) = if !container_selected && container_available {
        (
            glyphs::FOLDER,
            "Select a group",
            "Choose a group to see its fields and one-time codes.",
        )
    } else if filtered {
        (
            glyphs::SEARCH,
            "No matching items",
            "Try another search, or clear the search and filter.",
        )
    } else if container_selected {
        (
            glyphs::FOLDER,
            "This folder is empty",
            "Create an item here, or choose another folder.",
        )
    } else if shared.active_vault.is_some() {
        (
            glyphs::VAULT,
            "This vault is empty",
            "Create an item, or choose another vault.",
        )
    } else {
        (
            glyphs::VAULT,
            "Your vault is empty",
            "Choose New entry to start organizing your vault.",
        )
    };
    let action = if filtered {
        controls::secondary_action(
            palette,
            "Clear search and filter",
            true,
            context.callback(|()| app::Msg::Vault(Msg::ClearSearchAndFilter)),
        )
    } else {
        controls::primary_action(
            palette,
            "New entry",
            true,
            context.callback(|()| app::Msg::Vault(Msg::NewItem)),
        )
    };
    StackPanel::new()
        .spacing(tokens::SPACE_3)
        .vertical_alignment(VerticalAlignment::Center)
        .children((
            glyphs::icon(glyph, glyphs::GlyphSize::Hero),
            typography::section_heading(palette, title),
            typography::secondary(palette, guidance).text_wrapping(TextWrapping::Wrap),
            action,
        ))
}

fn item_toolbar(palette: &Palette, context: &mut ViewContext<PasswordsApp>) -> View {
    let overflow = MORE_ACTION_FOCUS.with(|reference| {
        controls::icon_action_with_ref(
            palette,
            glyphs::MORE,
            "More item actions",
            "More actions",
            true,
            reference,
            context.callback(|()| app::Msg::Vault(Msg::ToggleOverflow)),
        )
    });
    Border::new()
        .horizontal_alignment(HorizontalAlignment::Right)
        .content(overflow)
}

fn overflow_menu(
    selected: Option<&VaultItem>,
    code_record: bool,
    palette: &Palette,
    context: &mut ViewContext<PasswordsApp>,
    open: bool,
) -> View {
    let Some(item) = selected else {
        return View::empty();
    };
    let id = item.id;
    let first_action = if !item.username.is_empty() {
        OVERFLOW_FIRST_FOCUS.with(|reference| {
            controls::secondary_action_with_ref(
                palette,
                "Copy username",
                open,
                reference,
                context.callback(move |()| app::Msg::Vault(Msg::CopyUsername(id))),
            )
        })
    } else {
        OVERFLOW_FIRST_FOCUS.with(|reference| {
            controls::secondary_action_with_ref(
                palette,
                "Edit",
                open,
                reference,
                context.callback(move |()| app::Msg::Vault(Msg::EditItem(id))),
            )
        })
    };
    let mut actions = vec![
        KeyedView::new("heading", typography::field_label(palette, "Item actions")),
        KeyedView::new("first-action", first_action),
    ];
    if !item.username.is_empty() {
        actions.push(KeyedView::new(
            "edit",
            controls::secondary_action(
                palette,
                "Edit",
                open,
                context.callback(move |()| app::Msg::Vault(Msg::EditItem(id))),
            ),
        ));
    }
    if code_record {
        actions.push(KeyedView::new(
            "copy-code-value",
            controls::secondary_action(
                palette,
                "Copy code",
                open,
                context.callback(move |()| app::Msg::Vault(Msg::CopyCode(id))),
            ),
        ));
    } else if item.item_type.is_secret_value() && !item.dummy_password.is_empty() {
        let copy_label = if item.item_type == VaultItemType::Secret {
            "Copy secret"
        } else {
            "Copy password"
        };
        actions.push(KeyedView::new(
            "copy-secret-value",
            controls::secondary_action(
                palette,
                copy_label,
                open,
                context.callback(move |()| app::Msg::Vault(Msg::CopyPassword(id))),
            ),
        ));
    }
    if !item.website.trim().is_empty() {
        actions.push(KeyedView::new(
            "open-website",
            controls::secondary_action(
                palette,
                "Open website",
                open,
                context.callback(move |()| app::Msg::Vault(Msg::OpenWebsite(id))),
            ),
        ));
    }
    actions.push(KeyedView::new(
        "close",
        controls::secondary_action(
            palette,
            "Close",
            open,
            context.callback(|()| app::Msg::Vault(Msg::CloseOverflow)),
        ),
    ));
    if open {
        let sender = context.sender();
        context.use_effect("overflow-focus", item.id, move || {
            let _ = OVERFLOW_FIRST_FOCUS.with(|reference| reference.request_focus());
            Some(Box::new(move || {
                let _ = sender.send(app::Msg::RestoreOverflowFocus);
            }))
        });
    }
    Border::new()
        .width(240.0)
        .max_height(if open { 10_000.0 } else { 0.0 })
        .opacity(if open { 1.0 } else { 0.0 })
        .automation_id("item-overflow")
        .automation_name("Item actions")
        .horizontal_alignment(HorizontalAlignment::Right)
        .vertical_alignment(VerticalAlignment::Top)
        .margin(Thickness::new(
            0.0,
            tokens::DETAIL_OUTER_PADDING + tokens::CONTROL_HEIGHT + tokens::SPACE_2,
            tokens::DETAIL_OUTER_PADDING,
            0.0,
        ))
        .content(controls::porcelain_panel(
            palette,
            StackPanel::new()
                .spacing(tokens::SPACE_2)
                .keyed_children(actions),
        ))
}

fn status_notice(palette: &Palette, motion: Motion, message: &str, is_error: bool) -> View {
    let notice = Border::new()
        .background(palette.porcelain)
        .border_brush(palette.border)
        .border_thickness(Thickness::uniform(tokens::BORDER_WIDTH))
        .corner_radius(CornerRadius::uniform(tokens::RADIUS_CARD))
        .padding(Thickness::new(
            tokens::SPACE_4,
            tokens::SPACE_3,
            tokens::SPACE_4,
            tokens::SPACE_3,
        ));
    let notice = if let Some(transition) = motion.exit_transition() {
        notice.exit_transition(transition)
    } else {
        notice
    };
    let text = if is_error {
        typography::error(palette, message)
    } else {
        typography::success(palette, message)
    };
    notice.content(
        StackPanel::new()
            .orientation(Orientation::Horizontal)
            .spacing(tokens::SPACE_3)
            .children((
                glyphs::icon(
                    if is_error {
                        glyphs::ERROR
                    } else {
                        glyphs::CHECK
                    },
                    glyphs::GlyphSize::Action,
                ),
                text.automation_id("vault-action-status")
                    .automation_name(message)
                    .vertical_alignment(VerticalAlignment::Center),
            )),
    )
}

fn item_hero(item: &VaultItem, palette: &Palette, context: &mut ViewContext<PasswordsApp>) -> View {
    let id = item.id;
    let hero = controls::icon_tile(
        palette,
        controls::IconTileSize::Hero,
        item_glyph(item),
        &format!("{}, {}", item.title, item_type_label(item.item_type)),
    );
    let parts = title_parts(&item.title);
    let mut identity_children = Vec::new();
    if let Some(parent) = parts.parent {
        identity_children.push(KeyedView::new(
            "parent",
            typography::secondary(palette, parent)
                .text_trimming(TextTrimming::CharacterEllipsis)
                .automation_name(format!("Path: {parent}")),
        ));
    }
    identity_children.push(KeyedView::new(
        "leaf",
        typography::detail_title(palette, display_name(parts.leaf))
            .text_wrapping(TextWrapping::Wrap)
            .automation_name(item.title.as_str()),
    ));
    identity_children.push(KeyedView::new(
        "classification",
        StackPanel::new()
            .orientation(Orientation::Horizontal)
            .spacing(tokens::SPACE_3)
            .children((
                typography::secondary(palette, item_type_label(item.item_type))
                    .vertical_alignment(VerticalAlignment::Center),
                controls::badge(palette, item.collection.label()),
            )),
    ));
    let identity = StackPanel::new()
        .spacing(tokens::SPACE_2)
        .keyed_children(identity_children);

    let favorite_label = if item.is_favorite {
        "Remove from favorites"
    } else {
        "Add to favorites"
    };
    let next_favorite = !item.is_favorite;
    let favorite = controls::icon_action(
        palette,
        if item.is_favorite {
            glyphs::FAVORITE_FILLED
        } else {
            glyphs::FAVORITE
        },
        favorite_label,
        favorite_label,
        true,
        context.callback(move |()| {
            app::Msg::Vault(Msg::SetFavorite {
                id,
                is_favorite: next_favorite,
            })
        }),
    );
    let edit = EDIT_ITEM_FOCUS.with(|reference| {
        controls::secondary_action_with_ref(
            palette,
            "Edit",
            true,
            reference,
            context.callback(move |()| app::Msg::Vault(Msg::EditItem(id))),
        )
    });
    let actions = StackPanel::new()
        .orientation(Orientation::Horizontal)
        .spacing(tokens::SPACE_2)
        .vertical_alignment(VerticalAlignment::Center)
        .children([favorite, edit]);

    Grid::new()
        .columns([GridLength::Auto, GridLength::STAR, GridLength::Auto])
        .column_spacing(tokens::SPACE_5)
        .children((
            Border::new()
                .grid_column(0)
                .vertical_alignment(VerticalAlignment::Center)
                .content(hero),
            Border::new()
                .grid_column(1)
                .vertical_alignment(VerticalAlignment::Center)
                .content(identity),
            Border::new()
                .grid_column(2)
                .vertical_alignment(VerticalAlignment::Center)
                .content(actions),
        ))
}

fn credential_card(
    model: &VaultModel,
    item: &VaultItem,
    palette: &Palette,
    context: &mut ViewContext<PasswordsApp>,
) -> Option<View> {
    if item.item_type == VaultItemType::SecureNote {
        return None;
    }

    let id = item.id;
    let heading = if item.item_type == VaultItemType::Secret {
        "Secret"
    } else {
        "Credentials"
    };
    let mut children = vec![KeyedView::new(
        "heading",
        typography::section_heading(palette, heading),
    )];
    let mut field_count = 0;

    if !item.website.is_empty() {
        add_separator(&mut children, &mut field_count, palette);
        let open = controls::icon_action(
            palette,
            glyphs::OPEN_IN_NEW_WINDOW,
            "Open website",
            "Open website",
            true,
            context.callback(move |()| app::Msg::Vault(Msg::OpenWebsite(id))),
        );
        let field = read_only_field(
            palette,
            "Website",
            &item.website,
            true,
            Some(two_action_slot(open, None)),
        );
        children.push(KeyedView::new("website", field));
    }

    if !item.username.is_empty() {
        add_separator(&mut children, &mut field_count, palette);
        let copy = controls::icon_action(
            palette,
            glyphs::COPY,
            "Copy username",
            "Copy username",
            true,
            context.callback(move |()| app::Msg::Vault(Msg::CopyUsername(id))),
        );
        let field = read_only_field(
            palette,
            "Username",
            &item.username,
            true,
            Some(two_action_slot(copy, None)),
        );
        children.push(KeyedView::new("username", field));
    }

    if item.item_type.is_secret_value() && !item.dummy_password.is_empty() {
        add_separator(&mut children, &mut field_count, palette);
        let generic_secret = item.item_type == VaultItemType::Secret;
        let revealed = !masks_value(item) || model.is_password_revealed(id);
        let reveal_label = match (generic_secret, revealed) {
            (true, true) => "Hide secret",
            (true, false) => "Show secret",
            (false, true) => "Hide password",
            (false, false) => "Show password",
        };
        let reveal = controls::icon_action(
            palette,
            if revealed { glyphs::HIDE } else { glyphs::SHOW },
            reveal_label,
            reveal_label,
            true,
            context.callback(move |()| {
                app::Msg::Vault(if revealed {
                    Msg::HidePassword
                } else {
                    Msg::RevealPassword(id)
                })
            }),
        );
        let copy_label = if generic_secret {
            "Copy secret"
        } else {
            "Copy password"
        };
        let copy = controls::icon_action(
            palette,
            glyphs::COPY,
            copy_label,
            copy_label,
            true,
            context.callback(move |()| app::Msg::Vault(Msg::CopyPassword(id))),
        );
        let field = read_only_field(
            palette,
            if generic_secret { "Value" } else { "Password" },
            &item.dummy_password,
            revealed,
            Some(if masks_value(item) {
                two_action_slot(reveal, Some(copy))
            } else {
                copy
            }),
        );
        children.push(KeyedView::new("secret-value", field));
    }

    if field_count == 0 {
        None
    } else {
        Some(controls::porcelain_panel(
            palette,
            StackPanel::new()
                .spacing(tokens::SPACE_4)
                .keyed_children(children),
        ))
    }
}

/// Detail values are read-only text, never editable controls. Wrapping keeps
/// long names, URLs, and revealed values inside the independent detail viewport;
/// masked values remain length-independent and absent from Automation text.
fn read_only_field(
    palette: &Palette,
    label: &str,
    value: &str,
    revealed: bool,
    trailing: Option<View>,
) -> View {
    let shown = if revealed {
        value
    } else {
        tokens::MASKED_VALUE
    };
    let accessible_value = if revealed {
        format!("{label}: {value}")
    } else {
        format!("{label}: value hidden")
    };
    let value_view = typography::value(palette, shown)
        .text_wrapping(TextWrapping::Wrap)
        .automation_name(accessible_value)
        .is_text_selection_enabled(revealed)
        .vertical_alignment(VerticalAlignment::Center)
        .grid_column(0);
    let field = Border::new()
        .min_height(tokens::CONTROL_HEIGHT)
        .background(palette.porcelain)
        .border_brush(palette.input_border)
        .border_thickness(Thickness::uniform(tokens::BORDER_WIDTH))
        .corner_radius(CornerRadius::uniform(tokens::RADIUS_INPUT))
        .padding(Thickness::new(
            tokens::SPACE_3,
            tokens::SPACE_2,
            tokens::SPACE_3,
            tokens::SPACE_2,
        ))
        .content(
            Grid::new()
                .columns([GridLength::STAR, GridLength::Auto])
                .column_spacing(tokens::SPACE_2)
                .children((
                    value_view,
                    Border::new()
                        .grid_column(1)
                        .vertical_alignment(VerticalAlignment::Center)
                        .content(trailing.unwrap_or_else(View::empty)),
                )),
        );
    StackPanel::new()
        .spacing(tokens::SPACE_2)
        .children([typography::field_label(palette, label).into(), field])
}

fn add_separator(children: &mut Vec<KeyedView>, field_count: &mut usize, palette: &Palette) {
    if *field_count > 0 {
        children.push(KeyedView::new(
            format!("separator-{}", *field_count),
            Border::new()
                .height(tokens::BORDER_WIDTH)
                .background(palette.divider),
        ));
    }
    *field_count += 1;
}

fn two_action_slot(first: View, second: Option<View>) -> View {
    Grid::new()
        .columns([GridLength::Auto, GridLength::Auto])
        .column_spacing(tokens::SPACE_2)
        .children((
            Border::new()
                .grid_column(0)
                .width(tokens::ICON_ACTION_SIZE)
                .height(tokens::ICON_ACTION_SIZE)
                .content(first),
            Border::new()
                .grid_column(1)
                .width(tokens::ICON_ACTION_SIZE)
                .height(tokens::ICON_ACTION_SIZE)
                .content(second.unwrap_or_else(View::empty)),
        ))
}

fn passkey_card(
    id: VaultItemId,
    palette: &Palette,
    context: &mut ViewContext<PasswordsApp>,
) -> View {
    controls::porcelain_panel(
        palette,
        StackPanel::new().spacing(tokens::SPACE_4).children((
            typography::section_heading(palette, "Passkey"),
            StackPanel::new()
                .orientation(Orientation::Horizontal)
                .spacing(tokens::SPACE_3)
                .children((
                    glyphs::icon(glyphs::PASSKEY, glyphs::GlyphSize::Tile),
                    typography::body_strong(palette, "A passkey is available for this item")
                        .vertical_alignment(VerticalAlignment::Center),
                )),
            typography::secondary(palette, "Choose Sign in to continue with this passkey.")
                .text_wrapping(TextWrapping::Wrap),
            PASSKEY_FOCUS.with(|reference| {
                controls::secondary_action_with_ref(
                    palette,
                    "Sign in",
                    true,
                    reference,
                    context.callback(move |()| app::Msg::Vault(Msg::PasskeyDemo(id))),
                )
            }),
        )),
    )
}

fn notes_card(item: &VaultItem, palette: &Palette) -> View {
    let heading = if item.item_type == VaultItemType::SecureNote {
        "Secure note"
    } else {
        "Notes"
    };
    let notes = if item.notes.is_empty() {
        "No notes."
    } else {
        item.notes.as_str()
    };
    controls::porcelain_panel(
        palette,
        StackPanel::new().spacing(tokens::SPACE_4).children((
            typography::section_heading(palette, heading),
            typography::body(palette, notes).text_wrapping(TextWrapping::Wrap),
        )),
    )
}

fn metadata_lines(item: &VaultItem) -> Vec<String> {
    let mut lines = Vec::with_capacity(3);
    if item.created_at_known {
        lines.push(format!("Created {}", timestamp_date(item.created_at)));
    }
    if item.last_modified_at_known {
        lines.push(format!("Updated {}", timestamp_date(item.last_modified_at)));
    }
    if item.usage_history_known {
        lines.push(match item.last_used_at {
            Some(timestamp) => format!("Last used {}", timestamp_date(timestamp)),
            None => "Not used yet".to_string(),
        });
    }
    lines
}

fn metadata(item: &VaultItem, palette: &Palette) -> Option<View> {
    let lines = metadata_lines(item);
    if lines.is_empty() {
        return None;
    }
    Some(StackPanel::new().spacing(tokens::SPACE_1).keyed_children(
        lines.into_iter().enumerate().map(|(index, line)| {
            KeyedView::new(
                format!("metadata-{index}"),
                typography::metadata(palette, line),
            )
        }),
    ))
}

#[cfg(test)]
mod tests {
    use std::time::UNIX_EPOCH;

    use super::*;

    #[test]
    fn countdown_thresholds_and_field_visibility() {
        assert_eq!(
            countdown_color(21),
            windows_reactor::Color::rgb(84, 200, 115)
        );
        assert_eq!(countdown_color(20), countdown_color(11));
        assert_eq!(countdown_color(10), countdown_color(0));
        for name in ["username", "url", "email", "notes", "token", "password"] {
            assert!(masks_value(&VaultItem::draft(
                VaultItemType::Secret,
                format!("Account/{name}")
            )));
        }
    }
    #[test]
    fn vault_labels_keep_virtual_and_named_default_distinct() {
        let choices = vec![
            VaultChoice {
                key: None,
                label: "Every vault".to_string(),
                secondary: None,
            },
            VaultChoice {
                key: Some(VaultKey::Default),
                label: "Legacy Default".to_string(),
                secondary: None,
            },
            VaultChoice {
                key: Some(VaultKey::Named("Default".to_string())),
                label: "Imported Default".to_string(),
                secondary: None,
            },
        ];
        assert_eq!(vault_label(&choices, None), "Every vault");
        assert_eq!(
            vault_label(&choices, Some(&VaultKey::Default)),
            "Legacy Default"
        );
        assert_eq!(
            vault_label(&choices, Some(&VaultKey::Named("Default".to_string()))),
            "Imported Default"
        );
    }

    #[test]
    fn container_summary_uses_recursive_records_and_direct_folders() {
        let node = HierarchyNode {
            id: NodeId("vault:folder".to_string()),
            label: "Folder".to_string(),
            parent: None,
            children: Vec::new(),
            record: None,
            source_path: None,
            vault: VaultKey::Default,
            virtual_node: false,
            direct_records: 99,
            recursive_records: 2,
            direct_folders: 1,
        };
        assert_eq!(container_summary(&node), "2 records · 1 folder");
    }

    #[test]
    fn generic_secret_rows_stay_masked_until_revealed() {
        let mut item = VaultItem::draft(VaultItemType::Secret, "Service/token");
        item.username = "account".to_string();
        item.dummy_password = "x".to_string();
        assert!(masks_value(&item));
        assert!(entry_has_revealable_value(&item, false));
        let short = entry_subtitle(&item, false, false);
        let short_accessible = entry_subtitle_accessibility(&item, false, false);
        item.dummy_password = "a much longer secret value".to_string();
        assert_eq!(entry_subtitle(&item, false, false), short);
        assert_eq!(
            entry_subtitle_accessibility(&item, false, false),
            short_accessible
        );
        assert!(!short.contains('x'));
        assert!(!short.contains("much longer"));
        assert!(!short_accessible.contains('x'));
        assert!(!short_accessible.contains("much longer"));
        assert!(short_accessible.ends_with("Secret: value hidden"));
        assert!(entry_subtitle(&item, false, true).contains("a much longer secret value"));
        assert!(
            entry_subtitle_accessibility(&item, false, true).contains("a much longer secret value")
        );
    }

    #[test]
    fn code_rows_never_reveal_or_copy_seed_material() {
        let mut item = VaultItem::draft(VaultItemType::Secret, "totp/Private/account");
        item.id = 42;
        item.dummy_password = "seed-material".to_string();
        assert_eq!(RowCopy::for_item(&item, true), RowCopy::Code);
        assert_eq!(RowCopy::Code.message(item.id), Msg::CopyCode(item.id));
        assert!(!entry_has_revealable_value(&item, true));
        assert!(!entry_subtitle(&item, true, true).contains("seed-material"));
        assert!(!entry_subtitle_accessibility(&item, true, true).contains("seed-material"));
    }

    #[test]
    fn countdown_has_no_placeholder_or_fabricated_time() {
        assert_eq!(code_countdown(0), "Refreshing now");
        assert_eq!(code_countdown(1), "Refreshes in 1 second");
        assert_eq!(code_countdown(30), "Refreshes in 30 seconds");
    }

    #[test]
    fn unavailable_real_record_metadata_does_not_fabricate_epoch_dates() {
        let mut item = VaultItem::draft(VaultItemType::Secret, "Service/token");
        item.created_at = UNIX_EPOCH;
        item.created_at_known = false;
        item.last_modified_at = UNIX_EPOCH;
        item.last_modified_at_known = false;
        item.last_used_at = None;
        item.usage_history_known = false;

        assert!(metadata_lines(&item).is_empty());
    }

    #[test]
    fn known_epoch_dates_and_confirmed_non_use_remain_distinct() {
        let mut item = VaultItem::draft(VaultItemType::Password, "Known dates");
        item.created_at = UNIX_EPOCH;
        item.last_modified_at = UNIX_EPOCH;
        item.last_used_at = None;
        item.usage_history_known = false;
        assert_eq!(
            metadata_lines(&item),
            [
                format!("Created {}", timestamp_date(UNIX_EPOCH)),
                format!("Updated {}", timestamp_date(UNIX_EPOCH)),
            ]
        );

        item.usage_history_known = true;
        assert_eq!(
            metadata_lines(&item).last().map(String::as_str),
            Some("Not used yet")
        );
        item.last_used_at = Some(UNIX_EPOCH);
        let expected_last_used = format!("Last used {}", timestamp_date(UNIX_EPOCH));
        assert_eq!(
            metadata_lines(&item).last().map(String::as_str),
            Some(expected_last_used.as_str())
        );
    }
}
