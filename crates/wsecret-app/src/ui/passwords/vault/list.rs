//! Searchable, sortable vault list with native keyboard selection.

use windows_reactor::{
    AutomationExt, Border, Button, ChildrenControl, ComboBox, ContentControl, CornerRadius,
    ElementRef, Grid, GridChildExt, GridLength, HorizontalAlignment, KeyedView, LayoutControl,
    ListView, ListViewItem, ListViewSelectionMode, ListViewSlot, SlotsControl, StackPanel, TextBox,
    TextTrimming, Thickness, TooltipExt, VerticalAlignment, View, ViewContext,
};

use crate::ui::passwords::app::{self, PasswordsApp};
use crate::ui::passwords::contracts::{SharedState, VaultItem};
use crate::ui::passwords::design::{controls, glyphs, tokens, typography, Palette};
use crate::ui::passwords::hierarchy::{HierarchyNode, VaultKey};

use super::model::{sort_index, ListStatus, Msg, VaultModel};
use super::view::{filter_title, item_glyph, item_type_label, title_parts};

const SORT_CONTROL_HEIGHT: f64 = 36.0;
const SORT_LABELS: [&str; 3] = [
    "Title (A–Z)",
    "Recently used (newest first)",
    "Recently updated (newest first)",
];

thread_local! {
    static VAULT_LIST_FOCUS: ElementRef<Button> = ElementRef::new();
    static NEW_ITEM_FOCUS: ElementRef<Button> = ElementRef::new();
}

pub fn restore_list_focus() {
    let _ = VAULT_LIST_FOCUS.with(|reference| reference.request_focus());
}

pub(super) fn restore_new_item_focus() {
    let _ = NEW_ITEM_FOCUS.with(|reference| reference.request_focus());
}

/// The list owns its native scrolling container. The detail has a separate
/// ScrollViewer, so scrolling one pane never resets the other.
pub fn list_view(
    model: &VaultModel,
    shared: &SharedState,
    palette: &Palette,
    native_selection_ready: bool,
    context: &mut ViewContext<PasswordsApp>,
) -> View {
    let searching = !shared.search_query.trim().is_empty();
    let container_open = !shared.container_path.is_empty();
    let showing_containers = !searching && !container_open;
    let containers = if showing_containers || searching {
        model.visible_containers(shared)
    } else if container_open {
        model.child_containers(shared)
    } else {
        Vec::new()
    };
    let visible = if showing_containers || searching {
        Vec::new()
    } else {
        model.container_entries(shared)
    };
    let selected_index = if !showing_containers && !searching && native_selection_ready {
        visible
            .iter()
            .position(|item| Some(item.id) == shared.selected_id)
            .map(|index| index + containers.len())
    } else {
        None
    };
    let result_count = containers.len() + visible.len();
    let view_key = container_view_key(shared);
    let status = if model.store().items().is_empty() {
        ListStatus::EmptyStore
    } else if result_count == 0 {
        ListStatus::NoResults
    } else {
        ListStatus::Populated
    };

    let breadcrumbs = model.breadcrumbs(shared);
    let back = container_open.then(|| {
        controls::secondary_action(
            palette,
            "Back",
            true,
            context.callback(|()| app::Msg::Vault(Msg::CloseContainer)),
        )
    });
    let title = if searching {
        "Search results"
    } else {
        breadcrumbs
            .last()
            .map(|container| container.label.as_str())
            .unwrap_or_else(|| filter_title(shared.filter))
    };
    let heading = Grid::new()
        .columns([GridLength::Auto, GridLength::STAR, GridLength::Auto])
        .column_spacing(tokens::SPACE_3)
        .children((
            Border::new()
                .grid_column(0)
                .vertical_alignment(VerticalAlignment::Center)
                .content(back.unwrap_or_else(View::empty)),
            Border::new()
                .grid_column(1)
                .vertical_alignment(VerticalAlignment::Center)
                .content(
                    typography::pane_heading(palette, title)
                        .text_trimming(TextTrimming::CharacterEllipsis),
                ),
            Border::new()
                .grid_column(2)
                .content(NEW_ITEM_FOCUS.with(|reference| {
                    controls::primary_action_with_ref(
                        palette,
                        "New entry",
                        true,
                        reference,
                        context.callback(|()| app::Msg::Vault(Msg::NewItem)),
                    )
                })),
        ));
    let count = if status == ListStatus::EmptyStore {
        "No items".to_string()
    } else if searching {
        count_label(result_count, "result")
    } else if showing_containers {
        count_label(containers.len(), "folder")
    } else {
        match (containers.len(), visible.len()) {
            (0, _) => count_label(visible.len(), "item"),
            (_, 0) => count_label(containers.len(), "folder"),
            _ => format!(
                "{} · {}",
                count_label(containers.len(), "folder"),
                count_label(visible.len(), "item")
            ),
        }
    };
    let context_label = result_context(shared, &breadcrumbs, searching);
    let result_count = typography::secondary(
        palette,
        if context_label.is_empty() || status == ListStatus::EmptyStore {
            count
        } else {
            format!("{context_label} · {count}")
        },
    )
    .text_trimming(TextTrimming::CharacterEllipsis);
    let search = Border::new()
        .background(palette.porcelain)
        .corner_radius(CornerRadius::uniform(tokens::RADIUS_INPUT))
        .content(
            TextBox::new()
                .margin(Thickness::uniform(0.0))
                .height(tokens::CONTROL_HEIGHT)
                .horizontal_alignment(HorizontalAlignment::Stretch)
                .background(palette.porcelain)
                .border_brush(palette.input_border)
                .border_thickness(Thickness::uniform(tokens::BORDER_WIDTH))
                .text(&shared.search_query)
                .placeholder_text("Search title, username, or website")
                .is_enabled(true)
                .automation_id("vault-search")
                .automation_name("Search vault items")
                .on_text_changed(
                    context.callback(|query: String| app::Msg::Vault(Msg::Search(query))),
                )
                .tooltip("Search title, username, or website"),
        );
    let current_sort = SORT_LABELS[sort_index(shared.sort)];
    let sort = ComboBox::new()
        .items_source(SORT_LABELS)
        .selected_index(sort_index(shared.sort))
        .placeholder_text("Sort items")
        .height(SORT_CONTROL_HEIGHT)
        .automation_name(format!("Sort vault items. Current sort: {current_sort}"))
        .on_selection_changed(
            context.callback(|index: Option<usize>| app::Msg::Vault(Msg::SortIndex(index))),
        )
        .tooltip(format!("Current sort: {current_sort}"));
    // 44 + 17 + 44 + 36 DIP, separated by three 12-DIP gaps: about 177 DIP.
    let header =
        StackPanel::new()
            .spacing(tokens::SPACE_3)
            .children((heading, result_count, search, sort));

    let body = match status {
        ListStatus::Populated if showing_containers || searching => {
            populated_containers(shared, palette, &containers, searching, &view_key, context)
        }
        ListStatus::Populated => populated_list(
            shared,
            palette,
            &containers,
            &visible,
            selected_index,
            &view_key,
            context,
        ),
        ListStatus::EmptyStore => empty_state(palette),
        ListStatus::NoResults => no_results_state(palette, context),
    };

    let layout = Grid::new()
        .rows([GridLength::Auto, GridLength::STAR])
        .row_spacing(tokens::SPACE_4)
        .children((
            Border::new().grid_row(0).content(header),
            Border::new().grid_row(1).content(body),
        ));
    controls::content_surface(
        palette,
        Border::new()
            .padding(Thickness::uniform(tokens::SPACE_6))
            .content(layout),
    )
}

fn vault_scope_key(vault: Option<&VaultKey>) -> String {
    match vault {
        None => "all".to_string(),
        Some(VaultKey::Default) => "default".to_string(),
        Some(VaultKey::Named(name)) => format!("named:{}:{name}", name.len()),
    }
}

/// NodeIds, never display/source paths, identify a native list viewport. The
/// length prefixes keep adjacent path components unambiguous.
fn container_view_key(shared: &SharedState) -> String {
    let mut key = format!(
        "vault-list-{}",
        vault_scope_key(shared.active_vault.as_ref())
    );
    for node in &shared.container_path {
        key.push_str(&format!("/{}:{}", node.0.len(), node.0));
    }
    key
}

fn breadcrumb_context(breadcrumbs: &[HierarchyNode]) -> String {
    if breadcrumbs.len() < 2 {
        return String::new();
    }
    breadcrumbs[..breadcrumbs.len() - 1]
        .iter()
        .map(|container| container.label.as_str())
        .collect::<Vec<_>>()
        .join(" / ")
}

fn vault_label(vault: &VaultKey) -> &str {
    match vault {
        VaultKey::Default => "Default",
        VaultKey::Named(name) => name,
    }
}

fn result_context(shared: &SharedState, breadcrumbs: &[HierarchyNode], searching: bool) -> String {
    if searching {
        return shared.active_vault.as_ref().map_or_else(
            || "All vaults".to_string(),
            |vault| vault_label(vault).to_string(),
        );
    }
    let parent = breadcrumb_context(breadcrumbs);
    let vault = shared
        .active_vault
        .as_ref()
        .or_else(|| breadcrumbs.last().map(|container| &container.vault));
    match vault.map(vault_label) {
        Some(vault) if parent.is_empty() => vault.to_string(),
        Some(vault) => format!("{vault} / {parent}"),
        None => parent,
    }
}

fn count_label(count: usize, singular: &str) -> String {
    match (count, singular) {
        (1, _) => format!("1 {singular}"),
        (_, "entry") => format!("{count} entries"),
        _ => format!("{count} {singular}s"),
    }
}

fn container_subtitle(container: &HierarchyNode, show_vault: bool) -> String {
    let summary = format!(
        "{} · {}",
        count_label(container.recursive_records, "entry"),
        count_label(container.direct_folders, "folder")
    );
    if show_vault {
        format!("{} · {summary}", vault_label(&container.vault))
    } else {
        summary
    }
}

fn search_subtitle(container: &HierarchyNode, show_vault: bool) -> String {
    let summary = container_subtitle(container, show_vault);
    match container
        .source_path
        .as_deref()
        .and_then(|path| title_parts(path).parent)
    {
        Some(parent) => format!("{parent} · {summary}"),
        None => summary,
    }
}

fn container_list_row(
    shared: &SharedState,
    palette: &Palette,
    container: &HierarchyNode,
    searching: bool,
    context: &mut ViewContext<PasswordsApp>,
) -> KeyedView {
    let show_vault = shared.active_vault.is_none();
    let subtitle = if searching {
        search_subtitle(container, show_vault)
    } else {
        container_subtitle(container, show_vault)
    };
    let entry = container.children.is_empty() && container.record.is_some();
    let kind = if entry { "entry" } else { "folder" };
    let accessible_name = format!("{}, {kind}, {subtitle}", container.label);
    let leading = controls::icon_tile(
        palette,
        controls::IconTileSize::Compact,
        if entry {
            glyphs::DOCUMENT
        } else {
            glyphs::FOLDER
        },
        &format!("{} {kind}", container.label),
    );
    let content = StackPanel::new().spacing(tokens::SPACE_1).children((
        typography::body_strong(palette, &container.label)
            .text_trimming(TextTrimming::CharacterEllipsis)
            .automation_name(container.label.as_str()),
        typography::secondary(palette, &subtitle).text_trimming(TextTrimming::CharacterEllipsis),
    ));
    let id = container.id.clone();
    let selected = shared.container_path.last() == Some(&id);
    let on_click = context.callback(move |()| app::Msg::Vault(Msg::OpenContainer(id.clone())));
    let row = controls::compact_row(
        palette,
        leading,
        content,
        Some(glyphs::icon(
            glyphs::CHEVRON_RIGHT,
            glyphs::GlyphSize::Action,
        )),
        selected,
        true,
        &accessible_name,
        on_click,
    );
    KeyedView::new(
        format!("vault-container-{}", container.id.0),
        ListViewItem::new()
            .height(tokens::COMPACT_ROW_HEIGHT)
            .horizontal_alignment(HorizontalAlignment::Stretch)
            .content(row)
            .tooltip(format!("Open {}", container.label)),
    )
}

fn populated_containers(
    shared: &SharedState,
    palette: &Palette,
    containers: &[HierarchyNode],
    searching: bool,
    view_key: &str,
    context: &mut ViewContext<PasswordsApp>,
) -> View {
    let rows: Vec<KeyedView> = containers
        .iter()
        .map(|container| container_list_row(shared, palette, container, searching, context))
        .collect();
    let list = ListView::new()
        .automation_name(if searching {
            "Scoped vault search results"
        } else {
            "Vault folders"
        })
        .selection_mode(ListViewSelectionMode::Single)
        .selected_index(None)
        .can_drag_items(false)
        .can_reorder_items(false)
        .allow_drop(false)
        .collection_slot(ListViewSlot::Items, rows);
    Grid::new().keyed_children([(view_key.to_string(), list)])
}

fn populated_list(
    shared: &SharedState,
    palette: &Palette,
    containers: &[HierarchyNode],
    visible: &[&VaultItem],
    selected_index: Option<usize>,
    view_key: &str,
    context: &mut ViewContext<PasswordsApp>,
) -> View {
    let mut rows: Vec<KeyedView> = containers
        .iter()
        .map(|container| container_list_row(shared, palette, container, false, context))
        .collect();
    rows.extend(visible.iter().map(|item| {
        let id = item.id;
        let parts = title_parts(&item.title);
        let subtitle = item_subtitle(item);
        let accessible_name = format!(
            "{}, {}, {}, {}{}",
            item.title,
            item_type_label(item.item_type),
            subtitle,
            item.collection.label(),
            if item.is_favorite { ", favorite" } else { "" }
        );
        let leading = controls::icon_tile(
            palette,
            controls::IconTileSize::List,
            item_glyph(item),
            &format!("{}, {}", item.title, item_type_label(item.item_type)),
        );
        let content = StackPanel::new().spacing(tokens::SPACE_1).children((
            typography::body_strong(palette, parts.leaf)
                .text_trimming(TextTrimming::CharacterEllipsis)
                .automation_name(item.title.as_str()),
            typography::secondary(palette, subtitle).text_trimming(TextTrimming::CharacterEllipsis),
        ));
        let trailing: Option<View> = item
            .is_favorite
            .then(|| glyphs::icon(glyphs::FAVORITE_FILLED, glyphs::GlyphSize::Action));
        let selected = shared.selected_id == Some(id);
        let on_select = context.callback(move |()| app::Msg::Vault(Msg::SelectItem(id)));
        let row = if selected {
            VAULT_LIST_FOCUS.with(|reference| {
                controls::vault_row_with_ref(
                    palette,
                    leading,
                    content,
                    trailing,
                    true,
                    true,
                    &accessible_name,
                    reference,
                    on_select,
                )
            })
        } else {
            controls::vault_row(
                palette,
                leading,
                content,
                trailing,
                false,
                true,
                &accessible_name,
                on_select,
            )
        };
        KeyedView::new(
            format!("vault-item-{id}"),
            ListViewItem::new()
                .height(tokens::VAULT_ROW_HEIGHT)
                .horizontal_alignment(HorizontalAlignment::Stretch)
                .content(row)
                .tooltip(item.title.as_str()),
        )
    }));

    let selection_ids: Vec<_> = containers
        .iter()
        .map(|_| None)
        .chain(visible.iter().map(|item| Some(item.id)))
        .collect();
    let list = ListView::new()
        .automation_name(if containers.is_empty() {
            "Vault items"
        } else {
            "Vault folder contents"
        })
        .selection_mode(ListViewSelectionMode::Single)
        .selected_index(selected_index)
        .can_drag_items(false)
        .can_reorder_items(false)
        .allow_drop(false)
        .on_selection_changed(context.callback(move |index: Option<usize>| {
            let message = index
                .and_then(|index| selection_ids.get(index).copied())
                .flatten()
                .map_or(Msg::SelectVisible(None), Msg::SelectItem);
            app::Msg::Vault(message)
        }))
        .collection_slot(ListViewSlot::Items, rows);
    Grid::new().keyed_children([(view_key.to_string(), list)])
}

fn item_subtitle(item: &VaultItem) -> String {
    if !item.username.is_empty() {
        item.username.clone()
    } else if !item.website.is_empty() {
        item.website.clone()
    } else {
        item_type_label(item.item_type).to_string()
    }
}

fn empty_state(palette: &Palette) -> View {
    StackPanel::new()
        .spacing(tokens::SPACE_4)
        .vertical_alignment(VerticalAlignment::Center)
        .children((
            glyphs::icon(glyphs::VAULT, glyphs::GlyphSize::Hero),
            typography::section_heading(palette, "Your vault is empty"),
            typography::secondary(palette, "Choose New entry to start organizing your vault."),
        ))
}

fn no_results_state(palette: &Palette, context: &mut ViewContext<PasswordsApp>) -> View {
    StackPanel::new()
        .spacing(tokens::SPACE_4)
        .vertical_alignment(VerticalAlignment::Center)
        .children((
            glyphs::icon(glyphs::SEARCH, glyphs::GlyphSize::Hero),
            typography::section_heading(palette, "No matching items"),
            typography::secondary(
                palette,
                "Try another search, or clear the search and filter.",
            ),
            controls::secondary_action(
                palette,
                "Clear search and filter",
                true,
                context.callback(|()| app::Msg::Vault(Msg::ClearSearchAndFilter)),
            ),
        ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::passwords::contracts::VaultItemType;
    use crate::ui::passwords::hierarchy::NodeId;

    fn container(label: &str, vault: VaultKey) -> HierarchyNode {
        HierarchyNode {
            id: NodeId(format!("test:{label}")),
            label: label.to_string(),
            parent: None,
            children: Vec::new(),
            record: None,
            source_path: None,
            vault,
            virtual_node: true,
            direct_records: 0,
            recursive_records: 0,
            direct_folders: 0,
        }
    }

    #[test]
    fn container_summaries_include_recursive_entries_and_direct_folders() {
        let mut node = container("GitHub", VaultKey::Named("Private".to_string()));
        node.recursive_records = 3;
        node.direct_folders = 1;
        assert_eq!(container_subtitle(&node, false), "3 entries · 1 folder");
        assert_eq!(
            container_subtitle(&node, true),
            "Private · 3 entries · 1 folder"
        );

        node.vault = VaultKey::Default;
        node.recursive_records = 0;
        node.direct_folders = 0;
        assert_eq!(
            container_subtitle(&node, true),
            "Default · 0 entries · 0 folders"
        );
    }

    #[test]
    fn view_keys_restore_exact_vault_and_container_paths() {
        let path = vec![
            NodeId("named:Private/GitHub".to_string()),
            NodeId("named:Private/GitHub/Work".to_string()),
        ];
        let mut shared = SharedState {
            active_vault: Some(VaultKey::Named("Private".to_string())),
            container_path: path.clone(),
            ..SharedState::default()
        };
        let saved = container_view_key(&shared);

        shared.container_path.clear();
        assert_ne!(container_view_key(&shared), saved);
        shared.container_path = path;
        assert_eq!(container_view_key(&shared), saved);

        shared.active_vault = Some(VaultKey::Default);
        assert_ne!(container_view_key(&shared), saved);
    }

    #[test]
    fn breadcrumbs_and_search_subtitles_keep_display_context() {
        let breadcrumbs = vec![
            container("GitHub", VaultKey::Named("Private".to_string())),
            container("Work", VaultKey::Named("Private".to_string())),
            container("Personal", VaultKey::Named("Private".to_string())),
        ];
        assert_eq!(breadcrumb_context(&breadcrumbs), "GitHub / Work");
        let shared = SharedState {
            active_vault: Some(VaultKey::Named("Private".to_string())),
            ..SharedState::default()
        };
        assert_eq!(
            result_context(&shared, &breadcrumbs, false),
            "Private / GitHub / Work"
        );
        assert_eq!(result_context(&shared, &[], false), "Private");
        assert_eq!(result_context(&shared, &breadcrumbs, true), "Private");
        assert_eq!(
            result_context(&SharedState::default(), &breadcrumbs, true),
            "All vaults"
        );
        assert_eq!(
            result_context(&SharedState::default(), &breadcrumbs, false),
            "Private / GitHub / Work"
        );

        let mut item = VaultItem::draft(VaultItemType::Secret, "Private/GitHub/Émilie");
        item.username = "octocat".to_string();
        assert_eq!(item_subtitle(&item), "octocat");

        let mut result = container("Émilie", VaultKey::Named("Private".to_string()));
        result.record = Some(42);
        result.source_path = Some("Private/GitHub/Émilie".to_string());
        result.recursive_records = 1;
        assert_eq!(
            search_subtitle(&result, false),
            "Private/GitHub · 1 entry · 0 folders"
        );
    }
}
