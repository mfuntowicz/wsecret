//! Navigation chrome. Counts are root-derived; this module never queries a store.

use windows_reactor::{
    AutomationExt, Border, ChildrenControl, ComboBox, ContentControl, Grid, GridChildExt,
    GridLength, HorizontalAlignment, LayoutControl, ScrollBarVisibility, ScrollViewer, StackPanel,
    Thickness, VerticalAlignment, View, ViewContext,
};

use crate::ui::passwords::{
    app::{Msg as RootMsg, PasswordsApp},
    contracts::{AppPage, Collection, SharedState, VaultFilter},
    design::{controls, glyphs, tokens, typography, Palette},
    hierarchy::{VaultChoice, VaultKey},
};

use super::state::{LayoutMode, Msg};

/// Destination counts derived by the coordinator for the active vault scope.
/// Search queries and open containers do not change these totals.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NavigationCounts {
    pub all_items: usize,
    pub favorites: usize,
    pub passkeys: usize,
    pub passwords: usize,
    pub codes: usize,
    pub secure_notes: usize,
    pub personal: usize,
    pub work: usize,
}

impl NavigationCounts {
    pub const fn count(self, filter: VaultFilter) -> usize {
        match filter {
            VaultFilter::AllItems => self.all_items,
            VaultFilter::Favorites => self.favorites,
            VaultFilter::Passkeys => self.passkeys,
            VaultFilter::Passwords => self.passwords,
            VaultFilter::Codes => self.codes,
            VaultFilter::SecureNotes => self.secure_notes,
            VaultFilter::Collection(Collection::Personal) => self.personal,
            VaultFilter::Collection(Collection::Work) => self.work,
        }
    }
}

fn section_label(palette: &Palette, label: &str, compact: bool) -> Option<View> {
    (!compact).then(|| {
        Border::new()
            .padding(Thickness::new(
                tokens::SPACE_3,
                tokens::SPACE_2,
                tokens::SPACE_2,
                0.0,
            ))
            .content(typography::field_label(palette, label))
    })
}

#[allow(clippy::too_many_arguments)]
fn action_row(
    palette: &Palette,
    glyph: &str,
    label: &str,
    selected: bool,
    compact: bool,
    trailing: Option<View>,
    message: Msg,
    context: &ViewContext<PasswordsApp>,
) -> View {
    let on_click = context.callback(move |()| RootMsg::Shell(message.clone()));
    let row = controls::navigation_row(
        palette, glyph, label, selected, true, compact, trailing, on_click,
    );
    let indicator = Border::new()
        .grid_column(0)
        .width(tokens::SPACE_1)
        .height(if selected { tokens::BADGE_HEIGHT } else { 0.0 })
        .background(if selected {
            palette.accent
        } else {
            tokens::COLOR_TRANSPARENT
        })
        .corner_radius(tokens::RADIUS_BUTTON)
        .vertical_alignment(VerticalAlignment::Center)
        .content(View::empty());
    Border::new()
        .background(if selected {
            palette.selected
        } else {
            tokens::COLOR_TRANSPARENT
        })
        .corner_radius(tokens::RADIUS_ROW)
        .content(
            Grid::new()
                .columns([GridLength::Pixel(tokens::SPACE_1), GridLength::STAR])
                .children((indicator, Border::new().grid_column(1).content(row))),
        )
}

#[allow(clippy::too_many_arguments)]
fn filter_row(
    palette: &Palette,
    shared: &SharedState,
    counts: NavigationCounts,
    filter: VaultFilter,
    glyph: &str,
    label: &str,
    compact: bool,
    context: &ViewContext<PasswordsApp>,
) -> View {
    let selected = shared.page == AppPage::Vault && shared.filter == filter;
    let trailing = controls::badge(palette, &counts.count(filter).to_string());
    action_row(
        palette,
        glyph,
        label,
        selected,
        compact,
        Some(trailing),
        Msg::FilterSelected(filter),
        context,
    )
}

fn vault_choice_row(
    palette: &Palette,
    shared: &SharedState,
    choice: &VaultChoice,
    compact: bool,
    context: &ViewContext<PasswordsApp>,
) -> View {
    let selected =
        shared.page == AppPage::Vault && shared.active_vault.as_ref() == choice.key.as_ref();
    let trailing = choice
        .secondary
        .as_ref()
        .map(|secondary| typography::secondary(palette, secondary));
    let compact_label = if compact {
        choice
            .secondary
            .as_ref()
            .map(|secondary| format!("{} — {secondary}", choice.label))
    } else {
        None
    };
    let label = compact_label
        .as_deref()
        .unwrap_or(&choice.label)
        .replace('_', " ");
    action_row(
        palette,
        glyphs::VAULT,
        &label,
        selected,
        compact,
        trailing.map(Into::into),
        Msg::VaultSelected(choice.key.clone()),
        context,
    )
}

/// Keys distinguish the virtual Default vault from a real vault named
/// "Default" and remain stable when display labels or mappings change.
fn vault_choice_key(key: Option<&VaultKey>) -> String {
    match key {
        None => "all".to_string(),
        Some(VaultKey::Default) => "default".to_string(),
        Some(VaultKey::Named(name)) => format!("named:{}:{name}", name.len()),
    }
}

pub(crate) fn navigation(
    palette: &Palette,
    shared: &SharedState,
    vault_choices: &[VaultChoice],
    layout: LayoutMode,
    counts: NavigationCounts,
    context: &ViewContext<PasswordsApp>,
) -> View {
    let compact = layout.navigation_is_compact();
    let mut rows: Vec<(String, View)> = Vec::new();

    if let Some(label) = section_label(palette, "Vaults", compact) {
        rows.push(("vaults-label".to_string(), label));
    }
    let keys: Vec<_> = vault_choices
        .iter()
        .map(|choice| choice.key.clone())
        .collect();
    let selected = keys
        .iter()
        .position(|key| key.as_ref() == shared.active_vault.as_ref());
    let selector = ComboBox::new()
        .items_source(
            vault_choices
                .iter()
                .map(|choice| choice.label.replace('_', " "))
                .collect::<Vec<_>>(),
        )
        .selected_index(selected)
        .height(tokens::CONTROL_HEIGHT)
        .horizontal_alignment(HorizontalAlignment::Stretch)
        .automation_name("Select vault")
        .on_selection_changed(context.callback(move |index: Option<usize>| {
            match index.and_then(|index| keys.get(index)) {
                Some(key) => RootMsg::Shell(Msg::VaultSelected(key.clone())),
                None => RootMsg::Shell(Msg::VaultSelected(None)),
            }
        }));
    rows.push(("vault-selector".to_string(), selector.into()));
    if let Some(label) = section_label(palette, "Items", compact) {
        rows.push(("items-label".to_string(), label));
    }
    for (key, filter, glyph, label) in [
        ("all", VaultFilter::AllItems, glyphs::ALL_ITEMS, "All items"),
        (
            "favorites",
            VaultFilter::Favorites,
            glyphs::FAVORITE,
            "Favorites",
        ),
        ("codes", VaultFilter::Codes, glyphs::CODE, "Codes"),
        (
            "secrets",
            VaultFilter::Passwords,
            glyphs::PASSWORD,
            "Secrets",
        ),
    ] {
        rows.push((
            key.to_string(),
            filter_row(
                palette, shared, counts, filter, glyph, label, compact, context,
            ),
        ));
    }
    let settings = action_row(
        palette,
        glyphs::SETTINGS,
        "Settings",
        shared.page == AppPage::Settings,
        compact,
        None,
        Msg::SettingsSelected,
        context,
    );

    let main = ScrollViewer::new()
        .horizontal_scroll_bar_visibility(ScrollBarVisibility::Disabled)
        .vertical_scroll_bar_visibility(ScrollBarVisibility::Auto)
        .content(
            StackPanel::new()
                .spacing(tokens::SPACE_1)
                .keyed_children(rows),
        );
    let horizontal_padding = if compact {
        tokens::SPACE_2
    } else {
        tokens::SPACE_3
    };
    let layout = Grid::new()
        .rows([GridLength::STAR, GridLength::Auto])
        .row_spacing(tokens::SPACE_2)
        .children((
            Border::new().grid_row(0).content(main),
            Border::new()
                .grid_row(1)
                .border_brush(palette.divider)
                .border_thickness(Thickness::new(0.0, tokens::BORDER_WIDTH, 0.0, 0.0))
                .padding(Thickness::new(0.0, tokens::SPACE_2, 0.0, 0.0))
                .content(settings),
        ));
    controls::navigation_surface(
        palette,
        Border::new()
            .border_brush(palette.divider)
            .border_thickness(Thickness::new(0.0, 0.0, tokens::BORDER_WIDTH, 0.0))
            .padding(Thickness::new(
                horizontal_padding,
                tokens::SPACE_2,
                horizontal_padding,
                tokens::SPACE_2,
            ))
            .content(layout),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_keys_keep_all_virtual_default_and_named_default_distinct() {
        let all = vault_choice_key(None);
        let default = vault_choice_key(Some(&VaultKey::Default));
        let named_default = vault_choice_key(Some(&VaultKey::Named("Default".to_string())));
        assert_ne!(all, default);
        assert_ne!(default, named_default);
        assert_eq!(
            named_default,
            vault_choice_key(Some(&VaultKey::Named("Default".to_string())))
        );
    }

    #[test]
    fn destination_badges_use_the_coordinators_scoped_counts() {
        let counts = NavigationCounts {
            all_items: 8,
            favorites: 3,
            passkeys: 1,
            passwords: 6,
            codes: 2,
            secure_notes: 4,
            personal: 5,
            work: 3,
        };
        assert_eq!(counts.count(VaultFilter::AllItems), 8);
        assert_eq!(counts.count(VaultFilter::Passwords), 6);
        assert_eq!(counts.count(VaultFilter::Codes), 2);
        assert_eq!(counts.count(VaultFilter::Favorites), 3);
    }
}
