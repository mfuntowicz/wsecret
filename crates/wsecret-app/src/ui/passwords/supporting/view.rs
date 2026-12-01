//! Theme-aware in-window modal, settings, and lock composition. All callbacks
//! are wrapped in the root `app::Msg::Supporting` variant.

use windows_reactor::{
    AcceleratorKey, AcceleratorModifiers, AutomationExt, Border, Button, Callback, CheckBox,
    ChildrenControl, Color, ComboBox, ContentControl, ContentDialogResult, CornerRadius,
    ElementRef, EncodedImage, Grid, GridChildExt, GridLength, HorizontalAlignment, HyperlinkButton,
    Image, IntoPayloadCallback, KeyAccelerator, KeyAccelerators, LayoutControl, Orientation,
    PasswordBox, PasswordRevealMode, ProgressRing, ScrollBarVisibility, ScrollViewer, StackPanel,
    Stretch, TextBox, TextWrapping, Thickness, ToggleSwitch, TooltipExt, VerticalAlignment, View,
    ViewContext,
};

use crate::ui::passwords::{
    app::{self, PasswordsApp},
    contracts::{Collection, VaultItemType},
    design::{controls, glyphs, tokens, typography, Motion, Palette, ThemePreference},
    hierarchy::{MappingReview, VaultChoice, VaultKey},
};

use super::model::{
    item_type_index, material_index, ActiveDialog, AutoLockChoice, EditorDialog, Msg,
    PasskeyDialog, SupportingModel, ITEM_TYPE_LABELS, MATERIAL_LABELS,
};

fn callback<T>(
    context: &ViewContext<PasswordsApp>,
    map: impl Fn(T) -> Msg + 'static,
) -> Callback<T> {
    context.callback(move |value| app::Msg::Supporting(map(value)))
}

fn motion_stack(motion: Motion, spacing: f64) -> StackPanel {
    let stack = StackPanel::new().spacing(spacing);
    match motion.exit_transition() {
        Some(transition) => stack.exit_transition(transition),
        None => stack,
    }
}

fn choice_field<const N: usize>(
    palette: &Palette,
    label: &str,
    accessible_name: &str,
    choices: [&'static str; N],
    selected_index: usize,
    on_selection_changed: impl IntoPayloadCallback<Option<usize>>,
) -> View {
    let on_selection_changed = on_selection_changed.into_payload_callback();
    if palette.is_contrast_safe() {
        // The pinned native ComboBox can paint an empty white well in the
        // deterministic contrast-safe theme. Explicit labelled actions retain
        // every choice, the current selection, keyboard activation and 44-DIP
        // targets without relying on unsupported ComboBox brush overrides.
        let mut options = vec![typography::field_label(palette, label).into()];
        for (index, choice) in choices.into_iter().enumerate() {
            let callback = on_selection_changed.clone();
            let on_click = Callback::new(move |()| {
                let _ = callback.call(Some(index));
            });
            let text = if index == selected_index {
                format!("{choice} (current)")
            } else {
                choice.to_string()
            };
            options.push(if index == selected_index {
                controls::primary_action(palette, &text, true, on_click)
            } else {
                controls::secondary_action(palette, &text, true, on_click)
            });
        }
        return StackPanel::new()
            .spacing(tokens::SPACE_2)
            .automation_name(accessible_name)
            .keyed_children(options.into_iter().enumerate());
    }
    let picker = ComboBox::new()
        .items_source(choices)
        .selected_index(Some(selected_index))
        .is_enabled(true)
        .height(tokens::CONTROL_HEIGHT)
        .horizontal_alignment(HorizontalAlignment::Stretch)
        .automation_name(accessible_name)
        .on_selection_changed(on_selection_changed);
    StackPanel::new()
        .spacing(tokens::SPACE_2)
        .children((typography::field_label(palette, label), picker))
}

fn modal_card(palette: &Palette, title: &str, content: View, actions: View) -> View {
    let card = controls::porcelain_panel(
        palette,
        StackPanel::new().spacing(tokens::SPACE_4).children((
            typography::detail_title(palette, title),
            ScrollViewer::new()
                .max_height(400.0)
                .vertical_scroll_bar_visibility(ScrollBarVisibility::Auto)
                .content(content),
            actions,
        )),
    );
    Border::new()
        .background(palette.scrim)
        .automation_id(format!("{title}-dialog"))
        .automation_name(format!("{title} dialog"))
        .content(
            Border::new()
                .width(540.0)
                .max_height(600.0)
                .horizontal_alignment(HorizontalAlignment::Center)
                .vertical_alignment(VerticalAlignment::Center)
                .content(card),
        )
}

fn editor_dialog(
    editor: &EditorDialog,
    palette: &Palette,
    motion: Motion,
    focus_nonce: u64,
    context: &mut ViewContext<PasswordsApp>,
) -> View {
    let draft = &editor.draft;
    let item = &draft.item;
    let generation = editor.generation;
    let is_new = item.id == 0;
    let title = if is_new { "New entry" } else { "Edit item" };

    let title_reference = ElementRef::<TextBox>::new();
    let title_field = controls::text_field_with_ref(
        palette,
        if is_new { "Source path" } else { "Title" },
        &item.title,
        if is_new {
            "Container/entry-name"
        } else {
            "Required"
        },
        draft.title_error(),
        true,
        &title_reference,
        callback(context, Msg::TitleChanged),
    );
    let type_field = choice_field(
        palette,
        "Type",
        "Item type",
        ITEM_TYPE_LABELS,
        item_type_index(item.item_type),
        callback(context, Msg::ItemTypeChanged),
    );
    let collection_field = choice_field(
        palette,
        "Collection",
        "Collection",
        Collection::ALL.map(Collection::label),
        match item.collection {
            Collection::Personal => 0,
            Collection::Work => 1,
        },
        callback(context, Msg::CollectionChanged),
    );
    let favorite = CheckBox::new()
        .is_checked(item.is_favorite)
        .is_enabled(true)
        .on_is_checked_changed(callback(context, Msg::FavoriteChanged))
        .automation_name("Favorite item")
        .content(typography::body(palette, "Favorite"));

    let mut fields = vec![title_field, type_field, collection_field, favorite];
    match item.item_type {
        VaultItemType::Password => {
            fields.push(controls::text_field(
                palette,
                "Website",
                &item.website,
                "example.com",
                None,
                true,
                callback(context, Msg::WebsiteChanged),
            ));
            fields.push(controls::text_field(
                palette,
                "Username",
                &item.username,
                "name@example.com",
                None,
                true,
                callback(context, Msg::UsernameChanged),
            ));
            fields.push(controls::password_field(
                palette,
                "Password",
                &item.dummy_password,
                "Enter a password",
                PasswordRevealMode::Peek,
                None,
                true,
                callback(context, Msg::PasswordChanged),
            ));
            fields.push(
                CheckBox::new()
                    .is_checked(item.has_passkey)
                    .is_enabled(true)
                    .on_is_checked_changed(callback(context, Msg::HasPasskeyChanged))
                    .automation_name("This login has a passkey")
                    .content(typography::body(palette, "This login has a passkey")),
            );
        }
        VaultItemType::Secret => {
            fields.push(controls::password_field(
                palette,
                "Secret",
                &item.dummy_password,
                "Enter a secret",
                PasswordRevealMode::Peek,
                None,
                true,
                callback(context, Msg::PasswordChanged),
            ));
        }
        VaultItemType::Passkey => {
            fields.push(controls::text_field(
                palette,
                "Website",
                &item.website,
                "example.com",
                None,
                true,
                callback(context, Msg::WebsiteChanged),
            ));
            fields.push(controls::text_field(
                palette,
                "Username",
                &item.username,
                "name@example.com",
                None,
                true,
                callback(context, Msg::UsernameChanged),
            ));
            fields.push(
                typography::secondary(palette, "A dedicated passkey item has no password.")
                    .text_wrapping(TextWrapping::Wrap)
                    .into(),
            );
        }
        VaultItemType::SecureNote => {
            fields.push(
                typography::secondary(
                    palette,
                    "Secure notes contain notes only; website, username, and password are omitted.",
                )
                .text_wrapping(TextWrapping::Wrap)
                .into(),
            );
        }
    }
    fields.push(controls::text_field(
        palette,
        "Notes",
        &item.notes,
        "Optional notes",
        None,
        true,
        callback(context, Msg::NotesChanged),
    ));

    let content =
        motion_stack(motion, tokens::SPACE_4).keyed_children(fields.into_iter().enumerate());
    let save = controls::primary_action(
        palette,
        "Save",
        draft.validate().is_ok(),
        callback(context, move |()| Msg::DialogClosed {
            generation,
            result: ContentDialogResult::Primary,
        }),
    );
    let cancel = controls::secondary_action(
        palette,
        "Cancel",
        true,
        callback(context, move |()| Msg::DialogClosed {
            generation,
            result: ContentDialogResult::None,
        }),
    );
    let actions = StackPanel::new()
        .orientation(Orientation::Horizontal)
        .spacing(tokens::SPACE_2)
        .children([save, cancel]);
    let request = if is_new {
        crate::ui::passwords::contracts::DialogRequest::NewItem
    } else {
        crate::ui::passwords::contracts::DialogRequest::EditItem(item.id)
    };
    let retry_reference = title_reference.clone();
    let sender = context.sender();
    context.use_effect(
        format!("editor-focus-{generation}"),
        generation,
        move || {
            let _ = title_reference.request_focus();
            Some(Box::new(move || {
                let _ = sender.send(app::Msg::RestoreDialogFocus(request));
            }))
        },
    );
    if focus_nonce > 0 {
        context.use_effect(
            format!("editor-focus-retry-{generation}"),
            focus_nonce,
            move || {
                let _ = retry_reference.request_focus();
                None
            },
        );
    }
    modal_card(palette, title, content, actions)
}

fn passkey_dialog(
    dialog: &PasskeyDialog,
    palette: &Palette,
    motion: Motion,
    focus_nonce: u64,
    context: &mut ViewContext<PasswordsApp>,
) -> View {
    let generation = dialog.generation;
    let content = motion_stack(motion, tokens::SPACE_4).children([
        controls::icon_tile(
            palette,
            controls::IconTileSize::Hero,
            glyphs::PASSKEY,
            "Passkey details",
        ),
        typography::body_strong(
            palette,
            format!("Passkey details for {}.", dialog.item_title),
        )
        .text_wrapping(TextWrapping::Wrap)
        .into(),
        typography::body(
            palette,
            "No authenticator, Windows Hello, or website has been contacted. This dialog does not perform authentication or sign you in.",
        )
        .text_wrapping(TextWrapping::Wrap)
        .into(),
        typography::secondary(palette, "Close dismisses this dialog.")
            .text_wrapping(TextWrapping::Wrap)
            .into(),
    ]);
    let close_reference = ElementRef::<Button>::new();
    let close = controls::secondary_action_with_ref(
        palette,
        "Close",
        true,
        &close_reference,
        callback(context, move |()| Msg::DialogClosed {
            generation,
            result: ContentDialogResult::None,
        }),
    );
    let item_id = dialog.item_id;
    let retry_reference = close_reference.clone();
    let sender = context.sender();
    context.use_effect(
        format!("passkey-focus-{generation}"),
        generation,
        move || {
            let _ = close_reference.request_focus();
            Some(Box::new(move || {
                let _ = sender.send(app::Msg::RestoreDialogFocus(
                    crate::ui::passwords::contracts::DialogRequest::PasskeyDemo(item_id),
                ));
            }))
        },
    );
    if focus_nonce > 0 {
        context.use_effect(
            format!("passkey-focus-retry-{generation}"),
            focus_nonce,
            move || {
                let _ = retry_reference.request_focus();
                None
            },
        );
    }
    modal_card(palette, "Passkey details", content, close)
}

/// Returns the one active native dialog, or no view. The locked guard is a
/// second line of defense in addition to `SupportingModel::on_lock` dropping
/// the sensitive state itself.
pub fn dialog_view(
    model: &SupportingModel,
    palette: &Palette,
    motion: Motion,
    focus_nonce: u64,
    context: &mut ViewContext<PasswordsApp>,
) -> Option<View> {
    if model.is_locked() {
        return None;
    }
    match model.active_dialog()? {
        ActiveDialog::Editor(editor) => {
            Some(editor_dialog(editor, palette, motion, focus_nonce, context))
        }
        ActiveDialog::PasskeyDemo(dialog) => Some(passkey_dialog(
            dialog,
            palette,
            motion,
            focus_nonce,
            context,
        )),
    }
}

fn auto_lock_settings(
    model: &SupportingModel,
    palette: &Palette,
    motion: Motion,
    context: &ViewContext<PasswordsApp>,
) -> View {
    let picker = choice_field(
        palette,
        "Auto-lock",
        "Auto-lock timeout",
        AutoLockChoice::ALL.map(AutoLockChoice::label),
        model.preferences().auto_lock.index(),
        callback(context, Msg::AutoLockChanged),
    );
    controls::porcelain_panel(
        palette,
        motion_stack(motion, tokens::SPACE_4).children([
            typography::section_heading(palette, "Security").into(),
            picker,
            typography::secondary(
                palette,
                "Lock after this period without input. The initial setting is 5 minutes; manual lock is immediate.",
            )
            .text_wrapping(TextWrapping::Wrap)
            .into(),
            controls::secondary_action(
                palette,
                "Lock now",
                true,
                callback(context, |()| Msg::LockNow),
            )
            .tooltip("Lock the vault immediately"),
        ]),
    )
}

fn hello_settings(
    model: &SupportingModel,
    palette: &Palette,
    motion: Motion,
    context: &ViewContext<PasswordsApp>,
) -> View {
    let enrolled = model.hello_enrolled();
    let busy = model.hello_busy();
    let action_label = if busy {
        "Working…"
    } else if enrolled {
        "Disable Windows Hello"
    } else {
        "Enable Windows Hello on this device"
    };
    let status = model.hello_status().map_or_else(View::empty, |status| {
        typography::secondary(palette, status)
            .text_wrapping(TextWrapping::Wrap)
            .into()
    });
    controls::porcelain_panel(
        palette,
        motion_stack(motion, tokens::SPACE_4).children([
            typography::section_heading(palette, "Windows Hello").into(),
            controls::secondary_action(
                palette,
                action_label,
                !busy,
                callback(context, move |()| {
                    if enrolled {
                        Msg::DisableHelloRequested
                    } else {
                        Msg::EnrolHelloRequested
                    }
                }),
            ),
            status,
        ]),
    )
}

fn mapping_settings(
    reviews: &[MappingReview],
    vault_choices: &[VaultChoice],
    mapping_error: Option<&str>,
    palette: &Palette,
    motion: Motion,
    context: &ViewContext<PasswordsApp>,
) -> View {
    let mut vaults = vec![VaultKey::Default];
    vaults.extend(
        vault_choices
            .iter()
            .filter_map(|choice| choice.key.clone())
            .filter(|vault| *vault != VaultKey::Default),
    );
    let mut children: Vec<View> = vec![
        typography::section_heading(palette, "Vault root mappings").into(),
        typography::secondary(
            palette,
            "Review how top-level paths map to vaults. Changes affect presentation only and never rename records.",
        )
        .text_wrapping(TextWrapping::Wrap)
        .into(),
    ];
    for review in reviews.iter().filter(|review| review.ambiguous) {
        let labels: Vec<String> = vaults
            .iter()
            .map(|vault| match vault {
                VaultKey::Default => "Default (legacy)".to_string(),
                VaultKey::Named(name) => format!("{name} (vault)"),
            })
            .collect();
        let selected = vaults
            .iter()
            .position(|vault| *vault == review.proposal)
            .unwrap_or(0);
        let root = review.root.clone();
        let fallback = review.proposal.clone();
        let options = vaults.clone();
        let picker = ComboBox::new()
            .items_source(labels)
            .selected_index(Some(selected))
            .is_enabled(true)
            .height(tokens::CONTROL_HEIGHT)
            .horizontal_alignment(HorizontalAlignment::Stretch)
            .automation_name(format!("Vault mapping for {}", review.root))
            .on_selection_changed(callback(context, move |index: Option<usize>| {
                let vault = index
                    .and_then(|index| options.get(index).cloned())
                    .unwrap_or_else(|| fallback.clone());
                Msg::RootMappingChanged {
                    root: root.clone(),
                    vault,
                }
            }));
        children.push(
            StackPanel::new()
                .spacing(tokens::SPACE_2)
                .children((typography::field_label(palette, &review.root), picker)),
        );
    }
    children.push(
        controls::secondary_action(
            palette,
            "Use automatic mappings",
            true,
            callback(context, |()| Msg::UseAutomaticMappings),
        )
        .tooltip("Clear saved corrections and use deterministic branch proposals"),
    );
    if let Some(error) = mapping_error {
        children.push(
            typography::secondary(palette, error)
                .text_wrapping(TextWrapping::Wrap)
                .into(),
        );
    }
    controls::porcelain_panel(
        palette,
        motion_stack(motion, tokens::SPACE_4).keyed_children(children.into_iter().enumerate()),
    )
}

fn preference_settings(
    model: &SupportingModel,
    palette: &Palette,
    motion: Motion,
    context: &ViewContext<PasswordsApp>,
) -> View {
    let theme = choice_field(
        palette,
        "Theme",
        "Theme",
        ThemePreference::ALL.map(ThemePreference::label),
        model.preferences().theme.index(),
        callback(context, Msg::ThemeChanged),
    );
    let material = choice_field(
        palette,
        "Window material",
        "Window material",
        MATERIAL_LABELS,
        material_index(model.preferences().material),
        callback(context, Msg::MaterialChanged),
    );
    let reduced_motion = StackPanel::new().spacing(tokens::SPACE_2).children([
        typography::field_label(palette, "Reduce motion").into(),
        ToggleSwitch::new()
            .is_on(model.preferences().reduced_motion)
            .is_enabled(true)
            .on_toggled(callback(context, Msg::ReducedMotionChanged))
            .automation_name("Reduce motion")
            .tooltip("Reduce optional interface transitions"),
    ]);
    controls::porcelain_panel(
        palette,
        motion_stack(motion, tokens::SPACE_4).children([
            typography::section_heading(palette, "Appearance and motion").into(),
            theme,
            material,
            typography::secondary(
                palette,
                "Normal requests Mica once at the native window. Opaque and Contrast-safe use solid surfaces. Contrast-safe is a deterministic light fallback, not custom system High Contrast colors.",
            )
            .text_wrapping(TextWrapping::Wrap)
            .into(),
            reduced_motion,
            typography::secondary(
                palette,
                "Reduce motion removes optional interface transitions. Native dialog and focus behavior remain under Windows control.",
            )
            .text_wrapping(TextWrapping::Wrap)
            .into(),
        ]),
    )
}

/// Functional session preferences. The coordinator applies each returned effect
/// to SharedState/InactivityClock, WindowVisuals, theme, and Motion::select.
#[allow(clippy::too_many_arguments)]
pub fn settings_view(
    model: &SupportingModel,
    palette: &Palette,
    motion: Motion,
    context: &mut ViewContext<PasswordsApp>,
    passphrase: &ElementRef<PasswordBox>,
    mapping_reviews: &[MappingReview],
    vault_choices: &[VaultChoice],
    mapping_error: Option<&str>,
) -> View {
    if model.is_locked() {
        return lock_view(model, palette, motion, context, passphrase);
    }
    let content = motion_stack(motion, tokens::SPACE_6).children([
        typography::pane_heading(palette, "Settings").into(),
        auto_lock_settings(model, palette, motion, context),
        hello_settings(model, palette, motion, context),
        mapping_settings(
            mapping_reviews,
            vault_choices,
            mapping_error,
            palette,
            motion,
            context,
        ),
        preference_settings(model, palette, motion, context),
        typography::secondary(
            palette,
            "Preferences apply immediately and last for this session.",
        )
        .text_wrapping(TextWrapping::Wrap)
        .into(),
    ]);
    controls::detail_surface(
        palette,
        ScrollViewer::new()
            .vertical_scroll_bar_visibility(ScrollBarVisibility::Auto)
            .content(content),
    )
}

fn hello_unlock_action(
    palette: &Palette,
    enabled: bool,
    context: &ViewContext<PasswordsApp>,
) -> View {
    let label = StackPanel::new()
        .orientation(Orientation::Vertical)
        .spacing(tokens::SPACE_1)
        .vertical_alignment(VerticalAlignment::Center)
        .children((
            typography::action(palette, "Use Windows Hello")
                .font_size(18.0)
                .foreground(palette.accent),
            typography::secondary(palette, "Your device’s sign-in method"),
        ));
    HyperlinkButton::new()
        .min_height(64.0)
        .horizontal_alignment(HorizontalAlignment::Center)
        .is_enabled(enabled)
        .automation_id("Use Windows Hello")
        .automation_name("Use Windows Hello")
        .on_click(callback(context, |()| Msg::HelloUnlockRequested))
        .content(
            Grid::new()
                .columns([GridLength::Auto, GridLength::STAR, GridLength::Auto])
                .column_spacing(tokens::SPACE_3)
                .children((
                    Border::new()
                        .grid_column(0)
                        .vertical_alignment(VerticalAlignment::Center)
                        .content(glyphs::icon(glyphs::SIGN_IN, glyphs::GlyphSize::Action)),
                    Border::new()
                        .grid_column(1)
                        .vertical_alignment(VerticalAlignment::Center)
                        .content(label),
                    Border::new()
                        .grid_column(2)
                        .vertical_alignment(VerticalAlignment::Center)
                        .opacity(0.65)
                        .content(glyphs::icon(
                            glyphs::CHEVRON_RIGHT,
                            glyphs::GlyphSize::Action,
                        )),
                )),
        )
}

fn hello_unlock_divider(palette: &Palette) -> View {
    Grid::new()
        .margin(Thickness::new(52.0, 4.0, 52.0, 4.0))
        .columns([GridLength::STAR, GridLength::Auto, GridLength::STAR])
        .column_spacing(tokens::SPACE_2)
        .children((
            Border::new()
                .grid_column(0)
                .height(tokens::BORDER_WIDTH)
                .vertical_alignment(VerticalAlignment::Center)
                .background(palette.divider),
            Border::new()
                .grid_column(1)
                .content(typography::metadata(palette, "or")),
            Border::new()
                .grid_column(2)
                .height(tokens::BORDER_WIDTH)
                .vertical_alignment(VerticalAlignment::Center)
                .background(palette.divider),
        ))
}

fn unlock_feedback(model: &SupportingModel, palette: &Palette) -> View {
    let content = if model.is_unlocking() && model.is_hello_in_progress() {
        StackPanel::new()
            .orientation(Orientation::Horizontal)
            .spacing(tokens::SPACE_2)
            .children((
                ProgressRing::new()
                    .width(tokens::SPACE_4)
                    .height(tokens::SPACE_4)
                    .vertical_alignment(VerticalAlignment::Center)
                    .is_indeterminate(true)
                    .is_active(true),
                typography::secondary(palette, "Waiting for Windows Hello…")
                    .vertical_alignment(VerticalAlignment::Center)
                    .automation_id("Unlock status")
                    .automation_name("Waiting for Windows Hello…"),
            ))
    } else if model.is_unlocking() {
        typography::secondary(palette, "Unlocking…")
            .vertical_alignment(VerticalAlignment::Center)
            .automation_id("Unlock status")
            .automation_name("Unlocking…")
            .into()
    } else {
        View::empty()
    };
    content
}

fn unlock_keyboard_hint(palette: &Palette) -> View {
    StackPanel::new()
        .orientation(Orientation::Horizontal)
        .horizontal_alignment(HorizontalAlignment::Center)
        .spacing(tokens::SPACE_3)
        .margin(Thickness::new(0.0, 12.0, 0.0, 0.0))
        .children((
            Border::new()
                .border_brush(palette.secondary_text)
                .border_thickness(Thickness::uniform(1.0))
                .corner_radius(4.0)
                .padding(Thickness::new(8.0, 2.0, 8.0, 2.0))
                .content(typography::secondary(palette, "Enter").foreground(palette.primary_text)),
            typography::body(palette, "Press Enter to unlock")
                .foreground(palette.secondary_text)
                .vertical_alignment(VerticalAlignment::Center),
        ))
}

/// Locked surface with no item, draft, or vault-navigation content. Real mode
/// emits a passphrase or Windows Hello effect; session mode uses Unlock.
pub fn lock_view(
    model: &SupportingModel,
    palette: &Palette,
    motion: Motion,
    context: &mut ViewContext<PasswordsApp>,
    passphrase: &ElementRef<PasswordBox>,
) -> View {
    let mut children: Vec<View> = vec![
        Border::new()
            .horizontal_alignment(HorizontalAlignment::Center)
            .width(80.0)
            .height(80.0)
            .background(palette.icon_tile)
            .border_brush(palette.border)
            .border_thickness(Thickness::uniform(1.0))
            .corner_radius(20.0)
            .automation_name("Locked vault")
            .content(if palette.is_contrast_safe() {
                glyphs::icon(glyphs::LOCK, glyphs::GlyphSize::Hero)
            } else {
                Image::new()
                    .source_data(EncodedImage::from_static(include_bytes!(concat!(
                        env!("CARGO_MANIFEST_DIR"),
                        "/../../assets/unlock-lock.png"
                    ))))
                    .stretch(Some(Stretch::Uniform))
                    .width(40.0)
                    .height(40.0)
                    .horizontal_alignment(HorizontalAlignment::Center)
                    .vertical_alignment(VerticalAlignment::Center)
                    .on_failed(|| {})
                    .into()
            }),
        typography::detail_title(palette, "Unlock your vault")
            .horizontal_alignment(HorizontalAlignment::Center)
            .into(),
    ];
    if model.real_mode() {
        let description = if model.hello_available() {
            "Use Windows Hello or your passphrase."
        } else {
            "Enter your passphrase to continue."
        };
        children.push(
            typography::body(palette, description)
                .font_size(18.0)
                .foreground(palette.secondary_text)
                .text_wrapping(TextWrapping::Wrap)
                .horizontal_alignment(HorizontalAlignment::Center)
                .into(),
        );
        if model.hello_available() {
            children.push(hello_unlock_action(
                palette,
                model.is_locked() && !model.is_unlocking(),
                context,
            ));
            children.push(hello_unlock_divider(palette));
        }
        let enter = KeyAccelerators::new([KeyAccelerator::new(
            AcceleratorKey::Enter,
            AcceleratorModifiers::None,
            callback(context, |()| Msg::UnlockRequested),
        )]);
        let password = controls::password_field_with_options(
            palette,
            "Passphrase",
            model.unlock_passphrase(),
            "Your vault passphrase",
            PasswordRevealMode::Peek,
            model.unlock_error(),
            model.is_locked() && !model.is_unlocking(),
            passphrase,
            enter,
            None,
            callback(context, Msg::UnlockPasswordChanged),
        );
        children.push(
            StackPanel::new()
                .orientation(Orientation::Vertical)
                .spacing(tokens::SPACE_2)
                .children([
                    password,
                    unlock_keyboard_hint(palette),
                    unlock_feedback(model, palette),
                ]),
        );
        let should_focus = model.is_locked() && !model.is_unlocking();
        let focus_reference = ElementRef::clone(passphrase);
        context.use_effect("real-passphrase-focus", should_focus, move || {
            if should_focus {
                let _ = focus_reference.request_focus();
            }
            None
        });
    } else {
        children.push(
            typography::body(palette, "Locked. Items and sensitive dialogs are hidden.")
                .text_wrapping(TextWrapping::Wrap)
                .into(),
        );
        children.push(
            typography::secondary(
                palette,
                "Unlock restores this in-memory session without authentication.",
            )
            .text_wrapping(TextWrapping::Wrap)
            .into(),
        );
        children.push(controls::primary_action(
            palette,
            "Unlock",
            model.is_locked(),
            callback(context, |()| Msg::UnlockDemo),
        ));
    }
    let card = Border::new()
        .width(tokens::UNLOCK_CARD_WIDTH)
        .horizontal_alignment(HorizontalAlignment::Center)
        .vertical_alignment(VerticalAlignment::Center)
        .background(if palette.theme == ThemePreference::Dark {
            Color::argb(235, 44, 48, 57)
        } else {
            palette.porcelain
        })
        .border_brush(palette.border)
        .border_thickness(Thickness::uniform(tokens::BORDER_WIDTH))
        .corner_radius(CornerRadius::uniform(28.0))
        .padding(Thickness::new(28.0, 32.0, 28.0, 24.0))
        .content(
            motion_stack(motion, tokens::SPACE_5).keyed_children(children.into_iter().enumerate()),
        );
    let background: View = if palette.theme == ThemePreference::Dark && !palette.is_contrast_safe()
    {
        Image::new()
            .source_data(EncodedImage::from_static(include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../assets/unlock-background.png"
            ))))
            .stretch(Some(Stretch::Fill))
            .on_failed(|| {})
            .into()
    } else {
        Border::new().background(palette.list).into()
    };
    Grid::new().children([background, card])
}
