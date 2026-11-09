//! Pure supporting-screen state. The coordinator owns the authoritative store,
//! shared lock state, inactivity clock, window material, and motion selection.

use std::{
    fmt,
    time::{Duration, SystemTime},
};

use windows_reactor::ContentDialogResult;

use crate::ui::passwords::{
    contracts::{Collection, DialogRequest, VaultItem, VaultItemId, VaultItemType},
    design::{MaterialPreference, ThemePreference},
    hierarchy::VaultKey,
};

pub const TITLE_REQUIRED_MESSAGE: &str = "Enter a title.";

/// Auto-lock choices supported by the application. Five minutes is the default
/// required by the shared-state contract.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AutoLockChoice {
    OneMinute,
    #[default]
    FiveMinutes,
    FifteenMinutes,
    ThirtyMinutes,
}

impl AutoLockChoice {
    pub const ALL: [Self; 4] = [
        Self::OneMinute,
        Self::FiveMinutes,
        Self::FifteenMinutes,
        Self::ThirtyMinutes,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::OneMinute => "1 minute",
            Self::FiveMinutes => "5 minutes",
            Self::FifteenMinutes => "15 minutes",
            Self::ThirtyMinutes => "30 minutes",
        }
    }

    pub const fn duration(self) -> Duration {
        match self {
            Self::OneMinute => Duration::from_secs(60),
            Self::FiveMinutes => Duration::from_secs(5 * 60),
            Self::FifteenMinutes => Duration::from_secs(15 * 60),
            Self::ThirtyMinutes => Duration::from_secs(30 * 60),
        }
    }

    pub const fn index(self) -> usize {
        match self {
            Self::OneMinute => 0,
            Self::FiveMinutes => 1,
            Self::FifteenMinutes => 2,
            Self::ThirtyMinutes => 3,
        }
    }

    pub fn from_index(index: usize) -> Option<Self> {
        Self::ALL.get(index).copied()
    }
}

/// Session preferences. Applying them is a coordinator effect; this model
/// never touches the window or inactivity clock directly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SupportingPreferences {
    pub auto_lock: AutoLockChoice,
    pub material: MaterialPreference,
    pub theme: ThemePreference,
    pub reduced_motion: bool,
}

impl Default for SupportingPreferences {
    fn default() -> Self {
        Self {
            auto_lock: AutoLockChoice::FiveMinutes,
            material: MaterialPreference::Normal,
            theme: ThemePreference::System,
            reduced_motion: false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DraftValidationError {
    EmptyTitle,
}

impl DraftValidationError {
    pub const fn message(self) -> &'static str {
        match self {
            Self::EmptyTitle => TITLE_REQUIRED_MESSAGE,
        }
    }
}

/// A clone isolated from the store until Save. `VaultItem`'s redacting `Debug`
/// implementation also protects the password in this draft.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ItemDraft {
    pub item: VaultItem,
}

impl Drop for ItemDraft {
    fn drop(&mut self) {
        wsecret_core::Zeroize::zeroize(&mut self.item.dummy_password);
        wsecret_core::Zeroize::zeroize(&mut self.item.notes);
    }
}

impl ItemDraft {
    pub fn new(item_type: VaultItemType) -> Self {
        Self {
            item: VaultItem::draft(item_type, ""),
        }
    }

    pub fn from_item(item: &VaultItem) -> Self {
        Self { item: item.clone() }
    }

    pub fn validate(&self) -> Result<(), DraftValidationError> {
        if self.item.title.trim().is_empty() {
            Err(DraftValidationError::EmptyTitle)
        } else {
            Ok(())
        }
    }

    pub fn title_error(&self) -> Option<&'static str> {
        self.validate().err().map(DraftValidationError::message)
    }

    /// Produces a complete store payload without mutating the source item.
    /// Editing preserves identity, creation and last-used timestamps; every
    /// Save updates only `last_modified_at` among the timestamps. New items
    /// retain ID zero so `VaultStore::add` can assign their real identity.
    pub fn to_item_at(&self, now: SystemTime) -> Result<VaultItem, DraftValidationError> {
        self.validate()?;
        let mut item = self.item.clone();
        item.title = item.title.trim().to_owned();
        item.last_modified_at = now;
        item.last_modified_at_known = true;
        if item.id == 0 {
            item.created_at = now;
            item.created_at_known = true;
            item.last_used_at = None;
            item.usage_history_known = true;
        }
        match item.item_type {
            // Generic secrets use the same value storage without gaining typed
            // login fields or being reclassified as fixture Password records.
            VaultItemType::Password | VaultItemType::Secret => {}
            VaultItemType::Passkey => {
                wsecret_core::Zeroize::zeroize(&mut item.dummy_password);
                item.has_passkey = true;
            }
            VaultItemType::SecureNote => {
                item.username.clear();
                item.website.clear();
                wsecret_core::Zeroize::zeroize(&mut item.dummy_password);
                item.has_passkey = false;
            }
        }
        Ok(item)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EditorDialog {
    pub generation: u64,
    pub draft: ItemDraft,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasskeyDialog {
    pub generation: u64,
    pub item_id: VaultItemId,
    pub item_title: String,
}

/// Only sensitive/item dialogs live in the model. Profile and vault-switcher
/// requests retain legacy effects handled by the coordinator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActiveDialog {
    Editor(EditorDialog),
    PasskeyDemo(PasskeyDialog),
}

impl ActiveDialog {
    pub const fn generation(&self) -> u64 {
        match self {
            Self::Editor(dialog) => dialog.generation,
            Self::PasskeyDemo(dialog) => dialog.generation,
        }
    }

    pub fn request(&self) -> DialogRequest {
        match self {
            Self::Editor(dialog) if dialog.draft.item.id == 0 => DialogRequest::NewItem,
            Self::Editor(dialog) => DialogRequest::EditItem(dialog.draft.item.id),
            Self::PasskeyDemo(dialog) => DialogRequest::PasskeyDemo(dialog.item_id),
        }
    }
}

/// Work requested from the root coordinator. `SaveItem` is directly consumable
/// by the store: ID zero means `add`; a nonzero ID means `update`.
#[derive(Clone, PartialEq, Eq)]
pub enum Effect {
    SaveItem(VaultItem),
    SetAutoLockTimeout(Duration),
    SetMaterialPreference(MaterialPreference),
    SetThemePreference(ThemePreference),
    ApplyRootMapping { root: String, vault: VaultKey },
    UseAutomaticMappings,
    SetReducedMotion(bool),
    LockNow,
    EnrolHello,
    DisableHello,
    UnlockDemo,
    UnlockWithPassphrase(String),
    UnlockWithHello,
    ShowProfileFlyout,
    ShowVaultSwitcherFlyout,
}

impl fmt::Debug for Effect {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SaveItem(item) => formatter.debug_tuple("SaveItem").field(item).finish(),
            Self::SetAutoLockTimeout(value) => formatter
                .debug_tuple("SetAutoLockTimeout")
                .field(value)
                .finish(),
            Self::SetMaterialPreference(value) => formatter
                .debug_tuple("SetMaterialPreference")
                .field(value)
                .finish(),
            Self::SetThemePreference(value) => formatter
                .debug_tuple("SetThemePreference")
                .field(value)
                .finish(),
            Self::ApplyRootMapping { .. } => formatter
                .debug_struct("ApplyRootMapping")
                .field("root", &"<redacted>")
                .field("vault", &"<redacted>")
                .finish(),
            Self::UseAutomaticMappings => formatter.write_str("UseAutomaticMappings"),
            Self::SetReducedMotion(value) => formatter
                .debug_tuple("SetReducedMotion")
                .field(value)
                .finish(),
            Self::LockNow => formatter.write_str("LockNow"),
            Self::EnrolHello => formatter.write_str("EnrolHello"),
            Self::DisableHello => formatter.write_str("DisableHello"),
            Self::UnlockDemo => formatter.write_str("UnlockDemo"),
            Self::UnlockWithPassphrase(_) => formatter
                .debug_tuple("UnlockWithPassphrase")
                .field(&"<redacted>")
                .finish(),
            Self::UnlockWithHello => formatter.write_str("UnlockWithHello"),
            Self::ShowProfileFlyout => formatter.write_str("ShowProfileFlyout"),
            Self::ShowVaultSwitcherFlyout => formatter.write_str("ShowVaultSwitcherFlyout"),
        }
    }
}

/// All callback payloads are owned, debuggable and sendable. Dialog generations
/// prevent a late native close callback from affecting a newly opened editor.
#[derive(Clone, PartialEq, Eq)]
pub enum Msg {
    TitleChanged(String),
    ItemTypeChanged(Option<usize>),
    CollectionChanged(Option<usize>),
    FavoriteChanged(bool),
    UsernameChanged(String),
    WebsiteChanged(String),
    PasswordChanged(String),
    HasPasskeyChanged(bool),
    NotesChanged(String),
    DialogClosed {
        generation: u64,
        result: ContentDialogResult,
    },
    AutoLockChanged(Option<usize>),
    MaterialChanged(Option<usize>),
    ThemeChanged(Option<usize>),
    RootMappingChanged {
        root: String,
        vault: VaultKey,
    },
    UseAutomaticMappings,
    ReducedMotionChanged(bool),
    LockNow,
    EnrolHelloRequested,
    DisableHelloRequested,
    UnlockDemo,
    UnlockPasswordChanged(String),
    UnlockRequested,
    HelloUnlockRequested,
}

impl fmt::Debug for Msg {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TitleChanged(value) => {
                formatter.debug_tuple("TitleChanged").field(value).finish()
            }
            Self::ItemTypeChanged(value) => formatter
                .debug_tuple("ItemTypeChanged")
                .field(value)
                .finish(),
            Self::CollectionChanged(value) => formatter
                .debug_tuple("CollectionChanged")
                .field(value)
                .finish(),
            Self::FavoriteChanged(value) => formatter
                .debug_tuple("FavoriteChanged")
                .field(value)
                .finish(),
            Self::UsernameChanged(value) => formatter
                .debug_tuple("UsernameChanged")
                .field(value)
                .finish(),
            Self::WebsiteChanged(value) => formatter
                .debug_tuple("WebsiteChanged")
                .field(value)
                .finish(),
            Self::PasswordChanged(_) => formatter
                .debug_tuple("PasswordChanged")
                .field(&"[value redacted]")
                .finish(),
            Self::HasPasskeyChanged(value) => formatter
                .debug_tuple("HasPasskeyChanged")
                .field(value)
                .finish(),
            Self::NotesChanged(value) => {
                formatter.debug_tuple("NotesChanged").field(value).finish()
            }
            Self::DialogClosed { generation, result } => formatter
                .debug_struct("DialogClosed")
                .field("generation", generation)
                .field("result", result)
                .finish(),
            Self::AutoLockChanged(value) => formatter
                .debug_tuple("AutoLockChanged")
                .field(value)
                .finish(),
            Self::MaterialChanged(value) => formatter
                .debug_tuple("MaterialChanged")
                .field(value)
                .finish(),
            Self::ThemeChanged(value) => {
                formatter.debug_tuple("ThemeChanged").field(value).finish()
            }
            Self::RootMappingChanged { .. } => formatter
                .debug_struct("RootMappingChanged")
                .field("root", &"<redacted>")
                .field("vault", &"<redacted>")
                .finish(),
            Self::UseAutomaticMappings => formatter.write_str("UseAutomaticMappings"),
            Self::ReducedMotionChanged(value) => formatter
                .debug_tuple("ReducedMotionChanged")
                .field(value)
                .finish(),
            Self::LockNow => formatter.write_str("LockNow"),
            Self::EnrolHelloRequested => formatter.write_str("EnrolHelloRequested"),
            Self::DisableHelloRequested => formatter.write_str("DisableHelloRequested"),
            Self::UnlockDemo => formatter.write_str("UnlockDemo"),
            Self::UnlockPasswordChanged(_) => formatter
                .debug_tuple("UnlockPasswordChanged")
                .field(&"<redacted>")
                .finish(),
            Self::UnlockRequested => formatter.write_str("UnlockRequested"),
            Self::HelloUnlockRequested => formatter.write_str("HelloUnlockRequested"),
        }
    }
}

#[derive(Default)]
pub struct SupportingModel {
    active_dialog: Option<ActiveDialog>,
    preferences: SupportingPreferences,
    locked: bool,
    next_generation: u64,
    real_mode: bool,
    unlocking: bool,
    hello_in_progress: bool,
    hello_available: bool,
    hello_enrolled: bool,
    hello_busy: bool,
    hello_status: Option<String>,
    unlock_passphrase: String,
    unlock_error: Option<String>,
}

impl fmt::Debug for SupportingModel {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SupportingModel")
            .field("active_dialog", &self.active_dialog)
            .field("preferences", &self.preferences)
            .field("locked", &self.locked)
            .field("real_mode", &self.real_mode)
            .field("unlock_error", &self.unlock_error)
            .finish()
    }
}

impl Drop for SupportingModel {
    fn drop(&mut self) {
        Self::wipe_string(&mut self.unlock_passphrase);
    }
}

impl SupportingModel {
    fn wipe_string(value: &mut String) {
        wsecret_core::Zeroize::zeroize(value);
    }

    pub fn set_real_mode(&mut self, real_mode: bool) {
        self.real_mode = real_mode;
        Self::wipe_string(&mut self.unlock_passphrase);
        self.unlock_error = None;
    }

    pub const fn real_mode(&self) -> bool {
        self.real_mode
    }

    pub const fn is_unlocking(&self) -> bool {
        self.unlocking
    }

    pub fn set_hello_available(&mut self, available: bool) {
        self.hello_available = available;
    }

    pub const fn hello_available(&self) -> bool {
        self.hello_available
    }

    pub const fn hello_enrolled(&self) -> bool {
        self.hello_enrolled
    }

    pub fn set_hello_enrolled(&mut self, enrolled: bool) {
        self.hello_enrolled = enrolled;
    }

    pub const fn hello_busy(&self) -> bool {
        self.hello_busy
    }

    pub fn set_hello_busy(&mut self, busy: bool) {
        self.hello_busy = busy;
    }

    pub fn hello_status(&self) -> Option<&str> {
        self.hello_status.as_deref()
    }

    pub fn set_hello_status(&mut self, status: Option<String>) {
        self.hello_status = status;
    }

    pub const fn is_hello_in_progress(&self) -> bool {
        self.hello_in_progress
    }

    pub fn unlock_passphrase(&self) -> &str {
        &self.unlock_passphrase
    }

    pub fn unlock_error(&self) -> Option<&str> {
        self.unlock_error.as_deref()
    }

    pub fn report_unlock_error(&mut self, error: String) {
        self.locked = true;
        self.unlocking = false;
        self.hello_in_progress = false;
        Self::wipe_string(&mut self.unlock_passphrase);
        self.unlock_error = Some(error);
    }

    /// Opens a create/editor or passkey dialog from an immutable store snapshot.
    /// Profile/vault requests retain their legacy flyout effects for coordinator
    /// compatibility. Locked models reject every open request.
    pub fn open(&mut self, request: DialogRequest, snapshot: &[VaultItem]) -> Vec<Effect> {
        self.close();
        if self.locked {
            return Vec::new();
        }
        match request {
            DialogRequest::NewItem => {
                self.active_dialog = Some(ActiveDialog::Editor(EditorDialog {
                    generation: self.allocate_generation(),
                    draft: ItemDraft::new(if self.real_mode {
                        VaultItemType::Secret
                    } else {
                        VaultItemType::Password
                    }),
                }));
                Vec::new()
            }
            DialogRequest::EditItem(id) => {
                if let Some(item) = snapshot.iter().find(|item| item.id == id) {
                    self.active_dialog = Some(ActiveDialog::Editor(EditorDialog {
                        generation: self.allocate_generation(),
                        draft: ItemDraft::from_item(item),
                    }));
                }
                Vec::new()
            }
            DialogRequest::PasskeyDemo(id) => {
                if let Some(item) = snapshot
                    .iter()
                    .find(|item| item.id == id && item.supports_passkey())
                {
                    self.active_dialog = Some(ActiveDialog::PasskeyDemo(PasskeyDialog {
                        generation: self.allocate_generation(),
                        item_id: item.id,
                        item_title: item.title.clone(),
                    }));
                }
                Vec::new()
            }
            DialogRequest::Profile => vec![Effect::ShowProfileFlyout],
            DialogRequest::VaultSwitcher => vec![Effect::ShowVaultSwitcherFlyout],
        }
    }

    /// Open a create/editor dialog with a presentation-derived source prefix.
    /// The prefix is only a draft default: the user can review and edit the full
    /// source path before any record is created.
    pub fn open_with_prefix(
        &mut self,
        request: DialogRequest,
        snapshot: &[VaultItem],
        prefix: Option<&str>,
    ) -> Vec<Effect> {
        let effects = self.open(request, snapshot);
        if matches!(request, DialogRequest::NewItem) {
            if let Some(ActiveDialog::Editor(editor)) = self.active_dialog.as_mut() {
                editor.draft.item.title = prefix.unwrap_or_default().to_string();
            }
        }
        effects
    }

    /// State-driven close: the next native view uses `is_open(false)`, allowing
    /// ContentDialog to dismiss and restore focus to its invoking element.
    pub fn close(&mut self) {
        self.active_dialog = None;
    }

    /// Manual/inactivity lock entry. Sensitive dialog state is dropped, not
    /// retained for reveal after unlock. Preferences intentionally survive.
    pub fn on_lock(&mut self) {
        self.close();
        self.locked = true;
        self.unlocking = false;
        self.hello_in_progress = false;
        self.hello_busy = false;
        self.hello_status = None;
        Self::wipe_string(&mut self.unlock_passphrase);
        self.unlock_error = None;
    }

    /// Synchronizes a coordinator-approved unlock. No previous dialog is
    /// resurrected; shared selection/filter state remains coordinator-owned.
    pub fn on_unlock(&mut self) {
        self.locked = false;
        self.unlocking = false;
        self.hello_in_progress = false;
        self.hello_busy = false;
        Self::wipe_string(&mut self.unlock_passphrase);
        self.unlock_error = None;
    }

    pub fn active_dialog(&self) -> Option<&ActiveDialog> {
        self.active_dialog.as_ref()
    }

    pub fn editor(&self) -> Option<&EditorDialog> {
        match self.active_dialog.as_ref() {
            Some(ActiveDialog::Editor(editor)) => Some(editor),
            _ => None,
        }
    }

    pub const fn is_locked(&self) -> bool {
        self.locked
    }

    pub const fn preferences(&self) -> SupportingPreferences {
        self.preferences
    }

    pub fn update(&mut self, message: Msg) -> Vec<Effect> {
        match message {
            Msg::TitleChanged(value) => {
                self.with_draft(|draft| draft.item.title = value);
                Vec::new()
            }
            Msg::ItemTypeChanged(index) => {
                if let Some(item_type) = item_type_from_index(index) {
                    self.with_draft(|draft| draft.item.item_type = item_type);
                }
                Vec::new()
            }
            Msg::CollectionChanged(index) => {
                if let Some(collection) =
                    index.and_then(|index| Collection::ALL.get(index).copied())
                {
                    self.with_draft(|draft| draft.item.collection = collection);
                }
                Vec::new()
            }
            Msg::FavoriteChanged(value) => {
                self.with_draft(|draft| draft.item.is_favorite = value);
                Vec::new()
            }
            Msg::UsernameChanged(value) => {
                self.with_draft(|draft| draft.item.username = value);
                Vec::new()
            }
            Msg::WebsiteChanged(value) => {
                self.with_draft(|draft| draft.item.website = value);
                Vec::new()
            }
            Msg::PasswordChanged(value) => {
                self.with_draft(|draft| {
                    wsecret_core::Zeroize::zeroize(&mut draft.item.dummy_password);
                    draft.item.dummy_password = value;
                });
                Vec::new()
            }
            Msg::HasPasskeyChanged(value) => {
                self.with_draft(|draft| draft.item.has_passkey = value);
                Vec::new()
            }
            Msg::NotesChanged(value) => {
                self.with_draft(|draft| {
                    wsecret_core::Zeroize::zeroize(&mut draft.item.notes);
                    draft.item.notes = value;
                });
                Vec::new()
            }
            Msg::DialogClosed { generation, result } => {
                if self.active_dialog.as_ref().map(ActiveDialog::generation) != Some(generation) {
                    return Vec::new();
                }
                if result == ContentDialogResult::Primary
                    && matches!(self.active_dialog.as_ref(), Some(ActiveDialog::Editor(_)))
                {
                    self.save_editor()
                } else {
                    self.close();
                    Vec::new()
                }
            }
            Msg::AutoLockChanged(index) => {
                let Some(choice) = index.and_then(AutoLockChoice::from_index) else {
                    return Vec::new();
                };
                if self.preferences.auto_lock == choice {
                    return Vec::new();
                }
                self.preferences.auto_lock = choice;
                vec![Effect::SetAutoLockTimeout(choice.duration())]
            }
            Msg::MaterialChanged(index) => {
                let Some(material) = index.and_then(material_from_index) else {
                    return Vec::new();
                };
                if self.preferences.material == material {
                    return Vec::new();
                }
                self.preferences.material = material;
                vec![Effect::SetMaterialPreference(material)]
            }
            Msg::ThemeChanged(index) => {
                let Some(theme) = index.and_then(ThemePreference::from_index) else {
                    return Vec::new();
                };
                if self.preferences.theme == theme {
                    return Vec::new();
                }
                self.preferences.theme = theme;
                vec![Effect::SetThemePreference(theme)]
            }
            Msg::RootMappingChanged { root, vault } => {
                vec![Effect::ApplyRootMapping { root, vault }]
            }
            Msg::UseAutomaticMappings => vec![Effect::UseAutomaticMappings],
            Msg::ReducedMotionChanged(value) => {
                if self.preferences.reduced_motion == value {
                    return Vec::new();
                }
                self.preferences.reduced_motion = value;
                vec![Effect::SetReducedMotion(value)]
            }
            Msg::LockNow => {
                if self.locked {
                    Vec::new()
                } else {
                    vec![Effect::LockNow]
                }
            }
            Msg::EnrolHelloRequested => {
                if !self.locked && !self.hello_enrolled && !self.hello_busy {
                    self.hello_busy = true;
                    self.hello_status = Some("Enabling Windows Hello…".to_string());
                    vec![Effect::EnrolHello]
                } else {
                    Vec::new()
                }
            }
            Msg::DisableHelloRequested => {
                if !self.locked && self.hello_enrolled && !self.hello_busy {
                    self.hello_busy = true;
                    self.hello_status = Some("Disabling Windows Hello…".to_string());
                    vec![Effect::DisableHello]
                } else {
                    Vec::new()
                }
            }
            Msg::UnlockDemo => {
                if self.locked && !self.real_mode {
                    self.locked = false;
                    vec![Effect::UnlockDemo]
                } else {
                    Vec::new()
                }
            }
            Msg::UnlockPasswordChanged(value) => {
                if self.real_mode && self.locked && !self.unlocking {
                    self.unlock_passphrase = value;
                    self.unlock_error = None;
                }
                Vec::new()
            }
            Msg::UnlockRequested => {
                if self.real_mode && self.locked && !self.unlocking {
                    if self.unlock_passphrase.is_empty() {
                        self.unlock_error = Some("Enter your passphrase.".to_string());
                        return Vec::new();
                    }
                    self.unlocking = true;
                    self.hello_in_progress = false;
                    self.unlock_error = None;
                    vec![Effect::UnlockWithPassphrase(std::mem::take(
                        &mut self.unlock_passphrase,
                    ))]
                } else {
                    Vec::new()
                }
            }
            Msg::HelloUnlockRequested => {
                if self.real_mode && self.locked && self.hello_available && !self.unlocking {
                    self.unlocking = true;
                    self.hello_in_progress = true;
                    self.unlock_error = None;
                    Self::wipe_string(&mut self.unlock_passphrase);
                    vec![Effect::UnlockWithHello]
                } else {
                    Vec::new()
                }
            }
        }
    }

    fn allocate_generation(&mut self) -> u64 {
        self.next_generation = self.next_generation.wrapping_add(1);
        self.next_generation
    }

    fn with_draft(&mut self, update: impl FnOnce(&mut ItemDraft)) {
        if let Some(ActiveDialog::Editor(editor)) = self.active_dialog.as_mut() {
            update(&mut editor.draft);
        }
    }

    fn save_editor(&mut self) -> Vec<Effect> {
        let payload = match self.active_dialog.as_ref() {
            Some(ActiveDialog::Editor(editor)) => editor
                .draft
                .to_item_at(SystemTime::now())
                .map(Effect::SaveItem),
            _ => return Vec::new(),
        };
        match payload {
            Ok(effect) => {
                self.close();
                vec![effect]
            }
            Err(_) => Vec::new(),
        }
    }
}

const ITEM_TYPES: [VaultItemType; 4] = [
    VaultItemType::Password,
    VaultItemType::Passkey,
    VaultItemType::SecureNote,
    VaultItemType::Secret,
];

pub const MATERIAL_PREFERENCES: [MaterialPreference; 3] = [
    MaterialPreference::Normal,
    MaterialPreference::Opaque,
    MaterialPreference::ContrastSafe,
];

pub fn item_type_from_index(index: Option<usize>) -> Option<VaultItemType> {
    index.and_then(|index| ITEM_TYPES.get(index).copied())
}

pub const fn item_type_index(item_type: VaultItemType) -> usize {
    match item_type {
        VaultItemType::Password => 0,
        VaultItemType::Passkey => 1,
        VaultItemType::SecureNote => 2,
        VaultItemType::Secret => 3,
    }
}

pub const fn item_type_label(item_type: VaultItemType) -> &'static str {
    match item_type {
        VaultItemType::Password => "Password",
        VaultItemType::Passkey => "Passkey",
        VaultItemType::SecureNote => "Secure note",
        VaultItemType::Secret => "Secret",
    }
}

pub const ITEM_TYPE_LABELS: [&str; 4] = [
    item_type_label(VaultItemType::Password),
    item_type_label(VaultItemType::Passkey),
    item_type_label(VaultItemType::SecureNote),
    item_type_label(VaultItemType::Secret),
];

pub fn material_from_index(index: usize) -> Option<MaterialPreference> {
    MATERIAL_PREFERENCES.get(index).copied()
}

pub const fn material_index(material: MaterialPreference) -> usize {
    match material {
        MaterialPreference::Normal => 0,
        MaterialPreference::Opaque => 1,
        MaterialPreference::ContrastSafe => 2,
    }
}

pub const MATERIAL_LABELS: [&str; 3] = ["Normal (Mica when available)", "Opaque", "Contrast-safe"];

#[cfg(test)]
mod tests {
    use super::*;

    fn existing_item() -> VaultItem {
        let created_at = SystemTime::UNIX_EPOCH + Duration::from_secs(100);
        VaultItem {
            id: 42,
            item_type: VaultItemType::Password,
            title: "Work email".to_string(),
            username: "alex@example.com".to_string(),
            website: "mail.example.com".to_string(),
            dummy_password: "fictional-password".to_string(),
            notes: "Primary work account.".to_string(),
            collection: Collection::Work,
            is_favorite: true,
            has_passkey: true,
            created_at,
            created_at_known: true,
            last_used_at: Some(created_at + Duration::from_secs(50)),
            usage_history_known: true,
            last_modified_at: created_at + Duration::from_secs(75),
            last_modified_at_known: true,
        }
    }

    fn active_generation(model: &SupportingModel) -> u64 {
        match model.active_dialog() {
            Some(dialog) => dialog.generation(),
            None => 0,
        }
    }

    #[test]
    fn draft_requires_a_nonblank_title() {
        let mut draft = ItemDraft::new(VaultItemType::Password);
        assert_eq!(draft.validate(), Err(DraftValidationError::EmptyTitle));
        assert_eq!(draft.title_error(), Some(TITLE_REQUIRED_MESSAGE));
        draft.item.title = " \t ".to_string();
        assert_eq!(draft.validate(), Err(DraftValidationError::EmptyTitle));
        draft.item.title = "  Cloud storage  ".to_string();
        assert_eq!(draft.validate(), Ok(()));
    }

    #[test]
    fn cancel_discards_changes_and_never_mutates_the_snapshot() {
        let snapshot = vec![existing_item()];
        let before = snapshot.clone();
        let mut model = SupportingModel::default();
        let _ = model.open(DialogRequest::EditItem(42), &snapshot);
        let generation = active_generation(&model);
        let _ = model.update(Msg::TitleChanged("Changed title".to_string()));
        let _ = model.update(Msg::PasswordChanged("changed-fiction".to_string()));
        let effects = model.update(Msg::DialogClosed {
            generation,
            result: ContentDialogResult::None,
        });
        assert!(effects.is_empty());
        assert!(model.active_dialog().is_none());
        assert_eq!(snapshot, before);
    }

    #[test]
    fn save_new_item_emits_a_complete_insert_payload() {
        let mut model = SupportingModel::default();
        let _ = model.open(DialogRequest::NewItem, &[]);
        let generation = active_generation(&model);
        let _ = model.update(Msg::TitleChanged("  Travel account  ".to_string()));
        let _ = model.update(Msg::UsernameChanged("alex@example.com".to_string()));
        let _ = model.update(Msg::WebsiteChanged("travel.example.com".to_string()));
        let _ = model.update(Msg::PasswordChanged("demo-only".to_string()));
        let _ = model.update(Msg::CollectionChanged(Some(0)));
        let _ = model.update(Msg::FavoriteChanged(true));
        let _ = model.update(Msg::HasPasskeyChanged(true));
        let _ = model.update(Msg::NotesChanged("Fictional travel login.".to_string()));
        let effects = model.update(Msg::DialogClosed {
            generation,
            result: ContentDialogResult::Primary,
        });
        match effects.as_slice() {
            [Effect::SaveItem(item)] => {
                assert_eq!(item.id, 0);
                assert_eq!(item.title, "Travel account");
                assert_eq!(item.username, "alex@example.com");
                assert_eq!(item.website, "travel.example.com");
                assert_eq!(item.dummy_password, "demo-only");
                assert_eq!(item.collection, Collection::Personal);
                assert!(item.is_favorite);
                assert!(item.has_passkey);
                assert_eq!(item.notes, "Fictional travel login.");
                assert_eq!(item.last_used_at, None);
                assert!(item.created_at_known);
                assert!(item.usage_history_known);
                assert!(item.last_modified_at_known);
            }
            other => panic!("expected one SaveItem effect, got {other:?}"),
        }
        assert!(model.active_dialog().is_none());
    }

    #[test]
    fn save_edit_preserves_identity_and_historical_timestamps() {
        let original = existing_item();
        let created_at = original.created_at;
        let last_used_at = original.last_used_at;
        let previous_modification = original.last_modified_at;
        let snapshot = vec![original];
        let mut model = SupportingModel::default();
        let _ = model.open(DialogRequest::EditItem(42), &snapshot);
        let generation = active_generation(&model);
        let _ = model.update(Msg::TitleChanged("Updated work email".to_string()));
        let effects = model.update(Msg::DialogClosed {
            generation,
            result: ContentDialogResult::Primary,
        });
        match effects.as_slice() {
            [Effect::SaveItem(item)] => {
                assert_eq!(item.id, 42);
                assert_eq!(item.created_at, created_at);
                assert_eq!(item.last_used_at, last_used_at);
                assert!(item.last_modified_at > previous_modification);
                assert_eq!(item.dummy_password, "fictional-password");
                assert!(item.has_passkey);
            }
            other => panic!("expected one SaveItem effect, got {other:?}"),
        }
    }

    #[test]
    fn invalid_save_is_inert_and_leaves_the_editor_open() {
        let mut model = SupportingModel::default();
        let _ = model.open(DialogRequest::NewItem, &[]);
        let generation = active_generation(&model);
        let effects = model.update(Msg::DialogClosed {
            generation,
            result: ContentDialogResult::Primary,
        });
        assert!(effects.is_empty());
        assert_eq!(active_generation(&model), generation);
    }

    #[test]
    fn saved_type_changes_remove_irrelevant_fields() {
        let mut original = existing_item();
        original.item_type = VaultItemType::SecureNote;
        let draft = ItemDraft::from_item(&original);
        let saved = draft.to_item_at(SystemTime::UNIX_EPOCH + Duration::from_secs(500));
        match saved {
            Ok(item) => {
                assert!(item.username.is_empty());
                assert!(item.website.is_empty());
                assert!(item.dummy_password.is_empty());
                assert!(!item.has_passkey);
                assert_eq!(
                    item.last_modified_at,
                    SystemTime::UNIX_EPOCH + Duration::from_secs(500)
                );
            }
            Err(error) => panic!("valid draft failed: {error:?}"),
        }
    }

    #[test]
    fn secret_edits_preserve_the_value_and_unknown_history() {
        let mut original = existing_item();
        original.item_type = VaultItemType::Secret;
        original.username.clear();
        original.website.clear();
        original.created_at = SystemTime::UNIX_EPOCH;
        original.created_at_known = false;
        original.last_used_at = None;
        original.usage_history_known = false;
        original.last_modified_at = SystemTime::UNIX_EPOCH;
        original.last_modified_at_known = false;

        let saved = ItemDraft::from_item(&original)
            .to_item_at(SystemTime::UNIX_EPOCH + Duration::from_secs(500))
            .expect("generic secret draft is valid");
        assert_eq!(saved.item_type, VaultItemType::Secret);
        assert_eq!(saved.dummy_password, "fictional-password");
        assert_eq!(saved.created_at, SystemTime::UNIX_EPOCH);
        assert!(!saved.created_at_known);
        assert_eq!(saved.last_used_at, None);
        assert!(!saved.usage_history_known);
        assert!(saved.last_modified_at_known);
    }

    #[test]
    fn real_mode_new_items_are_generic_secrets() {
        let mut model = SupportingModel::default();
        model.set_real_mode(true);
        let _ = model.open(DialogRequest::NewItem, &[]);
        assert_eq!(
            model.editor().map(|editor| editor.draft.item.item_type),
            Some(VaultItemType::Secret)
        );
        assert_eq!(item_type_from_index(Some(3)), Some(VaultItemType::Secret));
        assert_eq!(item_type_index(VaultItemType::Secret), 3);
        assert_eq!(item_type_label(VaultItemType::Secret), "Secret");
    }

    #[test]
    fn lock_drops_sensitive_dialog_and_unlock_does_not_resurrect_it() {
        let snapshot = vec![existing_item()];
        let mut model = SupportingModel::default();
        let _ = model.update(Msg::MaterialChanged(Some(1)));
        let _ = model.open(DialogRequest::EditItem(42), &snapshot);
        let _ = model.update(Msg::PasswordChanged("new-fiction".to_string()));
        model.on_lock();
        assert!(model.is_locked());
        assert!(model.active_dialog().is_none());
        assert!(model
            .open(DialogRequest::EditItem(42), &snapshot)
            .is_empty());
        assert!(model.active_dialog().is_none());
        let effects = model.update(Msg::UnlockDemo);
        assert_eq!(effects, vec![Effect::UnlockDemo]);
        assert!(!model.is_locked());
        assert!(model.active_dialog().is_none());
        assert_eq!(model.preferences().material, MaterialPreference::Opaque);
        let _ = model.open(DialogRequest::NewItem, &snapshot);
        match model.editor() {
            Some(editor) => {
                assert!(editor.draft.item.title.is_empty());
                assert!(editor.draft.item.dummy_password.is_empty());
            }
            None => panic!("new editor did not open after unlock"),
        }
    }

    #[test]
    fn stale_native_close_cannot_save_a_new_dialog() {
        let mut model = SupportingModel::default();
        let _ = model.open(DialogRequest::NewItem, &[]);
        let old_generation = active_generation(&model);
        model.close();
        let _ = model.open(DialogRequest::NewItem, &[]);
        let new_generation = active_generation(&model);
        let _ = model.update(Msg::TitleChanged("Keep editing".to_string()));
        let effects = model.update(Msg::DialogClosed {
            generation: old_generation,
            result: ContentDialogResult::Primary,
        });
        assert!(effects.is_empty());
        assert_eq!(active_generation(&model), new_generation);
    }

    #[test]
    fn settings_emit_root_effects_and_default_to_five_minutes() {
        let mut model = SupportingModel::default();
        assert_eq!(model.preferences().auto_lock, AutoLockChoice::FiveMinutes);
        assert!(model.update(Msg::AutoLockChanged(Some(1))).is_empty());
        assert_eq!(
            model.update(Msg::AutoLockChanged(Some(0))),
            vec![Effect::SetAutoLockTimeout(Duration::from_secs(60))]
        );
        assert_eq!(
            model.update(Msg::MaterialChanged(Some(2))),
            vec![Effect::SetMaterialPreference(
                MaterialPreference::ContrastSafe
            )]
        );
        assert_eq!(
            model.update(Msg::ReducedMotionChanged(true)),
            vec![Effect::SetReducedMotion(true)]
        );
    }

    #[test]
    fn manual_lock_requests_the_root_effect_only_while_unlocked() {
        let mut model = SupportingModel::default();
        assert_eq!(model.update(Msg::LockNow), vec![Effect::LockNow]);
        model.on_lock();
        assert!(model.update(Msg::LockNow).is_empty());
    }

    #[test]
    fn theme_defaults_to_system_and_emits_only_valid_changes() {
        let mut model = SupportingModel::default();
        assert_eq!(model.preferences().theme, ThemePreference::System);
        assert!(model.update(Msg::ThemeChanged(None)).is_empty());
        assert!(model
            .update(Msg::ThemeChanged(Some(ThemePreference::ALL.len())))
            .is_empty());
        assert!(model
            .update(Msg::ThemeChanged(Some(ThemePreference::System.index())))
            .is_empty());
        assert_eq!(
            model.update(Msg::ThemeChanged(Some(ThemePreference::Light.index()))),
            vec![Effect::SetThemePreference(ThemePreference::Light)]
        );
        assert_eq!(model.preferences().theme, ThemePreference::Light);
        assert!(model
            .update(Msg::ThemeChanged(Some(ThemePreference::Light.index())))
            .is_empty());
        assert_eq!(
            model.update(Msg::ThemeChanged(Some(ThemePreference::Dark.index()))),
            vec![Effect::SetThemePreference(ThemePreference::Dark)]
        );
        assert_eq!(model.preferences().theme, ThemePreference::Dark);
        assert_eq!(
            model.update(Msg::ThemeChanged(Some(ThemePreference::System.index()))),
            vec![Effect::SetThemePreference(ThemePreference::System)]
        );
        assert_eq!(model.preferences().theme, ThemePreference::System);
    }

    #[test]
    fn profile_and_vault_requests_are_shell_flyout_effects() {
        let mut model = SupportingModel::default();
        assert_eq!(
            model.open(DialogRequest::Profile, &[]),
            vec![Effect::ShowProfileFlyout]
        );
        assert_eq!(
            model.open(DialogRequest::VaultSwitcher, &[]),
            vec![Effect::ShowVaultSwitcherFlyout]
        );
        assert!(model.active_dialog().is_none());
    }

    #[test]
    fn real_enter_and_hello_unlocks_are_single_flight_and_gated() {
        let mut model = SupportingModel::default();
        model.set_real_mode(true);
        model.on_lock();
        assert!(model.update(Msg::HelloUnlockRequested).is_empty());

        model.update(Msg::UnlockPasswordChanged("pw".to_string()));
        let effects = model.update(Msg::UnlockRequested);
        assert!(matches!(
            effects.as_slice(),
            [Effect::UnlockWithPassphrase(value)] if value == "pw"
        ));
        assert!(model.is_unlocking());
        assert!(model.update(Msg::UnlockRequested).is_empty());

        model.report_unlock_error("wrong passphrase".to_string());
        assert!(!model.is_unlocking());
        model.set_hello_available(true);
        assert_eq!(
            model.update(Msg::HelloUnlockRequested),
            vec![Effect::UnlockWithHello]
        );
        assert!(model.is_unlocking());
        assert!(model.update(Msg::HelloUnlockRequested).is_empty());
    }

    #[test]
    fn empty_passphrase_is_rejected_without_an_unlock_effect() {
        let mut model = SupportingModel::default();
        model.set_real_mode(true);
        model.on_lock();
        assert!(model.update(Msg::UnlockRequested).is_empty());
        assert_eq!(model.unlock_error(), Some("Enter your passphrase."));
        assert!(!model.is_unlocking());
    }

    #[test]
    fn hello_enrol_disable_requests_are_single_flight_and_gated() {
        let mut model = SupportingModel::default();
        assert_eq!(
            model.update(Msg::EnrolHelloRequested),
            vec![Effect::EnrolHello]
        );
        assert!(model.hello_busy());
        assert!(model.update(Msg::EnrolHelloRequested).is_empty());
        assert!(model.update(Msg::DisableHelloRequested).is_empty());

        model.set_hello_enrolled(true);
        model.set_hello_busy(false);
        assert_eq!(
            model.update(Msg::DisableHelloRequested),
            vec![Effect::DisableHello]
        );
        assert!(model.hello_busy());
        assert!(model.update(Msg::DisableHelloRequested).is_empty());
        assert!(model.update(Msg::EnrolHelloRequested).is_empty());
        model.on_lock();
        assert!(!model.hello_busy());
        assert!(model.hello_status().is_none());
    }

    #[test]
    fn messages_are_send_static_and_redact_passwords() {
        fn assert_message_contract<T: Send + 'static>() {}
        assert_message_contract::<Msg>();
        let message = Msg::PasswordChanged("do-not-print-this-fiction".to_string());
        let output = format!("{message:?}");
        assert!(!output.contains("do-not-print-this-fiction"));
        assert!(output.contains("redacted"));
    }
}
