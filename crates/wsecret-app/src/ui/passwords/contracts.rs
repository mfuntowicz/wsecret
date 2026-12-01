#![allow(dead_code)]
// Public service/reducer contracts are shared with focused tests and alternate
// compositions; a single concrete binary need not call every operation.

//! Shared state and service contracts for the real and fictional Passwords stores.
//!
//! The store is authoritative. Every mutation emits a [`StoreEvent`]; the root
//! component drains those events and re-queries counts, filtered rows and the
//! selected detail snapshot so no view keeps a second copy of an item.

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;

use super::hierarchy::{NodeId, VaultKey};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

pub type VaultItemId = u64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultItemType {
    Password,
    Passkey,
    SecureNote,
    /// Untyped name+secret entry from the real wsecret backend.
    Secret,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Collection {
    Personal,
    Work,
}

impl Collection {
    pub const ALL: [Self; 2] = [Self::Personal, Self::Work];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Personal => "Personal",
            Self::Work => "Work",
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct VaultItem {
    pub id: VaultItemId,
    pub item_type: VaultItemType,
    pub title: String,
    pub username: String,
    pub website: String,
    pub dummy_password: String,
    pub notes: String,
    pub collection: Collection,
    pub is_favorite: bool,
    pub has_passkey: bool,
    pub created_at: SystemTime,
    /// Whether `created_at` is observed metadata rather than a placeholder.
    pub created_at_known: bool,
    pub last_used_at: Option<SystemTime>,
    /// Whether absence of `last_used_at` means confirmed non-use (true) or
    /// unavailable history (false).
    pub usage_history_known: bool,
    pub last_modified_at: SystemTime,
    /// Whether `last_modified_at` is observed metadata rather than a placeholder.
    pub last_modified_at_known: bool,
}

impl VaultItemType {
    /// Whether this item holds a generic secret value with mask/reveal/copy behavior.
    pub const fn is_secret_value(self) -> bool {
        matches!(self, Self::Password | Self::Secret)
    }
}

impl VaultItem {
    /// A new, unsaved item. The authoritative store assigns its nonzero ID.
    pub fn draft(item_type: VaultItemType, title: impl Into<String>) -> Self {
        let now = SystemTime::now();
        Self {
            id: 0,
            item_type,
            title: title.into(),
            username: String::new(),
            website: String::new(),
            dummy_password: String::new(),
            notes: String::new(),
            collection: Collection::Personal,
            is_favorite: false,
            has_passkey: false,
            created_at: now,
            created_at_known: true,
            last_used_at: None,
            usage_history_known: true,
            last_modified_at: now,
            last_modified_at_known: true,
        }
    }

    pub fn supports_passkey(&self) -> bool {
        self.item_type == VaultItemType::Passkey || self.has_passkey
    }
}

impl fmt::Debug for VaultItem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VaultItem")
            .field("id", &self.id)
            .field("item_type", &self.item_type)
            .field("title", &self.title)
            .field("username", &self.username)
            .field("website", &"[value redacted]")
            .field("dummy_password", &"[fictional value redacted]")
            .field("notes", &"[fictional value redacted]")
            .field("collection", &self.collection)
            .field("is_favorite", &self.is_favorite)
            .field("has_passkey", &self.has_passkey)
            .field("created_at", &self.created_at)
            .field("created_at_known", &self.created_at_known)
            .field("last_used_at", &self.last_used_at)
            .field("usage_history_known", &self.usage_history_known)
            .field("last_modified_at", &self.last_modified_at)
            .field("last_modified_at_known", &self.last_modified_at_known)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultFilter {
    AllItems,
    Favorites,
    Passkeys,
    Passwords,
    Codes,
    SecureNotes,
    Collection(Collection),
}

/// First slash-delimited path component used by the grouped vault list.
/// Leading, trailing, and repeated separators stay attached to the original
/// title instead of being normalized into a different group.
pub fn group_name(title: &str) -> &str {
    match title.split_once('/') {
        Some((group, remainder))
            if !group.is_empty()
                && !remainder.is_empty()
                && !remainder.split('/').any(str::is_empty) =>
        {
            group
        }
        _ => title,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultSort {
    Title,
    RecentlyUsed,
    RecentlyUpdated,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppPage {
    Vault,
    Settings,
}

#[derive(Clone, Debug, Default)]
pub struct VaultLocation {
    pub container_path: Vec<NodeId>,
    pub selected_id: Option<VaultItemId>,
}

#[derive(Clone, Debug)]
pub struct SharedState {
    pub selected_id: Option<VaultItemId>,
    pub search_query: String,
    pub filter: VaultFilter,
    pub sort: VaultSort,
    /// Open group in the vault list; `None` shows group rows instead of items.
    pub active_group: Option<String>,
    /// Selected logical vault; `None` is the All-vaults scope.
    pub active_vault: Option<VaultKey>,
    /// Selected nested container path within the active vault.
    pub container_path: Vec<NodeId>,
    /// Last selected container and record for each vault scope.
    pub vault_locations: BTreeMap<Option<VaultKey>, VaultLocation>,
    pub page: AppPage,
    pub locked: bool,
    pub auto_lock_timeout: Duration,
}

impl Default for SharedState {
    fn default() -> Self {
        Self {
            selected_id: Some(1),
            search_query: String::new(),
            filter: VaultFilter::AllItems,
            sort: VaultSort::Title,
            active_group: None,
            active_vault: None,
            container_path: Vec::new(),
            vault_locations: BTreeMap::new(),
            page: AppPage::Vault,
            locked: false,
            auto_lock_timeout: Duration::from_secs(5 * 60),
        }
    }
}

impl SharedState {
    pub fn lock(&mut self) {
        self.locked = true;
    }

    pub fn unlock(&mut self) {
        self.locked = false;
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreError {
    NotFound(VaultItemId),
    EmptyTitle,
    Other(String),
}

#[derive(Clone, Debug, PartialEq)]
pub enum StoreEvent {
    Added(VaultItem),
    Updated(VaultItem),
    FavoriteChanged { id: VaultItemId, is_favorite: bool },
    Used { id: VaultItemId, at: SystemTime },
}

/// One authoritative in-memory store. Events are drained after every command.
pub trait VaultStore: fmt::Debug {
    fn items(&self) -> &[VaultItem];

    fn item(&self, id: VaultItemId) -> Option<&VaultItem> {
        self.items().iter().find(|item| item.id == id)
    }

    fn add(&mut self, item: VaultItem) -> Result<VaultItem, StoreError>;
    fn update(&mut self, item: VaultItem) -> Result<(), StoreError>;

    fn add_at(&mut self, item: VaultItem, _at: SystemTime) -> Result<VaultItem, StoreError> {
        self.add(item)
    }

    fn update_at(&mut self, item: VaultItem, _at: SystemTime) -> Result<(), StoreError> {
        self.update(item)
    }

    /// Merge a committed result. `previous_id` is zero for an add and preserves
    /// the original identity when a rename changes the name-derived ID.
    fn merge_item(&mut self, previous_id: VaultItemId, item: VaultItem);
    fn set_favorite(&mut self, id: VaultItemId, value: bool) -> Result<(), StoreError>;

    fn set_favorite_at(
        &mut self,
        id: VaultItemId,
        value: bool,
        _at: SystemTime,
    ) -> Result<(), StoreError> {
        self.set_favorite(id, value)
    }

    fn mark_used(&mut self, id: VaultItemId, at: SystemTime) -> Result<(), StoreError>;
    fn drain_events(&mut self) -> Vec<StoreEvent>;

    /// The real store path, if this model is backed by wsecret's file format.
    fn real_path(&self) -> Option<PathBuf> {
        None
    }

    /// Unlocked session shared with a background mutation. The store key is
    /// wiped when the last session reference is dropped.
    fn real_connection(&self) -> Option<Arc<crate::vault::Session>> {
        None
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DialogRequest {
    NewItem,
    EditItem(VaultItemId),
    PasskeyDemo(VaultItemId),
    Profile,
    VaultSwitcher,
}

pub trait NavigationService {
    fn navigate(&mut self, page: AppPage);
}

impl NavigationService for SharedState {
    fn navigate(&mut self, page: AppPage) {
        self.page = page;
    }
}

pub trait DialogService {
    fn open(&mut self, request: DialogRequest);
    fn close(&mut self);
}

pub trait ClipboardService {
    fn copy_text(&mut self, text: &str) -> Result<(), String>;
}

pub trait WebsiteService {
    fn open_website(&mut self, website: &str) -> Result<(), String>;
}

pub trait LockService {
    fn is_locked(&self) -> bool;
    fn lock(&mut self);
    fn unlock(&mut self);
}

impl LockService for SharedState {
    fn is_locked(&self) -> bool {
        self.locked
    }

    fn lock(&mut self) {
        Self::lock(self);
    }

    fn unlock(&mut self) {
        Self::unlock(self);
    }
}

pub trait InactivityService {
    fn record_activity(&mut self);
    fn set_timeout(&mut self, timeout: Duration);
    fn is_expired(&self) -> bool;
}

/// Activity is user intent, never keyboard focus alone. The root component
/// resets this clock for input messages and checks it on its one-second timer.
#[derive(Debug)]
pub struct InactivityClock {
    last_activity: Instant,
    timeout: Duration,
}

impl InactivityClock {
    pub fn new(timeout: Duration) -> Self {
        Self {
            last_activity: Instant::now(),
            timeout,
        }
    }

    pub fn expired_at(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.last_activity) >= self.timeout
    }
}

impl InactivityService for InactivityClock {
    fn record_activity(&mut self) {
        self.last_activity = Instant::now();
    }

    fn set_timeout(&mut self, timeout: Duration) {
        self.timeout = timeout;
    }

    fn is_expired(&self) -> bool {
        self.expired_at(Instant::now())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inactivity_uses_the_configured_timeout() {
        let start = Instant::now();
        let clock = InactivityClock {
            last_activity: start,
            timeout: Duration::from_secs(300),
        };
        assert!(!clock.expired_at(start + Duration::from_secs(299)));
        assert!(clock.expired_at(start + Duration::from_secs(300)));
    }

    #[test]
    fn item_and_event_debug_redact_sensitive_fixture_fields() {
        let mut item = VaultItem::draft(VaultItemType::Password, "Work email");
        item.dummy_password = "password-canary".to_string();
        item.notes = "note-canary".to_string();
        let item_output = format!("{item:?}");
        assert!(!item_output.contains("password-canary"));
        assert!(!item_output.contains("note-canary"));

        let event_output = format!("{:?}", StoreEvent::Added(item));
        assert!(!event_output.contains("password-canary"));
        assert!(!event_output.contains("note-canary"));
    }

    #[test]
    fn group_name_uses_only_the_first_unambiguous_component() {
        assert_eq!(group_name("Github/username"), "Github");
        assert_eq!(group_name("Github/fields/password"), "Github");
        assert_eq!(group_name("Github"), "Github");
        for raw in ["/leading", "trailing/", "repeated//separator", "/", ""] {
            assert_eq!(group_name(raw), raw);
        }
    }
}
