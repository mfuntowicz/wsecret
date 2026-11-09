//! Authoritative, deterministic fixtures and the in-memory vault store.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::ui::passwords::contracts::{
    Collection, StoreError, StoreEvent, VaultItem, VaultItemId, VaultItemType, VaultStore,
};

/// The only item snapshot owner. Views query this store after every update;
/// they never retain their own copies of vault items.
#[derive(Debug)]
pub struct InMemoryVaultStore {
    items: Vec<VaultItem>,
    next_id: VaultItemId,
    events: Vec<StoreEvent>,
}

impl InMemoryVaultStore {
    /// Creates the six deterministic sample items.
    pub fn new() -> Self {
        Self::with_fixtures()
    }

    /// Creates a store with no items. This is useful for the distinct empty
    /// vault state and for pure model tests.
    pub fn empty() -> Self {
        Self {
            items: Vec::new(),
            next_id: 1,
            events: Vec::new(),
        }
    }

    fn with_fixtures() -> Self {
        let base = UNIX_EPOCH + Duration::from_secs(1_767_225_600);
        let at = |days: u64| base + Duration::from_secs(days * 86_400);

        let mut work_email = fixture(
            1,
            VaultItemType::Password,
            "Work email",
            "alex@example.com",
            "mail.example.com",
            Collection::Work,
            at(120),
            at(149),
        );
        work_email.dummy_password = "orchid-trail-river-42".to_string();
        work_email.notes = "Primary work account.".to_string();
        work_email.is_favorite = true;
        work_email.has_passkey = true;
        work_email.last_used_at = Some(at(154));

        let mut cloud = fixture(
            2,
            VaultItemType::Password,
            "Cloud storage",
            "alex@example.com",
            "cloud.example.com",
            Collection::Personal,
            at(120),
            at(146),
        );
        cloud.dummy_password = "maple-harbor-lantern-73".to_string();
        cloud.notes = "Personal cloud storage account.".to_string();
        cloud.is_favorite = true;
        cloud.last_used_at = Some(at(153));

        let mut developer = fixture(
            3,
            VaultItemType::Password,
            "Developer account",
            "alex-dev",
            "dev.example.com",
            Collection::Work,
            at(100),
            at(151),
        );
        developer.dummy_password = "cobalt-ember-meadow-19".to_string();
        developer.notes = "Source-control account.".to_string();

        let mut design = fixture(
            4,
            VaultItemType::Passkey,
            "Design workspace",
            "alex@example.com",
            "design.example.com",
            Collection::Work,
            at(90),
            at(152),
        );
        design.has_passkey = true;
        design.notes = "Passwordless workspace.".to_string();
        design.last_used_at = Some(at(152));

        let mut wifi = fixture(
            5,
            VaultItemType::SecureNote,
            "Home Wi-Fi",
            "",
            "",
            Collection::Personal,
            at(80),
            at(140),
        );
        wifi.notes = "Network: Home\nPassphrase: amber-forest-gateway-26".to_string();

        let mut travel = fixture(
            6,
            VaultItemType::Password,
            "Travel account",
            "alex.travel@example.com",
            "travel.example.com",
            Collection::Personal,
            at(70),
            at(147),
        );
        travel.dummy_password = "silver-compass-voyage-58".to_string();
        travel.notes = "Travel loyalty account.".to_string();

        Self {
            items: vec![work_email, cloud, developer, design, wifi, travel],
            next_id: 7,
            events: Vec::new(),
        }
    }

    /// Number of authoritative items, independent of any active query.
    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    fn allocate_id(&mut self) -> VaultItemId {
        let mut candidate = self.next_id.max(1);
        while self.items.iter().any(|item| item.id == candidate) {
            candidate = candidate.wrapping_add(1).max(1);
        }
        self.next_id = candidate.wrapping_add(1).max(1);
        candidate
    }

    fn position(&self, id: VaultItemId) -> Result<usize, StoreError> {
        self.items
            .iter()
            .position(|item| item.id == id)
            .ok_or(StoreError::NotFound(id))
    }

    /// Deterministic-time variant used by pure tests and fixtures. New item
    /// identity and lifecycle timestamps are owned by the store.
    pub fn add_at(&mut self, mut item: VaultItem, at: SystemTime) -> Result<VaultItem, StoreError> {
        if item.title.trim().is_empty() {
            return Err(StoreError::EmptyTitle);
        }
        item.id = self.allocate_id();
        item.title = item.title.trim().to_string();
        item.created_at = at;
        item.created_at_known = true;
        item.last_used_at = None;
        item.usage_history_known = true;
        item.last_modified_at = at;
        item.last_modified_at_known = true;
        self.items.push(item.clone());
        self.events.push(StoreEvent::Added(item.clone()));
        Ok(item)
    }

    /// Deterministic-time variant of [`VaultStore::update`]. Identity,
    /// creation time and last-used time cannot be rewritten by an editor draft.
    pub fn update_at(&mut self, mut item: VaultItem, at: SystemTime) -> Result<(), StoreError> {
        if item.title.trim().is_empty() {
            return Err(StoreError::EmptyTitle);
        }
        let index = self.position(item.id)?;
        let previous = &self.items[index];
        item.title = item.title.trim().to_string();
        item.created_at = previous.created_at;
        item.created_at_known = previous.created_at_known;
        item.last_used_at = previous.last_used_at;
        item.usage_history_known = previous.usage_history_known;
        item.last_modified_at = at;
        item.last_modified_at_known = true;
        self.items[index] = item.clone();
        self.events.push(StoreEvent::Updated(item));
        Ok(())
    }

    pub fn set_favorite_at(
        &mut self,
        id: VaultItemId,
        value: bool,
        at: SystemTime,
    ) -> Result<(), StoreError> {
        let index = self.position(id)?;
        let item = &mut self.items[index];
        if item.is_favorite == value {
            return Ok(());
        }
        item.is_favorite = value;
        item.last_modified_at = at;
        item.last_modified_at_known = true;
        self.events.push(StoreEvent::FavoriteChanged {
            id,
            is_favorite: value,
        });
        Ok(())
    }
}

impl Default for InMemoryVaultStore {
    fn default() -> Self {
        Self::new()
    }
}

impl VaultStore for InMemoryVaultStore {
    fn items(&self) -> &[VaultItem] {
        &self.items
    }

    fn item(&self, id: VaultItemId) -> Option<&VaultItem> {
        self.items.iter().find(|item| item.id == id)
    }

    fn add(&mut self, item: VaultItem) -> Result<VaultItem, StoreError> {
        self.add_at(item, SystemTime::now())
    }

    fn add_at(&mut self, item: VaultItem, at: SystemTime) -> Result<VaultItem, StoreError> {
        InMemoryVaultStore::add_at(self, item, at)
    }

    fn update(&mut self, item: VaultItem) -> Result<(), StoreError> {
        self.update_at(item, SystemTime::now())
    }

    fn update_at(&mut self, item: VaultItem, at: SystemTime) -> Result<(), StoreError> {
        InMemoryVaultStore::update_at(self, item, at)
    }

    fn merge_item(&mut self, previous_id: VaultItemId, item: VaultItem) {
        if let Some(index) = (previous_id != 0)
            .then(|| {
                self.items
                    .iter()
                    .position(|existing| existing.id == previous_id)
            })
            .flatten()
        {
            self.events.push(StoreEvent::Updated(item.clone()));
            self.items[index] = item;
        } else {
            self.events.push(StoreEvent::Added(item.clone()));
            self.items.push(item);
        }
    }

    fn set_favorite(&mut self, id: VaultItemId, value: bool) -> Result<(), StoreError> {
        self.set_favorite_at(id, value, SystemTime::now())
    }

    fn set_favorite_at(
        &mut self,
        id: VaultItemId,
        value: bool,
        at: SystemTime,
    ) -> Result<(), StoreError> {
        InMemoryVaultStore::set_favorite_at(self, id, value, at)
    }

    fn mark_used(&mut self, id: VaultItemId, at: SystemTime) -> Result<(), StoreError> {
        let index = self.position(id)?;
        self.items[index].last_used_at = Some(at);
        self.items[index].usage_history_known = true;
        self.events.push(StoreEvent::Used { id, at });
        Ok(())
    }

    fn drain_events(&mut self) -> Vec<StoreEvent> {
        std::mem::take(&mut self.events)
    }
}

#[allow(clippy::too_many_arguments)]
fn fixture(
    id: VaultItemId,
    item_type: VaultItemType,
    title: &str,
    username: &str,
    website: &str,
    collection: Collection,
    created_at: SystemTime,
    last_modified_at: SystemTime,
) -> VaultItem {
    VaultItem {
        id,
        item_type,
        title: title.to_string(),
        username: username.to_string(),
        website: website.to_string(),
        dummy_password: String::new(),
        notes: String::new(),
        collection,
        is_favorite: false,
        has_passkey: false,
        created_at,
        created_at_known: true,
        last_used_at: None,
        usage_history_known: true,
        last_modified_at,
        last_modified_at_known: true,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    #[test]
    fn required_fixtures_have_stable_identity_and_content() {
        let store = InMemoryVaultStore::new();
        assert_eq!(store.len(), 6);
        let work = store.item(1).expect("Work email is fixture ID 1");
        assert_eq!(work.title, "Work email");
        assert_eq!(work.username, "alex@example.com");
        assert_eq!(work.website, "mail.example.com");
        assert_eq!(work.notes, "Primary work account.");
        assert_eq!(work.collection, Collection::Work);
        assert!(work.has_passkey);
        assert!(!work.dummy_password.is_empty());
        assert!(store.item(4).is_some_and(|item| {
            item.title == "Design workspace" && item.item_type == VaultItemType::Passkey
        }));
        assert!(store.item(5).is_some_and(|item| {
            item.title == "Home Wi-Fi" && item.item_type == VaultItemType::SecureNote
        }));
    }

    #[test]
    fn add_assigns_a_new_nonzero_id_and_emits_one_event() {
        let mut store = InMemoryVaultStore::empty();
        let mut draft = VaultItem::draft(VaultItemType::Password, "  New item  ");
        draft.id = 99;
        let added = store
            .add_at(draft, at(10))
            .expect("a titled draft can be added");
        assert_eq!(added.id, 1);
        assert_eq!(added.title, "New item");
        assert_eq!(added.created_at, at(10));
        assert!(added.created_at_known);
        assert_eq!(added.last_modified_at, at(10));
        assert!(added.last_modified_at_known);
        assert_eq!(added.last_used_at, None);
        assert!(added.usage_history_known);
        assert_eq!(store.drain_events(), vec![StoreEvent::Added(added)]);
        assert!(store.drain_events().is_empty());

        let second = store
            .add_at(
                VaultItem::draft(VaultItemType::SecureNote, "Another item"),
                at(11),
            )
            .expect("a second draft can be added");
        assert_eq!(second.id, 2);
    }

    #[test]
    fn update_preserves_store_owned_lifecycle_fields() {
        let mut store = InMemoryVaultStore::new();
        let original = store.item(1).expect("fixture").clone();
        let mut edited = original.clone();
        edited.title = "Edited email".to_string();
        edited.created_at = at(1);
        edited.created_at_known = false;
        edited.last_used_at = Some(at(2));
        edited.usage_history_known = false;
        edited.last_modified_at_known = false;
        store.update_at(edited, at(500)).expect("fixture exists");

        let updated = store.item(1).expect("updated fixture");
        assert_eq!(updated.title, "Edited email");
        assert_eq!(updated.created_at, original.created_at);
        assert_eq!(updated.created_at_known, original.created_at_known);
        assert_eq!(updated.last_used_at, original.last_used_at);
        assert_eq!(updated.usage_history_known, original.usage_history_known);
        assert_eq!(updated.last_modified_at, at(500));
        assert!(updated.last_modified_at_known);
        assert!(matches!(
            store.drain_events().as_slice(),
            [StoreEvent::Updated(item)] if item.id == 1
        ));
    }

    #[test]
    fn favorites_and_usage_emit_events_without_confusing_timestamps() {
        let mut store = InMemoryVaultStore::new();
        let modified = store.item(3).expect("fixture").last_modified_at;
        store
            .set_favorite_at(3, true, at(100))
            .expect("fixture exists");
        store.mark_used(3, at(200)).expect("fixture exists");
        // Repeating the same favorite value is not a mutation and emits nothing.
        store
            .set_favorite_at(3, true, at(300))
            .expect("fixture exists");

        let item = store.item(3).expect("fixture");
        assert!(item.is_favorite);
        assert_eq!(item.last_modified_at, at(100));
        assert_eq!(item.last_used_at, Some(at(200)));
        assert_ne!(modified, item.last_modified_at);
        assert!(matches!(
            store.drain_events().as_slice(),
            [
                StoreEvent::FavoriteChanged {
                    id: 3,
                    is_favorite: true
                },
                StoreEvent::Used { id: 3, at: event_at }
            ] if *event_at == at(200)
        ));
    }

    #[test]
    fn invalid_mutations_are_actionable_and_do_not_emit_events() {
        let mut store = InMemoryVaultStore::empty();
        assert_eq!(
            store.add_at(VaultItem::draft(VaultItemType::Password, "  "), at(1)),
            Err(StoreError::EmptyTitle)
        );
        assert_eq!(store.set_favorite(99, true), Err(StoreError::NotFound(99)));
        assert!(store.drain_events().is_empty());
    }
}
