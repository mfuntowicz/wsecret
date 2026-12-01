//! Platform-independent vault queries, selection policy and command reducer.
//!
//! [`VaultModel`] owns only the authoritative store and transient presentation
//! state. Selection, query, filter, sort and lock state always live in the
//! coordinator's [`SharedState`].

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::ui::passwords::contracts::{
    group_name, DialogRequest, SharedState, StoreError, StoreEvent, VaultFilter, VaultItem,
    VaultItemId, VaultItemType, VaultLocation, VaultSort, VaultStore,
};

use super::store::InMemoryVaultStore;
use crate::ui::passwords::codes::{CodeConfiguration, CodeIndex, CodeRuntime, CodeView};
use crate::ui::passwords::hierarchy::{
    Hierarchy, HierarchyNode, NodeId, RecordId, RootMappings, VaultKey,
};
use crate::ui::passwords::mapping;
use crate::ui::passwords::services::SystemWebsite;

pub const COPY_NOTICE_DURATION: Duration = Duration::from_millis(2_400);

#[derive(Clone, Debug, PartialEq)]
pub enum Msg {
    /// Selects a stable item ID if that item is in the current visible result.
    SelectItem(VaultItemId),
    /// Native ListView selection callback. `None` is a transient native clear
    /// and deliberately leaves the coherent model selection untouched.
    SelectVisible(Option<usize>),
    Search(String),
    Filter(VaultFilter),
    SelectVault(Option<VaultKey>),
    OpenVaultRoot,
    OpenContainer(NodeId),
    CloseContainer,
    OpenCodeSource(RecordId),
    CopyCode(RecordId),
    OpenGroup(String),
    CloseGroup,
    Sort(VaultSort),
    /// ComboBox callback adapter; unsupported indices and `None` are no-ops.
    SortIndex(Option<usize>),
    ClearSearchAndFilter,
    SetFavorite {
        id: VaultItemId,
        is_favorite: bool,
    },
    NewItem,
    ToggleOverflow,
    CloseOverflow,
    // Detail-originated IDs are the expected selection at invocation time.
    // Reducer guards ignore a queued action after selection has moved on.
    EditItem(VaultItemId),
    CopyUsername(VaultItemId),
    CopyPassword(VaultItemId),
    OpenWebsite(VaultItemId),
    RevealPassword(VaultItemId),
    HidePassword,
    PasskeyDemo(VaultItemId),
    /// Completion carries a generation so an old timer cannot erase a newer
    /// copy confirmation.
    CompleteNotice(u64),
    DismissNotice,
    /// The coordinator may route manual and inactivity lock through this
    /// message, or call [`VaultModel::lock`] directly from its lock reducer.
    Lock,
    Unlock,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyKind {
    Username,
    Password,
    Secret,
    Code,
}

impl CopyKind {
    pub const fn confirmation(self) -> &'static str {
        match self {
            Self::Username => "Username copied.",
            Self::Password => "Password copied.",
            Self::Secret => "Secret copied.",
            Self::Code => "Code copied.",
        }
    }
}

/// Work requested from coordinator-owned platform services. Copy effects carry
/// only the value selected at command time; their `Debug` output always redacts
/// that value.
#[derive(Clone, PartialEq)]
pub enum Effect {
    OpenDialog(DialogRequest),
    CopyText {
        item_id: VaultItemId,
        kind: CopyKind,
        text: String,
    },
    OpenWebsite {
        item_id: VaultItemId,
        website: String,
    },
    CompleteNoticeAfter {
        notice_id: u64,
        delay: Duration,
    },
}

impl fmt::Debug for Effect {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OpenDialog(request) => {
                formatter.debug_tuple("OpenDialog").field(request).finish()
            }
            Self::CopyText { item_id, kind, .. } => formatter
                .debug_struct("CopyText")
                .field("item_id", item_id)
                .field("kind", kind)
                .field("text", &"[value redacted]")
                .finish(),
            Self::OpenWebsite { item_id, .. } => formatter
                .debug_struct("OpenWebsite")
                .field("item_id", item_id)
                .field("website", &"[value redacted]")
                .finish(),
            Self::CompleteNoticeAfter { notice_id, delay } => formatter
                .debug_struct("CompleteNoticeAfter")
                .field("notice_id", notice_id)
                .field("delay", delay)
                .finish(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VaultNotice {
    pub id: u64,
    pub kind: CopyKind,
}

impl VaultNotice {
    pub const fn message(self) -> &'static str {
        self.kind.confirmation()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VaultCounts {
    pub all_items: usize,
    pub favorites: usize,
    pub passkeys: usize,
    pub passwords: usize,
    pub codes: usize,
    pub secure_notes: usize,
    pub personal: usize,
    pub work: usize,
}

impl VaultCounts {
    /// Navigation counts are unfiltered store counts, never counts of the
    /// current search result.
    pub fn get(self, filter: VaultFilter) -> usize {
        match filter {
            VaultFilter::AllItems => self.all_items,
            VaultFilter::Favorites => self.favorites,
            VaultFilter::Passkeys => self.passkeys,
            VaultFilter::Passwords => self.passwords,
            VaultFilter::Codes => self.codes,
            VaultFilter::SecureNotes => self.secure_notes,
            VaultFilter::Collection(crate::ui::passwords::contracts::Collection::Personal) => {
                self.personal
            }
            VaultFilter::Collection(crate::ui::passwords::contracts::Collection::Work) => self.work,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListStatus {
    Populated,
    EmptyStore,
    NoResults,
}

/// One first-component group in the filtered vault root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultGroup {
    pub name: String,
    pub item_count: usize,
}

#[derive(Clone, Copy)]
enum CredentialField {
    Password,
    Url,
    Website,
    Metadata,
}

fn credential_field(title: &str, label: &str) -> Option<CredentialField> {
    let parts = super::view::title_parts(title);
    // Prefixed TOTP entries can be projected under a different label than
    // their raw leaf. A standalone item has no field name at all.
    if parts.parent.is_none() || parts.leaf != label {
        return None;
    }
    if label.eq_ignore_ascii_case("password") {
        Some(CredentialField::Password)
    } else if label.eq_ignore_ascii_case("url") {
        Some(CredentialField::Url)
    } else if label.eq_ignore_ascii_case("website") {
        Some(CredentialField::Website)
    } else if ["username", "email", "notes"]
        .iter()
        .any(|field| label.eq_ignore_ascii_case(field))
    {
        Some(CredentialField::Metadata)
    } else {
        None
    }
}

fn node_credential_field(node: &HierarchyNode) -> Option<CredentialField> {
    credential_field(node.source_path.as_deref()?, &node.label)
}

#[derive(Clone, Copy, Debug, Default)]
enum FieldRecord {
    #[default]
    Missing,
    Unique(RecordId),
    Ambiguous,
}

#[derive(Debug, Default)]
struct CredentialGroup {
    password: FieldRecord,
    url: FieldRecord,
    website: FieldRecord,
}

impl CredentialGroup {
    fn project(items: &[VaultItem], hierarchy: &Hierarchy) -> BTreeMap<NodeId, Self> {
        let mut groups = BTreeMap::<NodeId, Self>::new();
        // Inspect every record, not just the record attached to a leaf:
        // competing raw names can project to the same presentation node.
        for item in items {
            let Some(node) = hierarchy
                .record_nodes
                .get(&item.id)
                .and_then(|id| hierarchy.node(id))
            else {
                continue;
            };
            let (Some(parent), Some(field)) =
                (&node.parent, credential_field(&item.title, &node.label))
            else {
                continue;
            };
            if let Some(group) = groups.get_mut(parent) {
                group.observe(field, item.id);
            } else {
                let mut group = Self::default();
                group.observe(field, item.id);
                groups.insert(parent.clone(), group);
            }
        }
        groups
    }

    fn observe(&mut self, field: CredentialField, id: RecordId) {
        let record = match field {
            CredentialField::Password => &mut self.password,
            CredentialField::Url => &mut self.url,
            CredentialField::Website => &mut self.website,
            CredentialField::Metadata => return,
        };
        *record = match record {
            FieldRecord::Missing => FieldRecord::Unique(id),
            _ => FieldRecord::Ambiguous,
        };
    }
}

#[derive(Debug)]
pub struct VaultModel {
    store: Box<dyn VaultStore>,
    hierarchy: Hierarchy,
    credential_groups: BTreeMap<NodeId, CredentialGroup>,
    root_mappings: RootMappings,
    mapping_error: Option<String>,
    code_index: CodeIndex,
    code_runtime: CodeRuntime,
    code_aliases: BTreeSet<String>,
    revealed_password_id: Option<VaultItemId>,
    notice: Option<VaultNotice>,
    action_error: Option<String>,
    overflow_open: bool,
    next_notice_id: u64,
}

impl VaultModel {
    pub fn new() -> Self {
        Self::with_store(InMemoryVaultStore::new())
    }

    pub fn with_store<S>(store: S) -> Self
    where
        S: VaultStore + 'static,
    {
        let (root_mappings, mapping_error) =
            match store.real_path().map(|path| mapping::load(&path)) {
                Some(Ok(mappings)) => (mappings, None),
                Some(Err(error)) => (RootMappings::default(), Some(error)),
                None => (RootMappings::default(), None),
            };
        let hierarchy = Hierarchy::project(store.items(), &root_mappings);
        let credential_groups = CredentialGroup::project(store.items(), &hierarchy);
        let code_index = CodeIndex::discover(store.items(), &hierarchy);
        Self {
            store: Box::new(store),
            hierarchy,
            credential_groups,
            root_mappings,
            mapping_error,
            code_index,
            code_runtime: CodeRuntime::default(),
            code_aliases: BTreeSet::new(),
            revealed_password_id: None,
            notice: None,
            action_error: None,
            overflow_open: false,
            next_notice_id: 1,
        }
    }

    pub fn store(&self) -> &dyn VaultStore {
        self.store.as_ref()
    }

    /// Direct access is provided for integration-only operations not covered by
    /// a vault command. Prefer [`save_draft`](Self::save_draft) for editor Save.
    /// After any direct mutation, call [`refresh_projection`](Self::refresh_projection)
    /// and [`reconcile_selection`](Self::reconcile_selection).
    pub fn store_mut(&mut self) -> &mut dyn VaultStore {
        self.store.as_mut()
    }

    pub fn refresh_projection(&mut self) {
        self.hierarchy = Hierarchy::project(self.store.items(), &self.root_mappings);
        self.credential_groups = CredentialGroup::project(self.store.items(), &self.hierarchy);
        self.code_index = CodeIndex::discover_with_aliases(
            self.store.items(),
            &self.hierarchy,
            &self.code_aliases,
        );
        self.code_runtime.clear();
    }

    pub fn code_material_request(
        &self,
    ) -> Option<(std::sync::Arc<crate::vault::Session>, CodeIndex)> {
        if self.code_index.entries.is_empty() {
            return None;
        }
        self.store
            .real_connection()
            .map(|session| (session, self.code_index.clone()))
    }

    pub fn rebuild_code_runtime(
        &mut self,
        results: BTreeMap<RecordId, Result<wsecret_core::Zeroizing<Vec<u8>>, String>>,
        now: u64,
    ) {
        let mut material = BTreeMap::new();
        for (record, result) in results {
            match result {
                Ok(mut bytes) => {
                    material.insert(record, std::mem::take(&mut *bytes));
                }
                Err(error) => {
                    if let Some(entry) = self.code_index.entries.get_mut(&record) {
                        entry.configuration = CodeConfiguration::Invalid(error);
                    }
                }
            }
        }
        self.code_runtime.rebuild(&self.code_index, material, now);
    }

    pub fn tick_codes(&mut self, shared: &SharedState, now: u64) {
        let active = shared.filter == VaultFilter::Codes
            || shared
                .selected_id
                .is_some_and(|record| self.code_index.entries.contains_key(&record))
            || self
                .code_index
                .entries
                .values()
                .any(|entry| entry.container.as_ref() == shared.container_path.last());
        if active {
            self.code_runtime.tick(now);
        }
    }

    pub fn is_code_record(&self, record: RecordId) -> bool {
        self.code_index.entries.contains_key(&record)
    }

    pub fn code_view(&self, record: RecordId) -> Option<CodeView> {
        self.code_runtime.view(record)
    }

    pub fn code_website(&self, record: RecordId) -> Option<&str> {
        let container = self.code_index.entries.get(&record)?.container.as_ref()?;
        self.group_website(container)
    }

    pub fn code_panel(&self, shared: &SharedState) -> Option<CodeView> {
        let record = shared
            .selected_id
            .filter(|record| self.code_index.entries.contains_key(record))
            .or_else(|| {
                let container = shared.container_path.last();
                self.code_index
                    .entries
                    .values()
                    .find(|entry| entry.container.as_ref() == container)
                    .map(|entry| entry.record)
            });
        record.and_then(|record| self.code_runtime.view(record))
    }

    pub fn mapping_error(&self) -> Option<&str> {
        self.mapping_error.as_deref()
    }

    pub fn mapping_reviews(&self) -> Vec<crate::ui::passwords::hierarchy::MappingReview> {
        self.root_mappings.review(self.store.items())
    }

    pub fn apply_mapping(&mut self, root: String, vault: VaultKey) -> Result<(), String> {
        self.root_mappings.correct(root, vault);
        self.mapping_error = self
            .store
            .real_path()
            .map(|path| mapping::save(&path, &self.root_mappings))
            .transpose()
            .err();
        self.refresh_projection();
        self.mapping_error.clone().map_or(Ok(()), Err)
    }

    pub fn use_automatic_mappings(&mut self) -> Result<(), String> {
        self.root_mappings = RootMappings::default();
        self.mapping_error = self
            .store
            .real_path()
            .map(|path| mapping::clear(&path))
            .transpose()
            .err();
        self.refresh_projection();
        self.mapping_error.clone().map_or(Ok(()), Err)
    }

    pub fn set_code_aliases(&mut self, aliases: BTreeSet<String>) {
        self.code_aliases = aliases;
        self.refresh_projection();
    }

    pub fn vault_choices(&self) -> Vec<crate::ui::passwords::hierarchy::VaultChoice> {
        self.hierarchy.vaults.clone()
    }

    fn in_vault_scope(&self, shared: &SharedState, node: &HierarchyNode) -> bool {
        shared
            .active_vault
            .as_ref()
            .is_none_or(|vault| &node.vault == vault)
    }

    fn node_accepts_filter(&self, filter: VaultFilter, node: &HierarchyNode) -> bool {
        node.record.is_some_and(|record| {
            self.store
                .item(record)
                .is_some_and(|item| matches_filter(item, filter, &self.code_index))
        }) || node
            .children
            .iter()
            .filter_map(|id| self.hierarchy.node(id))
            .any(|child| self.node_accepts_filter(filter, child))
    }

    fn node_matches_query(&self, node: &HierarchyNode, folded_query: &str) -> bool {
        if folded_query.is_empty() {
            return true;
        }
        if node.label.to_lowercase().contains(folded_query)
            || node
                .label
                .replace('_', " ")
                .to_lowercase()
                .contains(folded_query)
            || node
                .source_path
                .as_deref()
                .is_some_and(|path| path.to_lowercase().contains(folded_query))
        {
            return true;
        }
        node.record.is_some_and(|record| {
            self.store.item(record).is_some_and(|item| {
                item.username.to_lowercase().contains(folded_query)
                    || item.website.to_lowercase().contains(folded_query)
            })
        })
    }

    pub fn visible_containers(&self, shared: &SharedState) -> Vec<HierarchyNode> {
        let query = shared.search_query.trim().to_lowercase();
        let mut nodes: Vec<_> = self
            .hierarchy
            .nodes
            .iter()
            .filter(|node| {
                self.in_vault_scope(shared, node)
                    && (!query.is_empty() || node.parent.is_none())
                    && self.node_accepts_filter(shared.filter, node)
                    && self.node_matches_query(node, &query)
            })
            .cloned()
            .collect();
        nodes.sort_by_cached_key(|node| {
            (
                super::view::display_name(&node.label).to_lowercase(),
                node.id.clone(),
            )
        });
        nodes
    }

    pub fn group_website(&self, group: &NodeId) -> Option<&str> {
        if let Some(fields) = self.credential_groups.get(group) {
            let field = match fields.url {
                FieldRecord::Missing => fields.website,
                url => url,
            };
            match field {
                FieldRecord::Unique(record) => {
                    let item = self.store.item(record)?;
                    return (!item.dummy_password.trim().is_empty())
                        .then_some(item.dummy_password.as_str());
                }
                FieldRecord::Ambiguous => return None,
                FieldRecord::Missing => {}
            }
        }
        let node = self.hierarchy.node(group)?;
        if node_credential_field(node).is_some() {
            return None;
        }
        let item = self.store.item(node.record?)?;
        (!item.website.trim().is_empty()).then_some(item.website.as_str())
    }

    pub(crate) fn quick_site(&self, id: &NodeId) -> (Option<String>, bool) {
        self.group_website(id).map_or((None, false), |website| {
            let favicon = super::view::favicon_url(website);
            let can_open_website = favicon.is_some() || SystemWebsite::can_open(website);
            (favicon, can_open_website)
        })
    }

    pub(crate) fn quick_password_item(&self, node: &HierarchyNode) -> Option<&VaultItem> {
        let record = match self
            .credential_groups
            .get(&node.id)
            .map(|group| group.password)
        {
            Some(FieldRecord::Unique(record)) => record,
            Some(FieldRecord::Ambiguous) => return None,
            _ if node_credential_field(node).is_some() => return None,
            _ => node.record?,
        };
        let item = self.store.item(record)?;
        (!self.is_code_record(record)
            && item.item_type.is_secret_value()
            && !item.dummy_password.is_empty())
        .then_some(item)
    }

    pub(crate) fn quick_code_record(&self, node: &HierarchyNode) -> Option<RecordId> {
        let is_code_source = |node: &HierarchyNode| {
            matches!(
                node_credential_field(node),
                None | Some(CredentialField::Password)
            )
        };
        node.record
            .filter(|&record| is_code_source(node) && self.is_code_record(record))
            .or_else(|| {
                self.code_index.entries.values().find_map(|entry| {
                    (entry.container.as_ref() == Some(&node.id)
                        && self
                            .record_container(entry.record)
                            .is_some_and(is_code_source))
                    .then_some(entry.record)
                })
            })
    }

    pub(crate) fn quick_breadcrumbs(&self, id: &NodeId) -> Vec<&HierarchyNode> {
        self.hierarchy.breadcrumbs(id)
    }

    fn quick_detail_parent<'a>(&self, node: &'a HierarchyNode) -> Option<&'a NodeId> {
        let parent = node.parent.as_ref()?;
        (node_credential_field(node).is_some()
            || (node
                .source_path
                .as_deref()
                .is_some_and(|path| path.contains('/'))
                && node
                    .record
                    .is_some_and(|record| self.is_code_record(record))))
        .then_some(parent)
    }

    pub fn search_candidates(&self, shared: &SharedState) -> Vec<&HierarchyNode> {
        let query = shared.search_query.trim().to_lowercase();
        let mut matches = BTreeSet::new();
        for node in &self.hierarchy.nodes {
            if !self.in_vault_scope(shared, node)
                || !self.node_matches_query(node, &query)
                || (shared.filter != VaultFilter::AllItems
                    && !self.node_accepts_filter(shared.filter, node))
            {
                continue;
            }
            let detail_parent = self.quick_detail_parent(node);
            if let Some(parent) = detail_parent {
                matches.insert(parent);
            }
            if self.credential_groups.contains_key(&node.id)
                || (node.record.is_some()
                    && detail_parent.is_none()
                    && node_credential_field(node).is_none())
                || node.children.iter().any(|id| {
                    self.hierarchy.node(id).is_some_and(|child| {
                        child
                            .record
                            .is_some_and(|record| self.is_code_record(record))
                            && self.quick_detail_parent(child).is_some()
                    })
                })
            {
                matches.insert(&node.id);
            }
        }
        let mut candidates: Vec<_> = matches
            .iter()
            .filter_map(|id| self.hierarchy.node(id))
            // Fold direct custom entries into a matching account, but never
            // let a folder hide an independently usable nested account.
            .filter(|node| {
                !node.children.is_empty()
                    || node
                        .parent
                        .as_ref()
                        .is_none_or(|parent| !matches.contains(parent))
            })
            .collect();
        candidates.sort_by_cached_key(|&node| {
            (
                super::view::display_name(&node.label).to_lowercase(),
                &node.id,
            )
        });
        candidates
    }
    pub fn current_container(&self, shared: &SharedState) -> Option<&HierarchyNode> {
        shared
            .container_path
            .last()
            .and_then(|id| self.hierarchy.node(id))
    }

    pub fn creation_prefix(&self, shared: &SharedState) -> String {
        if let Some(container) = self.current_container(shared) {
            if let Some(path) = &container.source_path {
                return format!("{path}/");
            }
        }
        let vault = self
            .current_container(shared)
            .map(|node| &node.vault)
            .or(shared.active_vault.as_ref());
        let mut prefix = String::new();
        if let Some(VaultKey::Named(name)) = vault {
            prefix.push_str(name);
            prefix.push('/');
        }
        for node in self.breadcrumbs(shared) {
            if node.virtual_node && node.label == "Ungrouped" {
                continue;
            }
            prefix.push_str(&node.label);
            prefix.push('/');
        }
        prefix
    }

    pub fn container_entries<'a>(&'a self, shared: &SharedState) -> Vec<&'a VaultItem> {
        let query = shared.search_query.trim().to_lowercase();
        let mut items: Vec<&VaultItem> = self
            .current_container(shared)
            .into_iter()
            .flat_map(|container| container.children.iter())
            .filter_map(|id| self.hierarchy.node(id))
            .filter(|node| node.children.is_empty() && node.record.is_some())
            .filter(|node| {
                self.node_accepts_filter(shared.filter, node)
                    && self.node_matches_query(node, &query)
            })
            .filter_map(|node| node.record.and_then(|record| self.store.item(record)))
            .collect();
        sort_items(&mut items, VaultSort::Title);
        items
    }

    pub fn child_containers(&self, shared: &SharedState) -> Vec<HierarchyNode> {
        let query = shared.search_query.trim().to_lowercase();
        self.current_container(shared)
            .into_iter()
            .flat_map(|container| container.children.iter())
            .filter_map(|id| self.hierarchy.node(id))
            .filter(|node| !node.children.is_empty())
            .filter(|node| {
                self.node_accepts_filter(shared.filter, node)
                    && self.node_matches_query(node, &query)
            })
            .cloned()
            .collect()
    }

    pub fn breadcrumbs(&self, shared: &SharedState) -> Vec<HierarchyNode> {
        shared
            .container_path
            .last()
            .map(|id| {
                self.hierarchy
                    .breadcrumbs(id)
                    .into_iter()
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    fn record_container(&self, record: RecordId) -> Option<&HierarchyNode> {
        self.hierarchy
            .record_nodes
            .get(&record)
            .and_then(|id| self.hierarchy.node(id))
    }

    fn record_in_scope(&self, shared: &SharedState, record: RecordId) -> bool {
        self.record_container(record)
            .is_some_and(|node| self.in_vault_scope(shared, node))
    }

    fn open_container(&mut self, shared: &mut SharedState, id: NodeId) {
        let Some(node) = self.hierarchy.node(&id).cloned() else {
            return;
        };
        shared.container_path = self
            .hierarchy
            .breadcrumbs(&id)
            .into_iter()
            .map(|node| node.id.clone())
            .collect();
        shared.search_query.clear();
        shared.selected_id = node
            .record
            .or_else(|| self.container_entries(shared).first().map(|item| item.id));
        shared.active_group = Some(
            node.parent
                .as_ref()
                .and_then(|parent| self.hierarchy.node(parent))
                .map(|parent| parent.label.clone())
                .unwrap_or(node.label),
        );
        self.reset_transients();
    }

    fn close_container(&mut self, shared: &mut SharedState) {
        if shared.container_path.pop().is_none() {
            return;
        }
        shared.selected_id = self
            .current_container(shared)
            .and_then(|node| node.record)
            .or_else(|| self.container_entries(shared).first().map(|item| item.id));
        shared.active_group = self
            .current_container(shared)
            .map(|node| node.label.clone());
        self.reset_transients();
    }

    pub fn select_vault(&mut self, shared: &mut SharedState, vault: Option<VaultKey>) {
        let previous = shared.active_vault.clone();
        shared.vault_locations.insert(
            previous,
            VaultLocation {
                container_path: shared.container_path.clone(),
                selected_id: shared.selected_id,
            },
        );
        let remembered = shared.vault_locations.get(&vault).cloned();
        shared.active_vault = vault.clone();
        shared.container_path = remembered
            .as_ref()
            .map(|location| location.container_path.clone())
            .unwrap_or_default();
        let valid_path = shared.container_path.iter().all(|id| {
            self.hierarchy
                .node(id)
                .is_some_and(|node| self.in_vault_scope(shared, node))
        });
        if !valid_path {
            shared.container_path.clear();
        }
        shared.selected_id = if valid_path {
            remembered.and_then(|location| location.selected_id)
        } else {
            None
        };
        if shared
            .selected_id
            .is_some_and(|record| !self.record_in_scope(shared, record))
        {
            shared.selected_id = None;
        }
        if shared.selected_id.is_none() && !shared.container_path.is_empty() {
            shared.selected_id = self
                .current_container(shared)
                .and_then(|node| node.record)
                .or_else(|| self.container_entries(shared).first().map(|item| item.id));
        }
        shared.active_group = None;
        self.reset_transients();
    }

    /// Apply an item committed by the real-store background writer.
    pub fn merge_item(
        &mut self,
        shared: &mut SharedState,
        previous_id: VaultItemId,
        item: VaultItem,
    ) {
        let is_new = previous_id == 0;
        let id = item.id;
        self.store.merge_item(previous_id, item);
        self.refresh_projection();
        if is_new {
            shared.search_query.clear();
            shared.filter = VaultFilter::AllItems;
            shared.selected_id = Some(id);
        } else if shared.selected_id == Some(previous_id) {
            shared.selected_id = Some(id);
        }
        if is_new || shared.selected_id == Some(id) {
            if let Some(node) = self.record_container(id).cloned() {
                shared.active_vault = Some(node.vault);
                self.open_container(shared, node.id);
            }
        }
        self.reconcile_selection(shared);
    }

    pub fn drain_store_events(&mut self) -> Vec<StoreEvent> {
        self.store.drain_events()
    }

    /// Saves a supporting-screen editor draft. Add selects the returned item;
    /// search and collection filters are cleared for an add so that selection is
    /// guaranteed to be visible. Update retains the active query and applies the
    /// normal selection reconciliation rule if the edited row disappears.
    pub fn save_draft(
        &mut self,
        shared: &mut SharedState,
        draft: VaultItem,
    ) -> Result<VaultItem, StoreError> {
        self.save_draft_at(shared, draft, SystemTime::now())
    }

    pub fn save_draft_at(
        &mut self,
        shared: &mut SharedState,
        draft: VaultItem,
        at: SystemTime,
    ) -> Result<VaultItem, StoreError> {
        if draft.id == 0 {
            let added = self.store.add_at(draft, at)?;
            self.refresh_projection();
            shared.search_query.clear();
            shared.filter = VaultFilter::AllItems;
            if let Some(node) = self.record_container(added.id).cloned() {
                shared.active_vault = Some(node.vault);
                self.open_container(shared, node.id);
            }
            shared.selected_id = Some(added.id);
            self.reset_transients();
            self.reconcile_selection(shared);
            Ok(added)
        } else {
            let id = draft.id;
            self.store.update_at(draft, at)?;
            self.refresh_projection();
            if let Some(node) = self.record_container(id).cloned() {
                shared.active_vault = Some(node.vault);
                self.open_container(shared, node.id);
            }
            self.reset_transients();
            self.reconcile_selection(shared);
            self.store.item(id).cloned().ok_or(StoreError::NotFound(id))
        }
    }

    pub fn counts(&self) -> VaultCounts {
        self.scoped_counts(&SharedState::default())
    }

    pub fn scoped_counts(&self, shared: &SharedState) -> VaultCounts {
        let mut counts = VaultCounts::default();
        for item in self.store.items() {
            if !self.record_in_scope(shared, item.id) {
                continue;
            }
            let is_code = self.code_index.entries.contains_key(&item.id);
            counts.all_items += 1;
            counts.favorites += usize::from(item.is_favorite);
            counts.passkeys += usize::from(item.supports_passkey());
            counts.passwords += usize::from(item.item_type.is_secret_value() && !is_code);
            counts.codes += usize::from(is_code);
            counts.secure_notes += usize::from(item.item_type == VaultItemType::SecureNote);
            match item.collection {
                crate::ui::passwords::contracts::Collection::Personal => counts.personal += 1,
                crate::ui::passwords::contracts::Collection::Work => counts.work += 1,
            }
        }
        counts
    }

    /// First-component groups from the current filter/search, before opening a
    /// group. The full item title remains authoritative for identity/search.
    pub fn visible_groups(&self, shared: &SharedState) -> Vec<VaultGroup> {
        let query = shared.search_query.trim().to_lowercase();
        let mut counts = BTreeMap::<String, usize>::new();
        for item in self
            .store
            .items()
            .iter()
            .filter(|item| matches_filter(item, shared.filter, &self.code_index))
            .filter(|item| matches_query(item, &query))
        {
            *counts
                .entry(group_name(&item.title).to_string())
                .or_default() += 1;
        }
        let mut groups: Vec<VaultGroup> = counts
            .into_iter()
            .map(|(name, item_count)| VaultGroup { name, item_count })
            .collect();
        groups.sort_by_cached_key(|group| group.name.to_lowercase());
        groups
    }

    /// Returns fresh references into the one authoritative store. No item is
    /// cloned into a list/detail snapshot.
    pub fn visible_items<'a>(&'a self, shared: &SharedState) -> Vec<&'a VaultItem> {
        if !shared.container_path.is_empty() {
            let mut items = self.container_entries(shared);
            if let Some(record) = self.current_container(shared).and_then(|node| node.record) {
                if let Some(item) = self.store.item(record) {
                    if matches_filter(item, shared.filter, &self.code_index)
                        && matches_query(item, &shared.search_query.trim().to_lowercase())
                    {
                        items.push(item);
                    }
                }
            }
            sort_items(&mut items, VaultSort::Title);
            return items;
        }
        let query = shared.search_query.trim().to_lowercase();
        let mut items: Vec<&VaultItem> = self
            .store
            .items()
            .iter()
            .filter(|item| self.record_in_scope(shared, item.id))
            .filter(|item| matches_filter(item, shared.filter, &self.code_index))
            .filter(|item| matches_query(item, &query))
            .collect();
        sort_items(&mut items, VaultSort::Title);
        items
    }

    pub fn selected_item<'a>(&'a self, shared: &SharedState) -> Option<&'a VaultItem> {
        self.store.item(shared.selected_id?)
    }

    pub fn list_status(&self, shared: &SharedState) -> ListStatus {
        if self.store.items().is_empty() {
            ListStatus::EmptyStore
        } else if self.visible_items(shared).is_empty() {
            ListStatus::NoResults
        } else {
            ListStatus::Populated
        }
    }

    /// Keeps a visible selected ID, chooses the first visible row when it has
    /// disappeared, and uses `None` only when there is no visible row. Selection
    /// changes always re-mask the password; filtering alone never writes items.
    pub fn reconcile_selection(&mut self, shared: &mut SharedState) {
        let next = if shared.container_path.is_empty() && shared.filter != VaultFilter::Codes {
            None
        } else {
            let visible = self.visible_items(shared);
            match shared.selected_id {
                Some(selected) if visible.iter().any(|item| item.id == selected) => Some(selected),
                _ => visible.first().map(|item| item.id),
            }
        };
        if shared.selected_id != next {
            shared.selected_id = next;
            self.revealed_password_id = None;
            self.notice = None;
            self.action_error = None;
            self.overflow_open = false;
        }
        self.sanitize_reveal(shared);
    }

    pub fn revealed_password_id(&self) -> Option<VaultItemId> {
        self.revealed_password_id
    }

    pub fn is_password_revealed(&self, id: VaultItemId) -> bool {
        self.revealed_password_id == Some(id)
    }

    pub fn notice(&self) -> Option<VaultNotice> {
        self.notice
    }

    pub fn action_error(&self) -> Option<&str> {
        self.action_error.as_deref()
    }

    pub fn overflow_open(&self) -> bool {
        self.overflow_open
    }

    pub fn report_action_error(&mut self, message: String) {
        self.notice = None;
        self.action_error = Some(message);
    }

    pub fn clear_action_error(&mut self) {
        self.action_error = None;
    }

    pub fn lock(&mut self, shared: &mut SharedState) {
        shared.lock();
        shared.active_group = None;
        shared.container_path.clear();
        shared.selected_id = None;
        self.code_runtime.clear();
        self.reset_transients();
    }

    pub fn unlock(&mut self, shared: &mut SharedState) {
        shared.unlock();
        self.reset_transients();
        self.reconcile_selection(shared);
    }

    /// Can be called by the coordinator when its supporting lock screen owns
    /// the lock transition itself.
    pub fn reset_transients(&mut self) {
        self.revealed_password_id = None;
        self.notice = None;
        self.action_error = None;
        self.overflow_open = false;
    }

    pub fn update(&mut self, shared: &mut SharedState, message: Msg) -> Vec<Effect> {
        self.update_at(shared, message, SystemTime::now())
    }

    pub fn update_at(
        &mut self,
        shared: &mut SharedState,
        message: Msg,
        at: SystemTime,
    ) -> Vec<Effect> {
        if matches!(&message, Msg::ToggleOverflow) {
            self.overflow_open = true;
            return Vec::new();
        }
        if matches!(&message, Msg::CloseOverflow) {
            self.overflow_open = false;
            return Vec::new();
        }
        if matches!(
            &message,
            Msg::EditItem(_) | Msg::SelectItem(_) | Msg::SelectVisible(_) | Msg::Lock
        ) {
            self.overflow_open = false;
        }
        match message {
            Msg::SelectItem(id) => {
                if self.visible_items(shared).iter().any(|item| item.id == id) {
                    self.select(shared, id);
                }
                Vec::new()
            }
            Msg::SelectVisible(index) => {
                let id = index
                    .and_then(|index| self.visible_items(shared).get(index).map(|item| item.id));
                if let Some(id) = id {
                    self.select(shared, id);
                }
                Vec::new()
            }
            Msg::Search(query) => {
                shared.search_query = query;
                shared.active_group = None;
                shared.container_path.clear();
                self.reconcile_selection(shared);
                Vec::new()
            }
            Msg::Filter(filter) => {
                shared.filter = filter;
                shared.active_group = None;
                shared.container_path.clear();
                self.reconcile_selection(shared);
                self.tick_codes(shared, at_seconds(at));
                Vec::new()
            }
            Msg::SelectVault(vault) => {
                self.select_vault(shared, vault);
                Vec::new()
            }
            Msg::OpenVaultRoot => {
                shared.container_path.clear();
                shared.selected_id = None;
                shared.active_group = None;
                self.reset_transients();
                Vec::new()
            }
            Msg::OpenContainer(id) => {
                self.open_container(shared, id);
                Vec::new()
            }
            Msg::CloseContainer => {
                self.close_container(shared);
                Vec::new()
            }
            Msg::OpenCodeSource(record) => {
                if let Some(node) = self.record_container(record).cloned() {
                    shared.active_vault = Some(node.vault.clone());
                    shared.filter = VaultFilter::AllItems;
                    let container = node.parent.unwrap_or(node.id);
                    self.open_container(shared, container);
                    shared.selected_id = Some(record);
                }
                Vec::new()
            }
            Msg::CopyCode(record) => match self.code_runtime.copy_value(record, at_seconds(at)) {
                Ok(code) => self.copy_action(record, CopyKind::Code, code, at),
                Err(error) => {
                    self.report_action_error(error);
                    Vec::new()
                }
            },
            Msg::OpenGroup(name) => {
                if let Some(node) = self
                    .visible_containers(shared)
                    .into_iter()
                    .find(|node| node.label == name)
                {
                    self.open_container(shared, node.id);
                } else if let Some(node) = self
                    .hierarchy
                    .nodes
                    .iter()
                    .find(|node| node.source_path.as_deref() == Some(name.as_str()))
                    .cloned()
                {
                    let container = node.parent.unwrap_or(node.id);
                    self.open_container(shared, container);
                    shared.selected_id = node.record;
                }
                Vec::new()
            }
            Msg::CloseGroup => {
                self.close_container(shared);
                Vec::new()
            }
            Msg::Sort(sort) => {
                shared.sort = sort;
                self.reconcile_selection(shared);
                Vec::new()
            }
            Msg::SortIndex(index) => {
                let sort = match index {
                    Some(0) => Some(VaultSort::Title),
                    Some(1) => Some(VaultSort::RecentlyUsed),
                    Some(2) => Some(VaultSort::RecentlyUpdated),
                    _ => None,
                };
                if let Some(sort) = sort {
                    shared.sort = sort;
                    self.reconcile_selection(shared);
                }
                Vec::new()
            }
            Msg::ClearSearchAndFilter => {
                shared.search_query.clear();
                shared.filter = VaultFilter::AllItems;
                shared.active_group = None;
                shared.container_path.clear();
                self.reconcile_selection(shared);
                Vec::new()
            }
            Msg::SetFavorite { id, is_favorite } => {
                let _ = self.store.set_favorite_at(id, is_favorite, at);
                self.reconcile_selection(shared);
                Vec::new()
            }
            Msg::NewItem => vec![Effect::OpenDialog(DialogRequest::NewItem)],
            Msg::EditItem(id) => {
                if shared.selected_id == Some(id) && self.store.item(id).is_some() {
                    vec![Effect::OpenDialog(DialogRequest::EditItem(id))]
                } else {
                    Vec::new()
                }
            }
            Msg::CopyUsername(id) => {
                let value = (shared.selected_id == Some(id))
                    .then(|| self.store.item(id))
                    .flatten()
                    .filter(|item| !item.username.is_empty())
                    .map(|item| item.username.clone());
                match value {
                    Some(text) => self.copy_action(id, CopyKind::Username, text, at),
                    None => Vec::new(),
                }
            }
            Msg::CopyPassword(id) => {
                let value = (shared.selected_id == Some(id))
                    .then(|| self.store.item(id))
                    .flatten()
                    .filter(|item| {
                        item.item_type.is_secret_value() && !item.dummy_password.is_empty()
                    })
                    .map(|item| {
                        let kind = if item.item_type == VaultItemType::Secret {
                            CopyKind::Secret
                        } else {
                            CopyKind::Password
                        };
                        (kind, item.dummy_password.clone())
                    });
                match value {
                    Some((kind, text)) => self.copy_action(id, kind, text, at),
                    None => Vec::new(),
                }
            }
            Msg::OpenWebsite(id) => {
                let website = self
                    .store
                    .item(id)
                    .map(|item| item.website.trim().to_string())
                    .filter(|value| !value.is_empty());
                match website {
                    Some(website) => {
                        self.action_error = None;
                        let _ = self.store.mark_used(id, at);
                        vec![Effect::OpenWebsite {
                            item_id: id,
                            website,
                        }]
                    }
                    None => Vec::new(),
                }
            }
            Msg::RevealPassword(id) => {
                let can_reveal = shared.selected_id == Some(id)
                    && self.store.item(id).is_some_and(|item| {
                        item.item_type.is_secret_value() && !item.dummy_password.is_empty()
                    });
                self.revealed_password_id = if can_reveal { Some(id) } else { None };
                Vec::new()
            }
            Msg::HidePassword => {
                self.revealed_password_id = None;
                Vec::new()
            }
            Msg::PasskeyDemo(id) => {
                if self.store.item(id).is_some_and(VaultItem::supports_passkey) {
                    let _ = self.store.mark_used(id, at);
                    vec![Effect::OpenDialog(DialogRequest::PasskeyDemo(id))]
                } else {
                    Vec::new()
                }
            }
            Msg::CompleteNotice(id) => {
                if self.notice.is_some_and(|notice| notice.id == id) {
                    self.notice = None;
                }
                Vec::new()
            }
            Msg::DismissNotice => {
                self.notice = None;
                self.action_error = None;
                Vec::new()
            }
            Msg::Lock => {
                self.lock(shared);
                Vec::new()
            }
            Msg::Unlock => {
                self.unlock(shared);
                Vec::new()
            }
            // These variants returned before the main reducer match.
            Msg::ToggleOverflow | Msg::CloseOverflow => Vec::new(),
        }
    }

    fn select(&mut self, shared: &mut SharedState, id: VaultItemId) {
        let selection_changed = shared.selected_id != Some(id);
        shared.selected_id = Some(id);
        self.overflow_open = false;
        // Re-selecting a row is also an intentional selection action for masking.
        self.revealed_password_id = None;
        if selection_changed {
            self.notice = None;
            self.action_error = None;
        }
    }

    fn sanitize_reveal(&mut self, shared: &SharedState) {
        let valid = self.revealed_password_id.is_some_and(|id| {
            shared.selected_id == Some(id)
                && self.store.item(id).is_some_and(|item| {
                    item.item_type.is_secret_value() && !item.dummy_password.is_empty()
                })
        });
        if !valid {
            self.revealed_password_id = None;
        }
    }

    fn copy_action(
        &mut self,
        id: VaultItemId,
        kind: CopyKind,
        text: String,
        at: SystemTime,
    ) -> Vec<Effect> {
        let _ = self.store.mark_used(id, at);
        self.action_error = None;
        let notice_id = self.next_notice_id;
        self.next_notice_id = self.next_notice_id.wrapping_add(1).max(1);
        self.notice = Some(VaultNotice {
            id: notice_id,
            kind,
        });
        vec![
            Effect::CopyText {
                item_id: id,
                kind,
                text,
            },
            Effect::CompleteNoticeAfter {
                notice_id,
                delay: COPY_NOTICE_DURATION,
            },
        ]
    }
}

impl Default for VaultModel {
    fn default() -> Self {
        Self::new()
    }
}

struct SortableItem<'a> {
    item: &'a VaultItem,
    folded_title: String,
}

fn sort_items<'a>(items: &mut Vec<&'a VaultItem>, sort: VaultSort) {
    let mut decorated: Vec<SortableItem<'a>> = items
        .drain(..)
        .map(|item| SortableItem {
            folded_title: item.title.to_lowercase(),
            item,
        })
        .collect();
    decorated.sort_by(|left, right| {
        let primary = match sort {
            VaultSort::Title => Ordering::Equal,
            VaultSort::RecentlyUsed => right
                .item
                .last_used_at
                .unwrap_or(UNIX_EPOCH)
                .cmp(&left.item.last_used_at.unwrap_or(UNIX_EPOCH)),
            VaultSort::RecentlyUpdated => {
                right.item.last_modified_at.cmp(&left.item.last_modified_at)
            }
        };
        primary
            .then_with(|| left.folded_title.cmp(&right.folded_title))
            .then_with(|| left.item.title.cmp(&right.item.title))
            .then_with(|| left.item.id.cmp(&right.item.id))
    });
    items.extend(decorated.into_iter().map(|entry| entry.item));
}

fn matches_filter(item: &VaultItem, filter: VaultFilter, codes: &CodeIndex) -> bool {
    let is_code = codes.entries.contains_key(&item.id);
    match filter {
        VaultFilter::AllItems => true,
        VaultFilter::Favorites => item.is_favorite,
        VaultFilter::Passkeys => item.supports_passkey(),
        VaultFilter::Passwords => item.item_type.is_secret_value() && !is_code,
        VaultFilter::Codes => is_code,
        VaultFilter::SecureNotes => item.item_type == VaultItemType::SecureNote,
        VaultFilter::Collection(collection) => item.collection == collection,
    }
}

fn matches_query(item: &VaultItem, folded_query: &str) -> bool {
    folded_query.is_empty()
        || item.title.to_lowercase().contains(folded_query)
        || item
            .title
            .replace('_', " ")
            .to_lowercase()
            .contains(folded_query)
        || item.username.to_lowercase().contains(folded_query)
        || item.website.to_lowercase().contains(folded_query)
}

fn at_seconds(at: SystemTime) -> u64 {
    at.duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

pub const fn sort_index(sort: VaultSort) -> usize {
    match sort {
        VaultSort::Title => 0,
        VaultSort::RecentlyUsed => 1,
        VaultSort::RecentlyUpdated => 2,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use crate::ui::passwords::contracts::Collection;

    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    fn titles<'a>(model: &'a VaultModel, shared: &SharedState) -> Vec<&'a str> {
        model
            .visible_items(shared)
            .into_iter()
            .map(|item| item.title.as_str())
            .collect()
    }

    fn grouped_model() -> VaultModel {
        let mut model = VaultModel::with_store(InMemoryVaultStore::empty());
        for (title, value) in [
            ("Github/username", "octocat"),
            ("Github/password", "correct horse"),
            ("Github/email", "octocat@example.com"),
            ("Github/totp32", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
            ("Other/totp", "12345678901234567890"),
            ("Standalone", "standalone-value"),
        ] {
            let mut item = VaultItem::draft(VaultItemType::Secret, title);
            item.dummy_password = value.to_string();
            model.store_mut().add(item).expect("fixture item");
        }
        model.refresh_projection();
        model
    }

    #[test]
    fn quick_search_coalesces_matching_fields_into_one_group() {
        let model = grouped_model();
        let shared = SharedState {
            search_query: "Github".to_string(),
            ..SharedState::default()
        };
        let candidates = model.search_candidates(&shared);
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].label, "Github");
        let shared = SharedState {
            search_query: "does-not-exist".to_string(),
            ..SharedState::default()
        };
        assert!(model.search_candidates(&shared).is_empty());
    }
    #[test]
    fn raw_totp_prefix_joins_account_and_codes_select_refresh_and_copy() {
        let mut model = VaultModel::with_store(InMemoryVaultStore::empty());
        let mut password = VaultItem::draft(VaultItemType::Secret, "Dev/Work_email/password");
        password.dummy_password = "fixture".to_string();
        model.store_mut().add(password).expect("password");
        let code = model
            .store_mut()
            .add(VaultItem::draft(
                VaultItemType::Secret,
                "totp/Dev/Work_email",
            ))
            .expect("code");
        model.refresh_projection();
        let index = &model.code_index.entries[&code.id];
        let parent = model
            .hierarchy
            .node(index.container.as_ref().expect("account"))
            .expect("node");
        assert_eq!(parent.label, "Work_email");
        assert_eq!(index.source_path, "totp/Dev/Work_email");
        model.rebuild_code_runtime(
            BTreeMap::from([(
                code.id,
                Ok(wsecret_core::Zeroizing::new(
                    b"12345678901234567890".to_vec(),
                )),
            )]),
            59,
        );
        let mut shared = SharedState::default();
        model.update_at(&mut shared, Msg::Filter(VaultFilter::Codes), at(59));
        assert_eq!(shared.selected_id, Some(code.id));
        assert!(shared.container_path.is_empty());
        let before = model.code_view(code.id).expect("code");
        assert!(
            matches!(before.display, crate::ui::passwords::codes::CodeDisplay::Ready(ref value) if value.code == "287082")
        );
        model.tick_codes(&shared, 60);
        assert_ne!(
            model.code_view(code.id).expect("refreshed").display,
            before.display
        );
        assert!(!model
            .update_at(&mut shared, Msg::CopyCode(code.id), at(60))
            .is_empty());
        model.update_at(&mut shared, Msg::Search("Work email".to_string()), at(60));
        assert_eq!(shared.selected_id, Some(code.id));
    }
    #[test]
    fn codes_filter_uses_upstream_names_and_store_counts() {
        let model = grouped_model();
        let shared = SharedState {
            filter: VaultFilter::Codes,
            ..SharedState::default()
        };
        assert_eq!(model.counts().codes, 2);
        assert_eq!(titles(&model, &shared), ["Github/totp32", "Other/totp"]);
        let groups = model.visible_groups(&shared);
        assert_eq!(
            groups,
            vec![
                VaultGroup {
                    name: "Github".to_string(),
                    item_count: 1,
                },
                VaultGroup {
                    name: "Other".to_string(),
                    item_count: 1,
                },
            ]
        );
    }

    #[test]
    fn groups_coalesce_by_first_component_and_open_sorted_items() {
        let mut model = grouped_model();
        let mut shared = SharedState::default();
        assert_eq!(
            model.visible_groups(&shared),
            vec![
                VaultGroup {
                    name: "Github".to_string(),
                    item_count: 4,
                },
                VaultGroup {
                    name: "Other".to_string(),
                    item_count: 1,
                },
                VaultGroup {
                    name: "Standalone".to_string(),
                    item_count: 1,
                },
            ]
        );
        let _ = model.update_at(&mut shared, Msg::OpenGroup("Github".to_string()), at(1));
        assert_eq!(shared.active_group.as_deref(), Some("Github"));
        assert_eq!(
            titles(&model, &shared),
            [
                "Github/email",
                "Github/password",
                "Github/totp32",
                "Github/username",
            ]
        );
        assert_eq!(shared.selected_id, Some(3));
        let _ = model.update_at(&mut shared, Msg::CloseGroup, at(2));
        assert_eq!(shared.active_group, None);
        assert_eq!(titles(&model, &shared).len(), 6);
    }

    #[test]
    fn search_filter_and_save_reconcile_group_visibility() {
        let mut model = grouped_model();
        let mut shared = SharedState {
            active_group: Some("Github".to_string()),
            ..SharedState::default()
        };
        let _ = model.update_at(&mut shared, Msg::Search("email".to_string()), at(1));
        assert_eq!(shared.active_group, None);
        assert_eq!(model.visible_groups(&shared)[0].item_count, 1);
        shared.search_query.clear();
        let _ = model.update_at(&mut shared, Msg::Filter(VaultFilter::Codes), at(2));
        assert_eq!(shared.active_group, None);
        assert_eq!(model.visible_groups(&shared).len(), 2);

        let added = model
            .save_draft_at(
                &mut shared,
                VaultItem::draft(VaultItemType::Secret, "Github/recovery"),
                at(3),
            )
            .expect("add grouped item");
        assert_eq!(shared.active_group.as_deref(), Some("Github"));
        assert_eq!(shared.selected_id, Some(added.id));
        assert!(titles(&model, &shared).contains(&"Github/recovery"));
    }

    #[test]
    fn counts_come_from_all_authoritative_items() {
        let model = VaultModel::new();
        let counts = model.counts();
        assert_eq!(counts.all_items, 6);
        assert_eq!(counts.favorites, 2);
        assert_eq!(counts.passkeys, 2);
        assert_eq!(counts.passwords, 4);
        assert_eq!(counts.secure_notes, 1);
        assert_eq!(counts.personal, 3);
        assert_eq!(counts.work, 3);

        let mut shared = SharedState {
            search_query: "no matches".to_string(),
            ..SharedState::default()
        };
        shared.filter = VaultFilter::Collection(Collection::Work);
        assert_eq!(model.counts(), counts);
        assert!(model.visible_items(&shared).is_empty());
    }

    #[test]
    fn search_covers_title_username_and_website_case_insensitively() {
        let model = VaultModel::new();
        let mut shared = SharedState {
            search_query: "MAIL.EXAMPLE.COM".to_string(),
            ..SharedState::default()
        };
        assert_eq!(titles(&model, &shared), ["Work email"]);
        shared.search_query = "alex@example.com".to_string();
        assert_eq!(
            titles(&model, &shared),
            ["Cloud storage", "Design workspace", "Work email"]
        );
        shared.search_query = "DEVELOPER".to_string();
        assert_eq!(titles(&model, &shared), ["Developer account"]);
        shared.search_query = "dev.example.com".to_string();
        assert_eq!(titles(&model, &shared), ["Developer account"]);
    }

    #[test]
    fn every_filter_includes_the_right_item_types_and_collections() {
        let model = VaultModel::new();
        let mut shared = SharedState {
            filter: VaultFilter::Favorites,
            ..SharedState::default()
        };
        assert_eq!(titles(&model, &shared), ["Cloud storage", "Work email"]);
        shared.filter = VaultFilter::Passkeys;
        assert_eq!(titles(&model, &shared), ["Design workspace", "Work email"]);
        shared.filter = VaultFilter::Passwords;
        assert_eq!(
            titles(&model, &shared),
            [
                "Cloud storage",
                "Developer account",
                "Travel account",
                "Work email"
            ]
        );
        shared.filter = VaultFilter::SecureNotes;
        assert_eq!(titles(&model, &shared), ["Home Wi-Fi"]);
        shared.filter = VaultFilter::Collection(Collection::Work);
        assert_eq!(
            titles(&model, &shared),
            ["Design workspace", "Developer account", "Work email"]
        );
        shared.filter = VaultFilter::Collection(Collection::Personal);
        assert_eq!(
            titles(&model, &shared),
            ["Cloud storage", "Home Wi-Fi", "Travel account"]
        );
    }

    #[test]
    fn visible_items_always_sort_by_name_even_with_legacy_sort_state() {
        let model = VaultModel::new();
        let mut shared = SharedState::default();
        let expected = titles(&model, &shared);
        for sort in [VaultSort::RecentlyUsed, VaultSort::RecentlyUpdated] {
            shared.sort = sort;
            assert_eq!(titles(&model, &shared), expected);
        }
    }
    #[test]
    fn identical_titles_and_timestamps_fall_back_to_stable_id() {
        let mut store = InMemoryVaultStore::empty();
        for _ in 0..2 {
            let _ = store.add_at(
                VaultItem::draft(VaultItemType::Password, "Same title"),
                at(7),
            );
        }
        let model = VaultModel::with_store(store);
        for sort in [
            VaultSort::Title,
            VaultSort::RecentlyUsed,
            VaultSort::RecentlyUpdated,
        ] {
            let shared = SharedState {
                sort,
                ..SharedState::default()
            };
            let ids: Vec<_> = model
                .visible_items(&shared)
                .into_iter()
                .map(|item| item.id)
                .collect();
            assert_eq!(ids, [1, 2]);
        }
    }

    #[test]
    fn unfavorite_reconciles_selection_and_store_backed_counts() {
        let mut model = VaultModel::new();
        let mut shared = SharedState {
            filter: VaultFilter::Favorites,
            ..SharedState::default()
        };
        let _ = model.update_at(
            &mut shared,
            Msg::SetFavorite {
                id: 1,
                is_favorite: false,
            },
            at(6),
        );
        assert_eq!(shared.selected_id, None);
        assert_eq!(titles(&model, &shared), ["Cloud storage"]);
        assert_eq!(model.counts().favorites, 1);
        assert!(matches!(
            model.drain_store_events().as_slice(),
            [StoreEvent::FavoriteChanged {
                id: 1,
                is_favorite: false
            }]
        ));
    }

    #[test]
    fn selection_survives_valid_queries_and_moves_to_first_when_needed() {
        let mut model = VaultModel::new();
        let mut shared = SharedState::default();
        assert_eq!(shared.selected_id, Some(1));

        let _ = model.update_at(&mut shared, Msg::Search("work".to_string()), at(1));
        assert_eq!(shared.selected_id, None);
        let _ = model.update_at(&mut shared, Msg::Search(String::new()), at(2));
        let _ = model.update_at(
            &mut shared,
            Msg::Filter(VaultFilter::Collection(Collection::Personal)),
            at(2),
        );
        assert_eq!(shared.selected_id, None);
        let _ = model.update_at(
            &mut shared,
            Msg::Search("nothing matches".to_string()),
            at(3),
        );
        assert_eq!(shared.selected_id, None);
        assert_eq!(model.list_status(&shared), ListStatus::NoResults);

        let _ = model.update_at(&mut shared, Msg::ClearSearchAndFilter, at(4));
        assert_eq!(shared.selected_id, None);
        let _ = model.update_at(&mut shared, Msg::Sort(VaultSort::RecentlyUsed), at(5));
        assert_eq!(shared.selected_id, None);
        assert_eq!(
            model.record_container(2).map(|node| node.label.as_str()),
            Some("Cloud storage")
        );
        let _ = model.update_at(
            &mut shared,
            Msg::OpenGroup("Cloud storage".to_string()),
            at(6),
        );
        assert_eq!(shared.selected_id, Some(2));
    }

    #[test]
    fn empty_store_is_not_reported_as_a_query_miss() {
        let mut model = VaultModel::with_store(InMemoryVaultStore::empty());
        let mut shared = SharedState {
            search_query: "anything".to_string(),
            ..SharedState::default()
        };
        model.reconcile_selection(&mut shared);
        assert_eq!(shared.selected_id, None);
        assert_eq!(model.list_status(&shared), ListStatus::EmptyStore);
    }

    #[test]
    fn selection_and_reveal_never_mark_items_used_and_reveal_resets() {
        let mut model = VaultModel::new();
        let mut shared = SharedState::default();
        let before = model.store().item(1).expect("fixture").last_used_at;
        let _ = model.update_at(&mut shared, Msg::RevealPassword(1), at(10));
        assert!(model.is_password_revealed(1));
        let _ = model.update_at(&mut shared, Msg::SelectItem(2), at(11));
        assert_eq!(model.revealed_password_id(), None);
        let _ = model.update_at(&mut shared, Msg::RevealPassword(1), at(12));
        assert_eq!(model.revealed_password_id(), None);

        let _ = model.update_at(&mut shared, Msg::SelectItem(1), at(13));
        let _ = model.update_at(&mut shared, Msg::RevealPassword(1), at(14));
        assert!(model.is_password_revealed(1));
        let _ = model.update_at(&mut shared, Msg::Lock, at(15));
        assert!(shared.locked);
        assert_eq!(model.revealed_password_id(), None);
        assert_eq!(model.store().item(1).expect("fixture").last_used_at, before);
        assert!(model.drain_store_events().is_empty());
    }

    #[test]
    fn only_actual_credential_website_and_passkey_actions_mark_used() {
        let mut model = VaultModel::new();
        let mut shared = SharedState::default();
        let _ = model.update_at(
            &mut shared,
            Msg::SetFavorite {
                id: 1,
                is_favorite: false,
            },
            at(20),
        );
        shared.filter = VaultFilter::AllItems;
        let _ = model.update_at(
            &mut shared,
            Msg::OpenGroup("Work email".to_string()),
            at(21),
        );
        let _ = model.update_at(&mut shared, Msg::CopyUsername(1), at(21));
        let _ = model.update_at(&mut shared, Msg::CopyPassword(1), at(22));
        let _ = model.update_at(&mut shared, Msg::OpenWebsite(1), at(23));
        let _ = model.update_at(&mut shared, Msg::PasskeyDemo(4), at(24));
        let _ = model.update_at(&mut shared, Msg::RevealPassword(1), at(25));
        let _ = model.update_at(&mut shared, Msg::SelectItem(1), at(26));

        let events = model.drain_store_events();
        let used: Vec<_> = events
            .iter()
            .filter_map(|event| match event {
                StoreEvent::Used { id, at } => Some((*id, *at)),
                _ => None,
            })
            .collect();
        assert_eq!(used, [(1, at(21)), (1, at(22)), (1, at(23)), (4, at(24))]);
        assert_eq!(
            model.store().item(1).expect("fixture").last_used_at,
            Some(at(23))
        );
    }

    #[test]
    fn clipboard_and_website_commands_are_effects_not_io() {
        let mut model = VaultModel::new();
        let mut shared = SharedState::default();
        let effects = model.update_at(&mut shared, Msg::CopyPassword(1), at(30));
        assert_eq!(effects.len(), 2);
        assert!(matches!(
            &effects[0],
            Effect::CopyText {
                item_id: 1,
                kind: CopyKind::Password,
                ..
            }
        ));
        assert!(matches!(
            effects[1],
            Effect::CompleteNoticeAfter {
                notice_id: 1,
                delay: COPY_NOTICE_DURATION
            }
        ));
        let debug = format!("{:?}", effects[0]);
        assert!(!debug.contains("orchid-trail-river-42"));

        let effects = model.update_at(&mut shared, Msg::OpenWebsite(1), at(31));
        assert!(matches!(
            effects.as_slice(),
            [Effect::OpenWebsite { item_id: 1, website }] if website == "mail.example.com"
        ));
    }

    #[test]
    fn stale_notice_completion_cannot_dismiss_a_newer_confirmation() {
        let mut model = VaultModel::new();
        let mut shared = SharedState::default();
        let _ = model.update_at(&mut shared, Msg::CopyUsername(1), at(40));
        let first = model.notice().expect("copy notice").id;
        let _ = model.update_at(&mut shared, Msg::CopyPassword(1), at(41));
        let second = model.notice().expect("new copy notice").id;
        assert_ne!(first, second);
        let _ = model.update_at(&mut shared, Msg::CompleteNotice(first), at(42));
        assert_eq!(model.notice().expect("new notice remains").id, second);
        let _ = model.update_at(&mut shared, Msg::CompleteNotice(second), at(43));
        assert_eq!(model.notice(), None);
    }

    #[test]
    fn rapid_selection_changes_block_stale_detail_actions() {
        let mut model = VaultModel::new();
        let mut shared = SharedState::default();
        let previous_used = model.store().item(1).expect("fixture").last_used_at;

        let _ = model.update_at(&mut shared, Msg::RevealPassword(1), at(45));
        let _ = model.update_at(&mut shared, Msg::ToggleOverflow, at(46));
        let _ = model.update_at(&mut shared, Msg::Search("cloud".to_string()), at(47));
        let _ = model.update_at(
            &mut shared,
            Msg::OpenGroup("Cloud storage".to_string()),
            at(48),
        );

        assert_eq!(shared.selected_id, Some(2));
        assert_eq!(model.selected_item(&shared).map(|item| item.id), Some(2));
        assert_eq!(model.revealed_password_id(), None);
        assert!(!model.overflow_open());
        assert_eq!(
            model
                .visible_items(&shared)
                .into_iter()
                .filter(|item| Some(item.id) == shared.selected_id)
                .count(),
            1
        );

        for message in [Msg::EditItem(1), Msg::CopyUsername(1), Msg::CopyPassword(1)] {
            assert!(model.update_at(&mut shared, message, at(48)).is_empty());
        }
        assert_eq!(
            model.store().item(1).expect("fixture").last_used_at,
            previous_used
        );
        assert!(model.drain_store_events().is_empty());

        assert_eq!(
            model.update_at(&mut shared, Msg::EditItem(2), at(49)),
            vec![Effect::OpenDialog(DialogRequest::EditItem(2))]
        );
        let effects = model.update_at(&mut shared, Msg::CopyPassword(2), at(50));
        assert!(matches!(
            effects.first(),
            Some(Effect::CopyText {
                item_id: 2,
                kind: CopyKind::Password,
                ..
            })
        ));
        let notice = model.notice().expect("current copy notice");
        assert_eq!(notice.message(), "Password copied.");
        let notice_id = notice.id;
        assert!(model
            .update_at(&mut shared, Msg::CopyPassword(1), at(51))
            .is_empty());
        assert_eq!(model.notice().expect("notice remains").id, notice_id);
    }

    #[test]
    fn generic_secret_copy_has_secret_wording_without_changing_reveal_behavior() {
        let mut store = InMemoryVaultStore::empty();
        let mut secret = VaultItem::draft(VaultItemType::Secret, "Service/token");
        secret.dummy_password = "generic-secret-canary".to_string();
        let secret = store.add_at(secret, at(55)).expect("add secret");
        let mut model = VaultModel::with_store(store);
        let mut shared = SharedState {
            selected_id: Some(secret.id),
            ..SharedState::default()
        };

        let _ = model.update_at(&mut shared, Msg::RevealPassword(secret.id), at(56));
        assert!(model.is_password_revealed(secret.id));
        let effects = model.update_at(&mut shared, Msg::CopyPassword(secret.id), at(57));
        assert!(matches!(
            effects.first(),
            Some(Effect::CopyText {
                item_id,
                kind: CopyKind::Secret,
                ..
            }) if *item_id == secret.id
        ));
        assert_eq!(
            model.notice().expect("secret notice").message(),
            "Secret copied."
        );
        assert!(!format!("{:?}", effects[0]).contains("generic-secret-canary"));

        let _ = model.update_at(&mut shared, Msg::HidePassword, at(58));
        assert_eq!(model.revealed_password_id(), None);
    }

    #[test]
    fn editor_save_add_selects_and_update_reconciles_visible_selection() {
        let mut model = VaultModel::new();
        let mut shared = SharedState {
            filter: VaultFilter::Collection(Collection::Work),
            search_query: "mail".to_string(),
            ..SharedState::default()
        };
        let added = model
            .save_draft_at(
                &mut shared,
                VaultItem::draft(VaultItemType::SecureNote, "New note"),
                at(50),
            )
            .expect("valid draft");
        assert_eq!(added.id, 7);
        assert_eq!(shared.selected_id, Some(7));
        assert_eq!(shared.filter, VaultFilter::AllItems);
        assert!(shared.search_query.is_empty());

        shared.filter = VaultFilter::SecureNotes;
        let mut edited = added.clone();
        edited.item_type = VaultItemType::Password;
        edited.dummy_password = "updated-password".to_string();
        model
            .save_draft_at(&mut shared, edited, at(51))
            .expect("existing draft");
        assert_eq!(shared.selected_id, None);
        let _ = model.update_at(
            &mut shared,
            Msg::OpenGroup("Home Wi-Fi".to_string()),
            at(52),
        );
        assert_eq!(shared.selected_id, Some(5));
        assert_eq!(model.list_status(&shared), ListStatus::Populated);
    }

    #[test]
    fn overflow_toggles_and_closes_on_actions_and_lock() {
        let mut model = VaultModel::new();
        let mut shared = SharedState::default();
        let _ = model.update_at(&mut shared, Msg::ToggleOverflow, at(1));
        assert!(model.overflow_open());
        let _ = model.update_at(&mut shared, Msg::ToggleOverflow, at(2));
        assert!(model.overflow_open());
        let _ = model.update_at(&mut shared, Msg::CopyUsername(1), at(3));
        assert!(model.overflow_open());

        let _ = model.update_at(&mut shared, Msg::CloseOverflow, at(4));
        assert!(!model.overflow_open());
        let _ = model.update_at(&mut shared, Msg::ToggleOverflow, at(5));
        assert!(model.overflow_open());
        model.lock(&mut shared);
        assert!(!model.overflow_open());
    }
}
