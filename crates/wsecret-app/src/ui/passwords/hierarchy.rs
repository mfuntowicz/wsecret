#![allow(dead_code)]

//! Lossless presentation hierarchy over the flat, name-addressed vault store.
//!
//! A root mapping is a property of an exact first path segment, never of an
//! individual leaf. The original item ID and title remain authoritative; a
//! [`NodeId`] is only a deterministic identity for the projected presentation.

use std::collections::{BTreeMap, BTreeSet};

use super::contracts::{VaultItem, VaultItemId};

pub type RecordId = VaultItemId;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VaultKey {
    /// The virtual vault containing legacy and standalone records.
    Default,
    /// A real imported or explicitly mapped vault. `Named("Default")` is not
    /// the virtual [`VaultKey::Default`].
    Named(String),
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId(pub String);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultChoice {
    pub key: Option<VaultKey>,
    pub label: String,
    pub secondary: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootMapping {
    /// The exact raw root. This duplicates the map key for protected-preference
    /// serialization; the key is authoritative if a malformed value disagrees.
    pub root: String,
    pub vault: VaultKey,
    /// Explicit user/importer mappings outlive deterministic proposals.
    pub explicit: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RootMappings {
    pub branches: BTreeMap<String, RootMapping>,
}

impl RootMappings {
    /// Record an established mapping without marking it as a user correction.
    pub fn establish(&mut self, root: impl Into<String>, vault: VaultKey) {
        self.insert(root, vault, false);
    }

    /// Record an explicit importer decision or user correction. No source path
    /// is changed; the next projection applies the new presentation mapping.
    pub fn correct(&mut self, root: impl Into<String>, vault: VaultKey) {
        self.insert(root, vault, true);
    }

    pub fn insert(&mut self, root: impl Into<String>, vault: VaultKey, explicit: bool) {
        let root = root.into();
        self.branches.insert(
            root.clone(),
            RootMapping {
                root,
                vault,
                explicit,
            },
        );
    }

    /// Deterministic review metadata for every non-reserved root present in
    /// `items`. Established and corrected mappings are not ambiguous. Heuristic
    /// shallow branches and malformed separators remain visible for review.
    pub fn review(&self, items: &[VaultItem]) -> Vec<MappingReview> {
        let parsed = parse_items(items);
        let decisions = decide_branches(&parsed, self);
        decisions
            .into_iter()
            .map(|(root, decision)| MappingReview {
                root: root.to_string(),
                proposal: decision.vault,
                ambiguous: decision.ambiguous,
            })
            .collect()
    }
}

#[derive(Clone, Debug)]
pub struct HierarchyNode {
    pub id: NodeId,
    pub label: String,
    pub parent: Option<NodeId>,
    pub children: Vec<NodeId>,
    pub record: Option<RecordId>,
    /// The exact raw title of the attached record. Presentation-only containers
    /// have no source path.
    pub source_path: Option<String>,
    pub vault: VaultKey,
    /// True until a real record is attached to this presentation node.
    pub virtual_node: bool,
    /// The node's own value plus immediate entry children, excluding values in
    /// child folders. Virtual nodes never add a record of their own.
    pub direct_records: usize,
    /// The node's own value plus every descendant record.
    pub recursive_records: usize,
    /// Immediate children that have descendants and are therefore folders.
    pub direct_folders: usize,
}

#[derive(Clone, Debug, Default)]
pub struct Hierarchy {
    /// Kept in [`NodeId`] order so [`Hierarchy::node`] is a binary search.
    pub nodes: Vec<HierarchyNode>,
    pub roots: Vec<NodeId>,
    pub vaults: Vec<VaultChoice>,
    pub record_nodes: BTreeMap<RecordId, NodeId>,
}

impl Hierarchy {
    pub fn project(items: &[VaultItem], mappings: &RootMappings) -> Self {
        let parsed = parse_items(items);
        let decisions = decide_branches(&parsed, mappings);
        let mut builder = TreeBuilder::default();

        for parsed_item in &parsed {
            let item = parsed_item.item;
            let (vault, branch) = if parsed_item.standalone {
                (VaultKey::Default, Branch::Standalone)
            } else if parsed_item.reserved {
                (VaultKey::Default, Branch::Root(parsed_item.root()))
            } else {
                let vault = decisions
                    .get(parsed_item.root())
                    .map(|decision| decision.vault.clone())
                    .unwrap_or(VaultKey::Default);
                (vault, Branch::Root(parsed_item.root()))
            };

            let source_segments = parsed_item.segments();
            let segments_without_vault =
                if !parsed_item.standalone && matches!(vault, VaultKey::Named(_)) {
                    &source_segments[1..]
                } else {
                    source_segments
                };

            let duplicate_origin = builder
                .record_nodes
                .contains_key(&item.id)
                .then(|| format!("{}#{}", item.title, item.id));
            let leaf_origin = duplicate_origin
                .as_deref()
                .or(parsed_item.prefixed_code.then_some(item.title.as_str()));
            let leaf_id = if parsed_item.standalone {
                let segments = [UNGROUPED, item.title.as_str()];
                builder.ensure_path(&vault, branch, &segments, None)
            } else if parsed_item.prefixed_code {
                // Prefixed codes use totp[32]/<vault>/<account>. Project that
                // record below the structurally identified account instead of
                // merging its payload with the account's own password record.
                let mut segments = segments_without_vault.to_vec();
                segments.push(parsed_item.raw_segments[0]);
                builder.ensure_path(&vault, branch, &segments, leaf_origin)
            } else {
                builder.ensure_path(&vault, branch, segments_without_vault, None)
            };
            builder.attach_record(leaf_id, item);
        }

        builder.finish()
    }

    pub fn node(&self, id: &NodeId) -> Option<&HierarchyNode> {
        self.nodes
            .binary_search_by(|node| node.id.cmp(id))
            .ok()
            .and_then(|index| self.nodes.get(index))
    }

    pub fn breadcrumbs(&self, id: &NodeId) -> Vec<&HierarchyNode> {
        let mut breadcrumbs = Vec::new();
        let mut current = self.node(id);
        while let Some(node) = current {
            breadcrumbs.push(node);
            current = node.parent.as_ref().and_then(|parent| self.node(parent));
        }
        breadcrumbs.reverse();
        breadcrumbs
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MappingReview {
    pub root: String,
    pub proposal: VaultKey,
    pub ambiguous: bool,
}

const UNGROUPED: &str = "Ungrouped";
const TOTP: &str = "totp";
const TOTP32: &str = "totp32";

struct ParsedItem<'a> {
    item: &'a VaultItem,
    raw_segments: Vec<&'a str>,
    /// One for the importer's leading `totp` or `totp32` namespace, otherwise zero.
    skipped_segments: usize,
    prefixed_code: bool,
    standalone: bool,
    reserved: bool,
    malformed: bool,
}

impl<'a> ParsedItem<'a> {
    fn segments(&self) -> &[&'a str] {
        &self.raw_segments[self.skipped_segments..]
    }

    fn root(&self) -> &'a str {
        // `str::split` always yields at least one segment. Imported paths have
        // at least three raw segments and therefore at least two effective ones.
        self.segments().first().copied().unwrap_or("")
    }
}

fn parse_items(items: &[VaultItem]) -> Vec<ParsedItem<'_>> {
    items
        .iter()
        .map(|item| {
            let raw_segments: Vec<&str> = item.title.split('/').collect();
            let prefixed_code = raw_segments.len() >= 3 && matches!(raw_segments[0], TOTP | TOTP32);
            let skipped_segments = usize::from(prefixed_code);
            let segments = &raw_segments[skipped_segments..];
            let standalone = !prefixed_code && segments.len() == 1;
            let reserved = !standalone
                && !prefixed_code
                && matches!(segments.first(), Some(&TOTP) | Some(&TOTP32));
            let malformed = segments.iter().any(|segment| segment.is_empty());
            ParsedItem {
                item,
                raw_segments,
                skipped_segments,
                prefixed_code,
                standalone,
                reserved,
                malformed,
            }
        })
        .collect()
}

#[derive(Clone, Debug, Default)]
struct BranchEvidence {
    shallow: bool,
    deep: bool,
    legacy: bool,
    malformed: bool,
}

#[derive(Clone, Debug)]
struct BranchDecision {
    vault: VaultKey,
    ambiguous: bool,
}

fn decide_branches<'a>(
    items: &[ParsedItem<'a>],
    mappings: &RootMappings,
) -> BTreeMap<&'a str, BranchDecision> {
    let mut evidence: BTreeMap<&str, BranchEvidence> = BTreeMap::new();
    for item in items {
        if item.standalone || item.reserved {
            continue;
        }
        let branch = evidence.entry(item.root()).or_default();
        let segments = item.segments();
        branch.shallow |= segments.len() == 2;
        branch.deep |= segments.len() >= 3;
        branch.legacy |= segments.len() == 2 && is_legacy_entry(segments[1]);
        branch.malformed |= item.malformed;
    }

    evidence
        .into_iter()
        .map(|(root, evidence)| {
            let decision = if let Some(mapping) = mappings.branches.get(root) {
                let vault = usable_vault(mapping.vault.clone());
                let ambiguous = vault != mapping.vault;
                BranchDecision { vault, ambiguous }
            } else if root.is_empty() {
                BranchDecision {
                    vault: VaultKey::Default,
                    ambiguous: true,
                }
            } else if evidence.legacy {
                // One recognized legacy entry establishes the whole branch.
                // Deep descendants cannot subsequently turn it into a vault.
                BranchDecision {
                    vault: VaultKey::Default,
                    ambiguous: evidence.malformed,
                }
            } else if evidence.deep {
                BranchDecision {
                    vault: VaultKey::Named(root.to_string()),
                    ambiguous: evidence.malformed,
                }
            } else {
                // A shallow branch such as Games/steam has no decisive shape.
                // Prefer the imported-vault reading so it is not hidden inside
                // Default, but retain explicit review metadata for correction.
                debug_assert!(evidence.shallow);
                BranchDecision {
                    vault: VaultKey::Named(root.to_string()),
                    ambiguous: true,
                }
            };
            (root, decision)
        })
        .collect()
}

fn is_legacy_entry(segment: &str) -> bool {
    matches!(
        segment,
        "password" | "username" | "notes" | "url" | "email" | TOTP | TOTP32
    )
}

fn usable_vault(vault: VaultKey) -> VaultKey {
    match vault {
        VaultKey::Named(name) if name.is_empty() || is_reserved_namespace(&name) => {
            VaultKey::Default
        }
        other => other,
    }
}

fn is_reserved_namespace(segment: &str) -> bool {
    matches!(segment, TOTP | TOTP32)
}

#[derive(Clone, Copy)]
enum Branch<'a> {
    Root(&'a str),
    Standalone,
}

#[derive(Default)]
struct TreeBuilder {
    nodes: BTreeMap<NodeId, HierarchyNode>,
    edges: BTreeSet<(NodeId, NodeId)>,
    roots: BTreeSet<NodeId>,
    depths: BTreeMap<NodeId, usize>,
    record_nodes: BTreeMap<RecordId, NodeId>,
}

impl TreeBuilder {
    fn ensure_path(
        &mut self,
        vault: &VaultKey,
        branch: Branch<'_>,
        segments: &[&str],
        leaf_origin: Option<&str>,
    ) -> NodeId {
        let mut parent = None;
        let mut leaf = None;
        for (index, label) in segments.iter().enumerate() {
            let is_leaf = index + 1 == segments.len();
            let id = node_id(
                vault,
                branch,
                &segments[..=index],
                if is_leaf { leaf_origin } else { None },
            );
            self.nodes
                .entry(id.clone())
                .or_insert_with(|| HierarchyNode {
                    id: id.clone(),
                    label: (*label).to_string(),
                    parent: parent.clone(),
                    children: Vec::new(),
                    record: None,
                    source_path: None,
                    vault: vault.clone(),
                    virtual_node: true,
                    direct_records: 0,
                    recursive_records: 0,
                    direct_folders: 0,
                });
            self.depths.entry(id.clone()).or_insert(index + 1);
            if let Some(parent) = &parent {
                self.edges.insert((parent.clone(), id.clone()));
            } else {
                self.roots.insert(id.clone());
            }
            leaf = Some(id.clone());
            parent = Some(id);
        }
        match leaf {
            Some(id) => id,
            None => unreachable!("every projection path has at least one segment"),
        }
    }

    fn attach_record(&mut self, leaf_id: NodeId, item: &VaultItem) {
        if let Some(leaf) = self.nodes.get_mut(&leaf_id) {
            // Imported code leaves have origin-qualified NodeIds. Duplicate
            // synthetic paths are additionally qualified by their record ID.
            leaf.record = Some(item.id);
            leaf.source_path = Some(item.title.clone());
            leaf.virtual_node = false;
        }
        self.record_nodes.insert(item.id, leaf_id);
    }

    fn finish(mut self) -> Hierarchy {
        for (parent, child) in self.edges {
            if let Some(node) = self.nodes.get_mut(&parent) {
                node.children.push(child);
            }
        }

        let mut deepest_first: Vec<(usize, NodeId)> = self
            .depths
            .into_iter()
            .map(|(id, depth)| (depth, id))
            .collect();
        deepest_first.sort_by(|left, right| right.cmp(left));
        for (_, id) in deepest_first {
            let (direct_records, recursive_records, direct_folders) = {
                let node = self.nodes.get(&id).map(|node| {
                    let own_record = usize::from(node.record.is_some());
                    let mut direct_records = own_record;
                    let mut recursive_records = own_record;
                    let mut direct_folders = 0;
                    for child_id in &node.children {
                        if let Some(child) = self.nodes.get(child_id) {
                            recursive_records += child.recursive_records;
                            if child.children.is_empty() {
                                direct_records += usize::from(child.record.is_some());
                            } else {
                                direct_folders += 1;
                            }
                        }
                    }
                    (direct_records, recursive_records, direct_folders)
                });
                node.unwrap_or((0, 0, 0))
            };
            if let Some(node) = self.nodes.get_mut(&id) {
                node.direct_records = direct_records;
                node.recursive_records = recursive_records;
                node.direct_folders = direct_folders;
            }
        }

        let vault_keys: BTreeSet<VaultKey> =
            self.nodes.values().map(|node| node.vault.clone()).collect();
        let real_default = vault_keys.contains(&VaultKey::Named("Default".to_string()));
        let mut vaults = vec![VaultChoice {
            key: None,
            label: "All vaults".to_string(),
            secondary: None,
        }];
        vaults.extend(vault_keys.into_iter().map(|key| {
            let secondary = match (&key, real_default) {
                (VaultKey::Default, true) => Some("Legacy records".to_string()),
                (VaultKey::Named(name), true) if name == "Default" => {
                    Some("Mapped vault".to_string())
                }
                _ => None,
            };
            VaultChoice {
                label: match &key {
                    VaultKey::Default => "Default".to_string(),
                    VaultKey::Named(name) => name.clone(),
                },
                key: Some(key),
                secondary,
            }
        }));

        Hierarchy {
            nodes: self.nodes.into_values().collect(),
            roots: self.roots.into_iter().collect(),
            vaults,
            record_nodes: self.record_nodes,
        }
    }
}

/// Length-prefixed components make the opaque ID collision-free without path
/// normalization, delimiter escaping, case folding, or Unicode normalization.
fn node_id(
    vault: &VaultKey,
    branch: Branch<'_>,
    segments: &[&str],
    leaf_origin: Option<&str>,
) -> NodeId {
    let mut id = String::new();
    match vault {
        VaultKey::Default => id.push_str("D|"),
        VaultKey::Named(name) => {
            id.push('N');
            push_identity_part(&mut id, 'V', name);
            id.push('|');
        }
    }
    match branch {
        Branch::Root(root) => push_identity_part(&mut id, 'R', root),
        Branch::Standalone => id.push('L'),
    }
    for segment in segments {
        id.push('|');
        push_identity_part(&mut id, 'S', segment);
    }
    if let Some(origin) = leaf_origin {
        id.push('|');
        push_identity_part(&mut id, 'O', origin);
    }
    NodeId(id)
}

fn push_identity_part(target: &mut String, tag: char, value: &str) {
    target.push(tag);
    target.push_str(&value.len().to_string());
    target.push(':');
    target.push_str(value);
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use std::time::UNIX_EPOCH;

    use super::*;
    use crate::ui::passwords::contracts::VaultItemType;

    fn item(id: RecordId, title: &str) -> VaultItem {
        let mut item = VaultItem::draft(VaultItemType::Secret, title);
        item.id = id;
        item.created_at = UNIX_EPOCH;
        item.last_modified_at = UNIX_EPOCH;
        item
    }

    fn project(titles: &[(RecordId, &str)]) -> Hierarchy {
        let items: Vec<VaultItem> = titles.iter().map(|(id, title)| item(*id, title)).collect();
        Hierarchy::project(&items, &RootMappings::default())
    }

    fn record(hierarchy: &Hierarchy, id: RecordId) -> &HierarchyNode {
        let node_id = hierarchy.record_nodes.get(&id).unwrap();
        hierarchy.node(node_id).unwrap()
    }

    fn child<'a>(
        hierarchy: &'a Hierarchy,
        parent: &HierarchyNode,
        label: &str,
    ) -> &'a HierarchyNode {
        parent
            .children
            .iter()
            .filter_map(|id| hierarchy.node(id))
            .find(|node| node.label == label)
            .unwrap()
    }

    fn named_root<'a>(
        hierarchy: &'a Hierarchy,
        vault: &VaultKey,
        label: &str,
    ) -> &'a HierarchyNode {
        hierarchy
            .roots
            .iter()
            .filter_map(|id| hierarchy.node(id))
            .find(|node| &node.vault == vault && node.label == label)
            .unwrap()
    }

    fn mapped(root: &str, vault: VaultKey, explicit: bool) -> RootMappings {
        let mut mappings = RootMappings::default();
        mappings.insert(root, vault, explicit);
        mappings
    }

    #[test]
    fn legacy_branch_and_deep_descendants_stay_in_virtual_default() {
        let hierarchy = project(&[
            (10, "GitHub/password"),
            (11, "GitHub/username"),
            (12, "GitHub/SSH/private_key"),
        ]);
        let github = named_root(&hierarchy, &VaultKey::Default, "GitHub");
        assert!(github.virtual_node);
        assert_eq!(github.direct_records, 2);
        assert_eq!(github.recursive_records, 3);
        assert_eq!(github.direct_folders, 1);
        assert_eq!(record(&hierarchy, 10).vault, VaultKey::Default);
        assert_eq!(record(&hierarchy, 12).vault, VaultKey::Default);
        assert_eq!(
            record(&hierarchy, 12).source_path.as_deref(),
            Some("GitHub/SSH/private_key")
        );

        let breadcrumbs: Vec<&str> = hierarchy
            .breadcrumbs(&record(&hierarchy, 12).id)
            .into_iter()
            .map(|node| node.label.as_str())
            .collect();
        assert_eq!(breadcrumbs, ["GitHub", "SSH", "private_key"]);
    }

    #[test]
    fn imported_nested_paths_and_value_bearing_containers_coexist() {
        let hierarchy = project(&[
            (20, "Private/GitHub"),
            (21, "Private/GitHub/username"),
            (22, "Private/GitHub/password"),
            (23, "Private/GitHub/SSH/private_key"),
        ]);
        let github = record(&hierarchy, 20);
        assert_eq!(github.vault, VaultKey::Named("Private".to_string()));
        assert_eq!(github.label, "GitHub");
        assert!(!github.virtual_node);
        assert_eq!(github.source_path.as_deref(), Some("Private/GitHub"));
        assert_eq!(github.direct_records, 3);
        assert_eq!(github.recursive_records, 4);
        assert_eq!(github.direct_folders, 1);
        assert_eq!(child(&hierarchy, github, "username").record, Some(21));
        assert_eq!(child(&hierarchy, github, "password").record, Some(22));
        let ssh = child(&hierarchy, github, "SSH");
        assert!(ssh.virtual_node);
        assert_eq!(ssh.recursive_records, 1);
        assert_eq!(child(&hierarchy, ssh, "private_key").record, Some(23));
    }

    #[test]
    fn established_and_corrected_mappings_apply_to_the_whole_branch() {
        let shallow = [item(30, "Private/GitHub")];
        let established = mapped("Private", VaultKey::Named("Private".to_string()), false);
        let hierarchy = Hierarchy::project(&shallow, &established);
        assert_eq!(
            record(&hierarchy, 30).vault,
            VaultKey::Named("Private".to_string())
        );
        assert_eq!(record(&hierarchy, 30).label, "GitHub");

        let corrected = mapped("Private", VaultKey::Default, true);
        let hierarchy = Hierarchy::project(&shallow, &corrected);
        assert_eq!(record(&hierarchy, 30).vault, VaultKey::Default);
        assert_eq!(record(&hierarchy, 30).label, "GitHub");
        assert_eq!(
            record(&hierarchy, 30).source_path.as_deref(),
            Some("Private/GitHub")
        );
        named_root(&hierarchy, &VaultKey::Default, "Private");

        let deep = [
            item(31, "GitHub/password"),
            item(32, "GitHub/SSH/private_key"),
        ];
        let established = mapped("GitHub", VaultKey::Default, false);
        let hierarchy = Hierarchy::project(&deep, &established);
        assert!(
            hierarchy
                .nodes
                .iter()
                .all(|node| node.vault == VaultKey::Default)
        );
    }

    #[test]
    fn explicit_correction_wins_over_import_shaped_evidence_without_changing_ids() {
        let items = [
            item(40, "Private/GitHub/password"),
            item(41, "Private/GitHub/SSH/private_key"),
        ];
        let mappings = mapped("Private", VaultKey::Default, true);
        let hierarchy = Hierarchy::project(&items, &mappings);
        assert_eq!(record(&hierarchy, 40).id, hierarchy.record_nodes[&40]);
        assert_eq!(
            record(&hierarchy, 40).source_path.as_deref(),
            Some("Private/GitHub/password")
        );
        assert_eq!(record(&hierarchy, 40).vault, VaultKey::Default);
        let breadcrumbs: Vec<&str> = hierarchy
            .breadcrumbs(&record(&hierarchy, 41).id)
            .into_iter()
            .map(|node| node.label.as_str())
            .collect();
        assert_eq!(breadcrumbs, ["Private", "GitHub", "SSH", "private_key"]);
    }

    #[test]
    fn standalone_records_use_a_virtual_ungrouped_container() {
        let hierarchy = project(&[(50, "standalone-secret")]);
        let ungrouped = named_root(&hierarchy, &VaultKey::Default, UNGROUPED);
        assert!(ungrouped.virtual_node);
        assert_eq!(ungrouped.source_path, None);
        assert_eq!(ungrouped.record, None);
        assert_eq!(ungrouped.direct_records, 1);
        assert_eq!(ungrouped.recursive_records, 1);
        let standalone = record(&hierarchy, 50);
        assert_eq!(standalone.parent.as_ref(), Some(&ungrouped.id));
        assert_eq!(standalone.label, "standalone-secret");
        assert_eq!(standalone.source_path.as_deref(), Some("standalone-secret"));
        assert_eq!(standalone.direct_records, 1);
    }

    #[test]
    fn virtual_and_real_default_vaults_never_merge() {
        let hierarchy = project(&[(60, "GitHub/password"), (61, "Default/GitHub/password")]);
        let legacy = record(&hierarchy, 60);
        let real = record(&hierarchy, 61);
        assert_eq!(legacy.vault, VaultKey::Default);
        assert_eq!(real.vault, VaultKey::Named("Default".to_string()));
        assert_ne!(legacy.id, real.id);
        let legacy_container = hierarchy.node(legacy.parent.as_ref().unwrap()).unwrap();
        let real_container = hierarchy.node(real.parent.as_ref().unwrap()).unwrap();
        assert_eq!(legacy_container.label, real_container.label);
        assert_ne!(legacy_container.id, real_container.id);

        assert_eq!(hierarchy.vaults[0].key, None);
        let virtual_choice = hierarchy
            .vaults
            .iter()
            .find(|choice| choice.key == Some(VaultKey::Default))
            .unwrap();
        let real_choice = hierarchy
            .vaults
            .iter()
            .find(|choice| choice.key == Some(VaultKey::Named("Default".to_string())))
            .unwrap();
        assert_eq!(virtual_choice.secondary.as_deref(), Some("Legacy records"));
        assert_eq!(real_choice.secondary.as_deref(), Some("Mapped vault"));
    }

    #[test]
    fn duplicate_container_labels_across_vaults_have_distinct_identities() {
        let hierarchy = project(&[
            (70, "Private/GitHub/password"),
            (71, "Shared/GitHub/password"),
        ]);
        let private = record(&hierarchy, 70);
        let shared = record(&hierarchy, 71);
        assert_eq!(private.label, "password");
        assert_eq!(shared.label, "password");
        assert_ne!(private.id, shared.id);
        assert_eq!(private.vault, VaultKey::Named("Private".to_string()));
        assert_eq!(shared.vault, VaultKey::Named("Shared".to_string()));
        let labels: Vec<&str> = hierarchy
            .vaults
            .iter()
            .filter_map(|choice| choice.key.as_ref().map(|_| choice.label.as_str()))
            .collect();
        assert_eq!(labels, ["Private", "Shared"]);
    }

    #[test]
    fn reserved_namespaces_never_become_vaults() {
        let hierarchy = project(&[
            (80, "totp32/account"),
            (81, "totp/raw"),
            (82, "Dev/github"),
            (83, "Dev/github/username"),
            (84, "totp32/Dev/github"),
        ]);
        assert!(!hierarchy.vaults.iter().any(|choice| {
            matches!(&choice.key, Some(VaultKey::Named(name)) if is_reserved_namespace(name))
        }));
        assert_eq!(record(&hierarchy, 80).vault, VaultKey::Default);
        assert_eq!(record(&hierarchy, 81).vault, VaultKey::Default);
        assert_eq!(
            record(&hierarchy, 80).source_path.as_deref(),
            Some("totp32/account")
        );
        assert_eq!(
            record(&hierarchy, 81).source_path.as_deref(),
            Some("totp/raw")
        );

        let account = record(&hierarchy, 82);
        let imported_code = record(&hierarchy, 84);
        assert_eq!(account.vault, VaultKey::Named("Dev".to_string()));
        assert_eq!(account.record, Some(82));
        assert_eq!(imported_code.parent.as_ref(), Some(&account.id));
        assert_eq!(imported_code.label, TOTP32);
        assert_eq!(
            imported_code.source_path.as_deref(),
            Some("totp32/Dev/github")
        );
        assert_ne!(account.id, imported_code.id);
        assert_eq!(account.recursive_records, 3);
    }

    #[test]
    fn prefixed_and_suffix_code_records_remain_distinct_in_one_container() {
        let hierarchy = project(&[
            (90, "Dev/github"),
            (91, "Dev/github/username"),
            (92, "Dev/github/totp32"),
            (93, "totp32/Dev/github"),
        ]);
        let account = record(&hierarchy, 90);
        let suffix = record(&hierarchy, 92);
        let prefix = record(&hierarchy, 93);
        assert_eq!(suffix.parent, prefix.parent);
        assert_eq!(suffix.label, TOTP32);
        assert_eq!(prefix.label, TOTP32);
        assert_ne!(suffix.id, prefix.id);
        assert_eq!(suffix.source_path.as_deref(), Some("Dev/github/totp32"));
        assert_eq!(prefix.source_path.as_deref(), Some("totp32/Dev/github"));
        assert_eq!(account.recursive_records, 4);
    }

    #[test]
    fn code_association_uses_the_complete_structural_vault_path() {
        let hierarchy = project(&[
            (100, "Private/GitHub/password"),
            (101, "Shared/GitHub/password"),
            (102, "totp32/Private/GitHub"),
        ]);
        let private = named_root(
            &hierarchy,
            &VaultKey::Named("Private".to_string()),
            "GitHub",
        );
        let shared = named_root(&hierarchy, &VaultKey::Named("Shared".to_string()), "GitHub");
        let code = record(&hierarchy, 102);
        assert_eq!(code.parent.as_ref(), Some(&private.id));
        assert_ne!(code.parent.as_ref(), Some(&shared.id));
        assert_eq!(private.recursive_records, 2);
        assert_eq!(shared.recursive_records, 1);
    }

    #[test]
    fn mapping_reviews_expose_proposals_ambiguity_and_corrections() {
        let items = [
            item(110, "Games/steam"),
            item(111, "Private/GitHub/password"),
            item(112, "GitHub/password"),
            item(113, "GitHub/SSH/private_key"),
            item(114, "Broken//path"),
            item(115, "totp32/account"),
        ];
        let mappings = RootMappings::default();
        let reviews = mappings.review(&items);
        let review = |root: &str| reviews.iter().find(|review| review.root == root).unwrap();
        assert_eq!(
            review("Games").proposal,
            VaultKey::Named("Games".to_string())
        );
        assert!(review("Games").ambiguous);
        assert_eq!(
            review("Private").proposal,
            VaultKey::Named("Private".to_string())
        );
        assert!(!review("Private").ambiguous);
        assert_eq!(review("GitHub").proposal, VaultKey::Default);
        assert!(!review("GitHub").ambiguous);
        assert!(review("Broken").ambiguous);
        assert!(!reviews.iter().any(|review| review.root == TOTP32));

        let corrected = mapped("Games", VaultKey::Default, true);
        let reviews = corrected.review(&items);
        let games = reviews
            .iter()
            .find(|review| review.root == "Games")
            .unwrap();
        assert_eq!(games.proposal, VaultKey::Default);
        assert!(!games.ambiguous);
    }

    #[test]
    fn exact_case_unicode_and_separator_grammar_are_not_normalized() {
        let hierarchy = project(&[
            (120, "Caf\u{e9}/password"),
            (121, "Cafe\u{301}/password"),
            (122, "caf\u{e9}/password"),
            (123, "/leading"),
            (124, "GitHub/"),
            (125, "GitHub/password"),
            (126, "Private//token"),
        ]);
        assert_eq!(record(&hierarchy, 120).vault, VaultKey::Default);
        assert_eq!(record(&hierarchy, 121).vault, VaultKey::Default);
        assert_eq!(record(&hierarchy, 122).vault, VaultKey::Default);
        assert_ne!(record(&hierarchy, 120).id, record(&hierarchy, 121).id);
        assert_ne!(record(&hierarchy, 120).id, record(&hierarchy, 122).id);
        assert_eq!(
            hierarchy
                .node(record(&hierarchy, 123).parent.as_ref().unwrap())
                .unwrap()
                .label,
            ""
        );
        assert_eq!(record(&hierarchy, 124).label, "");
        assert_eq!(
            record(&hierarchy, 124).source_path.as_deref(),
            Some("GitHub/")
        );
        let repeated = record(&hierarchy, 126);
        let empty_parent = hierarchy.node(repeated.parent.as_ref().unwrap()).unwrap();
        assert_eq!(empty_parent.label, "");
        assert_eq!(repeated.source_path.as_deref(), Some("Private//token"));
    }

    #[test]
    fn projection_is_deterministic_and_preserves_every_source_id() {
        let forward = [
            item(130, "Private/GitHub"),
            item(131, "Private/GitHub/password"),
            item(132, "Private/GitHub/SSH/private_key"),
            item(133, "standalone"),
            item(134, "totp32/Private/GitHub"),
        ];
        let mut reversed = forward.clone();
        reversed.reverse();
        let left = Hierarchy::project(&forward, &RootMappings::default());
        let right = Hierarchy::project(&reversed, &RootMappings::default());
        assert_eq!(left.record_nodes, right.record_nodes);
        let left_ids: Vec<&NodeId> = left.nodes.iter().map(|node| &node.id).collect();
        let right_ids: Vec<&NodeId> = right.nodes.iter().map(|node| &node.id).collect();
        assert_eq!(left_ids, right_ids);
        for source in &forward {
            let node = record(&left, source.id);
            assert_eq!(node.source_path.as_deref(), Some(source.title.as_str()));
            assert_eq!(node.record, Some(source.id));
        }
        assert_eq!(left.record_nodes.len(), forward.len());
        let total: usize = left
            .roots
            .iter()
            .filter_map(|id| left.node(id))
            .map(|node| node.recursive_records)
            .sum();
        assert_eq!(total, forward.len());
    }

    #[test]
    fn breadcrumbs_for_an_unknown_node_are_empty() {
        let hierarchy = project(&[(140, "GitHub/password")]);
        assert!(
            hierarchy
                .breadcrumbs(&NodeId("missing".to_string()))
                .is_empty()
        );
        assert!(hierarchy.node(&NodeId("missing".to_string())).is_none());
    }
}
