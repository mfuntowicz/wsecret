//! Discovery and shared live-code state for Passwords.
//!
//! Discovery uses record IDs and exact source paths, never display labels as
//! identity. Material is supplied separately from the original encrypted
//! records; this module never indexes or derives a seed from `VaultItem` display
//! fields. The runtime owns decoded seeds in zeroizing buffers and computes all
//! fields of a snapshot together on the caller's shared clock.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use wsecret_core::totp;
use wsecret_core::{Zeroize, Zeroizing};

use super::contracts::VaultItem;
use super::hierarchy::{Hierarchy, NodeId, RecordId};

pub use wsecret_core::totp::{Algorithm, CodeSnapshot, TokenParameters};

/// Interpretation of non-URI material stored in a code record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TokenEncoding {
    /// Stored bytes are the HMAC key exactly as supplied.
    Raw,
    /// Stored bytes contain RFC 4648 base32 text.
    Base32,
}

/// A syntactically recognized token configuration. Material validation happens
/// when the runtime receives the original secret bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenConfig {
    /// Secret material encoding.
    pub encoding: TokenEncoding,
    /// Hash, digits, period and origin.
    pub parameters: TokenParameters,
}

/// A usable configuration or a user-visible reason it cannot be used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CodeConfiguration {
    /// Configuration to decode and evaluate.
    Valid(TokenConfig),
    /// Invalid/conflicting configuration; never substitute a placeholder code.
    Invalid(String),
}

/// One recognized code record, including invalid code records.
#[derive(Clone, Debug)]
pub struct CodeEntry {
    /// Stable original backend record ID.
    pub record: RecordId,
    /// Display label derived from the logical path or projected node.
    pub label: String,
    /// Exact raw backend path, preserved byte-for-byte as UTF-8.
    pub source_path: String,
    /// Exact logical parent path, or projected parent breadcrumbs.
    pub context: String,
    /// Structural parent when hierarchy/path evidence establishes one.
    pub container: Option<NodeId>,
    /// Namespace-derived configuration, including namespace conflicts.
    pub configuration: CodeConfiguration,
}

/// All code records keyed by their stable original IDs.
#[derive(Clone, Debug, Default)]
pub struct CodeIndex {
    /// One entry per distinct record ID, even when labels or paths are equal.
    pub entries: BTreeMap<RecordId, CodeEntry>,
}

struct Discovery {
    logical_path: String,
    configuration: CodeConfiguration,
}

fn segment_encoding(segment: &str, aliases: &BTreeSet<String>) -> Option<TokenEncoding> {
    match segment {
        "totp32" => Some(TokenEncoding::Base32),
        "totp" => Some(TokenEncoding::Raw),
        "topt" if aliases.contains("topt") => Some(TokenEncoding::Raw),
        _ => None,
    }
}

fn discover_configuration(path: &str, aliases: &BTreeSet<String>) -> Option<Discovery> {
    let segments: Vec<&str> = path.split('/').collect();
    let prefix = segments
        .first()
        .and_then(|segment| segment_encoding(segment, aliases));
    // A bare namespace is one marker, not two duplicate markers.
    let suffix = (segments.len() > 1)
        .then(|| {
            segments
                .last()
                .and_then(|segment| segment_encoding(segment, aliases))
        })
        .flatten();

    if prefix.is_none() && suffix.is_none() {
        return None;
    }

    let start = usize::from(prefix.is_some());
    let end = segments.len() - usize::from(suffix.is_some());
    let logical_path = segments[start..end].join("/");
    let configuration = match (prefix, suffix) {
        (Some(left), Some(right)) if left != right => {
            CodeConfiguration::Invalid("conflicting raw and base32 TOTP namespaces".to_string())
        }
        (Some(encoding), _) | (None, Some(encoding)) => CodeConfiguration::Valid(TokenConfig {
            encoding,
            parameters: TokenParameters::default(),
        }),
        (None, None) => return None,
    };
    Some(Discovery {
        logical_path,
        configuration,
    })
}

fn parent_path(path: &str) -> Option<&str> {
    path.rsplit_once('/').map(|(parent, _)| parent)
}

fn unique_container_for_path(hierarchy: &Hierarchy, source_path: &str) -> Option<NodeId> {
    let mut matches = hierarchy
        .nodes
        .iter()
        .filter(|node| node.source_path.as_deref() == Some(source_path));
    let first = matches.next()?;
    if matches.next().is_some() {
        // Equal paths in different vaults are ambiguous without a record-node
        // association. Never fall back to matching only their labels.
        return None;
    }
    Some(first.id.clone())
}

impl CodeIndex {
    /// Discover every recognized code record exactly once.
    ///
    /// Structured `totp` and `totp32` segments work as prefixes and suffixes;
    /// `topt` requires an explicit alias. Provisioning URIs are discovered by
    /// their scheme alone, never by indexing seed material. The hierarchy's
    /// record-node map is authoritative for container linkage; the fallback
    /// requires an exact unique parent source path, never merely a label.
    pub fn discover(items: &[VaultItem], hierarchy: &Hierarchy) -> Self {
        Self::discover_with_aliases(items, hierarchy, &BTreeSet::new())
    }

    /// Discover codes with an explicit set of legacy aliases. The only alias
    /// currently accepted is exact `topt`; no similar name is reserved implicitly.
    pub fn discover_with_aliases(
        items: &[VaultItem],
        hierarchy: &Hierarchy,
        aliases: &BTreeSet<String>,
    ) -> Self {
        let mut entries = BTreeMap::new();
        for item in items {
            let discovery = discover_configuration(&item.title, aliases).or_else(|| {
                is_otpauth(item.dummy_password.as_bytes()).then(|| Discovery {
                    logical_path: item.title.clone(),
                    configuration: CodeConfiguration::Valid(TokenConfig {
                        encoding: TokenEncoding::Base32,
                        parameters: TokenParameters::default(),
                    }),
                })
            });
            let Some(discovery) = discovery else {
                continue;
            };
            let mapped_node = hierarchy
                .record_nodes
                .get(&item.id)
                .and_then(|id| hierarchy.node(id));

            let logical_label = if discovery.logical_path.is_empty() {
                item.title.as_str()
            } else {
                discovery
                    .logical_path
                    .rsplit('/')
                    .next()
                    .unwrap_or(item.title.as_str())
            };
            // Imported `totp32/<vault>/<account>` is attached below an
            // origin-qualified leaf literally labelled `totp32`; the code's
            // label still comes from the logical account path, not that marker.
            let label = logical_label.to_string();
            let container = if let Some(node) = mapped_node {
                node.parent.clone()
            } else {
                parent_path(&discovery.logical_path)
                    .and_then(|parent| unique_container_for_path(hierarchy, parent))
            };
            let context = if let Some(parent) = container
                .as_ref()
                .and_then(|container| hierarchy.node(container))
            {
                parent.source_path.clone().unwrap_or_else(|| {
                    hierarchy
                        .breadcrumbs(&parent.id)
                        .into_iter()
                        .map(|node| node.label.as_str())
                        .collect::<Vec<_>>()
                        .join("/")
                })
            } else {
                parent_path(&discovery.logical_path)
                    .unwrap_or("")
                    .to_string()
            };
            entries.insert(
                item.id,
                CodeEntry {
                    record: item.id,
                    label,
                    source_path: item.title.clone(),
                    context,
                    container,
                    configuration: discovery.configuration,
                },
            );
        }
        Self { entries }
    }
}

/// A recognized code's current value or its current validation error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CodeDisplay {
    /// An atomically computed code/counter/countdown tuple.
    Ready(CodeSnapshot),
    /// Invalid, unavailable, or not currently computable; no fake digits.
    Invalid(String),
}

/// All display data for one code panel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeView {
    /// Configured duration, used to scale the countdown bar.
    pub period: u64,
    /// Stable original backend record ID.
    pub record: RecordId,
    /// Display label.
    pub label: String,
    /// Exact raw backend path.
    pub source_path: String,
    /// Structural/display context.
    pub context: String,
    /// Current value or validation error.
    pub display: CodeDisplay,
}

struct RuntimeEntry {
    entry: CodeEntry,
    configuration: CodeConfiguration,
    material: Option<Zeroizing<Vec<u8>>>,
    snapshot: Option<CodeSnapshot>,
    error: Option<String>,
}

impl RuntimeEntry {
    fn refresh(&mut self, now: u64) {
        let CodeConfiguration::Valid(configuration) = &self.configuration else {
            self.snapshot = None;
            return;
        };
        let Some(material) = self.material.as_ref() else {
            self.snapshot = None;
            if self.error.is_none() {
                self.error = Some("TOTP material is unavailable".to_string());
            }
            return;
        };
        let cached_boundary = self.snapshot.as_ref().and_then(|current| {
            let period_start = current
                .next_boundary
                .checked_sub(configuration.parameters.period)?;
            ((period_start..current.next_boundary).contains(&now)).then_some(current.next_boundary)
        });
        if let Some(boundary) = cached_boundary {
            if let Some(current) = self.snapshot.as_mut() {
                current.remaining_seconds = boundary - now;
            }
            self.error = None;
            return;
        }
        match totp::snapshot(material.as_slice(), configuration.parameters, now) {
            Ok(snapshot) => {
                self.snapshot = Some(snapshot);
                self.error = None;
            }
            Err(error) => {
                self.snapshot = None;
                self.error = Some(error);
            }
        }
    }
}

/// Shared cache of decoded material and current snapshots.
///
/// No row owns a clock. `tick`, `rebuild` and `copy_value` all receive the same
/// application-supplied Unix time. Decoded seeds are wiped when replaced,
/// cleared, or dropped.
#[derive(Default)]
pub struct CodeRuntime {
    entries: BTreeMap<RecordId, RuntimeEntry>,
}

impl fmt::Debug for CodeRuntime {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CodeRuntime")
            .field("records", &self.entries.len())
            .finish_non_exhaustive()
    }
}

impl CodeRuntime {
    /// Replace the complete index/material generation and compute one snapshot
    /// per record at `now`. Leftover and superseded material is wiped.
    pub fn rebuild(
        &mut self,
        index: &CodeIndex,
        mut material: BTreeMap<RecordId, Vec<u8>>,
        now: u64,
    ) {
        self.clear();
        for (record, entry) in &index.entries {
            let supplied = material.remove(record).map(Zeroizing::new);
            let mut runtime = RuntimeEntry {
                entry: entry.clone(),
                configuration: entry.configuration.clone(),
                material: None,
                snapshot: None,
                error: match &entry.configuration {
                    CodeConfiguration::Valid(_) => None,
                    CodeConfiguration::Invalid(error) => Some(error.clone()),
                },
            };
            if let CodeConfiguration::Valid(configuration) = &entry.configuration {
                match supplied {
                    Some(bytes) => match decode_material(bytes, configuration) {
                        Ok((configuration, decoded)) => {
                            runtime.configuration = CodeConfiguration::Valid(configuration);
                            runtime.material = Some(decoded);
                        }
                        Err(error) => {
                            runtime.configuration = CodeConfiguration::Invalid(error.clone());
                            runtime.error = Some(error);
                        }
                    },
                    None => runtime.error = Some("TOTP material is unavailable".to_string()),
                }
            }
            self.entries.insert(*record, runtime);
        }
        for (_, mut bytes) in material {
            bytes.zeroize();
        }
        self.tick(now);
    }

    /// Recompute every available record at one shared Unix second. A snapshot's
    /// counter, code, remaining seconds and boundary are assigned together.
    pub fn tick(&mut self, now: u64) {
        for runtime in self.entries.values_mut() {
            runtime.refresh(now);
        }
    }

    /// Return a current panel view, including invalid and unavailable records.
    pub fn view(&self, record: RecordId) -> Option<CodeView> {
        let runtime = self.entries.get(&record)?;
        let display = match &runtime.snapshot {
            Some(snapshot) => CodeDisplay::Ready(snapshot.clone()),
            None => CodeDisplay::Invalid(
                runtime
                    .error
                    .clone()
                    .unwrap_or_else(|| "TOTP material is unavailable".to_string()),
            ),
        };
        Some(CodeView {
            period: match &runtime.configuration {
                CodeConfiguration::Valid(config) => config.parameters.period,
                CodeConfiguration::Invalid(_) => 30,
            },
            record: runtime.entry.record,
            label: runtime.entry.label.clone(),
            source_path: runtime.entry.source_path.clone(),
            context: runtime.entry.context.clone(),
            display,
        })
    }

    /// Recompute exactly at the copy's timestamp and return ungrouped digits.
    /// The cached panel snapshot is replaced by the same atomic value.
    pub fn copy_value(&mut self, record: RecordId, now: u64) -> Result<String, String> {
        let runtime = self
            .entries
            .get_mut(&record)
            .ok_or_else(|| "TOTP record is unavailable".to_string())?;
        let CodeConfiguration::Valid(configuration) = &runtime.configuration else {
            let error = runtime
                .error
                .clone()
                .unwrap_or_else(|| "TOTP configuration is invalid".to_string());
            runtime.snapshot = None;
            return Err(error);
        };
        let parameters = configuration.parameters;
        let Some(material) = runtime.material.as_ref() else {
            let error = runtime
                .error
                .clone()
                .unwrap_or_else(|| "TOTP material is unavailable".to_string());
            runtime.snapshot = None;
            return Err(error);
        };
        match totp::snapshot(material.as_slice(), parameters, now) {
            Ok(snapshot) => {
                let code = snapshot.code.clone();
                runtime.snapshot = Some(snapshot);
                runtime.error = None;
                Ok(code)
            }
            Err(error) => {
                runtime.snapshot = None;
                runtime.error = Some(error.clone());
                Err(error)
            }
        }
    }

    /// Remove every snapshot and decoded seed. `Zeroizing` also wipes material
    /// when the runtime itself is dropped.
    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

impl Drop for CodeRuntime {
    fn drop(&mut self) {
        self.clear();
    }
}

fn is_otpauth(material: &[u8]) -> bool {
    std::str::from_utf8(material)
        .ok()
        .map(str::trim)
        .is_some_and(|text| {
            text.as_bytes()
                .get(..10)
                .is_some_and(|scheme| scheme.eq_ignore_ascii_case(b"otpauth://"))
        })
}

fn decode_material(
    material: Zeroizing<Vec<u8>>,
    discovered: &TokenConfig,
) -> Result<(TokenConfig, Zeroizing<Vec<u8>>), String> {
    if is_otpauth(&material) {
        let parsed = parse_otpauth(material.as_slice())?;
        let decoded = totp::decode_base32(parsed.secret.as_slice())?;
        return Ok((
            TokenConfig {
                encoding: TokenEncoding::Base32,
                parameters: parsed.parameters,
            },
            decoded,
        ));
    }

    match &discovered.encoding {
        TokenEncoding::Raw => Ok((discovered.clone(), material)),
        TokenEncoding::Base32 => {
            let decoded = totp::decode_base32(material.as_slice())?;
            Ok((discovered.clone(), decoded))
        }
    }
}

struct ParsedUri {
    secret: Zeroizing<Vec<u8>>,
    parameters: TokenParameters,
}

fn parse_otpauth(material: &[u8]) -> Result<ParsedUri, String> {
    let text = std::str::from_utf8(material)
        .map_err(|_| "otpauth URI is not UTF-8".to_string())?
        .trim();
    let bytes = text.as_bytes();
    if bytes.len() < 10 || !bytes[..10].eq_ignore_ascii_case(b"otpauth://") {
        return Err("token URI must use otpauth://".to_string());
    }
    let rest = &text[10..];
    let (head, query) = rest
        .split_once('?')
        .ok_or_else(|| "otpauth URI has no query string".to_string())?;
    let authority = head.split('/').next().unwrap_or("");
    if authority.eq_ignore_ascii_case("hotp") {
        return Err("HOTP counter-based codes are not supported".to_string());
    }
    if !authority.eq_ignore_ascii_case("totp") {
        return Err("otpauth URI must use the totp type".to_string());
    }

    let mut secret: Option<Zeroizing<Vec<u8>>> = None;
    let mut algorithm = None;
    let mut digits = None;
    let mut period = None;
    let mut origin = None;
    for pair in query.split('&') {
        let (key, value) = pair
            .split_once('=')
            .ok_or_else(|| "otpauth URI has a malformed query parameter".to_string())?;
        let key = percent_decode(key)?;
        let value = percent_decode(value)?;
        if key.eq_ignore_ascii_case(b"secret") {
            if secret.is_some() {
                return Err("duplicate secret parameter".to_string());
            }
            secret = Some(value);
        } else if key.eq_ignore_ascii_case(b"algorithm") {
            let parsed = if value.eq_ignore_ascii_case(b"SHA1") {
                Algorithm::Sha1
            } else if value.eq_ignore_ascii_case(b"SHA256") {
                Algorithm::Sha256
            } else if value.eq_ignore_ascii_case(b"SHA512") {
                Algorithm::Sha512
            } else {
                return Err("unsupported otpauth algorithm".to_string());
            };
            set_once(&mut algorithm, parsed, "algorithm")?;
        } else if key.eq_ignore_ascii_case(b"digits") {
            let parsed = parse_decimal(&value, "digits")?;
            if !(6..=10).contains(&parsed) {
                return Err("TOTP digits must be between 6 and 10".to_string());
            }
            let parsed =
                u32::try_from(parsed).map_err(|_| "TOTP digits are too large".to_string())?;
            set_once(&mut digits, parsed, "digits")?;
        } else if key.eq_ignore_ascii_case(b"period") {
            let parsed = parse_decimal(&value, "period")?;
            if parsed == 0 {
                return Err("TOTP period must be greater than zero".to_string());
            }
            set_once(&mut period, parsed, "period")?;
        } else if key.eq_ignore_ascii_case(b"origin") || key.eq_ignore_ascii_case(b"t0") {
            let parsed = parse_decimal(&value, "origin")?;
            set_once(&mut origin, parsed, "origin")?;
        } else if key.eq_ignore_ascii_case(b"counter") {
            return Err("HOTP counter parameters are not valid for TOTP".to_string());
        }
        // Issuer and other extension parameters do not affect derivation.
    }
    let secret = secret.ok_or_else(|| "otpauth URI has no secret parameter".to_string())?;
    Ok(ParsedUri {
        secret,
        parameters: TokenParameters {
            algorithm: algorithm.unwrap_or(Algorithm::Sha1),
            digits: digits.unwrap_or(totp::DIGITS),
            period: period.unwrap_or(totp::STEP_SECS),
            origin: origin.unwrap_or(0),
        },
    })
}

fn set_once<T: PartialEq>(slot: &mut Option<T>, value: T, name: &str) -> Result<(), String> {
    if let Some(previous) = slot.as_ref() {
        if previous == &value {
            return Err(format!("duplicate {name} parameter"));
        }
        return Err(format!("conflicting {name} parameters"));
    }
    *slot = Some(value);
    Ok(())
}

fn parse_decimal(value: &[u8], name: &str) -> Result<u64, String> {
    if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
        return Err(format!(
            "otpauth {name} must be an unsigned decimal integer"
        ));
    }
    let text =
        std::str::from_utf8(value).map_err(|_| format!("otpauth {name} is not valid UTF-8"))?;
    text.parse::<u64>()
        .map_err(|_| format!("otpauth {name} is outside the supported range"))
}

fn percent_decode(text: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let bytes = text.as_bytes();
    let mut decoded = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut index = 0usize;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                if index + 2 >= bytes.len() {
                    return Err("otpauth URI has truncated percent encoding".to_string());
                }
                let high = hex_value(bytes[index + 1])
                    .ok_or_else(|| "otpauth URI has invalid percent encoding".to_string())?;
                let low = hex_value(bytes[index + 2])
                    .ok_or_else(|| "otpauth URI has invalid percent encoding".to_string())?;
                decoded.push((high << 4) | low);
                index += 3;
            }
            b'+' => {
                decoded.push(b' ');
                index += 1;
            }
            byte => {
                decoded.push(byte);
                index += 1;
            }
        }
    }
    Ok(decoded)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use crate::ui::passwords::contracts::VaultItemType;
    use crate::ui::passwords::hierarchy::{HierarchyNode, RootMappings, VaultKey};

    const RFC_SECRET: &[u8] = b"12345678901234567890";
    const RFC_SECRET_B32: &[u8] = b"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    fn item(id: RecordId, title: &str) -> VaultItem {
        let mut item = VaultItem::draft(VaultItemType::Secret, title);
        item.id = id;
        item
    }

    fn runtime_for(title: &str, material: Option<&[u8]>, now: u64) -> CodeRuntime {
        let index = CodeIndex::discover(&[item(1, title)], &Hierarchy::default());
        let mut bytes = BTreeMap::new();
        if let Some(material) = material {
            bytes.insert(1, material.to_vec());
        }
        let mut runtime = CodeRuntime::default();
        runtime.rebuild(&index, bytes, now);
        runtime
    }

    fn ready(runtime: &CodeRuntime, record: RecordId) -> CodeSnapshot {
        match runtime.view(record).unwrap().display {
            CodeDisplay::Ready(snapshot) => snapshot,
            CodeDisplay::Invalid(error) => panic!("expected ready code, got {error}"),
        }
    }

    fn invalid(runtime: &CodeRuntime, record: RecordId) -> String {
        match runtime.view(record).unwrap().display {
            CodeDisplay::Invalid(error) => error,
            CodeDisplay::Ready(snapshot) => panic!("expected invalid code, got {snapshot:?}"),
        }
    }

    fn private_hierarchy() -> Hierarchy {
        let id = NodeId("named:Private:Private".to_string());
        Hierarchy {
            nodes: vec![HierarchyNode {
                id: id.clone(),
                label: "Private".to_string(),
                parent: None,
                children: Vec::new(),
                record: None,
                source_path: Some("Private".to_string()),
                vault: VaultKey::Named("Private".to_string()),
                virtual_node: false,
                direct_records: 0,
                recursive_records: 1,
                direct_folders: 0,
            }],
            roots: vec![id],
            vaults: Vec::new(),
            record_nodes: BTreeMap::new(),
        }
    }

    #[test]
    fn discovery_recognizes_complete_segments_aliases_and_legacy_names() {
        let items = vec![
            item(1, "totp/account"),
            item(2, "account/totp32"),
            item(3, "totp32/Private/account"),
            item(4, "topt/account"),
            item(5, "account/topt"),
            item(6, "vpn-totp32"),
            item(7, "plain"),
            item(8, "topt32/account"),
            item(9, "Account/TOTP"),
        ];
        let index = CodeIndex::discover(&items, &Hierarchy::default());
        assert_eq!(index.entries.len(), 3);
        let aliases = BTreeSet::from(["topt".to_string()]);
        let index = CodeIndex::discover_with_aliases(&items, &Hierarchy::default(), &aliases);
        assert_eq!(index.entries.len(), 5);
        for (id, encoding) in [
            (1, TokenEncoding::Raw),
            (2, TokenEncoding::Base32),
            (3, TokenEncoding::Base32),
            (4, TokenEncoding::Raw),
            (5, TokenEncoding::Raw),
        ] {
            assert_eq!(
                index.entries[&id].configuration,
                CodeConfiguration::Valid(TokenConfig {
                    encoding,
                    parameters: TokenParameters::default(),
                })
            );
        }
        for excluded in [6, 7, 8, 9] {
            assert!(!index.entries.contains_key(&excluded));
        }
        assert_eq!(index.entries[&1].label, "account");
        assert_eq!(index.entries[&2].label, "account");
        assert_eq!(index.entries[&3].source_path, "totp32/Private/account");
        assert_eq!(index.entries[&3].context, "Private");
    }

    #[test]
    fn reserved_namespaces_conflicts_and_duplicate_records_remain_visible() {
        let items = vec![
            item(1, "totp"),
            item(2, "totp32"),
            item(3, "topt"),
            item(4, "totp/account/totp32"),
            item(5, "Private/GitHub/totp32"),
            item(6, "Private/GitHub/totp32"),
            item(7, "totp/account/totp"),
        ];
        let index = CodeIndex::discover_with_aliases(
            &items,
            &Hierarchy::default(),
            &BTreeSet::from(["topt".to_string()]),
        );
        assert_eq!(index.entries.len(), 7);
        for id in [1, 2, 3, 7] {
            assert!(matches!(
                index.entries[&id].configuration,
                CodeConfiguration::Valid(_)
            ));
        }
        assert!(matches!(
            index.entries[&4].configuration,
            CodeConfiguration::Invalid(_)
        ));
        assert_eq!(index.entries[&5].label, index.entries[&6].label);
        assert_eq!(index.entries[&5].source_path, index.entries[&6].source_path);
        assert_ne!(index.entries[&5].record, index.entries[&6].record);
        let runtime = runtime_for("totp/account/totp32", None, 59);
        assert!(invalid(&runtime, 1).contains("conflicting"));
    }

    #[test]
    fn raw_base32_and_uri_material_generate_rfc_codes() {
        let items = vec![
            item(1, "raw/totp"),
            item(2, "base/totp32"),
            item(3, "uri/totp"),
        ];
        let index = CodeIndex::discover(&items, &Hierarchy::default());
        let mut material = BTreeMap::new();
        material.insert(1, RFC_SECRET.to_vec());
        material.insert(2, RFC_SECRET_B32.to_vec());
        material.insert(
            3,
            b"otpauth://totp/GitHub?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA&algorithm=SHA256&digits=8&period=30".to_vec(),
        );
        let mut runtime = CodeRuntime::default();
        runtime.rebuild(&index, material, 59);
        assert_eq!(ready(&runtime, 1).code, "287082");
        assert_eq!(ready(&runtime, 2).code, "287082");
        assert_eq!(ready(&runtime, 3).code, "46119246");
        assert_eq!(
            runtime.entries[&3].configuration,
            CodeConfiguration::Valid(TokenConfig {
                encoding: TokenEncoding::Base32,
                parameters: TokenParameters {
                    algorithm: Algorithm::Sha256,
                    digits: 8,
                    period: 30,
                    origin: 0,
                },
            })
        );
    }

    #[test]
    fn uri_percent_decoding_and_nondefault_origin_are_applied() {
        let runtime = runtime_for(
            "account/totp",
            Some(b"OtPaUtH://ToTp/account?secret=%47EZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=60&origin=30&algorithm=SHA1"),
            90,
        );
        let snapshot = ready(&runtime, 1);
        assert_eq!(
            runtime.entries[&1].configuration,
            CodeConfiguration::Valid(TokenConfig {
                encoding: TokenEncoding::Base32,
                parameters: TokenParameters {
                    algorithm: Algorithm::Sha1,
                    digits: 8,
                    period: 60,
                    origin: 30,
                },
            })
        );
        assert_eq!(snapshot.counter, 1);
        assert_eq!(snapshot.code, "94287082");
        assert_eq!(snapshot.remaining_seconds, 60);
        assert_eq!(snapshot.next_boundary, 150);
    }

    #[test]
    fn invalid_conflicting_and_hotp_configurations_never_fabricate_codes() {
        let cases: &[(&str, &[u8], &str)] = &[
            (
                "hotp/totp",
                b"otpauth://hotp/account?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
                "HOTP",
            ),
            (
                "conflict/totp",
                b"otpauth://totp/a?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=6&digits=8",
                "conflicting",
            ),
            (
                "duplicate/totp",
                b"otpauth://totp/a?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&period=30&period=30",
                "duplicate",
            ),
            (
                "percent/totp",
                b"otpauth://totp/a?secret=GEZDGNBV%ZZ",
                "percent",
            ),
            (
                "period/totp",
                b"otpauth://totp/a?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&period=0",
                "period",
            ),
            (
                "algorithm/totp",
                b"otpauth://totp/a?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=MD5",
                "algorithm",
            ),
            (
                "digits/totp",
                b"otpauth://totp/a?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=0",
                "digits",
            ),
            (
                "counter/totp",
                b"otpauth://totp/a?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0",
                "HOTP",
            ),
            ("secret/totp", b"otpauth://totp/a?digits=6", "secret"),
            ("base/totp32", b"not base32!", "base32"),
            ("empty/totp", b"", "empty"),
            ("missing/totp", b"does not matter", "unavailable"),
        ];
        for (title, bytes, expected) in cases {
            let material = (*title != "missing/totp").then_some(*bytes);
            let runtime = runtime_for(title, material, 59);
            let error = invalid(&runtime, 1);
            assert!(error.contains(*expected), "{title}: {error}");
        }
    }

    #[test]
    fn rollover_clock_reversal_copy_at_boundary_and_clear_are_consistent() {
        let mut runtime = runtime_for("account/totp", Some(RFC_SECRET), 59);
        let before = ready(&runtime, 1);
        assert_eq!(before.code, "287082");
        assert_eq!(before.remaining_seconds, 1);
        assert_eq!(before.next_boundary, 60);

        runtime.tick(60);
        let after = ready(&runtime, 1);
        assert_eq!(after.code, "359152");
        assert_eq!(after.counter, 2);
        assert_eq!(after.remaining_seconds, 30);
        assert_eq!(after.next_boundary, 90);

        runtime.tick(59);
        assert_eq!(ready(&runtime, 1), before);
        runtime.tick(58);
        let earlier = ready(&runtime, 1);
        assert_eq!(earlier.code, before.code);
        assert_eq!(earlier.counter, before.counter);
        assert_eq!(earlier.remaining_seconds, 2);
        assert_eq!(earlier.next_boundary, 60);

        assert_eq!(runtime.copy_value(1, 60).unwrap(), "359152");
        assert_eq!(ready(&runtime, 1), after);
        assert_eq!(runtime.copy_value(1, 60).unwrap(), "359152");

        runtime.clear();
        assert!(runtime.view(1).is_none());
        assert!(runtime.copy_value(1, 60).is_err());
    }

    #[test]
    fn structural_linkage_uses_exact_paths_and_stable_record_ids() {
        let mut hierarchy = private_hierarchy();
        let index = CodeIndex::discover(&[item(7, "totp32/Private/GitHub")], &hierarchy);
        let entry = &index.entries[&7];
        assert_eq!(entry.record, 7);
        assert_eq!(entry.label, "GitHub");
        assert_eq!(entry.source_path, "totp32/Private/GitHub");
        assert_eq!(entry.context, "Private");
        assert_eq!(entry.container, hierarchy.roots.first().cloned());

        // The projected association is authoritative and can disambiguate what
        // an exact-path fallback cannot.
        let parent = hierarchy.nodes[0].id.clone();
        let code_node = NodeId("code:7".to_string());
        hierarchy.nodes.push(HierarchyNode {
            id: code_node.clone(),
            label: "Projected GitHub".to_string(),
            parent: Some(parent.clone()),
            children: Vec::new(),
            record: Some(7),
            source_path: Some("totp32/Private/GitHub".to_string()),
            vault: VaultKey::Named("Private".to_string()),
            virtual_node: false,
            direct_records: 1,
            recursive_records: 1,
            direct_folders: 0,
        });
        hierarchy
            .nodes
            .sort_by(|left, right| left.id.cmp(&right.id));
        hierarchy.record_nodes.insert(7, code_node);
        let projected = CodeIndex::discover(&[item(7, "totp32/Private/GitHub")], &hierarchy);
        assert_eq!(projected.entries[&7].label, "GitHub");
        assert_eq!(projected.entries[&7].container, Some(parent));
    }

    #[test]
    fn imported_code_links_to_the_structural_account_container() {
        let items = vec![
            item(1, "Private/GitHub/password"),
            item(7, "totp32/Private/GitHub"),
        ];
        let hierarchy = Hierarchy::project(&items, &RootMappings::default());
        let index = CodeIndex::discover(&items, &hierarchy);
        let code_node = hierarchy.node(&hierarchy.record_nodes[&7]).unwrap();
        let password_node = hierarchy.node(&hierarchy.record_nodes[&1]).unwrap();
        assert_eq!(index.entries[&7].label, "GitHub");
        assert_eq!(index.entries[&7].source_path, "totp32/Private/GitHub");
        assert_eq!(index.entries[&7].container, code_node.parent);
        assert_eq!(code_node.parent, password_node.parent);
        assert_eq!(index.entries[&7].context, "GitHub");
        assert!(
            !hierarchy
                .nodes
                .iter()
                .any(|node| node.vault == VaultKey::Named("totp32".to_string()))
        );
    }

    #[test]
    fn ambiguous_parent_paths_do_not_link_by_label_alone() {
        let mut hierarchy = private_hierarchy();
        let mut duplicate = hierarchy.nodes[0].clone();
        duplicate.id = NodeId("named:Other:Private".to_string());
        duplicate.vault = VaultKey::Named("Other".to_string());
        hierarchy.nodes.push(duplicate);
        let index = CodeIndex::discover(&[item(7, "totp32/Private/GitHub")], &hierarchy);
        assert_eq!(index.entries[&7].container, None);
        assert_eq!(index.entries[&7].context, "Private");
    }

    #[test]
    fn clock_before_origin_is_invalid_until_the_shared_tick_reaches_it() {
        let mut runtime = runtime_for(
            "account/totp",
            Some(b"otpauth://totp/a?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&origin=60"),
            59,
        );
        assert!(invalid(&runtime, 1).contains("before"));
        runtime.tick(60);
        assert_eq!(ready(&runtime, 1).code, "755224");
    }
}
