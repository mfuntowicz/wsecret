//! Protected persistence for reviewable root mappings.
//!
//! Values are stored under the current user's registry hive using the same
//! mechanism as the session autostart preference. The value name is an opaque
//! store fingerprint; the encoded value contains no delimiter-based escaping
//! ambiguity and never appears in logs or plaintext configuration files.

use std::collections::BTreeMap;
use std::path::Path;

use super::hierarchy::{RootMapping, RootMappings, VaultKey};

const REGISTRY_KEY: &str = r"Software\wsecret\RootMappings";
const VERSION: &str = "v1";

fn fingerprint(path: &Path) -> String {
    let mut hash = 0xcbf29ce484222325u64;
    for byte in path.to_string_lossy().as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{hash:016x}")
}

fn hex_encode(value: &str) -> String {
    let mut output = String::with_capacity(value.len() * 2);
    for byte in value.as_bytes() {
        output.push_str(&format!("{byte:02x}"));
    }
    output
}

fn hex_decode(value: &str) -> Result<String, String> {
    if !value.len().is_multiple_of(2) {
        return Err("a mapping contains truncated hexadecimal data".to_string());
    }
    fn nibble(value: u8) -> Result<u8, String> {
        match value {
            b'0'..=b'9' => Ok(value - b'0'),
            b'a'..=b'f' => Ok(value - b'a' + 10),
            b'A'..=b'F' => Ok(value - b'A' + 10),
            _ => Err("a mapping contains invalid hexadecimal data".to_string()),
        }
    }
    let source = value.as_bytes();
    let mut bytes = Vec::with_capacity(source.len() / 2);
    for index in (0..source.len()).step_by(2) {
        bytes.push((nibble(source[index])? << 4) | nibble(source[index + 1])?);
    }
    String::from_utf8(bytes).map_err(|_| "a mapping contains invalid UTF-8".to_string())
}

/// Versioned, binary-safe mapping encoding. Every line is one exact root:
/// `hex(root)=D` for virtual Default or `hex(root)=V:hex(vault)` for a named vault.
pub fn encode(mappings: &RootMappings) -> String {
    let mut output = format!("{VERSION}\n");
    for mapping in mappings.branches.values() {
        output.push_str(&hex_encode(&mapping.root));
        match &mapping.vault {
            VaultKey::Default => output.push_str("=D\n"),
            VaultKey::Named(vault) => {
                output.push_str("=V:");
                output.push_str(&hex_encode(vault));
                output.push('\n');
            }
        }
    }
    output
}

pub fn decode(text: &str) -> Result<RootMappings, String> {
    let mut lines = text.lines();
    if lines.next() != Some(VERSION) {
        return Err("the stored mapping version is unsupported".to_string());
    }
    let mut mappings = RootMappings::default();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (root, target) = line
            .split_once('=')
            .ok_or_else(|| "a stored mapping is malformed".to_string())?;
        let root = hex_decode(root)?;
        let vault = match target.split_once(':') {
            Some(("V", vault)) => VaultKey::Named(hex_decode(vault)?),
            _ if target == "D" => VaultKey::Default,
            _ => return Err("a stored mapping has an unknown vault target".to_string()),
        };
        mappings.branches.insert(
            root.clone(),
            RootMapping {
                root,
                vault,
                explicit: true,
            },
        );
    }
    Ok(mappings)
}

/// Load mappings for one encrypted store. Missing preferences mean automatic
/// branch proposals, not a literal Default path prefix.
pub fn load(path: &Path) -> Result<RootMappings, String> {
    let value = wsecret_ops::preferences::read_string(REGISTRY_KEY, &fingerprint(path))
        .map_err(|error| error.to_string())?;
    match value {
        Some(value) => decode(&value),
        None => Ok(RootMappings {
            branches: BTreeMap::new(),
        }),
    }
}

/// Persist corrected mappings without renaming any source record.
pub fn save(path: &Path, mappings: &RootMappings) -> Result<(), String> {
    wsecret_ops::preferences::write_string(REGISTRY_KEY, &fingerprint(path), &encode(mappings))
        .map_err(|error| error.to_string())
}

/// Return a store to deterministic automatic branch proposals.
pub fn clear(path: &Path) -> Result<(), String> {
    wsecret_ops::preferences::delete_string(REGISTRY_KEY, &fingerprint(path))
        .map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mappings() -> RootMappings {
        let mut mappings = RootMappings::default();
        for (root, vault) in [
            ("GitHub", VaultKey::Default),
            ("Private", VaultKey::Named("Private".to_string())),
            ("Default", VaultKey::Named("Default".to_string())),
            ("équipe/研究", VaultKey::Named("Shared/チーム".to_string())),
        ] {
            mappings.branches.insert(
                root.to_string(),
                RootMapping {
                    root: root.to_string(),
                    vault,
                    explicit: true,
                },
            );
        }
        mappings
    }

    #[test]
    fn mapping_round_trip_preserves_identity_case_unicode_and_default_collision() {
        let original = mappings();
        let decoded = decode(&encode(&original)).expect("mapping round trip");
        assert_eq!(decoded, original);
        assert!(decoded.branches["GitHub"].explicit);
        assert_eq!(
            decoded.branches["Default"].vault,
            VaultKey::Named("Default".to_string())
        );
        assert_ne!(
            decoded.branches["GitHub"].vault,
            decoded.branches["Default"].vault
        );
    }

    #[test]
    fn malformed_preferences_are_rejected_without_partial_mappings() {
        for invalid in [
            "",
            "v2\n",
            "v1\nnot-hex=D\n",
            "v1\n4142=X\n",
            "v1\n0=D\n",
            "v1\nff=D\n",
        ] {
            assert!(decode(invalid).is_err(), "accepted {invalid:?}");
        }
    }

    #[test]
    fn fingerprints_do_not_contain_store_paths() {
        let name = fingerprint(Path::new(r"C:\Users\Private Account\vault.secret"));
        assert_eq!(name.len(), 16);
        assert!(name.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(!name.contains("Private Account"));
    }
}
