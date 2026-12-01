//! Platform adapters and the real encrypted-store backing for Passwords.
//! Secret-bearing values have redacted `Debug` implementations and are wiped on lock.

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use wsecret_core::Zeroizing;

use crate::vault::Session;

use super::codes::{CodeConfiguration, CodeIndex};
use super::hierarchy::RecordId;

use crate::ui::passwords::contracts::{
    Collection, StoreError, StoreEvent, VaultItem, VaultItemId, VaultItemType, VaultStore,
    WebsiteService,
};

/// A Passwords-model view over the real wsecret encrypted store.
///
/// The file format stores only a name and secret bytes. UI-only metadata such as
/// usernames, websites and favourites remains in memory for this session; no
/// second plaintext metadata file is invented.
pub struct RealVaultStore {
    path: PathBuf,
    session: Option<Arc<Session>>,
    items: Vec<VaultItem>,
    events: Vec<StoreEvent>,
}

impl fmt::Debug for RealVaultStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RealVaultStore")
            .field("path", &self.path)
            .field("items", &self.items.len())
            .field("unlocked", &self.session.is_some())
            .finish()
    }
}

const FAVORITES_KEY: &str = r"Software\wsecret\Favorites";
fn favorite_key(path: &std::path::Path, id: VaultItemId) -> String {
    let path = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    format!(
        "{:016x}-{id:016x}",
        stable_id(&path.to_string_lossy().to_lowercase())
    )
}
impl RealVaultStore {
    pub fn locked(path: PathBuf) -> Self {
        Self {
            path,
            session: None,
            items: Vec::new(),
            events: Vec::new(),
        }
    }

    /// Unlock and decrypt entries on the caller's background thread.
    pub fn open(path: PathBuf, passphrase: Vec<u8>) -> Result<Self, String> {
        let passphrase = Zeroizing::new(passphrase);
        let session = crate::vault::unlock(&path, passphrase.as_slice())?;
        Self::from_session(session)
    }

    /// Load a session from either passphrase or Windows Hello unlock.
    pub fn from_session(session: Session) -> Result<Self, String> {
        let path = session.path().to_path_buf();
        let listing = crate::vault::list(&session)?;
        let mut opened = Self {
            path,
            session: None,
            items: Vec::with_capacity(listing.names.len()),
            events: Vec::new(),
        };
        for name in listing.names {
            let secret = crate::vault::secret_for(&session, &name)?;
            let mut display = secret.to_display_string();
            opened
                .items
                .push(Self::item_from_secret(&name, std::mem::take(&mut *display)));
        }
        for item in &mut opened.items {
            item.is_favorite = wsecret_ops::preferences::read_string(
                FAVORITES_KEY,
                &favorite_key(&opened.path, item.id),
            )
            .map_err(|error| format!("Could not load favorites: {error}"))?
            .as_deref()
                == Some("1");
        }
        opened.session = Some(Arc::new(session));
        Ok(opened)
    }

    /// Commit a new or edited item to the encrypted file on a background thread.
    pub fn commit(session: Arc<Session>, mut item: VaultItem) -> Result<VaultItem, String> {
        item.title = item.title.trim().to_string();
        let mut secret = Zeroizing::new(std::mem::take(&mut item.dummy_password));
        let mut notes = Zeroizing::new(std::mem::take(&mut item.notes));
        if item.title.is_empty() {
            return Err("Title is required.".to_string());
        }
        let is_new = item.id == 0;
        let now = SystemTime::now();
        if is_new {
            crate::vault::insert_password_entry(&session, &item.title, secret.as_bytes())?;
            item.created_at = now;
            item.created_at_known = true;
            item.usage_history_known = true;
        } else {
            let old_name = crate::vault::list(&session)?
                .names
                .into_iter()
                .find(|name| stable_id(name) == item.id)
                .ok_or_else(|| {
                    "That entry no longer exists; unlock and refresh the vault.".to_string()
                })?;
            let original = crate::vault::secret_bytes(&session, &old_name)?;
            let stored_value = if std::str::from_utf8(original.as_slice()).is_ok() {
                secret.as_bytes()
            } else {
                let displayed = String::from_utf8_lossy(original.as_slice());
                if secret.as_str() != displayed.as_ref() {
                    return Err(
                        "binary secrets cannot be edited in Passwords; rename without changing \
                         the value, or use `wsecret update` from the CLI"
                            .to_string(),
                    );
                }
                original.as_slice()
            };
            crate::vault::replace_password_entry(&session, &old_name, &item.title, stored_value)?;
        }
        item.id = stable_id(&item.title);
        if item.is_favorite {
            wsecret_ops::preferences::write_string(
                FAVORITES_KEY,
                &favorite_key(session.path(), item.id),
                "1",
            )
            .map_err(|error| {
                format!("Entry saved, but its favorite could not be saved: {error}")
            })?;
        }
        item.last_modified_at = now;
        item.last_modified_at_known = true;
        item.collection = collection_for_name(&item.title);
        item.dummy_password = std::mem::take(&mut *secret);
        item.notes = std::mem::take(&mut *notes);
        Ok(item)
    }

    fn item_from_secret(name: &str, secret: String) -> VaultItem {
        VaultItem {
            id: stable_id(name),
            item_type: VaultItemType::Secret,
            title: name.to_string(),
            username: String::new(),
            website: String::new(),
            dummy_password: secret,
            notes: String::new(),
            collection: collection_for_name(name),
            is_favorite: false,
            has_passkey: false,
            created_at: UNIX_EPOCH,
            created_at_known: false,
            last_used_at: None,
            usage_history_known: false,
            last_modified_at: UNIX_EPOCH,
            last_modified_at_known: false,
        }
    }

    fn connection(&self) -> Result<Arc<Session>, StoreError> {
        self.session
            .clone()
            .ok_or_else(|| StoreError::Other("Unlock the vault first.".to_string()))
    }
}

/// Fetch original token material for valid code entries on a background thread.
/// Each result is independent and wiped if a stale generation drops it.
pub fn load_code_material(
    session: &Arc<Session>,
    index: &CodeIndex,
) -> BTreeMap<RecordId, Result<Zeroizing<Vec<u8>>, String>> {
    let mut material = BTreeMap::new();
    for entry in index.entries.values() {
        if matches!(entry.configuration, CodeConfiguration::Valid(_)) {
            let result = crate::vault::secret_bytes(session, &entry.source_path);
            material.insert(entry.record, result);
        }
    }
    material
}

impl Drop for RealVaultStore {
    fn drop(&mut self) {
        for item in &mut self.items {
            wsecret_core::Zeroize::zeroize(&mut item.dummy_password);
            wsecret_core::Zeroize::zeroize(&mut item.notes);
        }
    }
}

impl VaultStore for RealVaultStore {
    fn items(&self) -> &[VaultItem] {
        &self.items
    }

    fn add(&mut self, item: VaultItem) -> Result<VaultItem, StoreError> {
        let session = self.connection()?;
        let previous_id = item.id;
        let committed = Self::commit(session, item).map_err(StoreError::Other)?;
        self.merge_item(previous_id, committed.clone());
        Ok(committed)
    }

    fn update(&mut self, item: VaultItem) -> Result<(), StoreError> {
        let session = self.connection()?;
        let previous_id = item.id;
        let committed = Self::commit(session, item).map_err(StoreError::Other)?;
        self.merge_item(previous_id, committed);
        Ok(())
    }

    fn merge_item(&mut self, previous_id: VaultItemId, item: VaultItem) {
        let mut event_item = item.clone();
        wsecret_core::Zeroize::zeroize(&mut event_item.dummy_password);
        wsecret_core::Zeroize::zeroize(&mut event_item.notes);
        if let Some(index) = (previous_id != 0)
            .then(|| {
                self.items
                    .iter()
                    .position(|existing| existing.id == previous_id)
            })
            .flatten()
        {
            self.events.push(StoreEvent::Updated(event_item));
            wsecret_core::Zeroize::zeroize(&mut self.items[index].dummy_password);
            wsecret_core::Zeroize::zeroize(&mut self.items[index].notes);
            self.items[index] = item;
        } else {
            self.events.push(StoreEvent::Added(event_item));
            self.items.push(item);
        }
    }

    fn set_favorite(&mut self, id: VaultItemId, value: bool) -> Result<(), StoreError> {
        let item = self
            .items
            .iter_mut()
            .find(|item| item.id == id)
            .ok_or(StoreError::NotFound(id))?;
        wsecret_ops::preferences::write_string(
            FAVORITES_KEY,
            &favorite_key(&self.path, id),
            if value { "1" } else { "0" },
        )
        .map_err(|error| StoreError::Other(format!("Could not save favorite: {error}")))?;
        item.is_favorite = value;
        self.events.push(StoreEvent::FavoriteChanged {
            id,
            is_favorite: value,
        });
        Ok(())
    }

    fn mark_used(&mut self, id: VaultItemId, at: SystemTime) -> Result<(), StoreError> {
        let item = self
            .items
            .iter_mut()
            .find(|item| item.id == id)
            .ok_or(StoreError::NotFound(id))?;
        item.last_used_at = Some(at);
        item.usage_history_known = true;
        self.events.push(StoreEvent::Used { id, at });
        Ok(())
    }

    fn drain_events(&mut self) -> Vec<StoreEvent> {
        std::mem::take(&mut self.events)
    }

    fn real_path(&self) -> Option<PathBuf> {
        Some(self.path.clone())
    }

    fn real_connection(&self) -> Option<Arc<Session>> {
        self.session.clone()
    }
}

fn stable_id(name: &str) -> VaultItemId {
    let mut hash = 0xcbf29ce484222325u64;
    for byte in name.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    if hash == 0 {
        1
    } else {
        hash
    }
}

fn collection_for_name(name: &str) -> Collection {
    if name
        .split(['/', '\\'])
        .next()
        .is_some_and(|part| part.eq_ignore_ascii_case("work"))
    {
        Collection::Work
    } else {
        Collection::Personal
    }
}

#[derive(Debug, Default)]
pub struct SystemWebsite;

struct WebsiteAddress<'a> {
    value: &'a str,
    host: &'a str,
    has_scheme: bool,
}

impl<'a> WebsiteAddress<'a> {
    fn parse(value: &'a str) -> Option<Self> {
        let value = value.trim();
        if value
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '\\' | '"' | '<' | '>'))
        {
            return None;
        }
        let scheme_prefix = ["https://", "http://"].into_iter().find(|scheme| {
            value
                .get(..scheme.len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(scheme))
        });
        let rest = scheme_prefix.map_or(value, |prefix| &value[prefix.len()..]);
        let authority = rest.split(['/', '?', '#']).next()?;
        let (host, port) = if let Some(ipv6) = authority.strip_prefix('[') {
            let (literal, suffix) = ipv6.split_once(']')?;
            literal.parse::<std::net::Ipv6Addr>().ok()?;
            let port = if suffix.is_empty() {
                None
            } else {
                Some(suffix.strip_prefix(':')?)
            };
            (literal, port)
        } else {
            let (host, port) = authority
                .split_once(':')
                .map_or((authority, None), |(host, port)| (host, Some(port)));
            if host.is_empty()
                || host.len() > 253
                || host.split('.').any(|label| {
                    label.is_empty()
                        || label.len() > 63
                        || label.starts_with('-')
                        || label.ends_with('-')
                        || !label.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
                })
                // A scheme-less single label can instead be an arbitrary URI
                // scheme with a port-like payload. Require explicit HTTP(S).
                || (scheme_prefix.is_none() && !host.contains('.'))
            {
                return None;
            }
            (host, port)
        };
        if let Some(port) = port {
            if port.is_empty()
                || !port.bytes().all(|c| c.is_ascii_digit())
                || port.parse::<u16>().is_err()
            {
                return None;
            }
        }
        Some(Self {
            value,
            host,
            has_scheme: scheme_prefix.is_some(),
        })
    }
}

pub(super) fn website_host(value: &str) -> Option<&str> {
    WebsiteAddress::parse(value).map(|address| address.host)
}

impl SystemWebsite {
    pub(super) fn can_open(website: &str) -> bool {
        WebsiteAddress::parse(website).is_some()
    }
}

impl WebsiteService for SystemWebsite {
    fn open_website(&mut self, website: &str) -> Result<(), String> {
        let address = WebsiteAddress::parse(website)
            .ok_or_else(|| "This item has no valid website.".to_string())?;
        launch_website(address)
    }
}

#[cfg(windows)]
fn launch_website(address: WebsiteAddress<'_>) -> Result<(), String> {
    let prefix = if address.has_scheme { "" } else { "https://" };
    if super::sys::shell_open(prefix, address.value) {
        Ok(())
    } else {
        Err("Could not open the website in the default browser.".to_string())
    }
}

#[cfg(not(windows))]
fn launch_website(_address: WebsiteAddress<'_>) -> Result<(), String> {
    Err("Opening the default browser requires Windows.".to_string())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use wsecret_core::{Entry, Store};

    static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(1);

    fn scratch() -> PathBuf {
        let directory = std::env::temp_dir().join(format!(
            "wsecret-passwords-real-store-{}-{}",
            std::process::id(),
            NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&directory).expect("create temporary store directory");
        directory.join("vault.secret")
    }

    #[test]
    fn browser_launch_rejects_non_web_and_ambiguous_destinations() {
        for value in [
            "HTTPS://example.com:8443/path?next=https://example.net",
            "example.com/path",
            "http://localhost:3000/",
            "http://[::1]:3000/",
        ] {
            assert!(SystemWebsite::can_open(value), "{value}");
        }
        for value in [
            "file:///C:/Windows",
            "javascript:123",
            "custom://example.com",
            "//example.com",
            "https:///example.com",
            "https://example.com:65536",
            "https://example.com@elsewhere.com/",
            "https://example.com\\@elsewhere.com/",
            "https://example.com/\"",
            "https://example.com/\0",
        ] {
            assert!(!SystemWebsite::can_open(value), "{value:?}");
            let error = SystemWebsite
                .open_website(value)
                .expect_err("unsafe target");
            assert!(!error.contains(value));
        }
    }

    #[test]
    fn favorites_survive_reopening_and_can_be_removed() {
        let path = scratch();
        let mut store =
            Store::create(&path, wsecret_core::format::DEFAULT_OPSLIMIT).expect("store");
        let key = store.unlock(b"pw");
        store
            .insert(
                &key,
                &Entry::new(b"Account/password", b"fixture").expect("entry"),
            )
            .expect("insert");
        drop(store);
        let mut opened = RealVaultStore::open(path.clone(), b"pw".to_vec()).expect("open");
        let id = opened.items()[0].id;
        opened.set_favorite(id, true).expect("persist favorite");
        drop(opened);
        let mut reopened = RealVaultStore::open(path.clone(), b"pw".to_vec()).expect("reopen");
        assert!(reopened.items()[0].is_favorite);
        reopened.set_favorite(id, false).expect("remove favorite");
        drop(reopened);
        assert!(
            !RealVaultStore::open(path.clone(), b"pw".to_vec())
                .expect("reload")
                .items()[0]
                .is_favorite
        );
        wsecret_ops::preferences::delete_string(FAVORITES_KEY, &favorite_key(&path, id))
            .expect("clean preference");
        std::fs::remove_file(path).expect("clean fixture");
    }
    #[test]
    fn real_store_unlocks_adds_and_renames_without_losing_entries() {
        let path = scratch();
        let mut store = Store::create(&path, wsecret_core::format::DEFAULT_OPSLIMIT)
            .expect("create real store");
        let key = store.unlock(b"pw");
        store
            .insert(
                &key,
                &Entry::new(b"Work/example", b"real-secret-value").expect("fixture entry"),
            )
            .expect("insert fixture");
        drop(store);

        assert!(RealVaultStore::open(path.clone(), b"wrong".to_vec()).is_err());
        let mut opened =
            RealVaultStore::open(path.clone(), b"pw".to_vec()).expect("unlock fixture");
        assert_eq!(opened.items().len(), 1);
        assert_eq!(opened.items()[0].title, "Work/example");
        assert_eq!(opened.items()[0].item_type, VaultItemType::Secret);
        assert_eq!(opened.items()[0].dummy_password, "real-secret-value");
        assert_eq!(opened.items()[0].collection, Collection::Work);
        assert!(!opened.items()[0].created_at_known);
        assert!(!opened.items()[0].last_modified_at_known);
        assert!(!opened.items()[0].usage_history_known);
        assert!(!format!("{opened:?}").contains("real-secret-value"));

        let previous_id = opened.items()[0].id;
        let mut edited = opened.items()[0].clone();
        edited.title = "Work/renamed".to_string();
        edited.dummy_password = "next-secret".to_string();
        let session = opened.session.clone().expect("unlocked session");
        let mut renamed = RealVaultStore::commit(session.clone(), edited).expect("rename entry");
        assert_eq!(renamed.id, stable_id("Work/renamed"));
        opened.merge_item(previous_id, renamed.clone());
        assert_eq!(opened.items().len(), 1);
        assert_eq!(opened.items()[0].id, renamed.id);
        assert!(!opened.items()[0].created_at_known);
        assert!(opened.items()[0].last_modified_at_known);
        assert!(!opened.items()[0].usage_history_known);
        let used_at = UNIX_EPOCH + std::time::Duration::from_secs(1);
        opened.mark_used(renamed.id, used_at).expect("record usage");
        assert_eq!(opened.items()[0].last_used_at, Some(used_at));
        assert!(opened.items()[0].usage_history_known);

        renamed.title = "Work/final".to_string();
        renamed.dummy_password = "third-secret".to_string();
        RealVaultStore::commit(session.clone(), renamed).expect("immediate second rename");
        drop(opened);

        let mut added = VaultItem::draft(VaultItemType::Password, "Personal/new");
        added.dummy_password = "new-secret".to_string();
        RealVaultStore::commit(session, added).expect("add entry");

        let reopened = RealVaultStore::open(path.clone(), b"pw".to_vec()).expect("reopen store");
        assert_eq!(reopened.items().len(), 2);
        let renamed = reopened
            .items()
            .iter()
            .find(|item| item.title == "Work/final")
            .expect("twice-renamed entry survives");
        assert_eq!(renamed.dummy_password, "third-secret");
        assert!(reopened
            .items()
            .iter()
            .any(|item| { item.title == "Personal/new" && item.dummy_password == "new-secret" }));
        drop(reopened);
        let _ = std::fs::remove_dir_all(path.parent().expect("temporary parent"));
    }

    #[test]
    fn renaming_a_binary_secret_preserves_every_byte() {
        let path = scratch();
        let original = [0xff, 0x80, 0x00, b'k', 0xfe];
        let mut store = Store::create(&path, wsecret_core::format::DEFAULT_OPSLIMIT)
            .expect("create binary store");
        let key = store.unlock(b"pw");
        store
            .insert(
                &key,
                &Entry::new(b"Binary/key", &original).expect("binary entry"),
            )
            .expect("insert binary entry");
        drop(store);

        let opened = RealVaultStore::open(path.clone(), b"pw".to_vec()).expect("open binary store");
        assert!(opened.items()[0].dummy_password.contains('\u{fffd}'));
        let mut edited = opened.items()[0].clone();
        edited.title = "Binary/renamed".to_string();
        let session = opened.session.clone().expect("unlocked session");
        RealVaultStore::commit(session, edited).expect("rename without changing the value");
        drop(opened);

        assert_stored_secret(&path, b"Binary/renamed", &original);
        let _ = std::fs::remove_dir_all(path.parent().expect("temporary parent"));
    }

    #[test]
    fn editing_a_binary_secret_is_refused_without_replacing_it() {
        let path = scratch();
        let original = [0xff, 0x80, 0x00, b'k', 0xfe];
        let mut store = Store::create(&path, wsecret_core::format::DEFAULT_OPSLIMIT)
            .expect("create binary store");
        let key = store.unlock(b"pw");
        store
            .insert(
                &key,
                &Entry::new(b"Binary/key", &original).expect("binary entry"),
            )
            .expect("insert binary entry");
        drop(store);

        let opened = RealVaultStore::open(path.clone(), b"pw".to_vec()).expect("open binary store");
        let mut edited = opened.items()[0].clone();
        edited.dummy_password = "replacement".to_string();
        let session = opened.session.clone().expect("unlocked session");
        let error = RealVaultStore::commit(session, edited).expect_err("reject binary edit");
        assert!(error.contains("binary secrets cannot be edited"));
        drop(opened);

        assert_stored_secret(&path, b"Binary/key", &original);
        let _ = std::fs::remove_dir_all(path.parent().expect("temporary parent"));
    }

    fn assert_stored_secret(path: &std::path::Path, name: &[u8], expected: &[u8]) {
        let store = Store::open(path).expect("reopen binary store");
        let key = store.unlock(b"pw");
        let entry = store.require(&key, name).expect("decrypt binary entry");
        assert_eq!(entry.secret(), expected);
    }
}
