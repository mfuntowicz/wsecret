//! 1Password's `.1pux` export, mapped onto this store's `name -> secret` model.
//!
//! The format is documented at <https://support.1password.com/1pux-format/>: a ZIP
//! with `export.attributes`, `export.data` (JSON: `accounts -> vaults -> items`)
//! and a `files/` folder for documents, attachments and custom icons.
//!
//! # The mapping, and why it looks like this
//!
//! A store entry is a name (at most 255 bytes, no byte `<= ' '`) plus a secret,
//! and both must fit 474 bytes together ([`wsecret_core::Entry`]). A 1Password
//! item is a tree: a title, a login's username and password, notes, arbitrary
//! sections of custom fields, tags, URLs, TOTP, attachments. There is no way to
//! store that tree without changing the on-disk format, which is a parity
//! requirement (`PROJECT.md` F1). So one item becomes several flat entries:
//!
//! ```text
//! <vault>/<title>                the password (login) or the single field
//! <vault>/<title>/username       the login's username
//! <vault>/<title>/notes          notesPlain
//! <vault>/<title>/url            the item's single URL, when it has one
//! <vault>/<title>/<field title>  every other section field
//! totp32/<vault>/<title>         the base32 secret from an otpauth:// URL
//! ```
//!
//! The `totp32/` prefix is the convention `wsecret-core` already implements: a
//! name containing `totp32` means "base32 secret", so the app shows live codes
//! for imported TOTP entries without any new UI.
//!
//! # What is deliberately not imported
//!
//! * **Documents and attachments** (`files/`, `documentAttributes`): the store has
//!   no place for a blob. They are counted and reported.
//! * **Password history**, tags, favourite flags, item UUIDs, timestamps: no
//!   field for them, and they are not secrets.
//! * **Archived or trashed items** (`state != "active"`): reported, not imported.
//! * **Credit-card numbers and other structured values** are flattened to their
//!   string form (a card becomes `number`, `type`, `expiry`, ... entries).
//!
//! # Plaintext
//!
//! `export.data` is unencrypted JSON. This module parses it into [`serde_json`]
//! values, copies the fields it needs into [`Plan`] entries (secrets inside
//! [`Zeroizing`] buffers) and drops the JSON tree. Nothing here prints a value:
//! [`Plan::describe`] lists names and counts only.
//!
//! What is wiped, and what cannot be (`SECURITY-AUDIT-R5` IP-4, `DEVIATIONS.md`
//! D28): the decoded `export.data` buffer, every planned secret and every
//! intermediate value this module derives (password, username, notes, URL, field
//! values, TOTP secret) live in [`Zeroizing`] and are wiped on drop. The
//! [`serde_json`] tree they were read from is **not**: `serde_json` hands out
//! `String`s that it frees without wiping, and it has no hook to wipe them. That
//! residual is stated in D28, not claimed away.
//!
//! # Limits
//!
//! Every size this module acts on is attacker-controlled, so each one is bounded
//! *before* it is allocated: [`MAX_EXPORT_DATA`], [`MAX_EXPORT_ATTRIBUTES`] and
//! [`crate::zip::MAX_MEMBERS`]. A `.1pux` is a ZIP, and a ZIP can claim a gigabyte
//! in a kilobyte.

use std::fmt;

use serde_json::Value;
use wsecret_core::format::ENTRY_MSG;
use wsecret_core::Zeroizing;

/// The default name prefix: none. The first segment of an imported name is the
/// 1Password vault, so the app can group by it (`docs/DEVIATIONS.md` D28).
pub const DEFAULT_PREFIX: &str = "";
/// The name prefix that makes the app render a TOTP code.
pub const TOTP_PREFIX: &str = "totp32";

/// The largest `export.data` this importer will decode (64 MiB).
///
/// Measured against a real export (80 items, 198 KB of JSON — `D28`), so this is
/// roughly 300× a realistic file. It is a **hard ceiling on memory**, which is what
/// `SECURITY-AUDIT-R5` IP-2 was missing: a declared size above it is refused before
/// anything is allocated, so a 522 KB archive can no longer ask for 512 MiB of JSON.
pub const MAX_EXPORT_DATA: usize = 64 * 1024 * 1024;

/// The largest `export.attributes` this importer will decode (64 KiB).
///
/// It is a small JSON object (`{ "version": 3, ... }`); nothing legitimate is close.
pub const MAX_EXPORT_ATTRIBUTES: usize = 64 * 1024;

/// What to import.
#[derive(Debug, Clone)]
pub struct Options {
    /// Prefix every imported name with this (default [`DEFAULT_PREFIX`]).
    pub prefix: String,
    /// Import the login username as its own entry.
    pub usernames: bool,
    /// Import `notesPlain` as its own entry.
    pub notes: bool,
    /// Import the item's single URL as its own entry.
    pub urls: bool,
    /// Import custom section fields (everything except the password/username).
    pub fields: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            prefix: DEFAULT_PREFIX.to_string(),
            usernames: true,
            notes: true,
            urls: true,
            fields: true,
        }
    }
}

/// A `.1pux` that could not be read or understood.
#[derive(Debug)]
pub enum Error {
    /// The archive has no `export.data` member.
    NoData,
    /// The ZIP container failed (CRC, truncation, compression method).
    Zip(crate::zip::Error),
    /// `export.data` is not the JSON shape this importer knows.
    Json(serde_json::Error),
    /// `export.data` parsed but its structure is wrong.
    Shape(&'static str),
    /// The export was made by a newer format version than this importer knows.
    Version(u64),
    /// Nothing in the file could be imported (empty vaults, all skipped).
    Nothing,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NoData => f.write_str("the archive has no export.data member"),
            Error::Zip(error) => write!(f, "{error}"),
            Error::Json(error) => write!(f, "export.data is not valid JSON: {error}"),
            Error::Shape(why) => write!(f, "export.data has an unexpected shape: {why}"),
            Error::Version(version) => write!(
                f,
                "export format version {version} is newer than this importer understands (3)"
            ),
            Error::Nothing => f.write_str("nothing to import: no active items with values"),
        }
    }
}

impl std::error::Error for Error {}

impl From<crate::zip::Error> for Error {
    fn from(error: crate::zip::Error) -> Self {
        Error::Zip(error)
    }
}

/// One entry the import would create.
pub struct Planned {
    /// The store key name (already sanitised, unique within the plan).
    pub name: String,
    /// The value to store, wiped when dropped.
    pub secret: Zeroizing<Vec<u8>>,
    /// Where it came from, for `--dry-run` (`<vault> / <title> / <field>`).
    pub source: String,
}

impl fmt::Debug for Planned {
    /// Never prints the secret.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Planned")
            .field("name", &self.name)
            .field("secret", &"<redacted>")
            .field("source", &self.source)
            .finish()
    }
}

/// Something the import left behind, with the reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    /// What was skipped (`<vault> / <title>` or a file path).
    pub what: String,
    /// Why (a short, user-facing phrase).
    pub why: String,
}

/// Everything an import would do, without touching a store.
pub struct Plan {
    /// The entries to write, in file order.
    pub entries: Vec<Planned>,
    /// Items and fields that were not imported.
    pub skipped: Vec<Skipped>,
    /// Non-fatal oddities worth telling the user about.
    pub warnings: Vec<String>,
    /// Vault names seen in the export.
    pub vaults: Vec<String>,
}

impl fmt::Debug for Plan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Plan")
            .field("entries", &self.entries.len())
            .field("skipped", &self.skipped)
            .field("warnings", &self.warnings)
            .field("vaults", &self.vaults)
            .finish()
    }
}

impl Plan {
    /// The names, for a dry run (names only, never values).
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.entries.iter().map(|entry| entry.name.as_str())
    }

    /// A one-line-per-fact summary, safe to print: counts and names only.
    pub fn describe(&self) -> String {
        let mut out = format!(
            "{} entries from {} vault(s): {}\n",
            self.entries.len(),
            self.vaults.len(),
            self.vaults.join(", ")
        );
        for skipped in &self.skipped {
            out.push_str(&format!("skipped {}: {}\n", skipped.what, skipped.why));
        }
        for warning in &self.warnings {
            out.push_str(&format!("note: {warning}\n"));
        }
        out
    }
}

/// Read a `.1pux` archive and plan the import.
pub fn plan(bytes: &[u8], options: &Options) -> Result<Plan, Error> {
    let archive = crate::zip::Archive::open(bytes)?;
    if let Some(size) = archive.size("export.attributes") {
        // The version is a small JSON object; refusing a huge member here keeps a
        // hostile file from costing memory twice (declared size, then the parse).
        if size > MAX_EXPORT_ATTRIBUTES as u64 {
            return Err(Error::Shape("export.attributes is implausibly large"));
        }
    }
    if archive.names().all(|name| name != "export.data") {
        return Err(Error::NoData);
    }
    if archive.names().any(|name| name == "export.attributes") {
        let attributes = archive.read_with_limit("export.attributes", MAX_EXPORT_ATTRIBUTES)?;
        let attributes: Value = serde_json::from_slice(&attributes).map_err(Error::Json)?;
        let version = attributes
            .get("version")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        if version > 3 {
            return Err(Error::Version(version));
        }
    }
    // Audit R5 IP-2: the ceiling is `MAX_EXPORT_DATA`, not the container's 512 MiB
    // default, and it is enforced on the *declared* size before anything is
    // allocated. `data` is zeroizing, so the decoded JSON does not outlive the plan.
    let data = archive.read_with_limit("export.data", MAX_EXPORT_DATA)?;
    plan_from_json(&data, options)
}

/// Plan the import from the bytes of an already-extracted `export.data`.
pub fn plan_from_json(data: &[u8], options: &Options) -> Result<Plan, Error> {
    let root: Value = serde_json::from_slice(data).map_err(Error::Json)?;
    let accounts = root
        .get("accounts")
        .and_then(Value::as_array)
        .ok_or(Error::Shape("no accounts array"))?;

    let mut plan = Plan {
        entries: Vec::new(),
        skipped: Vec::new(),
        warnings: Vec::new(),
        vaults: Vec::new(),
    };
    let mut used: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();

    for account in accounts {
        let vaults = account
            .get("vaults")
            .and_then(Value::as_array)
            .ok_or(Error::Shape("account without vaults"))?;
        for vault in vaults {
            let vault_name =
                text(vault.get("attrs").and_then(|attrs| attrs.get("name"))).unwrap_or("Vault");
            plan.vaults.push(vault_name.to_string());
            let items = vault
                .get("items")
                .and_then(Value::as_array)
                .ok_or(Error::Shape("vault without items"))?;
            for item in items {
                import_item(item, vault_name, options, &mut plan, &mut used);
            }
        }
    }
    if plan.entries.is_empty() {
        return Err(Error::Nothing);
    }
    Ok(plan)
}

/// One item: pull out its password, username, notes, URL, TOTP and fields.
fn import_item(
    item: &Value,
    vault: &str,
    options: &Options,
    plan: &mut Plan,
    used: &mut std::collections::BTreeSet<String>,
) {
    let title = text(
        item.get("overview")
            .and_then(|overview| overview.get("title")),
    )
    .filter(|title| !title.trim().is_empty())
    .map(str::to_string)
    .unwrap_or_else(|| {
        let uuid = text(item.get("uuid")).unwrap_or("item");
        let short: String = uuid.chars().take(8).collect();
        format!("item-{short}")
    });
    let label = format!("{vault} / {title}");

    let state = text(item.get("state")).unwrap_or("active");
    if state != "active" {
        plan.skipped.push(Skipped {
            what: label,
            why: format!("item is {state}"),
        });
        return;
    }
    let details = item.get("details");
    if details
        .and_then(|details| details.get("documentAttributes"))
        .is_some()
    {
        plan.skipped.push(Skipped {
            what: label,
            why: "document/attachment: the store has no place for a file".to_string(),
        });
        return;
    }

    let base = name_for(options, vault, &title);
    let details = details.unwrap_or(&Value::Null);

    // The password: the field 1Password designated, else the first concealed
    // field in the item, which is what a Login or Password item carries.
    let login_fields = details
        .get("loginFields")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let designated = |designation: &str| {
        login_fields.iter().find_map(|field| {
            (text(field.get("designation")) == Some(designation))
                .then(|| text(field.get("value")))
                .flatten()
        })
    };

    let mut password = designated("password").map(secret_string).or_else(|| {
        // Some exports omit the designation but keep the HTML field type.
        login_fields
            .iter()
            .find(|field| text(field.get("fieldType")) == Some("P"))
            .and_then(|field| text(field.get("value")))
            .filter(|value| !value.is_empty())
            .map(secret_string)
    });
    let mut username = designated("username").map(secret_string);
    let mut totp: Option<Zeroizing<String>> = None;
    let mut notes: Option<Zeroizing<String>> = None;
    let mut urls: Vec<Zeroizing<String>> = Vec::new();
    let mut fields: Vec<(String, Zeroizing<String>)> = Vec::new();

    if let Some(notes_plain) = text(details.get("notesPlain")).filter(|text| !text.is_empty()) {
        notes = Some(secret_string(notes_plain));
    }
    if let Some(list) = item
        .get("overview")
        .and_then(|overview| overview.get("urls"))
        .and_then(Value::as_array)
    {
        for entry in list {
            if let Some(url) = text(entry.get("url")).filter(|url| !url.is_empty()) {
                urls.push(secret_string(url));
            }
        }
    }

    // Sections: custom fields, plus TOTP, which 1Password stores as a field whose
    // value is `{ "totp": "otpauth://..." }`.
    if let Some(sections) = details.get("sections").and_then(Value::as_array) {
        for section in sections {
            let section_title = text(section.get("title")).unwrap_or("");
            let Some(list) = section.get("fields").and_then(Value::as_array) else {
                continue;
            };
            for field in list {
                let field_title = text(field.get("title")).unwrap_or("");
                let value = field.get("value");
                if let Some(uri) = value
                    .and_then(|value| value.get("totp"))
                    .and_then(Value::as_str)
                {
                    if totp.is_none() {
                        match totp_secret(uri) {
                            Ok(secret) => totp = Some(secret),
                            Err(why) => plan
                                .warnings
                                .push(format!("{label}: one-time password skipped: {why}")),
                        }
                    }
                    continue;
                }
                let Some(value) = scalar(value) else {
                    continue;
                };
                if value.is_empty() {
                    continue;
                }
                // A Login item's password/username may also appear here.
                if password.is_none() && is_password_title(field_title) {
                    password = Some(value);
                    continue;
                }
                if username.is_none() && is_username_title(field_title) {
                    username = Some(value);
                    continue;
                }
                let shown = if section_title.is_empty() {
                    field_title.to_string()
                } else {
                    format!("{section_title}-{field_title}")
                };
                fields.push((shown, value));
            }
        }
    }

    let mut pushed = 0usize;
    if let Some(password) = password {
        push(
            plan,
            used,
            &base,
            &password,
            format!("{label} / password"),
            Overflow::Skip,
            &mut pushed,
        );
    }
    if options.usernames {
        if let Some(username) = username {
            push(
                plan,
                used,
                &format!("{base}/username"),
                &username,
                format!("{label} / username"),
                Overflow::Skip,
                &mut pushed,
            );
        }
    }
    if options.notes {
        if let Some(notes) = notes {
            push(
                plan,
                used,
                &format!("{base}/notes"),
                &notes,
                format!("{label} / notes"),
                Overflow::Truncate,
                &mut pushed,
            );
        }
    }
    if options.urls {
        if let Some(url) = urls.first() {
            push(
                plan,
                used,
                &format!("{base}/url"),
                url,
                format!("{label} / url"),
                Overflow::Skip,
                &mut pushed,
            );
            if urls.len() > 1 {
                plan.warnings.push(format!(
                    "{label}: {} more URLs not imported",
                    urls.len() - 1
                ));
            }
        }
    }
    if options.fields {
        for (field_title, value) in fields {
            push(
                plan,
                used,
                &format!("{base}/{}", sanitize(&field_title, 60)),
                &value,
                format!("{label} / {field_title}"),
                Overflow::Skip,
                &mut pushed,
            );
        }
    }
    if let Some(totp) = totp {
        push(
            plan,
            used,
            &format!("{TOTP_PREFIX}/{base}"),
            &totp,
            format!("{label} / one-time password"),
            Overflow::Skip,
            &mut pushed,
        );
    }
    if pushed == 0 {
        plan.skipped.push(Skipped {
            what: label,
            why: "no password, notes, fields or TOTP".to_string(),
        });
    }
}

/// Add one entry, truncating the value to the store's 474-byte block and making
/// the name unique.
/// What to do with a value that does not fit the store's 474-byte block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Overflow {
    /// Cut it (free text: the first part is still useful, and the cut is reported).
    Truncate,
    /// Leave it out (a truncated URL or card number is worthless and misleading).
    Skip,
}

fn push(
    plan: &mut Plan,
    used: &mut std::collections::BTreeSet<String>,
    base: &str,
    value: &str,
    source: String,
    overflow: Overflow,
    pushed: &mut usize,
) {
    // The name decides how much room is left, so make it unique *first*: a `-2`
    // suffix is two more bytes the value must not use (audit R5 `IP-1` — sizing
    // from the pre-dedupe name let `--apply` write some entries and then die on
    // `Entry too big!`).
    let Some(name) = unique_name(base, used) else {
        // Audit R5 `IP-7`: no fallback name exists. The old code returned `base`
        // anyway — a name another item already owns — so the two items silently
        // collided in the store (one skipped as "already present", or one replacing
        // the other under `--overwrite`). A skip that says so cannot lose data.
        plan.skipped.push(Skipped {
            what: source,
            why: "no unique name is left for this entry".to_string(),
        });
        return;
    };
    // Audit R5 `CS-1`: `DELETED:` is the store's tombstone namespace, not a name a
    // user may own. `Store::insert` reuses the first `DELETED:` slot it finds, so an
    // entry stored under such a name would be silently overwritten — or would
    // overwrite — on the next write. A hostile (or unlucky) export reaches this by
    // naming a vault `DELETED:...` or with `--prefix=DELETED:`. The store format
    // does not change: the import simply refuses to create such a name.
    if name
        .as_bytes()
        .starts_with(wsecret_core::format::DELETED_PREFIX)
    {
        // Nothing will use the name, so give it back to the pool.
        used.remove(&name);
        plan.skipped.push(Skipped {
            what: source,
            why: "the name starts with DELETED:, which the store keeps for deleted entries"
                .to_string(),
        });
        return;
    }
    // `key` + NUL + secret <= 474 bytes (`wsecret_core::format::ENTRY_MSG`).
    let room = ENTRY_MSG.saturating_sub(name.len() + 1);
    let bytes = value.as_bytes();
    if bytes.len() > room {
        if overflow == Overflow::Skip {
            // The name was reserved for an entry that will not exist; give it back
            // so a later value can use it.
            used.remove(&name);
            plan.skipped.push(Skipped {
                what: source,
                // One limit, not one per entry: the store's block is 474 bytes and
                // the name lives inside it, so what is left depends on the name.
                why: format!(
                    "value is {} bytes; an entry holds {ENTRY_MSG} bytes including its name, which leaves {room}",
                    bytes.len()
                ),
            });
            return;
        }
        // Never split a UTF-8 sequence: cut at the last character boundary.
        let mut end = room.min(bytes.len());
        while end > 0 && std::str::from_utf8(&bytes[..end]).is_err() {
            end -= 1;
        }
        plan.warnings.push(format!(
            "{name}: value longer than the store's {room}-byte limit, truncated"
        ));
        plan.entries.push(Planned {
            name,
            secret: Zeroizing::new(bytes[..end].to_vec()),
            source,
        });
        *pushed += 1;
        return;
    }
    plan.entries.push(Planned {
        name,
        secret: Zeroizing::new(bytes.to_vec()),
        source,
    });
    *pushed += 1;
}

/// `<vault>/<title>` (or `<prefix>/<vault>/<title>`), sanitised and shortened.
///
/// The vault is the first segment on purpose: it is the only structure the flat
/// name can carry, and the app reads it back to group entries (`D28`).
fn name_for(options: &Options, vault: &str, title: &str) -> String {
    let prefix = sanitize(&options.prefix, 24);
    let prefix = if options.prefix.trim().is_empty() {
        String::new()
    } else {
        format!("{prefix}/")
    };
    let vault = sanitize(vault, 40);
    let room = wsecret_core::format::KEY_MAX
        .saturating_sub(prefix.len() + vault.len() + 1 + 32)
        .max(8);
    let title = sanitize(title, room);
    format!("{prefix}{vault}/{title}")
}

/// Make `base` unique by appending `-2`, `-3`, ... (staying inside 255 bytes).
///
/// `None` when no free name can be found, which the caller reports as a skip with a
/// reason. This used to fall back to `base` — already in `used` — so once 10 000
/// items shared one title the next item silently shared a name with another
/// (audit R5 `IP-7`).
///
/// The search is bounded by the pool, not by a magic number: `used` holds `n` names
/// after `base` is inserted, so among `base-2` … `base-(n+1)` at least one is free.
/// The loop therefore cannot spin, and a hostile export cannot exhaust it.
fn unique_name(base: &str, used: &mut std::collections::BTreeSet<String>) -> Option<String> {
    if used.insert(base.to_string()) {
        return Some(base.to_string());
    }
    let attempts = used.len().saturating_add(2);
    for suffix in 2..=attempts {
        let tail = format!("-{suffix}");
        let room = wsecret_core::format::KEY_MAX.saturating_sub(tail.len());
        let mut head = base;
        if base.len() > room {
            let mut end = room;
            while end > 0 && !base.is_char_boundary(end) {
                end -= 1;
            }
            head = &base[..end];
        }
        let candidate = format!("{head}{tail}");
        if used.insert(candidate.clone()) {
            return Some(candidate);
        }
    }
    None
}

/// Replace the bytes a key may not contain and cut the result to `max` bytes.
///
/// `wsecret_core::name` refuses any byte `<= ' '` and anything over 255 bytes;
/// everything above that is allowed, so this only touches whitespace and control
/// characters, and never splits a character.
fn sanitize(text: &str, max: usize) -> String {
    let mut out = String::with_capacity(text.len().min(max));
    for character in text.chars() {
        let replacement = if character.is_control() || character == ' ' || character == '\t' {
            '_'
        } else {
            character
        };
        let mut buffer = [0u8; 4];
        let encoded = replacement.encode_utf8(&mut buffer);
        if out.len() + encoded.len() > max {
            break;
        }
        out.push(replacement);
    }
    let trimmed = out.trim_matches('_').to_string();
    if trimmed.is_empty() {
        "unnamed".to_string()
    } else {
        trimmed
    }
}

/// A JSON scalar as text: strings as-is, numbers and booleans rendered.
///
/// The result is zeroizing: every caller treats this as secret material (IP-4).
fn scalar(value: Option<&Value>) -> Option<Zeroizing<String>> {
    match value? {
        Value::String(text) => Some(secret_string(text)),
        Value::Number(number) => Some(secret_string(&number.to_string())),
        Value::Bool(flag) => Some(secret_string(&flag.to_string())),
        // Structured values: take the single inner string if that is what it is
        // (`{"concealed": "..."}`, `{"email": "..."}`, `{"url": "..."}`, ...).
        Value::Object(map) => {
            let mut strings = map.values().filter_map(Value::as_str);
            let first = strings.next()?;
            if strings.next().is_some() {
                return None;
            }
            Some(secret_string(first))
        }
        _ => None,
    }
}

/// Copy a value out of the JSON tree into a buffer that is wiped on drop (IP-4).
fn secret_string(text: &str) -> Zeroizing<String> {
    Zeroizing::new(text.to_string())
}

fn text(value: Option<&Value>) -> Option<&str> {
    value.and_then(Value::as_str)
}

fn is_password_title(title: &str) -> bool {
    let lower = title.to_ascii_lowercase();
    lower.contains("password") || lower == "pin"
}

fn is_username_title(title: &str) -> bool {
    let lower = title.to_ascii_lowercase();
    lower.contains("username") || lower.contains("user name")
}

/// Decode `%XX` escapes; anything malformed is left as-is.
///
/// The result can be a secret (it carries the TOTP `secret=` parameter), so it is
/// zeroizing (IP-4).
fn percent_decode(text: &str) -> Zeroizing<String> {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut at = 0usize;
    while at < bytes.len() {
        if bytes[at] == b'%' {
            let hex = bytes.get(at + 1..at + 3).and_then(|pair| {
                let digit = |byte: u8| match byte {
                    b'0'..=b'9' => Some(byte - b'0'),
                    b'a'..=b'f' => Some(byte - b'a' + 10),
                    b'A'..=b'F' => Some(byte - b'A' + 10),
                    _ => None,
                };
                Some((digit(pair[0])? << 4) | digit(pair[1])?)
            });
            if let Some(byte) = hex {
                out.push(char::from(byte));
                at += 3;
                continue;
            }
        }
        out.push(char::from(bytes[at]));
        at += 1;
    }
    Zeroizing::new(out)
}

/// Why a one-time-password field cannot be imported.
type TotpProblem = &'static str;

/// The base32 secret of a TOTP field, or why it cannot be used.
///
/// 1Password writes the field as `{"totp": "otpauth://totp/..."}` — but not always:
/// a real export also contains the bare base32 secret (measured, see
/// `docs/DEVIATIONS.md` D28), so both forms are accepted.
///
/// The app derives codes with SHA-1, 6 digits and a 30-second step (`wsecret-core`
/// `totp32`). An `otpauth://` URI that asks for anything else is refused rather
/// than imported as something that would show *wrong* codes, which is worse than
/// not importing it at all.
fn totp_secret(value: &str) -> Result<Zeroizing<String>, TotpProblem> {
    let value = value.trim();
    if !value.to_ascii_lowercase().starts_with("otpauth://") {
        return raw_base32(value)
            .ok_or("the field is neither an otpauth:// URI nor a base32 secret");
    }
    let (_, query) = value
        .split_once('?')
        .ok_or("the otpauth:// URI has no query string")?;
    let mut secret: Option<Zeroizing<String>> = None;
    for pair in query.split('&') {
        let Some((key, raw)) = pair.split_once('=') else {
            continue;
        };
        let decoded = percent_decode(raw);
        match key.to_ascii_lowercase().as_str() {
            "secret" => secret = Some(decoded),
            "digits" if decoded.trim() != "6" => return Err("it uses digits other than 6"),
            "period" if decoded.trim() != "30" => return Err("it uses a step other than 30 s"),
            "algorithm" if !decoded.eq_ignore_ascii_case("sha1") => {
                return Err("it uses an algorithm other than SHA-1")
            }
            _ => {}
        }
    }
    let secret = secret.ok_or("the otpauth:// URI has no secret parameter")?;
    raw_base32(&secret).ok_or("the otpauth:// secret is not valid base32")
}

/// Accept a base32 secret: at least 16 characters (80 bits), `A-Z2-7`, padding
/// allowed, case-insensitive. Returned upper-cased and unpadded, in a buffer that is
/// wiped on drop (it *is* the second factor).
fn raw_base32(text: &str) -> Option<Zeroizing<String>> {
    let cleaned: String = text
        .trim()
        .trim_end_matches('=')
        .chars()
        .filter(|character| !character.is_ascii_whitespace())
        .map(|character| character.to_ascii_uppercase())
        .collect();
    let valid = cleaned.len() >= 16
        && cleaned
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || (b'2'..=b'7').contains(&byte));
    valid.then(|| Zeroizing::new(cleaned))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    /// A two-item export in the documented shape.
    const EXPORT: &str = r#"{
      "accounts": [{
        "attrs": { "name": "Wendy Appleseed", "uuid": "D4RI" },
        "vaults": [{
          "attrs": { "name": "Personal", "type": "P" },
          "items": [
            {
              "uuid": "fkruyzrl",
              "state": "active",
              "categoryUuid": "001",
              "overview": {
                "title": "Dropbox",
                "url": "https://www.dropbox.com/",
                "urls": [{ "label": "", "url": "https://www.dropbox.com/" }]
              },
              "details": {
                "loginFields": [
                  { "value": "wendy@example.com", "designation": "username" },
                  { "value": "most-secure-password-ever!", "designation": "password" }
                ],
                "notesPlain": "This is a note. *bold*!",
                "sections": [{
                  "title": "Security",
                  "name": "Section_1",
                  "fields": [
                    { "title": "PIN", "id": "1", "value": { "concealed": "12345" } },
                    { "title": "one-time password", "id": "2",
                      "value": { "totp": "otpauth://totp/Dropbox:wendy?secret=JBSWY3DPEHPK3PXP&issuer=Dropbox" } }
                  ]
                }]
              }
            },
            {
              "uuid": "document1",
              "state": "active",
              "overview": { "title": "My movie.mp4" },
              "details": { "documentAttributes": { "fileName": "My movie.mp4" } }
            },
            {
              "uuid": "archived1",
              "state": "archived",
              "overview": { "title": "Old thing" },
              "details": {}
            }
          ]
        }]
      }]
    }"#;

    fn planned_names(plan: &Plan) -> Vec<&str> {
        plan.names().collect()
    }

    #[test]
    fn a_login_becomes_password_username_notes_url_field_and_totp_entries() {
        let plan = plan_from_json(EXPORT.as_bytes(), &Options::default()).unwrap();
        assert_eq!(
            planned_names(&plan),
            vec![
                "Personal/Dropbox",
                "Personal/Dropbox/username",
                "Personal/Dropbox/notes",
                "Personal/Dropbox/url",
                "Personal/Dropbox/Security-PIN",
                "totp32/Personal/Dropbox",
            ]
        );
        let value = |name: &str| -> String {
            let entry = plan
                .entries
                .iter()
                .find(|entry| entry.name == name)
                .unwrap();
            String::from_utf8(entry.secret.to_vec()).unwrap()
        };
        assert_eq!(value("Personal/Dropbox"), "most-secure-password-ever!");
        assert_eq!(value("Personal/Dropbox/username"), "wendy@example.com");
        assert_eq!(value("totp32/Personal/Dropbox"), "JBSWY3DPEHPK3PXP");
        assert_eq!(value("Personal/Dropbox/Security-PIN"), "12345");
        // The document and the archived item are reported, not imported.
        let skipped: Vec<&str> = plan.skipped.iter().map(|s| s.what.as_str()).collect();
        assert!(skipped.contains(&"Personal / My movie.mp4"));
        assert!(skipped.contains(&"Personal / Old thing"));
    }

    #[test]
    fn every_entry_fits_the_store_block_and_its_name_rules() {
        let plan = plan_from_json(EXPORT.as_bytes(), &Options::default()).unwrap();
        for entry in &plan.entries {
            assert!(!entry.name.is_empty());
            assert!(entry.name.len() <= wsecret_core::format::KEY_MAX);
            assert!(!entry.name.bytes().any(|byte| byte <= b' '));
            assert!(entry.name.len() + 1 + entry.secret.len() <= ENTRY_MSG);
            // The store's own validation must agree.
            wsecret_core::Entry::new(entry.name.as_bytes(), &entry.secret).unwrap();
        }
    }

    #[test]
    fn titles_with_spaces_are_sanitised_and_duplicates_numbered() {
        let export = r#"{"accounts":[{"vaults":[{"attrs":{"name":"Work Vault"},"items":[
            {"uuid":"a","state":"active","overview":{"title":"My Bank"},"details":{"loginFields":[{"value":"p1","designation":"password"}]}},
            {"uuid":"b","state":"active","overview":{"title":"My Bank"},"details":{"loginFields":[{"value":"p2","designation":"password"}]}}
        ]}]}]}"#;
        let plan = plan_from_json(export.as_bytes(), &Options::default()).unwrap();
        assert_eq!(
            planned_names(&plan),
            vec!["Work_Vault/My_Bank", "Work_Vault/My_Bank-2"]
        );
    }

    #[test]
    fn long_notes_are_truncated_at_a_character_boundary() {
        let long = "\u{e9}".repeat(400);
        let export = format!(
            r#"{{"accounts":[{{"vaults":[{{"attrs":{{"name":"V"}},"items":[
            {{"uuid":"a","state":"active","overview":{{"title":"T"}},
              "details":{{"loginFields":[{{"value":"pw","designation":"password"}}],
                          "notesPlain":"{long}"}}}}]}}]}}]}}"#
        );
        let plan = plan_from_json(export.as_bytes(), &Options::default()).unwrap();
        let notes = plan
            .entries
            .iter()
            .find(|entry| entry.name.ends_with("/notes"))
            .expect("notes entry");
        assert!(notes.name.len() + 1 + notes.secret.len() <= ENTRY_MSG);
        assert!(std::str::from_utf8(&notes.secret).is_ok(), "split a char");
        assert!(plan
            .warnings
            .iter()
            .any(|warning| warning.contains("truncated")));
    }

    #[test]
    fn a_deduplicated_name_still_leaves_room_for_its_value() {
        // Audit R5 IP-1: the `-2` suffix must be counted before the value is sized.
        // `1p`-less names are `V/<title>`; make the value exactly fill the first
        // entry, so the duplicate (two bytes longer) cannot fit and is skipped
        // rather than producing an unstorable plan.
        let title = "t".repeat(60);
        let first_room = ENTRY_MSG - (2 + title.len() + 1); // "V/" + title + NUL
        let value = "x".repeat(first_room);
        let export = format!(
            r#"{{"accounts":[{{"vaults":[{{"attrs":{{"name":"V"}},"items":[
            {{"uuid":"a","state":"active","overview":{{"title":"{title}"}},
              "details":{{"loginFields":[{{"value":"{value}","designation":"password"}}]}}}},
            {{"uuid":"b","state":"active","overview":{{"title":"{title}"}},
              "details":{{"loginFields":[{{"value":"{value}","designation":"password"}}]}}}}
            ]}}]}}]}}"#
        );
        let plan = plan_from_json(export.as_bytes(), &Options::default()).unwrap();
        // Exactly one entry, and every planned entry is storable.
        assert_eq!(
            plan.entries.len(),
            1,
            "{:?}",
            plan.names().collect::<Vec<_>>()
        );
        for entry in &plan.entries {
            wsecret_core::Entry::new(entry.name.as_bytes(), &entry.secret)
                .expect("every planned entry must be storable");
        }
        assert!(
            plan.skipped
                .iter()
                .any(|skipped| skipped.why.contains("which leaves")),
            "{:?}",
            plan.skipped
        );
    }

    #[test]
    fn an_empty_export_is_an_error_not_an_empty_plan() {
        let export = r#"{"accounts":[{"vaults":[{"attrs":{"name":"V"},"items":[]}]}]}"#;
        assert!(matches!(
            plan_from_json(export.as_bytes(), &Options::default()),
            Err(Error::Nothing)
        ));
        assert!(matches!(
            plan_from_json(b"not json", &Options::default()),
            Err(Error::Json(_))
        ));
        assert!(matches!(
            plan_from_json(b"{}", &Options::default()),
            Err(Error::Shape(_))
        ));
    }

    #[test]
    fn the_describe_output_never_contains_a_value() {
        let plan = plan_from_json(EXPORT.as_bytes(), &Options::default()).unwrap();
        let text = plan.describe();
        assert!(!text.contains("most-secure-password-ever!"));
        assert!(!text.contains("JBSWY3DPEHPK3PXP"));
        assert!(!text.contains("12345"));
        assert!(text.contains("6 entries"));
    }

    #[test]
    fn otpauth_secrets_are_parsed_and_malformed_ones_refused() {
        // The tests compare as plain text: the buffers are throwaway fixtures.
        let ok = |uri: &str| totp_secret(uri).ok().map(|secret| secret.to_string());
        let refused = |uri: &str| totp_secret(uri).err();
        assert_eq!(
            ok("otpauth://totp/a?secret=jbswy3dpehpk3pxp&issuer=x").as_deref(),
            Some("JBSWY3DPEHPK3PXP")
        );
        // Padding arrives percent-encoded in the URIs 1Password writes.
        assert_eq!(
            ok("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP%3D").as_deref(),
            Some("JBSWY3DPEHPK3PXP")
        );
        // The parameters the app's derivation uses are accepted explicitly.
        assert_eq!(
            ok("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1&digits=6&period=30")
                .as_deref(),
            Some("JBSWY3DPEHPK3PXP")
        );
        // Anything else would render *wrong* codes, so it is refused.
        assert_eq!(
            refused("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&digits=8"),
            Some("it uses digits other than 6")
        );
        assert_eq!(
            refused("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&period=60"),
            Some("it uses a step other than 30 s")
        );
        assert_eq!(
            refused("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256"),
            Some("it uses an algorithm other than SHA-1")
        );
        assert!(totp_secret("otpauth://totp/a?secret=SHORT").is_err());
        assert!(totp_secret("https://example.com/?secret=JBSWY3DPEHPK3PXP").is_err());
        // A real export also carries the bare base32 secret (measured).
        assert_eq!(ok("JBSWY3DPEHPK3PXP").as_deref(), Some("JBSWY3DPEHPK3PXP"));
        assert_eq!(ok("jbswy3dpehpk3pxp").as_deref(), Some("JBSWY3DPEHPK3PXP"));
        assert!(totp_secret("").is_err());
        assert!(totp_secret("not a secret at all").is_err());
    }

    #[test]
    fn a_value_that_does_not_fit_is_skipped_or_truncated_by_kind() {
        let long = "x".repeat(500);
        let export = format!(
            r#"{{"accounts":[{{"vaults":[{{"attrs":{{"name":"V"}},"items":[
            {{"uuid":"a","state":"active","overview":{{"title":"T",
              "urls":[{{"label":"","url":"{long}"}}]}},
              "details":{{"loginFields":[{{"value":"pw","designation":"password"}}],
                          "notesPlain":"{long}"}}}}]}}]}}]}}"#
        );
        let plan = plan_from_json(export.as_bytes(), &Options::default()).unwrap();
        let names: Vec<&str> = plan.names().collect();
        // The password and the truncated notes made it; the URL did not.
        assert_eq!(names, vec!["V/T", "V/T/notes"]);
        assert!(
            plan.skipped
                .iter()
                .any(|skipped| skipped.why.contains("an entry holds 474 bytes")),
            "{:?}",
            plan.skipped
        );
        assert!(plan
            .warnings
            .iter()
            .any(|warning| warning.contains("truncated")));
    }

    #[test]
    fn a_real_1pux_archive_is_read_end_to_end() {
        // Built by `scripts/gen-1pux-fixture.ps1`: a stored ZIP containing this
        // module's own export shape, so the container and the mapping meet.
        let bytes = crate::fixtures::ONE_PUX;
        let plan = plan(bytes, &Options::default()).unwrap();
        assert_eq!(plan.vaults, vec!["Personal"]);
        assert_eq!(plan.entries.len(), 6);
    }

    // --- Audit R5 IP-2 = IP-3: the declared size must not become memory ------

    #[test]
    fn ip2_a_half_gigabyte_of_declared_json_is_refused_with_the_tiny_file() {
        // The R5 probe in one test: a tiny archive whose `export.data` declares the
        // 512 MiB that used to *be* the ceiling. Before the fix the member passed the
        // declared-size check, was decoded, and failed later on its length; now the
        // ceiling is `MAX_EXPORT_DATA` and the refusal happens on the declaration,
        // before a byte is allocated.
        let declared = 512 * 1024 * 1024;
        let archive =
            crate::zip::testkit::zip_with(&[("export.data", b"0123456789", 10, declared)]);
        assert!(
            archive.len() < 200,
            "the whole file is {} bytes",
            archive.len()
        );
        match plan(&archive, &Options::default()) {
            Err(Error::Zip(crate::zip::Error::TooLarge { name, limit })) => {
                assert_eq!(name, "export.data");
                assert_eq!(limit, MAX_EXPORT_DATA);
            }
            other => panic!("expected a refusal on the declared size, got {other:?}"),
        }
        // The ceiling is a documentable number, not "whatever 512 MiB was": at most
        // 128 MiB, and still far above the 198 KB a real export measured.
        const _: () = assert!(MAX_EXPORT_DATA <= 128 * 1024 * 1024);
        const _: () = assert!(MAX_EXPORT_DATA >= 16 * 1024 * 1024);
        const _: () = assert!(MAX_EXPORT_ATTRIBUTES <= 1024 * 1024);
    }

    #[test]
    fn ip2_an_oversized_compressed_member_is_refused_too() {
        // IP-3 through the importer: the compressed size is attacker-controlled as
        // well, and used to be copied in full before any check.
        let archive = crate::zip::testkit::zip_with(&[(
            "export.data",
            b"{}",
            u32::try_from(MAX_EXPORT_DATA + 1).unwrap_or(u32::MAX),
            2,
        )]);
        assert!(matches!(
            plan(&archive, &Options::default()),
            Err(Error::Zip(crate::zip::Error::TooLarge { .. }))
        ));
    }

    // --- Audit R5 IP-4: what the mapping derives is wiped --------------------

    #[test]
    fn ip4_every_derived_value_is_zeroizing() {
        // A type-level pin (audit R5 IP-4): each intermediate value the mapping builds
        // from `export.data` is a `Zeroizing<String>`, so it is wiped when the item is
        // done. A plain `String` here would be freed un-wiped — a `String` does not
        // satisfy either of these calls.
        fn wiped(_value: &Zeroizing<String>) {}

        let value = scalar(Some(&serde_json::json!({ "concealed": "hunter2" })));
        wiped(&value.expect("a single-string object is a scalar"));
        wiped(&percent_decode("hunter%32"));
        wiped(&raw_base32("JBSWY3DPEHPK3PXP").expect("base32"));
        wiped(&totp_secret("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP").expect("otpauth"));
        // And the decoded member itself: `zip` hands back a zeroizing buffer.
        let archive = crate::zip::testkit::stored_zip("export.data", b"{}");
        let zip = crate::zip::Archive::open(&archive).expect("archive");
        let decoded: Zeroizing<Vec<u8>> = zip.read("export.data").expect("member");
        assert_eq!(decoded.as_slice(), b"{}");
    }

    // --- Audit R5 CS-1: `DELETED:` is not a name an import may create -------

    #[test]
    fn cs1_a_planned_name_in_the_tombstone_namespace_is_skipped() {
        // Audit R5 CS-1: `DELETED:` is core's own tombstone prefix — `Store::insert`
        // reuses the first such slot, so an entry stored under one either destroys or
        // is destroyed by the next write. An export reaches it by naming a vault
        // `DELETED:…` (the vault is the first name segment).
        let export = r#"{"accounts":[{"vaults":[
            {"attrs":{"name":"DELETED:Personal"},"items":[
              {"uuid":"a","state":"active","overview":{"title":"Bank"},
               "details":{"loginFields":[{"value":"pw","designation":"password"}]}},
              {"uuid":"b","state":"active","overview":{"title":"Mail"},
               "details":{"notesPlain":"a note"}}
            ]},
            {"attrs":{"name":"Personal"},"items":[
              {"uuid":"c","state":"active","overview":{"title":"Kept"},
               "details":{"loginFields":[{"value":"pw2","designation":"password"}]}}
            ]}
        ]}]}"#;
        let plan = plan_from_json(export.as_bytes(), &Options::default()).unwrap();
        assert_eq!(planned_names(&plan), vec!["Personal/Kept"]);
        let tombstoned: Vec<&Skipped> = plan
            .skipped
            .iter()
            .filter(|skipped| skipped.what.starts_with("DELETED:Personal"))
            .collect();
        assert_eq!(tombstoned.len(), 4, "{:?}", plan.skipped);
        let refused: Vec<&str> = tombstoned
            .iter()
            .filter(|skipped| skipped.why.contains("DELETED:"))
            .map(|skipped| skipped.why.as_str())
            .collect();
        assert_eq!(refused.len(), 2, "{:?}", plan.skipped);
        for why in refused {
            assert!(
                why.contains("the store keeps for deleted entries"),
                "the reason must name the rule: {why}"
            );
        }
        // Nothing the plan would write can be a tombstone.
        for name in plan.names() {
            assert!(!name.starts_with("DELETED:"), "{name}");
        }
    }

    #[test]
    fn cs1_a_title_containing_the_prefix_is_still_a_normal_name() {
        // Only the *start* of the planned name is the tombstone namespace
        // (`Entry::is_deleted` compares the first eight bytes). Skipping a title that
        // merely contains `DELETED:` would throw away a legitimate item.
        let export = r#"{"accounts":[{"vaults":[{"attrs":{"name":"V"},"items":[
            {"uuid":"a","state":"active","overview":{"title":"DELETED:x"},
             "details":{"loginFields":[{"value":"pw","designation":"password"}]}}
        ]}]}]}"#;
        let plan = plan_from_json(export.as_bytes(), &Options::default()).unwrap();
        assert_eq!(planned_names(&plan), vec!["V/DELETED:x"]);
        assert!(plan.skipped.is_empty(), "{:?}", plan.skipped);
        // And with a prefix that *is* the tombstone namespace, everything is refused.
        let options = Options {
            prefix: "DELETED:".to_string(),
            ..Options::default()
        };
        assert!(matches!(
            plan_from_json(export.as_bytes(), &options),
            Err(Error::Nothing)
        ));
    }

    // --- Audit R5 IP-7: a name is never handed out twice -------------------

    #[test]
    fn ip7_a_name_is_never_reused_when_the_suffixes_run_out() {
        // The old implementation looped `2u32..10_000` and then returned `base`,
        // which is *in* `used`: once 10 000 items shared one title, the next one
        // silently shared a name with another. A pool in which every suffix that
        // loop tried is taken reproduces that edge in one call.
        let base = "Personal/Bank/notes";
        let mut used = std::collections::BTreeSet::from([base.to_string()]);
        for suffix in 2..10_000 {
            used.insert(format!("{base}-{suffix}"));
        }
        assert_eq!(used.len(), 9_999);

        let next = unique_name(base, &mut used).expect("a free name exists");
        assert_eq!(
            next, "Personal/Bank/notes-10000",
            "the 10 000th name must be numbered, not the bare base"
        );
        assert!(
            used.contains(&next),
            "the pool records the name it handed out"
        );
        assert!(next.len() <= wsecret_core::format::KEY_MAX);

        let after = unique_name(base, &mut used).expect("still a free name");
        assert_eq!(after, "Personal/Bank/notes-10001");
        assert_ne!(next, after, "two items never share a name");

        // A long base still fits: the head is cut so the suffix stays inside 255.
        let long = format!("{}/{}", "V".repeat(40), "t".repeat(260));
        assert!(long.len() > wsecret_core::format::KEY_MAX);
        let mut used = std::collections::BTreeSet::from([long.clone()]);
        let numbered = unique_name(&long, &mut used).expect("a long base still gets a name");
        assert_eq!(numbered.len(), wsecret_core::format::KEY_MAX);
        assert!(numbered.ends_with("-2"));
    }
}
