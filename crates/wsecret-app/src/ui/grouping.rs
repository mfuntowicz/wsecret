//! Grouping: the two-level presentation over the store's flat names.
//!
//! The store is a flat `name -> secret` map (`docs/DEVIATIONS.md` D28); nothing
//! here changes it. A name is `totp32/?` + an optional vault segment + a group
//! (the 1Password item title) + an optional entry-role suffix:
//!
//! ```text
//! Private/gmail              vault Private, group gmail,  role password
//!                            (the bare group name is the item's password entry)
//! Private/gmail/username     role username;  /notes → notes;  /url → url
//! Private/gmail/Security-PIN role Field("Security-PIN") — the field title itself
//! totp32/Dev/github          vault Dev, group github, role one-time password
//! work, seed                 no vault, group = the name itself, role password
//! Private/gmail/notes/extra  role Field("notes/extra") — the raw remainder
//! ```
//!
//! Two vaults may hold the same group title — those are two different groups,
//! so [`Group::key`] is `vault/name` (plain `name` when there is no vault) and
//! never collides: a group name carries no `/`, a vault segment carries no `/`.
//!
//! [`Member::name`] is the **raw remainder** after `group/` (empty for the bare
//! password entry), and [`Group::store_name`] reassembles the original store
//! name from the parts. The one representational corner of that shape is
//! documented on [`Group::store_name`].

use super::widgets as w;

/// What a member of a group is, in 1Password's terms.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Role {
    /// The bare group name: the item's designated password.
    Password,
    /// The `username` suffix.
    Username,
    /// The `notes` suffix.
    Notes,
    /// The `url` suffix.
    Url,
    /// Any other suffix: a field title shown as-is (`Security-PIN`, `notes/extra`).
    Field(String),
    /// A TOTP name (`totp`/`totp32` — the CLI's rule).
    Totp,
}

impl Role {
    /// The entry-list label: the canonical word, or the field title as-is
    /// (`docs/UI-GROUPING-NOTES.md` D39 — `Security-PIN` renders `Security-PIN`).
    pub fn label(&self) -> String {
        match self {
            Role::Password => "Password".to_string(),
            Role::Username => "Username".to_string(),
            Role::Notes => "Notes".to_string(),
            Role::Url => "URL".to_string(),
            Role::Field(title) => title.clone(),
            Role::Totp => "One-time password".to_string(),
        }
    }
}

/// One entry of a group. [`Member::name`] is the raw remainder after `group/`;
/// [`Group::store_name`] puts the store name back together.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    /// The raw suffix remainder (`""` for the bare password entry).
    pub name: String,
    /// What the entry is for the item.
    pub role: Role,
}

/// One group: one 1Password item in one vault.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    /// The vault segment the members share, `None` when the names have none.
    pub vault: Option<String>,
    /// The item title (the first segment after the vault).
    pub name: String,
    /// The entries, in store order with the bare password first and TOTP last.
    pub members: Vec<Member>,
}

impl Group {
    /// The collision-free identity of a group: `vault/name`, or plain `name`
    /// when the group has no vault segment. Two vaults holding the same title
    /// produce two different keys.
    pub fn key(&self) -> String {
        match &self.vault {
            Some(vault) => format!("{vault}/{}", self.name),
            None => self.name.clone(),
        }
    }

    /// Whether the group holds a TOTP entry (the row's `· TOTP` marker).
    pub fn has_totp(&self) -> bool {
        self.members.iter().any(|member| member.role == Role::Totp)
    }

    /// Reassemble the original store name of one member.
    ///
    /// The `totp32/` prefix is re-added when the member is a TOTP entry and the
    /// assembled name is not a TOTP name by itself (the CLI rule keys on the
    /// name, so `totp32/Dev/github` needs the prefix while `vpn-totp32` never
    /// had one). The one corner this cannot represent: two store names that
    /// differ **only** in the literal `totp32/` prefix while both are TOTP names
    /// (`Dev/t` and `totp32/Dev/t`) map to the same member — the caller that
    /// needs exact names keeps the originals (`Shell::visible_members` does).
    #[allow(dead_code)] // the reassembly API, pinned by the tests below
    pub fn store_name(&self, member: &Member) -> String {
        let mut name = match &self.vault {
            Some(vault) => format!("{vault}/{}", self.name),
            None => self.name.clone(),
        };
        if !member.name.is_empty() {
            name.push('/');
            name.push_str(&member.name);
        }
        if member.role == Role::Totp && !crate::vault::is_totp_name(&name) {
            name = format!("totp32/{name}");
        }
        name
    }
}

/// One parsed store name: its vault, its group title and its member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parsed {
    /// The vault segment, `None` when the name has none.
    pub vault: Option<String>,
    /// The item title.
    pub group: String,
    /// The suffix remainder and its role.
    pub member: Member,
}

impl Parsed {
    /// The [`Group::key`] this name belongs to.
    pub fn key(&self) -> String {
        match &self.vault {
            Some(vault) => format!("{vault}/{}", self.group),
            None => self.group.clone(),
        }
    }
}

/// Split one store name into vault, group and member (the rules of the module
/// docs). `totp32/` is stripped before the vault segment
/// (`super::widgets::split_vault`), so `totp32/Dev/github` groups with
/// `Dev/github`, not with a group called `totp32/Dev/github`.
pub fn parse(name: &str) -> Parsed {
    let totp = crate::vault::is_totp_name(name);
    let (vault, rest) = w::split_vault(name);
    let (group, remainder) = match rest.split_once('/') {
        Some((group, remainder)) => (group, remainder),
        None => (rest, ""),
    };
    let role = if remainder.is_empty() {
        if totp {
            Role::Totp
        } else {
            Role::Password
        }
    } else if remainder.eq_ignore_ascii_case("username") {
        Role::Username
    } else if remainder.eq_ignore_ascii_case("notes") {
        Role::Notes
    } else if remainder.eq_ignore_ascii_case("url") {
        Role::Url
    } else {
        // The field title itself, raw (`notes/extra` shows `notes/extra`).
        Role::Field(remainder.to_string())
    };
    Parsed {
        vault: vault.map(str::to_string),
        group: group.to_string(),
        member: Member {
            name: remainder.to_string(),
            role,
        },
    }
}

/// The member order inside a group: the bare password first, the entry roles in
/// store order in the middle, TOTP last.
pub fn member_tier(role: &Role) -> u8 {
    match role {
        Role::Password => 0,
        Role::Totp => 2,
        _ => 1,
    }
}

/// Group the flat names into the two-level list. Groups are in first-seen
/// order; members are in store order with the bare password first and TOTP
/// last (`member_tier`).
pub fn group_names(names: &[String]) -> Vec<Group> {
    let mut groups: Vec<Group> = Vec::new();
    for name in names {
        let parsed = parse(name);
        match groups
            .iter_mut()
            .find(|group| group.vault == parsed.vault && group.name == parsed.group)
        {
            Some(group) => group.members.push(parsed.member),
            None => groups.push(Group {
                vault: parsed.vault,
                name: parsed.group,
                members: vec![parsed.member],
            }),
        }
    }
    for group in &mut groups {
        group
            .members
            .sort_by_key(|member| member_tier(&member.role));
    }
    groups
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    /// The fixture store (`…\Temp\ui-vaults\store`), in store order — the nine
    /// names every UI screenshot of this repo is taken against.
    fn fixture() -> Vec<String> {
        [
            "Private/gmail",
            "Private/gmail/notes",
            "Dev/github",
            "Dev/github/username",
            "totp32/Dev/github",
            "Shared/amazon",
            "Shared/amazon/username",
            "Games/steam",
            "work",
        ]
        .iter()
        .map(|name| (*name).to_string())
        .collect()
    }

    /// One line per group — easy to read when an assert fails.
    fn shape(groups: &[Group]) -> Vec<String> {
        groups
            .iter()
            .map(|group| {
                let members: Vec<String> = group
                    .members
                    .iter()
                    .map(|member| format!("{}:{:?}", member.name, member.role))
                    .collect();
                format!("{} -> {}", group.key(), members.join(" "))
            })
            .collect()
    }

    #[test]
    fn the_fixture_store_groups_into_five_groups() {
        let groups = group_names(&fixture());
        assert_eq!(
            shape(&groups),
            vec![
                "Private/gmail -> :Password notes:Notes",
                "Dev/github -> :Password username:Username :Totp",
                "Shared/amazon -> :Password username:Username",
                "Games/steam -> :Password",
                "work -> :Password",
            ]
        );
        // The count line of `docs/UI-GROUPING-NOTES.md` item 5.
        assert_eq!(groups.len(), 5);
        assert_eq!(groups.iter().map(|g| g.members.len()).sum::<usize>(), 9);
    }

    #[test]
    fn the_same_title_in_two_vaults_is_two_groups() {
        let names: Vec<String> = ["Dev/github", "Private/github"]
            .iter()
            .map(|name| (*name).to_string())
            .collect();
        let groups = group_names(&names);
        assert_eq!(
            shape(&groups),
            vec!["Dev/github -> :Password", "Private/github -> :Password"]
        );
        // …and their keys cannot collide.
        assert_ne!(groups[0].key(), groups[1].key());
    }

    #[test]
    fn keys_are_collision_free_across_vaults_and_their_absence() {
        let names: Vec<String> = ["Private/gmail", "gmail"]
            .iter()
            .map(|name| (*name).to_string())
            .collect();
        let groups = group_names(&names);
        assert_eq!(groups[0].key(), "Private/gmail");
        assert_eq!(groups[1].key(), "gmail");
        assert_ne!(groups[0].key(), groups[1].key());
    }

    #[test]
    fn a_name_without_a_slash_is_its_own_group() {
        let groups = group_names(&["work".to_string()]);
        assert_eq!(shape(&groups), vec!["work -> :Password"]);
        let groups = group_names(&["work".to_string(), "seed".to_string()]);
        assert_eq!(
            shape(&groups),
            vec!["work -> :Password", "seed -> :Password"]
        );
    }

    #[test]
    fn totp32_is_stripped_before_grouping() {
        // A lone TOTP entry groups under its vault + title…
        let groups = group_names(&["totp32/Dev/github".to_string()]);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].vault.as_deref(), Some("Dev"));
        assert_eq!(groups[0].name, "github");
        assert_eq!(groups[0].members[0].role, Role::Totp);
        // …and joins the group its non-TOTP siblings form, never a group called
        // `totp32/…`.
        let groups = group_names(&fixture());
        assert!(groups.iter().all(|group| !group.name.contains("totp32")));
        assert!(groups.iter().all(|group| group.name != "totp32"));
        let github = groups
            .iter()
            .find(|group| group.key() == "Dev/github")
            .expect("the github group exists");
        assert_eq!(github.members.len(), 3);
    }

    #[test]
    fn roles_follow_the_suffix_rules() {
        let role = |name: &str| parse(name).member.role;
        assert_eq!(role("Private/gmail"), Role::Password);
        assert_eq!(role("Private/gmail/username"), Role::Username);
        assert_eq!(role("Private/gmail/notes"), Role::Notes);
        assert_eq!(role("Private/gmail/url"), Role::Url);
        assert_eq!(
            role("Private/gmail/Security-PIN"),
            Role::Field("Security-PIN".to_string())
        );
        assert_eq!(role("totp32/Dev/github"), Role::Totp);
        assert_eq!(role("work"), Role::Password);
        assert_eq!(role("seed"), Role::Password);
        assert_eq!(
            role("Private/gmail/notes/extra"),
            Role::Field("notes/extra".to_string())
        );
    }

    #[test]
    fn members_are_ordered_bare_first_and_totp_last() {
        // Store order is deliberately against the display order here.
        let names: Vec<String> = [
            "totp32/Dev/github",
            "Dev/github/username",
            "Dev/github/notes",
            "Dev/github",
        ]
        .iter()
        .map(|name| (*name).to_string())
        .collect();
        let groups = group_names(&names);
        assert_eq!(groups.len(), 1);
        let order: Vec<(&str, Role)> = groups[0]
            .members
            .iter()
            .map(|member| (member.name.as_str(), member.role.clone()))
            .collect();
        assert_eq!(
            order,
            vec![
                ("", Role::Password),
                ("username", Role::Username),
                ("notes", Role::Notes),
                ("", Role::Totp),
            ]
        );
    }

    #[test]
    fn every_member_name_reassembles_to_the_original_name() {
        // The fixture plus every rule example of the module docs, plus the two
        // TOTP shapes (`totp32/` prefix vs. a `totp` name without one).
        let names: Vec<String> = [
            "Private/gmail",
            "Private/gmail/username",
            "Private/gmail/notes",
            "Private/gmail/url",
            "Private/gmail/Security-PIN",
            "Private/gmail/notes/extra",
            "totp32/Dev/github",
            "Dev/github/username",
            "Shared/amazon",
            "Games/steam",
            "work",
            "seed",
            "vpn-totp32",
            "totp32/work",
            "Private/vpn-totp32",
        ]
        .iter()
        .map(|name| (*name).to_string())
        .collect();
        for group in group_names(&names) {
            for member in &group.members {
                let rebuilt = group.store_name(member);
                assert!(
                    names.contains(&rebuilt),
                    "rebuild of a member of {} produced {rebuilt}",
                    group.key()
                );
            }
        }
        // …and every original is covered exactly once.
        let mut rebuilt: Vec<String> = Vec::new();
        for group in group_names(&names) {
            for member in &group.members {
                rebuilt.push(group.store_name(member));
            }
        }
        rebuilt.sort();
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(rebuilt, sorted);
    }

    #[test]
    fn role_labels_are_the_canonical_words_and_field_titles_as_is() {
        assert_eq!(Role::Password.label(), "Password");
        assert_eq!(Role::Username.label(), "Username");
        assert_eq!(Role::Notes.label(), "Notes");
        assert_eq!(Role::Url.label(), "URL");
        assert_eq!(Role::Totp.label(), "One-time password");
        // The field title itself — no prettification.
        assert_eq!(
            Role::Field("Security-PIN".to_string()).label(),
            "Security-PIN"
        );
        assert_eq!(
            Role::Field("notes/extra".to_string()).label(),
            "notes/extra"
        );
    }

    #[test]
    fn a_group_marks_totp_only_when_it_holds_one() {
        let groups = group_names(&fixture());
        let has_totp: Vec<bool> = groups.iter().map(Group::has_totp).collect();
        assert_eq!(has_totp, vec![false, true, false, false, false]);
    }
}
