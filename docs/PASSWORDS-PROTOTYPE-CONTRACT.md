# Passwords prototype — integration contract

## Stack and boundary

- Rust 2021, `windows-reactor = "=0.100.0"`, WinUI 3, Windows App Runtime 2.4+.
- Integrated target: `cargo run -p wsecret-app --bin wsecret-app -- --prototype`.
  With no arguments the app opens the real vault and asks for its passphrase.
- Prototype module: `crates/wsecret-app/src/ui/passwords/mod.rs`, mounted as a
  whole-window child by the existing `Shell::view`.
- No C# project, new crate, new third-party dependency, disk store, encryption,
  synchronization, authentication, or real credential access.
- The production `wsecret-app` binary and all files outside this prototype remain intact.
- Every item is fictional. Work email's fixture password is demonstration data only.

## Reference and visual target

The requested target is a light three-pane Windows 11 password manager titled
**Passwords**, with a 52 DIP title bar, 22/29/49 navigation/list/detail proportions
at 1440×900, pearl/ivory surfaces, porcelain cards, pale-blue selection and a
saturated Windows-blue primary action. Existing repository screenshots show older
products and are not the target reference. The detailed dimensions and tokens below
are the initial authoritative specification until screenshot comparison refines them.

Initial tokens: content `#F8F7F5`, cards `#FCFBFA`, primary text `#1B1B1F`,
secondary `#62636D`, accent `#0078D4`, selection `#DFEAFC`, borders `#DCDDE4`.
Card/tile/input/button radii: 16/14/12/10 DIP. Spacing uses multiples of 4.
Segoe UI Variable with system fallback. Detail title 30–32 semibold, pane heading
26–28 semibold, primary/item values 16, body/navigation 15–16, secondary 14,
labels/metadata 12–13. Navigation rows 48, vault rows 84, list tiles 56,
hero tile 88, search/actions 44, card padding 24, detail outer padding 32.

Use a native system caption implementation, never imitation caption buttons.
Mica is appropriate for the window foundation; Acrylic is for transient surfaces.
Do not assume arbitrary elements have independent backdrop support. Provide opaque
and contrast-safe fallbacks. Use Segoe Fluent Icons, never emoji.

## Shared model and state

`contracts.rs` is authoritative. `VaultItem` contains: integer identity, type
(Password/Passkey/SecureNote), title, username, website, fictional password,
notes, Personal/Work collection, favorite, passkey presence, created/last-used/
last-modified timestamps.

`VaultStore` operations are `items`, `item`, `add`, `update`, `set_favorite`,
`mark_used`, and `drain_events`. Add assigns a nonzero identity and selects the
returned item. If the active search/filter excludes a newly added item, the root
clears search and selects All items so list and detail never disagree. Every
mutation emits `StoreEvent`; the root drains events and all views re-query the
same store. Editing uses a draft; Cancel never calls the store.

`SharedState` owns selected ID, search, filter, sorting, current page, lock state
and auto-lock timeout. Work email is ID 1 and initially selected. Selection and
keyboard focus do not update `last_used_at`. Copy, website opening and passkey
demo use may do so. Recently used sorts that timestamp descending, then title;
recently updated sorts `last_modified_at` descending, then title.

Search covers title, username and website, case-insensitively. Filters include All,
Favorites, Passkeys (dedicated passkeys plus password items with a passkey),
Passwords, Secure notes, Personal and Work. Preserve a valid selection when
possible; when the selected row leaves the filtered result, select the first row
or show the appropriate empty/no-result state. Filtering alone does not rewrite
store data.

Dialog requests: NewItem, EditItem, PasskeyDemo, Profile, VaultSwitcher.
Clipboard, website, navigation, dialog, lock and inactivity service traits are in
`contracts.rs`. Inactivity starts at five minutes; input messages reset it, a
one-second timer checks it. Changing the timeout updates both SharedState and the
clock and resets elapsed activity, preventing an immediate stale expiry. Manual
lock is immediate. Lock closes dialogs, hides all vault content, resets password
reveal and preserves coherent state for unlock.

## Required fixtures and behavior

At minimum: Work email (`alex@example.com`, Work), Cloud storage (Personal),
Developer account (Work), Design workspace (Work), Home Wi-Fi (Secure note),
Travel account (Personal). Work email also has a demonstration passkey, website
`mail.example.com`, notes `Primary work account.` and a masked fictional password.

Navigation: Personal vault selector; All items, Favorites, Passkeys, Passwords,
Secure notes; Personal/Work collections; sample-labelled vault health; Settings;
Alex profile. Counts derive from fixtures. Settings and profile remain functional.

Initial detail: New item toolbar + implemented overflow actions, porcelain mail
tile, Work email heading, Work badge, favorite, Edit, Website/Username/Password
card, passkey card, notes card, quiet metadata, footer `Auto-lock: 5 minutes.`
Password starts masked and re-masks on selection or lock. Copy gives brief
nonmodal confirmation. Website opens the demonstration domain. Passkey Sign in
opens an explicitly simulated dialog, never a real authentication claim.
Secure-note and passkey details omit irrelevant password fields.

Editor: title, type, collection, favorite, type-appropriate fields, validation,
Save/Cancel and sensible focus. Title required. Settings: working auto-lock and
prototype preferences or an explicit limitation. Lock screen: app identity,
locked status, clearly labelled demo unlock. Profile/vault flyouts use Alex and
the available Personal demo vault. No decorative inert buttons.

Responsive layout:
- 1280+: full panes, about 22/29/49.
- 1040–1279: 72 DIP icon rail, 320 DIP list, remaining detail.
- 720–1039: compact rail plus one content pane; selection opens detail with Back.
Minimum about 720×640. Keep independent list/detail scrolling and preserve state
across layout changes. Collapsed navigation needs accessible names and tooltips.

Accessibility: logical keyboard navigation, visible focus distinct from selection,
accessible names for icon-only controls, labelled fields/errors, contrast and
opaque fallbacks, reduced motion, DPI/text scaling, predictable dialog/navigation
focus. Light theme only. Motion 120–180 ms where supported and appropriate.

## Ownership

Coordinator (only these files): `main.rs`, `app.rs`, `contracts.rs`, `services.rs`,
`sys.rs`, `crates/wsecret-app/Cargo.toml`, this contract, final integration documentation.
Only the coordinator edits another owner's files; agents request cross-cutting
changes instead of editing them.

1. **DesignSystem**: `design/**`, `docs/PASSWORDS-PROTOTYPE-VISUAL-SPEC.md`.
   Establishes the concrete resource names and reusable control APIs first.
2. **WindowNavigation**: `shell/**`. Window visuals, native title treatment,
   navigation, responsive reducer/layout. Consumes design APIs and shared state.
3. **VaultExperience**: `vault/**`. Store, fixtures, view model/reducer, list and
   detail views. Exposes typed `Msg`, effects for coordinator services, and views.
4. **SupportingScreens**: `supporting/**`. Editor/settings/lock/passkey/flyout
   state and views. Exposes typed `Msg`, store effects and views.
5. **Verification**: `tests/passwords-prototype/**` and
   `docs/PASSWORDS-PROTOTYPE-VERIFICATION.md` after integration. Independent
   behavior/accessibility/screenshot/build review; no production-file edits.

Each module exposes a typed `Msg` consumed by root `app::Msg`. Views may use
`ViewContext<app::PasswordsApp>` and wrap their messages in the corresponding
root variant. Models/reducers remain independent of WinUI where practical.
Effects request clipboard, website, dialog, store or lock operations from the
coordinator. Exact public APIs are documented in each module; integration adapts
at the root rather than leaking duplicate state between agents.

## Verification target

Build and launch the real binary. Test state behavior, search/filter/sort/
selection/favorites, editor Save/Cancel/validation, copy feedback/reveal reset,
manual/inactivity lock, responsive Back, keyboard/focus and preference controls.
Capture 1440×900 Work email, medium rail, narrow list/detail, editor and locked
states. Record actual display scaling and distinguish DIP layout from pixels.
No production capture exclusion is required because all values are fictional.
