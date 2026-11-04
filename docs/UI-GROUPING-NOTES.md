# UI grouping (two-level list) — progress notes

Job: vault page lists **groups**; entering a group lists its **entries by role**.
Owner ask: first level = vault name, second = group name; groups in the main list,
entries inside a group. Presentation only (`docs/DEVIATIONS.md` D28 — flat names).

Resume protocol: every item below is ticked only after its gate passes
(`cargo test -p wsecret-app`, `cargo clippy -p wsecret-app --all-targets -- -D warnings`,
`cargo fmt -p wsecret-app`). Append, never rewrite.

## Ground truth gathered

* Fixture store `C:\Users\momo-\AppData\Local\Temp\ui-vaults\store` (passphrase `hunter2`),
  listed with `SECRET_NO_CONSOLE=1 SECRET_STORE=… wsecret list` — **9 names, store order**:
  `Private/gmail`, `Private/gmail/notes`, `Dev/github`, `Dev/github/username`,
  `totp32/Dev/github`, `Shared/amazon`, `Shared/amazon/username`, `Games/steam`, `work`.
  → expected groups (first-seen order): `Private/gmail` [Password, Notes],
  `Dev/github` [Password, Username, Totp], `Shared/amazon` [Password, Username],
  `Games/steam` [Password], `work` [Password]. 5 groups · 9 entries.
* `AcceleratorKey` (windows-reactor 0.100) has **no Escape variant** → `Esc` cannot be
  bound; the `← groups` back affordance is the leave path (D39 records this).
* `key_accelerators` exist only on `Button` and `Grid`; row activation is done through
  the existing pointer-chrome state (press == Up surface = click).
* `w::split_vault` = strip `totp32/` prefix, then first segment = vault, rest = tail.

## Items

* [x] 1. `ui/grouping.rs` — `group_names`, `Group`/`Member`/`Role`, tests
       (fixture 9 names → 5 groups; two vaults/same title → 2 groups; `work`
       singleton; `totp32/` stripped; reassembly round-trip). Gate: PASS
       (test/clippy/fmt). Decisions: Member.name = raw remainder after `group/`
       ("" for the bare password entry); role = suffix when present
       (username/notes/url ci, else `Field(raw remainder)`), bare → `Totp` if the
       name is a TOTP name else `Password`; member order = bare password first,
       TOTP last, store order in between; `Group::key()` = `vault/name`, plain
       `name` when no vault (collision-free: group names carry no `/`).
* [x] 2. Group list: name left, muted member count + `TOTP` marker right, vault
       caption trailing on `All`; flush row + native selection. Gate: PASS.
       `views.rs::group_row` — `Grid[Star, Auto]`, right cell = muted member
       count (bare number) + ink `· TOTP` marker + trailing vault caption
       (`w::vault_label`, hidden when a vault is selected); the right-cell tone
       follows D-6 (ink on the selected row). Chips row is hidden at the entry
       level (the vault filter is a group-level control).
* [x] 3. Entry list: role labels (`Role::label`), `← groups` back button
       (32 DIP, `t::subtle_overrides`, literal `←` text — only probe-photographed
       glyphs may be FontIcon), password entry auto-selected on entry
       (`apply_enter_group`: `Role::Password` member, else member 0). Detail
       card unchanged (`entry_detail`, exact store names). Gate: PASS.
* [x] 4. Enter/click enters: row click = press+release on the same row plate
       (`Msg::Pointer` → `enter_group`); `Enter` builds `Msg::EnterGroup` at the
       group level (the search field's Enter accelerator — the only two Enter
       bindings stay unlock + select-first, `tests/ui-fixes.rs` fix2). `Esc`
       **cannot** be bound (`AcceleratorKey` has no Escape variant) — the back
       affordance is the leave path, documented in D39. Search filters the
       current level (groups: name or member name/role; entries: role label or
       name). Level changes clear the query. Gate: PASS.
* [x] 5. Count line (new muted caption row above the list) + placeholder follow
       the level: `5 groups · 9 entries` / `2 entries in gmail`, `Search groups`
       / `Search entries in gmail`; `n of N` forms while a query is active,
       ` · <Vault>`/` · Other` and ` · N unreadable` trailing fragments kept;
       `w::plural` throughout. Empty state: `No group matches …` / `No entry
       matches …`. Gate: PASS.
* [x] 6. Shell state `group: Option<String>` (key = `vault/name`, plain name
       when no vault — collision-free) + `group_selected: Option<usize>` (the
       group-level highlight, kept apart so a stale selection event can never
       land on an entry row); `Msg::EnterGroup(String)`/`Msg::LeaveGroup`/
       `Msg::SelectGroup`. Lock (`finish_lock`), refresh (`note_refresh` in
       `spawn_refresh`) and vault-chip change (`apply_vault_filter`) leave the
       entered group. Smoke: `WSECRET_SMOKE_ACTION=group` enters the first
       visible group, `WSECRET_SMOKE_GROUP=<name>` enters the named one before
       the action runs; `select`/`totp`/`reveal` now open an entry level first
       (named group, else the first / first-with-TOTP group); `nomatch` filters
       whichever level is on screen. `SMOKE …` output shape unchanged. Gate: PASS
       (93 unit + 9 integration + 4 output + 3 subsystem tests).
* [x] 7. Docs: `DEVIATIONS.md` **D39** (rules table + decisions: uniform drill-down
       for singletons, search = current level, back row over toolbar button,
       `Esc` unbindable, count line/placeholder, state rules, smoke hooks,
       corners); `APP-UX.md` §1.2 (two-level flow) + §2 (keyboard) + §5.1
       (`group` action, `WSECRET_SMOKE_GROUP`); `UI-DESIGN.md` §13 Vault bullet
       (round-7 amendment); `UI-DESIGN-IMPL.md` §12;
       `docs/evidence-ui-after/README.md` (r7 table).
* [x] 8. Evidence `docs/evidence-ui-after/r7/` (fixture store, `hunter2`,
       `wake.ps1` + `shotstate.ps1 -Group`): `r7-groups-all.png`,
       `r7-groups-dev.png`, `r7-group-password.png`, `r7-group-totp.png`,
       `r7-search-groups.png`, `r7-search-entries.png`, `r7-locked.png` — all
       seven checked on screen (none black).
* [x] 9. Round-8 polish (`docs/UI-QA-R6.md` §8 close-out, `DEVIATIONS.md` D39
       round-8 block). Closed the verifier's two closable §6 rows: the singleton
       drill-down **stays uniform by decision** (re-measured: the auto-selected
       card means `work`'s secret is one click and zero extra clicks — a
       shortcut could not remove a click, only make one row behave differently),
       and the group row's dense right cell was a spacing fix (vault caption in
       its own `Grid` cell at the 8 DIP column gap). Taste rubric
       (`UI-CRITIQUE-R6.md` §2 items 7/9) on the labels of both levels: the
       query-miss empty state loses the padlock and names its noun (`see all 5
       groups.` / `… all 3 entries.`); the detail-card head drops the
       `password`/`note` plates (kept: `TOTP`/`SSH`) and the flat list's `· TOTP`
       title suffix (`row_label` deleted; `badge_label(kind) -> Option`).
       Evidence `docs/evidence-ui-after/r8/` — 5 dark + 2 light shots, all
       checked on screen; `SMOKE …` shape byte-identical on every run. Gate:
       PASS (92 wsecret-app unit — one widget test deleted, one renamed).

## Final gates

* `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`,
  `cargo fmt --all --check` — see the report.

## Final state (round 8)

The two-level list is complete and verified twice (implementer + verifier) and
polished once (round 8). What remains is residue with reasons, listed in
`docs/UI-QA-R6.md` §8: `Esc` unbindable (toolkit), click/`Enter`
unphotographable (host), the `Member { name, role }` totp32 corner and
`Security-PIN` wording (D39 decisions), the entry-level count line naming
the group only (D39 vocabulary), the uniform one-row entry list of a singleton
(round-8 decision), and the padlock on the true empty states (the shared
glyph + heading recipe).
