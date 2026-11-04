# UI-QA-R6 — independent verification of the two-level list (`DEVIATIONS.md` D39)

Verifier: this pass read `docs/DEVIATIONS.md` **D39**, `docs/UI-GROUPING-NOTES.md`, `docs/APP-UX.md`
(§1.2/§2/§5), `docs/UI-DESIGN.md` §13, `docs/UI-DESIGN-IMPL.md` §12, `docs/UI-REDESIGN.md`,
`docs/UI-CRITIQUE-R6.md`, `docs/UI-QA-R5.md` §11–§15 first, then the code
(`crates/wsecret-app/src/ui/grouping.rs` first) and the `docs/evidence-ui-after/r7/` set. Every
measurement below is from this pass's own re-capture (`docs/evidence-ui-after/r7-verify/`, the
fixture store `C:\Users\momo-\AppData\Local\Temp\ui-vaults\store`, passphrase `hunter2`,
`wake.ps1` then `shotstate.ps1`/`shotbytitle.ps1` — the repo's own scripts, the real smoke binary)
or from this pass's own gate runs. No git command was run; no dependency was added; no
`unwrap`/`expect`/`panic!` outside `#[cfg(test)]` (checked by grep over `grouping.rs`, `shell.rs`,
`views.rs`); no secret material is printed or logged anywhere in this pass (names only — names are
not secrets per `APP-UX.md` §1.2).

## 1. Gates (run by this pass, after the one fix in §5)

| Gate | Result |
|---|---|
| `cargo test --workspace` | **PASS** — 31 suites, 0 failed (incl. 93 `wsecret-app` unit — 10 grouping + the level tests — 4 `output`, 3 `subsystem`, 2 `ui-fixes`, 116 `cli`) |
| `cargo clippy --workspace --all-targets -- -D warnings` | **PASS** |
| `cargo fmt --all --check` | **PASS** |

## 2. Name → group → role (from `grouping.rs::parse`/`group_names`, cross-checked with the tests and the live store)

The live store was listed with `SECRET_NO_CONSOLE=1 SECRET_STORE=… wsecret list`: **the same nine
names in the same store order** as `tests::fixture()` pins, so the tests' fixture is the store.

| store name (store order) | vault | group (key) | member | role | row label | display position |
|---|---|---|---|---|---|---|
| `Private/gmail` | Private | gmail (`Private/gmail`) | *(bare)* | Password | `Password` | group 1, member 1 |
| `Private/gmail/notes` | Private | gmail | `notes` | Notes | `Notes` | group 1, member 2 |
| `Dev/github` | Dev | github (`Dev/github`) | *(bare)* | Password | `Password` | group 2, member 1 |
| `Dev/github/username` | Dev | github | `username` | Username | `Username` | group 2, member 2 |
| `totp32/Dev/github` | Dev | github | *(bare; `totp32/` stripped)* | Totp | `One-time password` | group 2, member 3 (TOTP last) |
| `Shared/amazon` | Shared | amazon (`Shared/amazon`) | *(bare)* | Password | `Password` | group 3, member 1 |
| `Shared/amazon/username` | Shared | amazon | `username` | Username | `Username` | group 3, member 2 |
| `Games/steam` | Games | steam (`Games/steam`) | *(bare)* | Password | `Password` | group 4, member 1 |
| `work` | — | work (`work`) | *(bare)* | Password | `Password` | group 5, member 1 |

Groups in first-seen order = `Private/gmail`, `Dev/github`, `Shared/amazon`, `Games/steam`, `work`
→ **5 groups · 9 entries**, exactly what `the_fixture_store_groups_into_five_groups` asserts and
what `r7-groups-all.png` renders. Every row of this table is pinned by a test: the fixture shape
(`…five_groups`), the roles (`roles_follow_the_suffix_rules`), the order
(`members_are_ordered_bare_first_and_totp_last`), the exact-one-group partition and the reassembly
(`every_member_name_reassembles_to_the_original_name` — rebuilt set == original set, each name once),
`totp32/` stripping and its landing in `Dev/github` (`totp32_is_stripped_before_grouping`, which
also asserts the github group holds 3 members), two vaults / same title → two groups
(`the_same_title_in_two_vaults_is_two_groups` + `keys_are_collision_free…`), and `work` as a group
of one (`a_name_without_a_slash_is_its_own_group`). The test names and my derivation agree with
`DEVIATIONS.md` D39's table line for line.

## 3. Verification table (one row per check)

| # | Check | How verified | Result |
|---|---|---|---|
| G1 | fixture store's names == the tests' fixture | live `wsecret list` (9 names, same order) | **PASS** |
| G2 | every name lands in exactly one group | `group_names` partitions by key; shape test sums to 9 across 5 groups | **PASS** |
| G3 | members reassemble to the original names | `every_member_name_reassembles_to_the_original_name` (15 names incl. every rule shape + both TOTP shapes; multiset equality) | **PASS** |
| G4 | `totp32/…` lands in its group | `totp32_is_stripped_before_grouping`; `Dev/github` has 3 members incl. the Totp (shot `v-groups-all.png` shows `3 · TOTP`) | **PASS** |
| G5 | two vaults, same title → separate groups | `the_same_title_in_two_vaults_is_two_groups`; keys `Dev/github` ≠ `Private/github` | **PASS** |
| G6 | `work` (no slash) is a group of one | `a_name_without_a_slash_is_its_own_group`; shot shows `work … 1 Other` | **PASS** |
| G7 | roles/labels (Password/Username/Notes/URL/One-time password, fields as-is) | `roles_follow_the_suffix_rules` + `role_labels_are_the_canonical_words…`; entry-level shots | **PASS** |
| G8 | member order bare-first, TOTP-last, store order between | `members_are_ordered_bare_first_and_totp_last`; `v-group-totp.png` order | **PASS** |
| I1 | click enters a group | `shell.rs:1859` — press+release on the row plate builds the click → `enter_group` (row activation is the pointer-chrome state; input injection is impossible on this host, so code + tests only) | **PASS (code)** |
| I2 | `Enter` enters the group | search-field `Enter` → `Msg::EnterGroup` (highlighted-or-first, `shell.rs:1672`); still exactly two `AcceleratorKey::Enter` bindings (unlock + select-first) — `tests/ui-fixes.rs` fix2 | **PASS (code+test)** |
| I3 | leave via the back affordance | `views.rs::back_row` — one 32 DIP monochrome `← groups` row → `Msg::LeaveGroup`; visible in all entry-level shots | **PASS** |
| I4 | leave via `Esc` | **cannot be bound** — verified in the pinned crate: `windows-reactor` 0.100.0 `element.rs:2109` `enum AcceleratorKey { R, NumberPad0–9, Divide, Multiply, Subtract, Add, Decimal, Enter }`, no Escape variant. D39 documents this; the back row is the leave path | **PASS (documented gap)** |
| I5 | vault-chip change leaves a group | `apply_vault_filter` → `leave_group`; test `lock_refresh_and_the_vault_chip_leave_an_entered_group` (hooks cannot express it — code + test read) | **PASS** |
| I6 | lock leaves a group | `finish_lock` resets `group`/selections; same test; `v-locked.png` shows the lock screen | **PASS** |
| I7 | refresh leaves a group | `spawn_refresh` → `note_refresh` → `leave_group`; `Msg::Refreshed` also leaves if the group vanished; same test | **PASS** |
| I8 | search at both levels | `search_filters_the_level_you_are_on` (groups by name or member name/role; entries by role label or name); `v-search-groups.png` / `v-search-entries.png` | **PASS** |
| I9 | detail card at entry level (password + TOTP) | `v-group-password.png` (badge `password`, opaque dots well, Copy secret/Reveal) and `v-group-totp.png` (code, track, `4 s left of 30 s`, Copy code); `selected_name()` is `None` at the group level so no card there | **PASS** |
| I10 | auto-selected entry on group entry | `apply_enter_group` selects the `Role::Password` member (else member 0); test `entering_a_group_auto_selects_its_password_entry`; `v-group-password.png` shows `Password` selected on entry | **PASS** |
| I11 | level changes clear query + both selections; cross-level selection events are dropped | `entering_and_leaving_a_group_reset_the_level_state`; `Msg::Select`/`Msg::SelectGroup` guard each other's level (`shell.rs:1697–1712`) | **PASS** |
| V1 | group list (`All` + one vault) | `v-groups-all.png`, `v-groups-dev.png` — hierarchy reads: name left, `count · TOTP` + muted vault caption right; `1 of 5 groups · 3 of 9 entries · Dev`; chips stay the HOVER-plate style | **PASS** |
| V2 | entered group (password selected / TOTP selected) | `v-group-password.png`, `v-group-totp.png` — back row + role labels + card underneath | **PASS** |
| V3 | search at both levels | `v-search-groups.png` (`0 of 5 groups · 0 of 9 entries`, `No group matches “zzz”`/`Clear the search box to see all 5.`), `v-search-entries.png` (`0 of 3 entries in github`, `No entry matches “zzz”`/`… all 3.`) | **PASS** |
| V4 | locked | `v-locked.png` — label → opaque well → `Unlock` → `Locked`; no secret | **PASS** |
| V5 | hierarchy legibility / no clip / overlap / jump | all 8 PNGs inspected on screen: role labels and captions legible (muted 0.62 ladder unchanged), nothing clips or overlaps; between levels the search well and count line stay put (the chips row and the back row are both 32 DIP + `SPACE_2`) | **PASS** |
| V6 | back affordance obvious | `← groups` top-left, own row, full-strength label, only control above the search well | **PASS** |
| V7 | count line + placeholder follow the level | `5 groups · 9 entries`/`Search groups` vs `2 entries in gmail`/`Search entries in gmail`; `n of N` forms while querying; `· Dev`/`· Other` trailing kept (`v-groups-all.png`, `v-groups-dev.png`) | **PASS** |
| R1 | no secret where it should not be | rows are names/roles only; card value is dots in the opaque well; TOTP code is per-spec (`APP-UX.md` §1.2) and unselectable; SSH page shows the public line only | **PASS** |
| R2 | detail card ≤ 200 DIP | `DETAIL_MAX_HEIGHT = 200.0` + `ScrollViewer` cap (`views.rs::vault_page`); measured tallest card (TOTP) on `v-group-totp.png`: outer 397 px @ 2 px/DIP = **198.5 DIP** incl. stroke+rim (fill 195 DIP) — under the cap, nothing clipped | **PASS** |
| R3 | vault chips still work | `v-groups-dev.png`: `Dev` filters to `github`, count goes `n of N`, the redundant caption leaves the rows | **PASS** |
| R4 | SSH page unaffected | `v-ssh.png`: `Agent running · 1 key`, `not loaded` plate, `Load`/`Unload`/`Export public`, `Add a key` — identical to the pre-grouping layout | **PASS** |
| R5 | `SMOKE …` output shape unchanged | plain run and `WSECRET_SMOKE_ACTION=group` + `WSECRET_SMOKE_GROUP=github` runs both print exactly `SMOKE unlock_ms=… entries=9` / `SMOKE window_painted=true paint_ms=… capture_excluded=false` / `SMOKE store=… list_query=ok entries=9 corrupt=0`, exit 0 — byte-shape identical to `APP-UX.md` §5.2 (the group hooks print nothing, as D39 §7 requires) | **PASS** |
| R6 | no `unwrap`/`expect`/`panic!` outside tests | grep over `grouping.rs`, `shell.rs`, `views.rs`: every hit is inside `#[cfg(test)]` (grouping tests from line 219, shell 2135, views 1271) | **PASS** |
| R7 | no new dependencies | `Cargo.toml` still pins `windows-reactor = "=0.100.0"`; `grouping.rs` is pure `std` | **PASS** |

## 4. Defects found

| id | file:line | what is wrong | what was required | closed |
|---|---|---|---|---|
| **R6-1** (minor, UI copy) | `crates/wsecret-app/src/ui/views.rs:812` | the search-box tooltip read `Type to filter — Enter selects the first match` at **both** levels, but at the group level `Enter` **opens the group** (`Msg::EnterGroup`, `APP-UX.md` §2: "Enter \| group level \| open the group") — the tooltip misdescribed the primary keyboard action of the new first level | the tooltip must name what `Enter` does at the level it is shown | **yes** — closed by this pass (§5); unchanged in round 8 |

That is the only defect this pass found. The grouping itself is correct on every name of the store
(§2), the counts and empty states match D39 and the README row-for-row, and the interaction state
rules (I1–I11) hold in code and tests.

## 5. What this pass fixed

* **R6-1** — `views.rs::search_box`: the tooltip is now level-aware (`Type to filter — Enter opens
  the highlighted group, else the first match` at the group level, the old `… selects the first
  match` at the entry level). One string, no layout, no message, no test pins the old wording
  (checked by grep). Gates re-run green after the fix (§1 is the post-fix run).

## 6. What this pass left, and why

| Left | Why | closed (round 8) |
|---|---|---|
| `Esc` does not leave a group | Measured truth: the pinned `AcceleratorKey` (`windows-reactor` 0.100.0 `element.rs:2109`) has no Escape variant, so the toolkit cannot express the binding at all. D39 documents it and the `← groups` row is the leave path; a global hook or key poll would be the kind of hack the working rules forbid. Not a grouping defect — a pinned-toolkit gap | **no** — the enum gap is unchanged; the back row remains the leave path |
| click / `Enter` into a group not photographed | WinUI input injection is impossible on this host (`APP-UX.md` §5.1, re-measured in earlier rounds); the paths are code + test pinned (I1/I2) and the smoke hook `WSECRET_SMOKE_ACTION=group`/`WSECRET_SMOKE_GROUP` renders the resulting state, which the captures show | **no** — still unphotographable on this host; code + test pinned |
| `Member { name, role }` cannot represent `Dev/t` vs `totp32/Dev/t` (both TOTP) | The D39-documented corner of the owner-pinned member shape; the shell keeps exact store names (`Shell::group_entries`) so copy/reveal are correct. Changing the shape is a D39 change, and no measurement on this fixture makes it bite | **no** — owner-pinned shape; nothing measured makes it bite |
| `Security-PIN` renders `Security-PIN`, not `Security PIN` | The D39 judgment call ("the field title itself"/"field titles as-is" are the pinned rules; the ask's prose is read as the same example). No measurement can refute a wording decision — owner call, left as recorded | **no** — wording is an owner call |
| singleton drill-down is uniform (`work` → a one-row entry list) | D39 decision 1; it *is* the two-level shape the ask specifies. A design decision, not a defect — flagged below as worth an owner look, not changed | **yes (by decision)** — re-measured in round 8: there is **no extra click to shortcut**. `apply_enter_group` auto-selects the group's password entry, so the card (masked well + `Copy secret`) is on screen the moment `work` opens; the one-row list costs zero clicks. A direct-select shortcut could not remove a click — it could only make a one-member group behave differently from every other and force the count line/placeholder/back vocabulary into a third shape. Uniform drill-down stands (`DEVIATIONS.md` D39 decision 1, round-8 measurement appended) |
| the group row's right cell (`3 · TOTP Dev`) is dense | Each piece is legible and tonally distinct (ink `· TOTP`, muted count/vault) and it follows the D36 trailing-caption rule; splitting it further would be a redesign | **yes (spacing)** — no redesign: the trailing vault caption is now its own `Grid` cell at the row's 8 DIP column gap (the `3 · TOTP` cluster keeps the 4 DIP inner rhythm), so `Dev` reads as a separate trailing label instead of a third glued token (`docs/evidence-ui-after/r8/r8-groups-all.png`) |

## 7. Top three still worth doing

*(Round 8: item 1 is **closed by decision** — see §6/§8; item 2 is still open; item 3 is half
-closed — the changed rows of both levels are re-shot in light (`docs/evidence-ui-after/r8/`), the
-full light set of both levels' every state remains.)*

1. **Owner look at the singleton drill-down** (D39 decision 1): `work` costs one click and one row
   to reach its only entry. It is consistent and it is what the ask says, but it is the one place a
   user may expect a shortcut — measure the ask before changing it.
2. **A real-input pass on a host where keystrokes reach WinUI** (or a toolkit with an Escape/arrow
   API): I1/I2/I4 are code claims here. A future `windows-reactor` with an `Escape` variant would
   close the `Esc` residue for good.
3. **Light-theme re-shoot of the two levels** (`WSECRET_SMOKE_THEME=light`): this pass verified dark
   only; the light token column's known residues (`UI-QA-R5.md` §12) apply unchanged, but the two
   new rows (group row, back row) deserve one light capture set.

## Evidence

`docs/evidence-ui-after/r7-verify/`: `v-groups-all.png`, `v-groups-dev.png`, `v-group-password.png`,
`v-group-totp.png`, `v-search-groups.png`, `v-search-entries.png`, `v-locked.png`, `v-ssh.png` —
all eight captured by this pass (fixture store, `hunter2`, `wake.ps1` + `shotstate.ps1`, client crop
840 × 1250 px @ 200 % DPI) and all eight inspected on screen. They are structurally identical to
the implementer's `docs/evidence-ui-after/r7/` set, which they confirm.

## 8. Round-8 close-out (polish pass)

The round-8 polish closed the two closable rows of §6 (marked in its `closed` column) and applied
the `docs/UI-CRITIQUE-R6.md` taste rubric to the labels of both levels. Gates after every change:
`cargo test --workspace` **PASS**, `cargo clippy --workspace --all-targets -- -D warnings` **PASS**,
`cargo fmt --all --check` **PASS** (the `SMOKE …` output shape re-verified byte-identical on every
capture run).

| change | why | evidence |
|---|---|---|
| query-miss empty state: padlock glyph deleted (`w::no_result`) and the hint names its noun (`Clear the search box to see all 5 groups.` / `… all 3 entries.`) | a padlock over `No group matches …` reads as "locked" — nothing is locked when a query matches nothing; `see all 5.` left "5 what?" to the reader | `r8/r8-search-groups.png`, `r8/r8-search-entries.png` |
| detail-card head: the `password`/`note` plates are deleted (plate only for `TOTP`/`SSH`) and with them the flat list's `· TOTP` title suffix (`row_label` deleted; the title is `split_vault`'s rest) | `docs/UI-CRITIQUE-R6.md` §2 item 7; with role-labelled rows a `password` plate on the `Username` entry named the wrong thing, and `github · TOTP` + `TOTP` was the critique's "two identical words" in one card head | `r8/r8-group-password.png` (card: `gmail`, no plate), `r8/r8-group-totp.png` (card: `github` + `TOTP`) |
| group row: the trailing vault caption is its own `Grid` cell at the row's 8 DIP column gap | closes the §6 "dense" flag as spacing, not redesign | `r8/r8-groups-all.png` (`3 · TOTP  Dev`) |
| singleton drill-down: **decision recorded, no code change** | see §6 — the auto-selected card means no click is there to remove | `r8/r8-group-password.png` (the card on entry) |
| light column of the two new levels | half of §7 item 3 | `r8/r8-light-groups-all.png`, `r8/r8-light-group-password.png` |

### Final residue list (with reasons)

1. **`Esc` cannot leave a group** — the pinned `AcceleratorKey` (windows-reactor 0.100.0) has no
   Escape variant, and hooks/key-polling are the kind of hack the rules forbid; the `← groups` row
   is the leave path (D39 decision 3).
2. **Click/`Enter` into a group cannot be photographed** — WinUI input injection is impossible on
   this host; the paths are pinned by code and tests (I1/I2).
3. **`Member { name, role }` cannot distinguish `Dev/t` from `totp32/Dev/t`** — owner-pinned shape
   (D39); the shell keeps exact store names, so copy/reveal are correct.
4. **`Security-PIN` renders as the field title** — a wording decision no measurement can refute
   (D39).
5. **The entry-level count line names the group only** (`2 entries in gmail`) — D39 decision 5's
   pinned vocabulary; the vault is already fixed and was shown on the group row that was clicked,
   and naming it again would re-add the caption D36 deleted.
6. **Singleton groups still drill into a one-row entry list** — uniform by the round-8 decision;
   the row keeps every group's behaviour identical and the card's title says which entry it holds.
7. **The padlock stays on the true empty states** (store-missing, `Nothing stored yet`, `No SSH key
   here yet`) — the glyph + heading recipe (`docs/UI-CRITIQUE-R6.md` §2 item 9) and an `APP-UX.md`
   pin on the first-run screen; the query-miss state is the one where the glyph was wrong.
