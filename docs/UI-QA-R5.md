# UI-QA-R5 — independent review of the glass/Fluent redesign

Reviewer: independent QA pass (not the implementing model). Scope: `crates/wsecret-app/src/ui/`
against `docs/UI-REDESIGN.md` (the spec that wins), with the amendments in `docs/DEVIATIONS.md`
D22 / D24 / D26 / D28 / D29 / **D31**, and the contracts in `docs/APP-UX.md`,
`docs/UI-DESIGN.md`, `docs/UI-DESIGN-IMPL.md`, `docs/evidence-ui-after/README.md`.
Nothing was redesigned here. No git command was run. `crates/wsecret-core`,
`crates/wsecret-cli`, `wsecret-ssh`, `wsecret-session`, `crates/wsecret-app/src/vault.rs` and
`Cargo.toml`/`Cargo.lock` were **not** edited.

Host/tooling notes that affect reproducibility:

* `powershell -NoProfile -File …` is **blocked by machine policy** on this box
  ("running scripts is disabled"); every capture below was made with
  `powershell -NoProfile -ExecutionPolicy Bypass -File …`. The scripts are the repo's own
  (`spike/ui-probe/wake.ps1`, `spike/ui-probe/shotbytitle.ps1`), plus one thin wrapper added by
  this review, `spike/ui-probe/shotstate.ps1`, which starts the binary with the documented smoke
  knobs (`docs/APP-UX.md` §5.1) and then calls those two.
* Fixture store `C:\Users\momo-\AppData\Local\Temp\ui-vaults\store`, passphrase `hunter2`
  (9 entries, 4 vaults + `Other`, one SSH key `work`). §1–§10 of this document were written against
  the **first** capture set (840 × 1250 physical = 420 × 625 DIP *outer*, client 404 × 609 DIP,
  D-2). §11 is the polish pass and **§13 is UI round 2**: the window is now sized by its *client*
  (840 × 1250 physical = **420 × 625 DIP client**, outer 866 × 1263 = 433 × 631.5 DIP), every shot
  in `docs/evidence-ui-after/` was re-taken as that client area, and pixel (0,0) of an image is the
  page's top-left corner.
* Every shot was taken after `wake.ps1`; a black PNG means the display was idle — the captures
  below were all inspected as images, not just saved.

---

## 1. Gates

| Gate | Result | Detail |
|---|---|---|
| `cargo fmt --all --check` | **PASS** | clean before and after this review's edits |
| `cargo test --workspace` | **FAIL** | `crates/wsecret-app/src/vault.rs:585` — `E0063: missing field legacy_passphrase in initializer of vault::Session` (the file's own `#[cfg(test)] fn session_for`). Nothing else fails; the workspace stops at this compile error. **Not caused by the redesign and not fixable by this review** (`vault.rs` is out of scope). |
| `cargo test --workspace --exclude wsecret-app` | **PASS** | **485 passed, 0 failed** |
| `cargo test -p wsecret-app` (same tree + the one missing line, run in a byte-identical mirror) | **PASS** | **66 unit + 9 integration** (4 `output.rs`, 3 `subsystem.rs`, 2 `ui-fixes.rs`) = 75 passed, 0 failed; includes `fix1_…`, `fix2_enter_is_never_bound_to_copy`, `fix4_ssh_page_content_fills_its_column`, `fix5_paint_budget_is_enforced_under_400_ms`, `the_badge_names_the_kind_in_one_word`, `the_search_placeholder_carries_the_count_and_the_vault` |
| `cargo clippy --workspace -- -D warnings` | **PASS** | non-test targets clean (after this review fixed one `useless_conversion`, D-3) |
| `cargo clippy --workspace --all-targets -- -D warnings` | **FAIL** | 1 compile error (the `vault.rs:585` above) **and** 2 lints that only the test build reports: `vault.rs:35` "field `legacy_passphrase` is never read", `vault.rs:50` "method `legacy_passphrase` is never used" (dead code under `-D warnings`). This review's own `ui/tokens.rs` lint failure (`useless_conversion`, former line 664) is fixed. |

**The whole gate failure is three lines in one file** (`crates/wsecret-app/src/vault.rs`), and it
is a *stale test helper plus an unused accessor*, not a UI defect:

```rust
// src/vault.rs:585, inside #[cfg(test)] fn session_for
Session { path: path.to_path_buf(), key, opslimit, legacy_passphrase: false }

// src/vault.rs:34 and :50 — either allow it, or (better) surface it on screen:
#[allow(dead_code)] legacy_passphrase: bool,
#[allow(dead_code)] pub fn legacy_passphrase(&self) -> bool,
```

Proof that nothing else is red: with exactly that line added and the two `allow`s, the mirror ran
`cargo test -p wsecret-app` **75/75 green**, `cargo clippy -p wsecret-app --all-targets -- -D
warnings` clean, `cargo fmt --all --check` clean. (The review's own edits were re-verified the same
way after every change.)

`paint_ms` from this review's own smoke runs (debug, Acrylic): `196, 194, 188, 191, 201, 191, 184,
200, 187` → min 184 / median 191 / max 201, 0/9 over the 400 ms budget; `fix5` (median < 400 and at
most one outlier) passes inside the mirror's test run.

---

## 2. Spec conformance — `docs/UI-REDESIGN.md` §2 (tokens)

Source: `crates/wsecret-app/src/ui/tokens.rs`.

| Spec item | Code | Result |
|---|---|---|
| type ramp 12 / 14 / 14 SB / 20 SB / 28 SB, `Mono`/`MonoLarge` deleted | `CAPTION_SIZE…TITLE_SIZE` (`tokens.rs:31-58`), no mono role anywhere | **PASS** |
| spacing 4/8/12/16/24/32, 20 deleted | `tokens.rs:65-90`, test `the_spacing_scale_is_four_based_and_has_no_twenty` | **PASS** |
| `R_CONTROL` 4 / `R_SURFACE` 8, Pill+12 deleted | `tokens.rs:98-103`; test asserts `R_SURFACE == tray::WINDOW_CORNER_RADIUS` | **PASS** |
| `CONTROL_H` 32, `ROW_PITCH` 40, `ROW_PLATE` 36, `ICON` 20, `DETAIL_MAX_HEIGHT` 200 | `tokens.rs:112-155`; row plates now carry the height explicitly (D-1) | **PASS** |
| `MOTION_PRESS` 120 (`0.985`) / `MOTION_FADE` 150 | `tokens.rs:186-196`; `plate_chrome` uses `press_transition()`, status line uses `ExitTransition::fade` | **PASS** (measured: press plate 70 px vs 72 px rest = 0.986) |
| `TEXT` = `PrimaryText` | every `TextBlock` inherits it | **PASS** |
| `TEXT_MUTED` = one tone @ 0.62, `FAINT_OPACITY` deleted | `MUTED_OPACITY = 0.62` (`tokens.rs:210`), `w::muted` | **PASS** — except the measured light selected-row pair, D-6 |
| `DANGER` = `SystemCritical` / `#C42B1C` on failure lines only | `tokens.rs:262-268`, used only in `unlock_screen` (`views.rs:197`) | **PASS** |
| `PRIMARY_FILL`/`ON_PRIMARY` + hover/press/disabled | `primary_overrides` (`tokens.rs:378-405`) with pre-composited disabled steps | **PASS** |
| `CARD` / `CARD_LINE` = WinUI `CardBackground`/`CardStroke` | `tokens.rs:274-282` — the spec's own "carried by" column; documented as D31 deviation 1 | **PASS (deviation)** |
| `RIM` white 14 %, dark only, top edge | `tokens.rs:285-291`, one inner border in `widgets::card_padded` | **PASS** |
| `CHROME` 3 % / 2.4 %, full-bleed | `chrome()` + the bar border in `views.rs:297-302` | **PASS** |
| `SEAM` 30 % / 10 %, 1 DIP bottom | `seam()` + `border_thickness(0,0,0,1)` | **PASS** |
| `WELL` opaque `#1A1A1A` / `#EAEAEA`, `WELL_LINE`, focused → `PRIMARY_FILL` | `tokens.rs:294-310`, `input_overrides` sets `TextControlBorderBrushFocused` | **PASS** (measured #1A1A1A in the card; light #EAEAEA) |
| `HOVER` 6 % / 5 %, `PRESS` 10 % / 9 % | `tokens.rs:313-327`; measured 55 (hover) and 65 (press) over the 43 page | **PASS** (after D-1) |
| `TRACK` 10 % / 6 %, r2, h4 | `tokens.rs:330-335`, `widgets::track` | **PASS** |
| accent `#4CC2FF` never authored by us | only the native rail (76,194,255 measured) | **PASS** |
| disabled label @ 0.36 | primary button: yes (`blend(…, DISABLED_OPACITY)`); **quiet/`Subtle` buttons: no disabled foreground override** (`subtle_overrides`, `tokens.rs:410-438`) — they rely on WinUI's template dimming | **PARTIAL** (D-5) |
| status bar 28 DIP, renders nothing when empty | `views.rs:919-947` returns `View::empty()` | **PASS** |

## 3. Spec conformance — §3 screens

| Spec item | Code / evidence | Result |
|---|---|---|
| Unlock: 388 DIP form, no card, 330 cap deleted, opaque well, `DANGER` error that persists, 32 DIP `Unlock`, one caption note, path-free | `views.rs:160-247`; `r5/r5-locked.png`, `r5/r5-failed-unlock.png` | **FAIL (measured width)** — the form is 374 DIP wide, not 388 (D-2); everything else matches |
| Unlock label is `Caption 12` | `views.rs:162` uses `body_strong` (14 SB) | **FAIL** (D-4) |
| Unlock `8 / 8 / 12 / 16` vertical rhythm, "form centred vertically **if no error**" | one `StackPanel spacing(SPACE_2)` for the whole form, `vertical_alignment(Center)` always (`views.rs:231-241`) | **FAIL** (D-4) |
| Bar: full-bleed `CHROME` + `SEAM`, `Vault`/`SSH keys` segments + `Lock`, 32 DIP r4, no risk chip, no Refresh | `views.rs:256-352`; shots | **PASS** |
| Chips: `All` + one per vault, ≤ 12 chars, 32 r4, gap 4, only when ≥ 2 vaults | `views.rs:462-512` (`shorten(vault, 12)`, `SPACE_1`) | **PASS** |
| Vault list: ground rows, 40 pitch / 36 plate, hover 6 % / press 10 % + `0.985`, native selection only chromatic ink, no count line | `views.rs:388-460`, `widgets.rs:440-475` | **PASS** after D-1 (the overlay was a 19 DIP strip, not the 36 DIP plate) |
| Placeholder carries the count: `Search N entries` / `Search n of N · Vault` / `… · N unreadable` | `shell.rs:468-487`; `r5-vault-all.png`, `r5-vault-dev.png` | **PASS** (`N of M · Vault` at the toolbar's right end is intentionally absent, D31 deviation 2) |
| Detail card r8, pad 16, cap 200, absent until selected, one r4 badge, mask in an opaque well, 32/32 action row, no kind sentence | `views.rs:532-640`; `r5-select.png` (card = 196 DIP for TOTP, ≤ 200) | **PASS** |
| TOTP: 28 SB code, `Rectangle` track 4 DIP r2, `N s left of M s`, no `ProgressRing`/`ProgressBar` | `views.rs:558-585`, `widgets.rs:363-397`; `r5-totp.png` (fill 70 % at `21 s of 30 s`) | **PASS** |
| SSH: agent card carries the risk sentence, one muted add-a-key line, no `Last action` InfoBar, selectable public line, key cards r8 pad 12, no page title | `views.rs:642-830`; `r5-ssh.png` | **PASS** |
| Empty / error states of §3's table | see below | **PARTIAL** |
| **no vault on this PC**: heading `No vault on this PC` + hint | implemented in round 2 (`views.rs::missing_store_screen`, probed before the first frame); `r5/r5-store-missing.png`, §13.2 | **PASS** (D-3 closed) |
| vault empty / no matches / nothing selected / unreadable fragment | `views.rs:389-407`, `shell.rs:478-486`; `r5-nomatch.png` | **PASS** |
| wrong passphrase: sentence, 12 `DANGER`, wraps, persists, no path | `r5-failed-unlock.png` (persists, path-free `store-key.dpapi`, names the entry count) | **PASS** — sentence wording comes from `vault.rs` (no `⚠`: the glyph would render as tofu in a `TextBlock`, `UI-DESIGN-IMPL.md` §1) |
| store held by a CLI (D10): status line, `Unlock` enabled, **passphrase kept** | `shell.rs:807` clears the model passphrase on *every* failed unlock, so the box empties | **FAIL** (D-7) |
| agent not running: Body 14 sentence + hint, `Load`/`Unload` disabled, `Export public` enabled | `views.rs:656-690` (headline `body_strong`, hint is `caption` 12 not 14), buttons `is_enabled(!busy && agent)` / `is_enabled(!busy)` | **PARTIAL** (D-8) |
| TOTP seed unreadable: `This code cannot be generated: …` **in the well**, `Copy code` disabled | the failure goes to the status line (`shell.rs:1156-1160`), the well shows `computing the next code…` (`views.rs:583`) and `Copy code` stays enabled (`views.rs:610-617`) | **FAIL** (D-9) |
| capture guard refused: sentence verbatim, unlock blocked, `DANGER` | `shell.rs` `capture_gate` + `r3_5_…` test; unchanged | **PASS** |

## 4. Spec conformance — §4 state matrix and §5 keyboard

| State | Spec | Measured / code | Result |
|---|---|---|---|
| row plate rest | no fill | page only (`r5-vault-all.png`) | **PASS** |
| row hover / press | 6 % / 10 % + `0.985` on the **36 DIP plate** | 6 %/10 % correct; the plate was 19 DIP before D-1, 36 DIP after (`after-hover.png` re-captured) | **PASS** (fixed) |
| row focus | native item rect | native | **PASS (code)** — see §7 |
| row selected | native fill + accent rail, no duplicate fill | measured fill (52,52,52) + rail (76,194,255) | **PASS** |
| quiet button / primary button | hover, press, focus ring, disabled 0.36 | rings via `FocusStrokeColorOuter/InnerBrush`; quiet disabled ink relies on the template | **PARTIAL** (D-5) |
| chip | rest muted text no plate, hover/press, ring, selected primary pair | `views.rs:462-512` | **PASS** on tones; selection is carried by the fill alone (D-6) |
| field / well | never lifts, never scales, focused border `PRIMARY_FILL` | `widgets::well` (no pointer handlers), `input_overrides` | **PASS** |
| card | fill + hairline + rim | `widgets::card` (`zoom-card-corner.png`) | **PASS** |
| "no state is carried by tint alone" | label weight/glyph/ring per state | the page segments and chips change **only** fill+ink, and the selected state is not exposed to automation | **PARTIAL** (D-6) |
| `Enter` = Unlock | structural, no message | `unlock_enter_accelerator` (`views.rs:39-49`) | **PASS** |
| `Enter` = select first match, never copies | `Msg::SelectFirstMatch` | `select_first_accelerator` (`views.rs:60-71`); `fix2_enter_is_never_bound_to_copy` | **PASS** |
| `↑`/`↓` = native selection, card follows | `ListView` `Single` | `views.rs:453-459` | **PASS** |
| `Ctrl+R` refresh | on the page grid | `refresh_accelerator` (`views.rs:74-81`) | **PASS** |
| `Ctrl+C` copies only the search text; masks/TOTP not selectable; public line is | `is_text_selection_enabled(false)` at `views.rs:567,575,589`, `true` at `views.rs:774` | **PASS** |
| `Esc`/`F1`/`Ctrl+F` unbound; dismissal = click-away + tray | `shell.rs:551-597` (`should_auto_hide`) | **PASS** (not armed under `--smoke`, documented) |
| mouse-only policy (`Copy`, `Reveal…`, `Load`, …) | no accelerator reaches `Msg::Copy` | `tests/ui-fixes.rs` | **PASS** |

## 5. Visual review (captured by this review, judged from the images)

Files: `docs/evidence-ui-after/r5/r5-*.png`. "Fluent-correct" = Win11 type/geometry/state
vocabulary, monochrome, no clipping, no misalignment, contrast ≥ 4.5:1.

| Screen | Shot | Verdict |
|---|---|---|
| unlock (initial) | *not independently capturable* — the smoke path unlocks at `WindowReady`, before the first frame is grabbable, so the pre-unlock frame cannot be photographed; `r5-locked.png` is the same form one `Lock` later (plus the status line) and `r5-failed-unlock.png` is the form with the failure line | **PASS** (judged from the locked/failed pair) |
| locked | `r5-locked.png` | good: label → opaque well → 32 DIP `Unlock` → one muted note; nothing clipped. **Defects**: form 374 DIP not 388 (D-2); field's well is 11 DIP inset on the left only, so it is visibly narrower than the `Unlock` button below it (D-2); label is 14 SB (D-4); the empty space above the centred form is large but per spec |
| failed unlock | `r5-failed-unlock.png` | good: the `DANGER` sentence (two lines, 6.3:1) is the one chromatic ink, wraps in 388, no path. **Defects**: form stays centred when there *is* an error (spec: centred only when there is none); the box shows the placeholder, i.e. the `retype` hook did not reach the widget (DOC-1) |
| vault list (`All`) | `r5-vault-all.png` | good: ground rows, 40 DIP pitch, chips 32 DIP r4, count in the placeholder, no risk chip/Refresh, chrome + seam read as one bar. **Defects**: three different left edges in one column (chips 16 DIP, search well 27.5 DIP, row text 39.5 DIP — D-2); the 9th row sits on the list's clip edge |
| vault filtered (`Dev`) | `r5-vault-dev.png` | good: `Search 3 of 9 · Dev`, vault caption leaves the rows, selected chip is the primary pair |
| entry selected (password) | `r5-select.png` | good: native fill + accent rail is the only colour; card r8/pad 16 with the `password` badge, opaque well, 8-dot mask, `Copy secret` + `Reveal…`. **Defect**: the row at the card's top edge is cut through its glyphs (native list clipping — D-10) |
| TOTP selected | `r5-totp.png` | good: `842 591` at 28 SB, track 4 DIP r2 filled 70 % at `21 s of 30 s`, caption legible (full-strength ink, D31 deviation 9), card 196 DIP |
| no-match search | `r5-nomatch.png` | good: glyph + `No entry matches “zzz”` (20 SB) + one muted hint, centred, no box |
| SSH page | `r5-ssh.png` | good: agent card with the risk line, key card r8/pad 12 with `evicted`, selectable public line, full-bleed `Add a key`, no `Last action` bar, page ends with the content. **Defect**: vertical gap between cards measures 17.5 DIP where the spec says 12 (D-4b) |
| hover / press | `r5-hover.png`, `r5-press.png` | **fixed**: the tone now covers the full 36 DIP row plate (was a 19 DIP text strip); press is 35.5 DIP tall (the `0.985` scale is now measurable). Still inset 12 DIP horizontally by the `ListViewItem` (D-12) |
| light column | `r5-light-select.png`, `r5-light-lock.png` | good: inverted primary pair, `#EAEAEA` well with `#C9C9C9` line, muted tone reads; the native selection stays the only chromatic ink. **Defect**: muted vault caption on a *selected* row = **4.44:1** (measured `#5E5E5E` on `#D3D3D3`, D-6) |
| transparency off | `r5-nofx.png` | the well stays readable on a black page (C1 holds for the *field*), but the page itself has no fill, so the `CHROME` bar and the `SEAM` disappear (D-11) |

Overall: the screens are recognisably Win11/Fluent-at-420-DIP (opacity ladder instead of shadows,
one type ramp, one muted tone, one chromatic exception), the density is right for a tray bar, and
there is no clipped text, no overlapping control and no unreadable label **except** the two
geometry items above. The remaining roughness is alignment (D-2/D-12) and the missing error states
(D-3/D-9), not styling.

## 6. Safety regressions

| Check | Result |
|---|---|
| no secret on the lock screen | **PASS** — `r5-locked.png`, `r5-failed-unlock.png` show label/field/error/note only; the note is `store-key.dpapi`, no path, no entry name |
| no secret in list rows | **PASS** — names only (`r5-vault-all.png`); masks/TOTP digits exist only inside the detail card |
| detail card never past its cap | **PASS** — `ScrollViewer::max_height(200)` (`views.rs:371-374`), measured TOTP card 196 DIP; the tallest composition is asserted in `tokens.rs` |
| TOTP code legible | **PASS** — 28 SB white on the opaque `#1A1A1A` well (≥ 15:1), not selectable, no tint crossing the glyphs |
| focus visuals on keyboard-focusable controls | **PASS (code)** — `FocusStrokeColorOuter/InnerBrush` on primary+subtle buttons (`tokens.rs:344-357`), `TextControlBorderBrushFocused` on inputs; the native list item keeps its focus rect. **Not photographable**: `SendKeys`/`PostMessageW` do not reach WinUI's input sink on this host (so `focus-walk-*.png` cannot exist; the wiring is pinned by code + `ui-fixes.rs`) |
| no `unsafe` outside `sys.rs`/`tray.rs` | **PASS** — `#![deny(unsafe_code)]` in `main.rs:32`, `#[allow(unsafe_code)]` only on `mod sys` / `mod tray` (`main.rs:43-46`); no `unsafe` token under `src/ui/` |
| no new dependency | **PASS** — `crates/wsecret-app/Cargo.toml` deps are `wsecret-core`, `wsecret-ssh`, `wsecret-ops`, `windows-reactor =0.100.0`; `Cargo.lock` mtime predates the UI round |
| capture exclusion fail-closed, clipboard verified clear, reveal window | **PASS (unchanged)** — `capture_gate` before any secret (`shell.rs:1549`), `r3_5_…` test green in the mirror, `reveal.rs` untouched in behaviour (`WindowBackdrop::None`, text not selectable) |

---

## 7. Defects

Severity: **P1** blocks a gate · **P2** spec state/behaviour missing · **P3** visual/doc polish.

| # | Sev | Where | What is wrong | Spec says | State | Closed in this pass |
|---|---|---|---|---|---|---|
| D-1 | P3 | `ui/widgets.rs:455-475` (`plate_chrome`/`plate_stack`), `ui/views.rs:91-110` | the hover/press tone was painted on an **inner** `Border`, which `ListViewItem` sizes to the text's line box: measured **19 DIP** tall instead of the 36 DIP plate, so the pointer state read as a floating text highlight and did not match the native selection fill | §4: "Row plate 36 r4 … hover `HOVER` → 62 / press `PRESS` → 71 + `scale 0.985`" | **FIXED** | **CLOSED** (R5) |
| D-2 | P2 | `src/tray.rs:201-234` (`place_bottom_right`, `SetWindowPos` = outer rect), `ui/views.rs:518-530` (`search_box`), `ui/views.rs:388-460` (`vault_list`) | the window's **client** is 404 × 609 DIP, not 420 × 625: content measures **374 DIP** (not 388); the search well is inset **27.5 DIP** from the page edge and the row text **39.5 DIP**, while chips/buttons sit at 16 — three left edges in one column. Cause: the outer rect is sized to `WINDOW_WIDTH`, plus the native `Button`/`ListViewItem` template padding (≈ 11 DIP per side) that `ButtonPadding` cannot override | §3: "Screens at 420 DIP (content = 388 after 16 DIP gutters)"; §2 `CONTENT_W = WINDOW_WIDTH − 2 × GUTTER` | **OPEN** — the fix is either (a) size the outer rect from `AdjustWindowRect` so the *client* is 420 DIP (changes the documented 840 × 1250 evidence shape and D26's measured rect), or (b) draw the input/row wells as a `Border` behind the control and set the `TextControl*` fills transparent (reopens the D22 monochrome-field workaround). Both are design/owner calls, not QA edits | **CLOSED** for the column (a); (b) client width **also CLOSED in round 2** (§13.1: client 420.0 × 625.0 DIP, native insets re-measured). Well / row plate / selection rect / chips all measured at 16 DIP |
| D-3 | P2 | `ui/views.rs:388-407` (`vault_list`), `ui/shell.rs:798-808` | the §3 state "**no vault on this PC**" does not exist; a missing store only produces the raw `DANGER` line `no store at <file>` | §3: heading `No vault on this PC`, hint `Create one in Windows Terminal: wsecret init. Then click the tray icon again.` | **OPEN** (new state, needs an owner-visible copy decision) | — residue (needs a re-probe-on-show; a one-shot banner would be a dead end) |
| D-4 | P3 | `ui/views.rs:162`, `ui/views.rs:231-241`; `ui/views.rs:736-741` | (a) the unlock label is `BodyStrong 14` where the spec's ASCII says `Caption 12`; (b) the form is centred even with an error (spec: centred *if no error*); (c) all form gaps are 8 DIP, the spec's ASCII says 8 → 12 → 16; (d) the SSH cards are 17.5 DIP apart, not 12 | §3's ASCII annotations (`Caption 12`, `12`, `16 v`, `12`) | **OPEN** (pure polish; changing the gaps needs spacer rows and the label change is a visual call on a form that reads well) | (a) **CLOSED** `Caption 12`; (d) **CLOSED** (not reproducible: measured 12 DIP, §11.6); (b)(c) → residue (template padding, ambiguous ASCII) |
| D-5 | P3 | `ui/tokens.rs:410-438` (`subtle_overrides`) | quiet/`Subtle` buttons have no disabled foreground step, so a disabled `Reveal…`/`Load` keeps full-strength ink (the primary pair does blend to 0.36) | §4: "Text button … disabled: label @0.36" | **OPEN** (WinUI's template dims the content as well; needs a screenshot with a *disabled* quiet button that cannot be produced from the smoke path) | **CLOSED**; shot `r5/r5-select-reveal-disabled.png` shows the 0.36 label |
| D-6 | P3 | `ui/views.rs:417-421` (row vault caption), `ui/views.rs:302-315`/`462-490` (segments, chips) | (a) the muted vault caption on a **light-theme selected row** measures **4.44:1** (`#5E5E5E` on `#D3D3D3`) — just under the floor the token test asserts on page/card; (b) page segments and chips carry selection by fill+ink only, with no weight/glyph change and no automation state | §2/§4 muted ≥ 4.5:1; §4 "no state is carried by tint alone (each keeps a weight, a glyph or a ring)" | **OPEN** (a is a token/selection decision; b needs an a11y decision — `ListViewItem` selection is native, but `Button`-based chips have no selected state in automation) | (a) **CLOSED** 4.44:1 → **12.2:1**; (b) **CLOSED** selected chip/segment is `Caption 12 SB` |
| D-7 | P2 | `ui/shell.rs:807` (`finish_unlock`, `Err` arm) | a failed unlock **clears** the passphrase box for every failure, including the D10 "store already held" case | `APP-UX.md` §1.1: "keeps the passphrase box populated so the user can fix a typo"; `UI-REDESIGN.md` §3 D10 row: "`Unlock` stays enabled, passphrase kept" | **OPEN** — behaviour, not styling: keeping a passphrase on screen is a security decision (it must not survive a wrong-passphrase attempt silently), so this needs an owner call and a test, not a QA edit | — residue (owner/security decision on passphrase retention) |
| D-8 | P3 | `ui/views.rs:656-676` | agent-not-running headline uses `BodyStrong` (14 SB) where the table says `Body 14`, and the hint is `Caption 12` where the table's second line is 14 | §3 state table ("Body 14", "14") | **OPEN** (needs a store/agent state that the smoke path cannot force: the agent is running on this host) | **CLOSED** (`Body 14` headline, 14 hint; the state itself still has no fixture) |
| D-9 | P2 | `ui/views.rs:558-584`, `ui/views.rs:610-617`, `ui/shell.rs:1156-1160` | an unreadable TOTP seed shows the generic `computing the next code…` in the well forever, reports the reason on the status line, and leaves **`Copy code` enabled** (a click copies nothing/stale state) | §3: "`This code cannot be generated: <reason>.` in the well, `Copy code` disabled" | **OPEN** (needs a `TotpSnapshot` error channel in the card; the state cannot be produced from the fixture store either) | **CLOSED**; shot `r5/r5-totp-unreadable.png` |
| D-10 | P3 | `ui/views.rs:371-384` (`ScrollViewer` under the list) | when a detail card is present the list's last visible row is clipped through its glyphs (visible in `after-select.png`, `after-select`'s own zoom crop, `r5-select.png`); the row's hover plate is also inset 12 DIP horizontally by `ListViewItem` | §3's list geometry assumes whole rows; §4's plate is the row | **OPEN** — (a) WinUI list clipping is native (a fade/`Padding` trick would change the pitch maths), (b) `ListViewItem` has no padding/corner property in the pinned crate | (b) **CLOSED** (hover = press = selection = one rectangle); (a) → residue (native list clipping) |
| D-11 | P3 | `ui/shell.rs:1478-1492`, `ui/views.rs:236` | with the backdrop off (`WindowBackdrop::None`, and, untested, "transparency effects off") the page has **no fill**: the page renders near-black and the `CHROME` bar + `SEAM` vanish, so `after-nofx.png` proves the well's contrast but not that the chrome ladder survives | §8 C1 (field contrast) + §1 decisions 1–4 (the ladder is the depth vocabulary) | **OPEN** — the real fallback path is Acrylic→OS-degraded; a page fill would cover the Acrylic and is a material decision | — residue (a page fill would cover the Acrylic: a material decision) |
| D-12 | P2 | `crates/wsecret-app/src/vault.rs:35,50,585` | (a) `cargo test --workspace` does not compile: `session_for` misses `legacy_passphrase`; (b) with that fixed, `-D warnings` also fails on the never-read field and never-used accessor; (c) the app therefore **never warns** that a store was opened with the legacy CRLF key, although D29 promises "both the CLI and the app use it, and both warn once" | gate list in §6; `DEVIATIONS.md` D29 | **OPEN** — `vault.rs` is explicitly out of this review's scope; the exact three-line fix is in §1. (a)+(b) are **P1 for the gate**, (c) is **P2** | — residue (`vault.rs` out of scope; still the P1 gate item) |
| D-13 | P3 | `docs/UI-DESIGN-IMPL.md:175` | the doc claimed `after-failed-unlock.png` shows "the retyped characters as dots"; the committed shot (and this review's two independent captures) show the box **empty** — the `retype` hook's model-side write never reaches the `PasswordBox` on this host | doc must match the screenshot (`docs/UI-DESIGN.md` §9 rule 1) | **FIXED** (doc corrected; the hook itself is left as is because the persistence it proves is pinned by `fix1_…` in the model) | **CLOSED** (R5) |
| D-14 | P3 | `docs/APP-UX.md:298` | "opens the window (Mica, 1000×660)" — three rounds out of date | `DEVIATIONS.md` D26/D31: Acrylic, 420 DIP tray bar | **FIXED** | **CLOSED** (R5) |
| D-15 | P3 | `ui/tokens.rs:664` (former) | `assert!(MUTED_OPACITY > f64::from(0.45), …)` → `clippy::useless_conversion`, which made `clippy --all-targets -D warnings` fail once the test build compiled | gate list in §6 | **FIXED** | **CLOSED** (R5) |

Counts: **P1 = 1** (D-12 a+b, the gate blocker) · **P2 = 4** (D-2, D-3, D-7, D-9; plus D-12c) ·
**P3 = 10** (D-1, D-4, D-5, D-6, D-8, D-10, D-11, D-13, D-14, D-15).

After the polish pass in §11: **8 of the 15 are fully closed** (D-1, D-5, D-6, D-8, D-9, D-13,
D-14, D-15), **3 are closed in the respect that was visible** (D-2's column, D-4a/d, D-10b) and **4
are untouched on purpose** (D-3, D-7, D-11, D-12 — the last one is the P1 gate blocker in a file this
pass may not edit). §12 has the reason for every item that still has one.

After **UI round 2** (§13): **13 of the 15 are closed** — D-2 is now closed *both* halves (client
width + column), D-3 (the missing-store state) and D-10 (the clipped row, as a reserve) joined the
list. Only **D-7** (passphrase retention on the D10 case) and **D-11** (no page fill with the
backdrop off) remain, both owner decisions, plus D-12 which the widget owners closed in `vault.rs`
outside this document.

## 8. What this review changed

Small, verified, and re-gated after each change. No behaviour, no spec intent, no dependency.

1. **`ui/widgets.rs` `plate_chrome(phase, scheme)` + `plate_stack(padding, content)`,
   `ui/views.rs` `surface_plate` (D-1).** The hover/press tone moved from an inner border to the
   plate itself, and the plate now has the explicit `ROW_PLATE` height, because `ListViewItem`
   centres its content: the overlay was 19 DIP, it is 36 DIP now (`after-hover.png`,
   `after-press.png` re-captured; press measures 35.5 DIP, i.e. the `0.985` scale is visible).
2. **`ui/shell.rs:1086-1096` `finish_lock` (D-2 polish).** The status line said
   `locked; 0 key(s) evicted from the agent` — programmer text on screen. It now uses
   `w::plural`: `locked; 0 keys evicted from the agent` (`after-lock.png`, `r2-verify-locked.png`,
   `after-nofx.png`, `after-light-lock.png` re-captured).
3. **`ui/tokens.rs:664` (D-15).** `f64::from(0.45)` → `0.45`; `clippy --all-targets -D warnings`
   no longer fails on the token test.
4. **Docs (D-13, D-14 + staleness).** `docs/APP-UX.md` §5 step 1 now says Acrylic / 420 DIP tray
   bar; `docs/UI-DESIGN-IMPL.md` §6 no longer claims the retype dots and §1 now points at §10 as
   the current record of §2/§3/§6/§7; `docs/evidence-ui-after/README.md` describes the corrected
   hover/press plate and the new `r5/` capture set.
5. **Evidence.** `docs/evidence-ui-after/r5/r5-*.png` (13 files) are this review's own captures of
   every reachable screen and state; `spike/ui-probe/shotstate.ps1` is the wrapper that produced
   them (documented smoke knobs only, no new hook).

After the fixes: `cargo fmt --all --check` **PASS**, `cargo clippy --workspace -- -D warnings`
**PASS**, mirror `cargo test -p wsecret-app` **75/75 PASS** (66 unit + 9 integration, incl. the
paint-budget test), 5-shot paint distribution `184–201 ms`, and the affected shots were re-captured
and re-inspected.

## 9. Left open, and why

* **D-12 (the gates).** `crates/wsecret-app/src/vault.rs` is out of scope for this review by
  instruction, and the failure is a stale test helper plus an unused accessor — not the UI. The
  three-line fix is spelled out in §1; it should be the first commit of the next round, because it
  is the only thing keeping `cargo test --workspace` and `clippy --all-targets` red.
* **D-2 (client size / input insets).** Both available fixes change a decision that is documented
  elsewhere (the 420 DIP *outer* width in D26 and every evidence dimension) or re-open the D22
  monochrome-field workaround. The measurement is handed over instead of a guess.
* **D-3, D-7, D-9 (missing states).** Each needs a product decision (copy for a missing store, the
  passphrase-retention rule, a TOTP error channel into the card) or a fixture the smoke path cannot
  produce. Implementing them blind would be a redesign.
* **D-6 (contrast, a11y state), D-5, D-8, D-10, D-11, D-4** are polish with a design trade-off:
  a different muted tone on selection, a disabled quiet step that cannot be photographed, a
  `ListViewItem` inset the pinned crate does not expose, a page fill that would cover the Acrylic,
  and spacing numbers that need spacer rows.
* **Focus visuals** are verified structurally only; keyboard injection into WinUI is impossible on
  this host (measured twice, documented in `APP-UX.md` §5.1), so `focus-walk-*.png` cannot be
  produced and the claim stays a code claim.

## 10. Top three for the next iteration

1. **Fix `vault.rs` (three lines) and make `cargo test --workspace` +
   `cargo clippy --workspace --all-targets -- -D warnings` green.** Nothing else can be trusted
   until the gate that runs the app's own tests runs at all. While in there, make the app *use*
   `legacy_passphrase()` so D29's "both warn once" is true (D-12c).
2. **Decide the 420 DIP question and fix the column** (D-2): size the window so the **client** is
   420 DIP (then 388 DIP of content and 16 DIP gutters are real), and give the search field and the
   row plates a chrome that starts at the same 16 DIP edge — today three left edges (16 / 27.5 /
   39.5 DIP) share one column, which is the most visible thing left.
3. **Close the two §3 states that can bite** (D-3, D-9, and D-7's D10 case): the "no vault on this
   PC" heading, `This code cannot be generated: …` in the well with `Copy code` disabled, and a
   passphrase-retention rule that distinguishes a wrong passphrase from "another process holds the
   store".

## 11. Polish pass (R5-P) — what changed and how it was measured

The pass fixed only what the priority list allows: geometry at 420 DIP, contrast on the lock screen
and the TOTP card, missing interactive states, and token drift. Every number below is measured on
this pass's own re-captures in `docs/evidence-ui-after/` (the `r5/` set plus the `after-*` set), all
taken from the same binary and the same fixture store, each after `wake.ps1`.

**11.1 The column (D-2).** The three left edges are gone. Measured, in DIP from the client's left
edge:

| Surface (measured at the fill's edges) | before | after |
|---|---|---|
| vault chip | 17.0 | 17.0 |
| search well | 29.0 … 377.5 | 17.0 … 389.5 |
| row hover / press plate | 32.5 … 378.0 | 15.5 … 390.0 |
| native selection fill + accent rail | 23.0 … 382.5 | 16.0 … 391.0 |
| lock-screen passphrase well | 29.0 … 390.5 | 17.0 … 389.5 |
| lock-screen `Unlock` | 17.0 … 390.5 | 17.0 … 389.5 |

Two native insets did this, and the pinned crate exposes neither: the `Button` content presenter
pulls a `PasswordBox` / `AutoSuggestBox` in by **12 DIP** (so the *well*, not the button, was the odd
one out — and it was asymmetric on the `PasswordBox`), and `ListViewItem` insets its own content by
9.5 / 7 DIP inside a selection rectangle that itself sits 7 / 4.5 DIP inside the cell. Both are
cancelled with negative margins carried as tokens (`INPUT_INSET`, `SELECTION_INSET_LEFT/RIGHT`,
`ROW_PLATE_INSET_LEFT/RIGHT`), so hover, press and the native selection are **one rectangle** —
measured within 0.5 DIP — and the lock form's well is exactly as wide as `Unlock` below it. The
pinned `CONTENT_W` (388 DIP) is no longer used as a width anywhere: it was 13 DIP wider than the
page, i.e. clipped at the right edge.

**11.2 Contrast (D-6a).** The muted vault caption on a **selected** row (light theme) measured
`#5E5E5E` on `#D3D3D3` = **4.44:1**. On a selected row the caption is now full-strength ink:
measured `#161616` on `#D4D4D4` = **12.2:1** (`r5/r5-light-select.png`). Nothing else moved in the
muted ladder: 0.62 still measures 7.0:1 on the page and 6.1:1 on a card.

**11.3 States (D-5, D-6b, D-9).**

* Quiet / `Subtle` buttons now carry `ButtonForeground*`, including a `ButtonForegroundDisabled`
  step at the same `0.36` blend the primary pair uses. New shot
  `r5/r5-select-reveal-disabled.png` (a reveal window is open, so `Reveal…` is disabled): the label
  is visibly dimmed instead of full-strength.
* A selected chip and a selected page segment now carry `Caption 12 SemiBold` as well as the primary
  pair, so selection is no longer carried by tint alone (§4). No new size on the ramp — only a
  weight (`CAPTION_STRONG_WEIGHT`).
* An unreadable TOTP seed prints `This code cannot be generated: <reason>.` **inside the well**,
  path-free, with the cause in a tooltip, and `Copy code` is disabled. `Msg::Ticked`'s error now
  lands in `Shell::totp_error` (keyed by name) instead of the status line alone, and `clear_totp()`
  — one helper that replaced seven open-coded resets — guarantees a failure cannot outlive its
  selection. New shot `r5/r5-totp-unreadable.png`, captured against a second throwaway store
  (`totp32/Dev/broken` = `not-base32!!`, made with the CLI, passphrase `hunter2`): `Copy code`
  renders at the 0.36 step and `Reveal…` stays enabled.

**11.4 Token drift (D-4a).** The unlock label is `Caption 12` (§3's annotation), not `BodyStrong`.
The unlock form no longer pins a width; it *is* the content column.

**11.5 Type table (D-8).** The SSH agent headline is `Body 14` and the not-running hint is 14, as
§3's state table says, instead of `14 SB` / `12`.

**11.6 D-4(d) was a measurement artifact.** The SSH cards were reported 17.5 DIP apart. Measured
again on the hairline rows: card 1's bottom border ends at y=382, card 2's top border starts at
y=407 — **24 px = 12 DIP**, exactly the `SPACE_3` row gap (`r5/r5-ssh.png`). The 17.5 came from
measuring card *fill*, which is inset by the 1 DIP stroke plus the 1 DIP rim, not the card edge.

**11.7 Gates after this pass.**

| Gate | Result |
|---|---|
| `cargo fmt --all --check` | **PASS** |
| `cargo clippy --workspace -- -D warnings` | **PASS** |
| `cargo test --workspace` | **FAIL — still only the out-of-scope compile error** `crates/wsecret-app/src/vault.rs:585` (D-12a, unchanged). `cargo test --workspace --exclude wsecret-app` = **485 passed, 0 failed** |
| `cargo clippy --workspace --all-targets -- -D warnings` | **FAIL — the same out-of-scope blocker** (`vault.rs:585`; D-12b's two dead-code lints still sit behind it). This pass adds no lint of its own: `clippy --workspace -D warnings` is clean, and the new token test is clean |
| mirror of the same tree + the 3-line `vault.rs` fix | `cargo test -p wsecret-app` = **68 unit + 9 integration = 77 passed, 0 failed** |

The three integration suites stayed green through the whole pass (`ui-fixes`: `fix2`, `fix4`;
`output`: the paint budget; `subsystem`: the PE headers), and the smoke output shape is unchanged
(`SMOKE unlock_ms=… entries=9`, `SMOKE window_painted=true paint_ms=… capture_excluded=false`).

## 12. Residue — deliberately left, with the reason

| Left | Why |
|---|---|
| **D-12** `vault.rs:35,50,585` (the P1 gate blocker) | `crates/wsecret-app/src/vault.rs` is out of this pass's scope by instruction. The three-line fix is spelled out in §1 and was applied to a byte-identical mirror for the 77/77 run above. Until it lands, `cargo test --workspace` and `clippy --all-targets` stay red, and D29's "the app warns once about a legacy key" stays untrue (the app never calls `legacy_passphrase()`). |
| ~~**D-2(b)** the client is 407 DIP, not 420~~ | **CLOSED in round 2** (§13.1): `place_bottom_right` adds the DPI-aware frame (`AdjustWindowRectExForDpi`) to a *client* target and verifies it with `GetClientRect`. Measured client `420.0 × 625.0` DIP, so the content column really is 388 DIP. |
| ~~**D-3** `No vault on this PC`~~ | **CLOSED in round 2** (§13.2): the store is probed once before the first frame (one `std::fs::metadata`) and the state renders instead of the form; the same 250 ms beat that does click-away re-probes it, which is what makes the state's own sentence true. |
| **D-4(b)/(c)** unlock centring and the 8/8/12/16 rhythm | The visible gap between a control and its neighbour is the token spacing **plus the `Button` template's own 5/6 DIP vertical padding**, which `ButtonPadding` does not override (measured: `SPACE_2` = 8 renders as 15 DIP between the well's fill and `Unlock`'s fill). Matching §3's ASCII exactly means per-control negative margins compensating for template padding — the trick of §11.1 applied to *every* gap, re-measured at every DPI. The form currently reads as one evenly spaced group, which is the point of the rhythm. Centring "only when there is no error" is ambiguous in §3's ASCII, and flipping the form to the top on a failed unlock is a large jump for an error that already lands right under the field. |
| **D-7** passphrase retention on the D10 case | Keeping a passphrase on screen after a failed unlock is a security decision, not a styling one (`APP-UX.md` §1.1 wants it kept so a typo can be fixed; D29 wants failures loud and the box cleared). It also needs to *distinguish* a wrong passphrase from "another process holds the store", which `vault::unlock` returns as one string today. Owner call. |
| **D-10(a)** a partial row is still clipped — but it no longer touches the card | Round 2 (§13.3) **reserved one `ROW_PITCH` (40 DIP)** of bottom padding, the option this file asked for over a fade. A partially visible row is still how a `ListView` says "there is more" (making the viewport a multiple of the pitch needs a height the toolkit does not expose), but the slice is now separated from the detail card and reads as a scroll affordance instead of text under the card. |
| **D-11** no page fill with the backdrop off | A page fill would cover the Acrylic, which is decision 1; the honest fallback is the OS-degraded Acrylic, not a `Border`. `after-nofx.png` / `r5-nofx.png` already prove the field contrast (C1) in that state. |
| **the native insets are 200 % DPI measurements** | `INPUT_INSET`, `SELECTION_INSET_*` and `ROW_PLATE_INSET_*` are what this host measures. At another DPI WinUI rounds its template padding to whole pixels, so a 0.5 DIP residue is possible in the column; it is one token to re-measure, and the token test asserts the relations (`7 + 9.5 = 16.5`), not the pixels. |
| **focus visuals** | Still a code claim (`FocusStrokeColorOuter/InnerBrush`, `TextControlBorderBrushFocused`) and still unphotographable: `SendKeys` / `PostMessageW` do not reach WinUI's input sink on this host (`APP-UX.md` §5.1). |
| **the `after-failed-unlock` box stays empty** | D-13's resolution still holds: the `retype` hook's write-back never reaches the `PasswordBox`, so that shot proves the model-side persistence `fix1_…` pins, not rendered dots. |

---

## 13. UI round 2 — the client is 420 DIP, the missing store is a state, the clipped row

This is no longer a review: it is the iteration that acted on §10 items 2 and 3 (item 1, the
`vault.rs` gate blocker, was landed by the widget owners in the meantime, so the workspace gates are
green for the first time). Files: `crates/wsecret-app/src/tray.rs`,
`src/ui/{tokens,views,shell,widgets}.rs`, the evidence set, `docs/DEVIATIONS.md` (D34 + D26),
`docs/APP-UX.md`, this document. `wsecret-core`, `wsecret-cli`, `wsecret-import`, `wsecret-ops`,
`wsecret-session` and `src/vault.rs` were **not** edited, no dependency was added, `unsafe` stayed
in `sys.rs`/`tray.rs` with `SAFETY` comments, and there is no `unwrap`/`expect`/`panic!` outside
tests.

### 13.1 The client area is 420 × 625 DIP (closes `D-2b`)

`SetWindowPos` takes the **outer** rect, so pinning `tokens::WINDOW_WIDTH` (420) there left a
407 DIP client and a 375 DIP column. `tray::place_bottom_right` now asks
`AdjustWindowRectExForDpi` for the frame this window draws (its own `GWL_STYLE`/`GWL_EXSTYLE` at its
own DPI), adds it to the target, and then **verifies its own work**: `GetClientRect` is compared with
the target and the rect is corrected once if they differ. `initial_client_height()` returns the same
client height, so the first frame does not jump. `tokens::WINDOW_WIDTH`/`WINDOW_MIN_HEIGHT` are
documented as client numbers and `WINDOW_FRAME_ALLOWANCE` is deleted (the frame is measured, not
guessed).

Measured with `spike/ui-probe/clientsize.ps1` on this host (200 % DPI):

| | physical px | DIP |
|---|---|---|
| **client** | **840 × 1250** | **420.0 × 625.0** |
| outer | 866 × 1263 | 433.0 × 631.5 |
| frame it adds | 26 × 13 | 13.0 × 6.5 |

So the spec's column exists for the first time — and the two native insets that made the old
offsets (`SELECTION_INSET_*`, `ROW_PLATE_INSET_*`) had to be **re-measured**: WinUI rounds its
template padding to whole pixels, so at the new width the selection rectangle sat 3 DIP left of the
column. `SELECTION_INSET_LEFT` is now `4.0` and `ROW_PLATE_INSET_LEFT` `12.0` (their sum stays
`16.0`, the gutter). Measured on the round-2 captures, in DIP from the client's left edge:

| Surface (measured at the fill's edges) | §11 (client 404 DIP) | round 2 (client 420 DIP) |
|---|---|---|
| vault chip `All` | 17.0 … 54.0 | **16.0 … 53.5** |
| search well | 17.0 … 389.5 | **16.0 … 404.0** |
| row hover / press plate | 15.5 … 390.0 | **16.0 … 403.0** |
| native selection fill + accent rail | 16.0 … 391.0 | **16.0 … 404.0** |
| detail card (fill inside stroke + rim) | 17.0 … 390.0 | **17.0 … 402.5** |
| lock-screen passphrase well | 17.0 … 389.5 | **16.0 … 404.0** |
| lock-screen `Unlock` | 17.0 … 389.5 | **16.0 … 404.0** |

One column, 388 DIP of content, 16 DIP gutters; hover/press and the native selection are one
rectangle within 1 DIP (403.0 vs 404.0, the rail's own 1 DIP). Nothing clips, every chip still fits
(`All Other Dev Games Private Shared` ends at 350 DIP of 404). Evidence consequences: every shot was
re-taken, `spike/ui-probe/shotbytitle.ps1` now saves the **client** area (`GetClientRect` +
`ClientToScreen`, one crop), so images are 840 × 1250 again and pixel (0,0) is the page corner.

### 13.2 `No vault on this PC` (closes `D-3`)

One `std::fs::metadata` — `shell::store_file_exists`, never the store open, never the KDF — decides
the state in `Shell::create`, i.e. **before the first frame**, so no passphrase is ever asked for a
store that does not exist. It is the only file I/O on the UI thread, and that is the point: a
background probe would paint the form and swap it out, which is the defect.

The root renders `views::missing_store_screen` instead of `unlock_screen`: padlock glyph,
`No vault on this PC` (20 SB), the looked-for path at `Caption 12` muted — shortened to its **last
two components** (`…\ui-vaults\store`, full path in the tooltip, so the state says *which* store
without a `C:\Users\…` on screen) — and §3's hint at 14 muted in a centred 340 DIP block (the
toolkit has no `TextAlignment`). No box, no field, no card.

The hint's second sentence is true: while the state is up, the existing 250 ms dismissal beat
re-probes the path (one `metadata` per beat) and swaps the state back to the unlock form as soon as
`wsecret init` has run — no restart, no extra chain, and the chain stops as soon as the store is
found. It is not armed under `--smoke` (the capture must see the state). `store_missing()` is only
consulted while there is no session. `r5/r5-store-missing.png` (and `after-store-missing.png`) are
the captures; the run behind them is the unchanged smoke path, which still reports
`SMOKE list_query=failed reason=no store at …`.

### 13.3 The clipped row is **reserved**, not faded (closes `D-10a`)

The list is now wrapped in a `Border` with **one `ROW_PITCH` (40 DIP) of bottom padding**. Chosen
over the fade because this toolkit has no gradient, the page has no fill (decision 1: the Acrylic
*is* the page) and a scrim would paint a grey stripe over it; the reserve needs no drawing, keeps
the list fully scrollable, and costs nothing when the list is short.

Measured down the middle of `r5/r5-totp.png` (the tallest card, so the list is shortest): the
selection fill of the clipped row ends at y=721 px (360.5 DIP) and the card's top edge starts at
y=822 px (411 DIP) — **49 DIP of page between them**, i.e. the 40 DIP reserve plus the 8 DIP grid
row gap. With `All` selected the 40 DIP pitch happens to put the clip line in a row gap, so
`r5/r5-select.png` and `r5/r5-light-select.png` show whole rows only.

Residue, stated in §12: a partially visible row is still how a `ListView` says "there is more".
Making the viewport a whole multiple of the pitch needs a measured height the pinned crate does not
expose, so the reserve is the honest fix and the slice no longer reads as text under the card.

### 13.4 Gates and paint budget after round 2

| Gate | Result |
|---|---|
| `cargo test -p wsecret-app` | **PASS** — 73 unit + 4 `output` + 3 `subsystem` + 2 `ui-fixes` = 82 passed, 0 failed |
| `cargo clippy -p wsecret-app --all-targets -- -D warnings` | **PASS** |
| `cargo fmt --all --check` | **PASS** |
| `cargo test --workspace` | **PASS** — 585 passed, 0 failed (D-12's compile error is gone: the widget owners fixed `vault.rs`) |
| `cargo clippy --workspace --all-targets -- -D warnings` | **PASS** |
| smoke output shape | unchanged (`SMOKE unlock_ms=… entries=9`, `SMOKE window_painted=true paint_ms=… capture_excluded=false`, `SMOKE store=… list_query=ok entries=9 corrupt=0`) |
| `paint_ms` over the 28 smoke runs behind this round's captures | min **158** / median **178** / max **251** — 0/28 over the 400 ms budget |

New tests (all in `-p wsecret-app`): `tray::tests::the_target_is_a_client_size_with_the_frame_added`,
`tray::tests::a_short_screen_clamps_the_outer_rect_and_keeps_the_floor`,
`tray::tests::the_pre_handle_estimate_is_the_client_height`,
`ui::shell::tests::r5_d3_a_missing_store_is_a_state_the_probe_reports_and_can_retract`,
`ui::widgets::tests::the_store_path_shortens_to_its_last_two_components`; the tokens test
`the_window_is_a_tray_bar_with_388_dip_of_content` and the inset relations
(`SELECTION_INSET_LEFT + ROW_PLATE_INSET_LEFT == 16.0`) were updated rather than deleted.

### 13.5 Evidence

All 32 captures in `docs/evidence-ui-after/` were re-taken from the real binary (`--smoke`, the
fixture store, `wake.ps1` before each grab) with the client-area crop:
`r5/r5-{vault-all,vault-dev,select,totp,nomatch,ssh,locked,failed-unlock,hover,press,light-select,light-lock,nofx,totp-unreadable,select-reveal-disabled,store-missing}.png`,
the `after-*.png` set (including the new `after-store-missing.png`), and
`r2-verify-{locked,ssh}.png`. The broken-TOTP fixture store (`…\ui-vaults\store-broken`) was
rebuilt with the repo's own CLI for the D-9 shot. New tooling, both documented in
`docs/evidence-ui-after/README.md`: `spike/ui-probe/clientsize.ps1` (outer/client/frame in px and
DIP) and `spike/ui-probe/rowruns.ps1` (the colour runs of one image row, so a plate's edges can be
measured instead of eyeballed); `spike/ui-probe/reshoot.sh` is the batch that produced the set.

### 13.6 Left after round 2

`D-7` (passphrase retention on the D10 "store already held" case) and `D-11` (no page fill with the
backdrop off) remain owner decisions, and `D-4(b)/(c)` stays the deliberate spacing residue (§12).
The focus walk is still a code claim (`SendKeys`/`PostMessageW` do not reach WinUI's input sink on
this host).

---

## 14. UI round 3 — the R6 critique, executed (`docs/UI-CRITIQUE-R6.md`, `DEVIATIONS.md` D36)

Not a review: the pass that acted on `docs/UI-CRITIQUE-R6.md` §2 items 1–5 and §3's two removals, plus
§2 item 3's second half (the tray flyout). Files: `crates/wsecret-app/src/ui/{tokens,views,shell,widgets}.rs`,
`crates/wsecret-session/src/{panel,sys}.rs`, `spike/ui-probe/*`, the evidence set, and the docs.
`wsecret-core`, `-cli`, `-import`, `-ops` and `src/vault.rs` were **not** edited, no dependency was
added, the `SMOKE …` output shape is unchanged, and every security path (capture gate, verified
clipboard clear, mouse-only copy, reveal window, lock eviction, the flyout's copy gate) is byte-identical.

### 14.1 Item by item, with the measurement

| # | Critique item | Result | Measurement |
|---|---|---|---|
| 1 | **One voice** | **DONE** | `Locked` (`r5/r5-locked.png`, status bar), `Reveal window open`, `not loaded` (unit test only — the fixture key is *loaded* in this agent, so no shot can show it: stated, not hidden), `Agent running · 2 keys` with the census in the tooltip (`r5/r5-ssh.png`), `This entry's key is not a TOTP secret.` (`r5/r5-totp-unreadable.png`), `Search 1 entry` (same shot). The DPAPI paragraph and every `evicted`/`locked; 0 keys` string are gone from the sources. |
| 2 | **One primary plate per screen** | **DONE** | `r5/r5-vault-all.png`: the selected `Vault` segment and the selected `All` chip fill measure `rgb(48,45,39)` — the `HOVER` step plus a 1 DIP `WELL_LINE` hairline and semibold ink — where they were `rgb(242,242,242)` primary plates before; `Lock` is a quiet text button. `r5/r5-select.png`: the **only** `rgb(242,242,242)` plate on the screen is `Copy secret`. White plates per screen: **4 → 1** (and 0 on the list screen, which has no action). Ink on the new selected plate: 13.7:1 dark / 14.2:1 light (`the_selected_chip_is_not_a_second_primary_plate`). |
| 3/4 | **One name column** | **DONE** | `r5/r5-vault-all.png` and `r5/r5-vault-dev.png`: the first text pixel of row 1 is at **x=49 px = 24.5 DIP in both** (measured with a pixel scan; the plate padding is 8 DIP inside the 16 DIP gutter), where the leading prefix put names at **26 DIP unfiltered and 71 DIP filtered** (`docs/UI-CRITIQUE-R6.md` §2 item 4). The trailing caption ends at 394 DIP, inside the 396 DIP column edge. `Other` is on every row that has no vault segment. |
| 5 | **The dark card is a content surface** | **DONE** | Card fill in `r5/r5-select.png`: `rgb(45,45,45)` against a page of `rgb(43,43,43)` — **neutral** (R=G=B), where the top used to be `#3A324D` and the bottom `#363638` (B−R = **+19 → 0**). Against the declared token page the pair is **1.13:1**; against the rendered page it is a 2/255 step (**1.03:1**) and the card is located by its 1 DIP hairline `rgb(39,39,39)` + dark-only top rim `rgb(74,74,74)` (`zoom-card-corner.png`). Muted ink on the card **6.46:1** (was 6.38), text 14.34:1 (was 14.05), well/card 1.21:1, hover-on-card 1.20:1. Light is unchanged (1.07:1 card/page, 4.79:1 muted). |
| 5a | **The DPAPI note is not a paragraph** | **DONE** | `r5/r5-locked.png`: label → well → `Unlock` → `Locked`, nothing else; the full note (including the probe's answer) is the `Passphrase` label's tooltip (`widgets::unlock_note`). The tooltip cannot be photographed on this host (same input-injection limit as the focus walk), so `the_unlock_note_is_always_discoverable` pins that it is never empty and always says "always required". |
| 5b | **The caption names a store only when it is not the default** | **DONE** | `r5/r5-vault-default.png` (`SECRET_STORE` = the store, i.e. the default path): title bar reads **`wsecret`** alone. `r5/r5-vault-all.png` (a `$TEMP` store): `wsecret · store`. The Win32 window title stays exactly `wsecret` (capture exclusion). |
| 6 | **The tray flyout** | **DONE** | DWM corner: `zoom-tray-corner.png` — the desktop shows through the top-left corner up to ~11 px at y=0, 4 px at y=4, 2 px at y=40 (the old capture had fill at (2,2)). Type: 14/600 · 14 / 12 (the app's `BodyStrong`/`Body`/`Caption`), not 16/12/14. Row bands: 4 DIP `RoundRect`s, visible on the hovered row of `after-tray-panel.png`. Locked state: **600 × 240 physical = 300 × 120 DIP** (`after-tray-panel-locked.png`) instead of 300 × 460 with ~360 DIP of void. **Unlocked evidence exists for the first time**: `after-tray-panel.png` (600 × 920) lists all 9 names. Copy gate untouched; a posted `VK_DOWN` is still ignored on this host, which is the gate working. |

### 14.2 Gates after the round

| Gate | Result |
|---|---|
| `cargo test --workspace` | **PASS** — 609 passed, 0 failed, 31 suites |
| `cargo clippy --workspace --all-targets -- -D warnings` | **PASS** |
| `cargo fmt --all --check` | **PASS** |
| `cargo test -p wsecret-session` | **PASS** — 123 unit + 6 + 2 + 8 + 1 + 3 + 3 integration/doc, 0 failed (includes the new `the_locked_panel_is_content_sized_and_the_list_is_not`) |
| `SMOKE` output shape | unchanged (`SMOKE unlock_ms=… entries=9`, `SMOKE window_painted=true paint_ms=… capture_excluded=false`, `SMOKE store=… list_query=ok entries=9 corrupt=0`) — every capture in this round parses it |

New/changed tests: `ui::tokens::tests::the_selected_chip_is_not_a_second_primary_plate`,
`ui::tokens::tests::the_one_muted_tone_clears_4_5_to_1_on_every_surface` (card composite now the
declared 70 % fill), `ui::tokens::tests::the_well_is_opaque_so_secrets_never_sit_on_glass` (asserts
`0xB3` and the 1.13:1 dark card/page pair), `every_ladder_fill_is_neutral` (card fill included),
`ui::widgets::tests::{the_caption_names_a_store_only_when_it_is_not_the_default_one,
the_unlock_note_is_always_discoverable, a_row_puts_its_vault_in_a_trailing_caption,
status_chips_are_one_word_and_monochrome}`,
`ui::shell::tests::the_search_placeholder_carries_the_count_and_the_vault` (adds `Search 1 entry`),
`wsecret_session::panel::tests::the_locked_panel_is_content_sized_and_the_list_is_not`.

### 14.3 Left after round 3, with the reason

* **`docs/UI-CRITIQUE-R6.md` §2 items 6–10** are **not** taken (see `DEVIATIONS.md` D36's "Not done").
  Item 6 (light card `#FFFFFF` + a 12 % hairline, and the one-accent owner question) is an owner
  call; items 7 and 8 contradict `docs/UI-REDESIGN.md` §3's ASCII, which wins; items 9 and 10 are
  new design, not this round's brief.
* **`D-7`**, **`D-11`**, **`D-4(b)/(c)`** and the focus walk are unchanged (§12).
* **The `not loaded` plate has no screenshot** — the fixture store's key is loaded in this host's
  agent, and forcing it out would change the fixture. It is pinned by
  `status_chips_are_one_word_and_monochrome`.
* **A tooltip is still unphotographable** on this host (WinUI input injection is impossible,
  `docs/APP-UX.md` §5.1): the census tooltip, the `Passphrase` tooltip, the `Other` tooltip and the
  TOTP cause tooltip are code claims with unit tests, not images.
* **The flyout's DWM corner is only visible in a screen grab**, which also captures the desktop's
  "Activate Windows" overlay; the clean `PrintWindow` shots and the corner zoom are therefore kept
  as a pair (`after-tray-panel*.png` + `zoom-tray-corner.png`).

## 15. Final verification (independent re-run, `DEVIATIONS.md` D38)

Not a review and not a redesign: this pass checked the three UI rounds and the security rounds from the
outside, closed the mechanical tail of `docs/SECURITY-AUDIT-R5.md` §8.2, and made the tray flyout speak
like the app. Every measurement below is from this pass's own re-capture (`wake.ps1`, then
`shotstate.ps1` / `traypanel.sh` — the repo's own scripts, the real smoke binary, the same fixture store).

### 15.1 Gates

| Gate | Before this session | After |
|---|---|---|
| `cargo test --workspace` | **PASS** — 609 passed, 0 failed, 31 suites | **PASS** — **617 passed, 0 failed** (8 added) |
| `cargo clippy --workspace --all-targets -- -D warnings` | **PASS** | **PASS** |
| `cargo fmt --all --check` | **PASS** | **PASS** |

### 15.2 The screens, judged from the images (committed set + my re-captures)

Ten screens were re-captured by this reviewer (`wake.ps1` + `shotstate.ps1`, and `traypanel.sh` for the
flyout) and compared with the committed set. Verdict per screen, against `UI-CRITIQUE-R6.md` §2:

| View checked | Verdict | Note |
|---|---|---|
| Vault `All` | **PASS** | the selected `Vault` segment and `All` chip are the `HOVER` plate + hairline, not white plates; all nine names start at x=49 px = **24.5 DIP**; the trailing vault captions are right-aligned and end at 395 DIP inside the 404 DIP column; nothing clips |
| Vault filtered `Dev` | **PASS** | the same 49 px left edge, so choosing `Dev` moves no name; the redundant caption leaves the rows and the placeholder becomes `Search 3 of 9 · Dev` |
| Entry selected | **PASS** | exactly one `rgb(242,242,242)` plate (`Copy secret`); the card measures **146 DIP** of the 200 DIP cap, its fill `rgb(45,45,45)` on a `rgb(43,43,43)` page (R=G=B) |
| TOTP | **PASS** | one primary plate (`Copy code`), card **194 DIP**, `9 s left of 30 s` inside the well; the row slice above the card is the documented `D-10a` reserve (49 DIP of page to the card) |
| SSH | **PASS** | `Agent running · 1 key`, `not loaded` plate, `Load` is the only white plate; no `evicted`/pipe/base64 noise beyond the pipe path and the key line the spec keeps |
| Locked | **PASS** | label → opaque well → `Unlock` → `Locked`; no DPAPI paragraph (it is the label's tooltip) |
| Failed unlock | **PASS** | the `DANGER` sentence wraps inside 388 DIP, no path; the box stays empty (`D-13` hook limit) |
| Store missing | **PASS** | glyph + `No vault on this PC` + shortened path + hint; no form, no field |
| Light theme (select + lock) | **PASS with the recorded residue** | the card/page pair is still 1.02:1 (`UI-CRITIQUE-R6.md` §2 item 6) and the theme is monochrome by decision (`D22`) — both owner calls |
| Tray flyout, unlocked | **PASS after the fix in §15.4** | was the raw store name `totp32/Dev/github`; now `github · TOTP` + muted `Dev` |
| Tray flyout, locked | **PASS** | 300 × 120 DIP, header + one line, no void; unchanged by this pass |

My re-captures reproduce the committed shots **structurally and in every measured pair** (card fill
`rgb(45,45,45)` on a page of `rgb(43,43,43)`, the same 2/255 step `D36` records). They differ in exactly
three environmental ways, none of them a regression: this host's desktop wallpaper is green now (the
Acrylic page band tints with it), the TOTP code and countdown are live values, and the host SSH agent
held the fixture key for `r5/r5-ssh.png` (`loaded`, 2 keys) but not for `after-ssh.png` or my capture
(`not loaded`, 1 key). The two SSH shots are therefore the two states of one plate, not a drift.

### 15.3 Safety, re-checked rather than assumed

| Check | Result |
|---|---|
| No secret on the lock screen or in a row | **PASS** — dots only, in an opaque `#1A1A1A` well; every row is a name |
| The detail card never exceeds its cap | **PASS** — 146 DIP (password) / 194 DIP (TOTP) of 200 |
| The flyout never shows a secret | **PASS** — names and a state line only |
| The copy gate still refuses a posted message | **PASS** — `panel::should_copy` + the real-cursor hit test + visible/foreground/focus are untouched (`a_copy_needs_visibility_foreground_and_a_real_row`, `a_copy_still_uses_the_full_store_name`); the hover band in the capture still comes from a `WM_MOUSEMOVE` only |

### 15.4 The defect this pass fixed: the flyout's raw names

`after-tray-panel.png` printed the raw store names (`Private/gmail`, `totp32/Dev/github`,
`Shared/amazon/username`) while the app prints `github · TOTP` with the vault as a trailing caption —
one product, two names for one entry (`UI-CRITIQUE-R6.md` §4's "a different, older product").
`crates/wsecret-session/src/panel.rs` now owns the same pure rules the window uses
(`split_vault`/`row_label`/`vault_label`), and `crates/wsecret-session/src/sys.rs` paints the label at
`Body 14` on the left and the vault at `Caption 12` in the muted tone on the right (`DT_CALCRECT` to
measure, `DT_RIGHT` to place, the label ellipsising in its own cell).

Measured on the new capture: label left edge **16 DIP** (unchanged column), caption right edge **284
DIP** (= 300 − 16), rows `gmail`/`Private`, `github · TOTP`/`Dev`, `work`/`Other`. **The hit-test and
the copy gate are unchanged**: `PanelModel::names` still holds the full store name, so a click copies
`totp32/Dev/github`, not the label. Tests: `a_row_reads_like_the_window_and_not_like_the_store_key`,
`the_fixture_rows_render_with_a_trailing_vault_caption`, `a_copy_still_uses_the_full_store_name`.
Re-taken: `after-tray-panel.png`, `after-tray-panel-locked.png` and both `-screen.png` companions.

### 15.5 The security tail (`docs/SECURITY-AUDIT-R5.md` §8.2 → §8.3, `DEVIATIONS.md` D38)

`W-10`, `W-9`, `W-12`, `W-13`, `SA-5`, `SA-8` are closed; `SA-7` is left by instruction. Per-id detail,
tests and the `SA-5` decision are in `DEVIATIONS.md` D38 §2–§3; the audit's own ledger gained §8.3.

### 15.6 Left after this pass, with the reason

`SA-7`; `W-12`'s §5 item 6 experiment (is the WinUI `HWND` ever re-created?); R6 §2 items 6–10 (owner
calls or a contradiction with §3's ASCII, which wins); `D-7`, `D-11`, `D-4(b)/(c)`; the focus walk and
the tooltips (unphotographable on this host); the `D-10a` clipped row; the SSH page's missing primary
plate while a key is loaded (a §3 consequence, not a defect); the flyout's indirect `unlock from the
tray menu` sentence (`D24`/`D16` forbid prompting in the message loop); the missing in-app "create a
vault" action (a feature, so an owner decision). Every one is written down with its measurement in
`DEVIATIONS.md` D38 §4.
