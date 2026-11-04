# UI/UX redesign brief — wsecret-app (Fluent, WinUI 3 via windows-reactor 0.100)

Owner verdict on the current UI: "terrible". Evidence in `shot-vault-small.jpg` / `shot-ssh-small.jpg`
(before) — pill-button nav, bare text lists, giant empty pane, stock title bar, scattered font
sizes (11/12/20/22/34/40), no icons, no cards, no selection state.

Goal: a genuinely modern Fluent design with a rich, dense, confident feel — while keeping every
security behaviour and the `--smoke` contract intact.

## 1. Design principles (non-negotiable)

1. **One type scale, one spacing scale, one radius scale.** No ad-hoc numbers anywhere.
2. **Hierarchy before decoration**: every screen has one obvious primary action.
3. **Density**: the vault is a tool used many times a day; rows are compact (32–40 px), not airy.
4. **State is visible**: hover, selection, focus, disabled, loading, empty, error — all designed.
5. **Secrets are treated specially**: masked by default, reveal is explicit and re-hides on blur,
   capture-excluded, never in the clipboard without a visible countdown.
6. No new crates. `windows-reactor = "=0.100.0"` only. Everything else is hand-rolled in `sys`.

## 2. Design tokens (put in `src/ui/tokens.rs`, use everywhere)

**Type scale** (Segoe UI Variable / Segoe UI, weight given per role):
| role | size | weight | use |
|---|---|---|---|
| `Display` | 28 | SemiBold | unlock screen title |
| `Title` | 20 | SemiBold | page title |
| `Subtitle` | 14 | SemiBold | section headers, entry name in detail |
| `Body` | 14 | Regular | list row names, primary text |
| `BodySmall` | 12 | Regular | secondary text, meta rows |
| `Caption` | 11 | Regular | badges, status bar, hints |
| `Mono` | 13 | Regular (monospace) | TOTP code, fingerprints, public keys |
| `MonoLarge` | 28 | SemiBold (monospace) | the live TOTP code |

**Spacing** (4-base): `1=4, 2=8, 3=12, 4=16, 5=20, 6=24, 8=32`. Every margin/padding/spacing is one
of these.

**Radius**: `Sm=4` (inputs, chips), `Md=8` (buttons, rows), `Lg=12` (cards, panes), `Pill=999`.

**Elevation/depth** (single card recipe): `background` = theme card colour at 60–70 % opacity over
the Mica backdrop, `border_thickness` 1, `border_brush` = subtle border at ~8 % contrast,
`corner_radius` = `Lg`. Hover raises border contrast; selected adds a 2 px accent left rail.

**Colour**: use the system theme brushes (never hard-coded hex) + one accent (system accent).
Semantic only: success=green, warning=amber, error=red, muted=secondary text. The current red
status note must become a *muted* row with a warning glyph, not red body text.

## 3. Shell

* **Title bar**: extend content into the caption area (`client_size`/title-bar API if the reactor
  exposes it; otherwise keep the stock bar but style the app identity). Draggable region must not
  steal clicks from controls. Window title: `wsecret` + the store name when unlocked.
* **Navigation**: replace the two pill buttons with a proper nav — `NavigationView` if it renders
  well here, otherwise a 200 px left rail with icon+label rows, a 2 px accent selection indicator,
  hover background, and a footer section. Items: **Vault**, **SSH keys** (+ `Settings` placeholder
  greyed with a "coming soon" tooltip is fine).
* **Command bar** (top-right of the content area): `Refresh` (icon + tooltip "Ctrl+R"), `Lock vault`
  as the **accent** primary button, `Search` shortcut hint. Never show "(Ctrl+R)" as visible text —
  put shortcuts in tooltips.
* **Status bar**: a single 28 px footer row, `Caption` type: state chip (unlocked/locked with a
  glyph), entries count, keys-loaded count, store path **truncated to the filename** (full path in a
  tooltip), and the residual-risk note as a muted warning glyph + tooltip. No full paths on screen.

## 4. Vault page

**Left pane (list)**
* Header row: page title `Vault` + count badge (chip, `Caption`).
* Search: an `AutoSuggestBox`-styled input with a leading search glyph, `Md` radius, clear button,
  and `Ctrl+F` to focus. Filters live; Esc clears.
* Rows (compact 36 px): leading glyph per type (key / TOTP / SSH — test which glyph mechanism
  renders: `icon()`, `button_with_icon()`, `EncodedImage`, or a Segoe Fluent Icons `TextBlock`),
  name in `Body`, a right-aligned type badge (chip) when the name contains `totp`/`totp32`, and an
  optional TOTP countdown micro-ring. Hover = background lift; selected = accent rail + filled
  background; keyboard ↑/↓/Enter supported.
* Empty states: "No secrets yet" with a glyph and a `Add a secret` hint; "No matches" when a filter
  yields nothing. Never an empty grey box.

**Right pane (detail)**
* A **card** (`Lg` radius) with the entry name as `Subtitle`, a type badge, and the meta row.
* Secret row: masked value (dots) in `Mono`, with **Copy** (accent) and **Reveal** (secondary)
  buttons, a clipboard countdown ("copied — clears in 28 s") that appears inline and fades, and the
  reveal window behaviour unchanged (capture-excluded, hides on focus loss).
* TOTP entries: the live code in `MonoLarge` with a `ProgressRing`/countdown text beside it and a
  copy button; refresh every second without flicker.
* Footer actions inside the card: `Copy`, `Reveal`, `Delete`… (keep exactly the actions that exist
  today — do not add features).
* When nothing is selected, the pane shows a centred glyph + "Select an entry" — not a blank box.

## 5. SSH keys page

* Agent summary as an `InfoBar`-style row: endpoint (truncated), identity counts, and the
  residual-risk note in muted text with a tooltip.
* Key cards: name as `Subtitle`, type badge (`ed25519`), **fingerprint** in `Mono` (short SHA-256
  form if cheap, else the public line truncated), and a **status chip**: `loaded` (green) /
  `evicted` (muted) / `other` (grey). Never render a raw base64 blob at body size.
* Actions per card: `Load` (accent when the key is unloaded), `Unload`, `Export public` — as a
  `CommandBar`/button group with one primary, rest secondary.
* Generate/Import: collapse into an `Expander` (or a flyout) titled "Add a key", containing the name
  and path fields with **labels above** (not placeholder-only), and `Generate` / `Import` buttons.
  The explanatory paragraph becomes a muted one-line hint.
* Remove the dead space: the page should end where the content ends.

## 6. Unlock screen

* Centred card (max 420 px) with `Display` title, a lock glyph, the store name as `BodySmall`, the
  passphrase field (single, `Lg` radius), an inline error `InfoBar` (red-tinted, dismissible) on
  failure, and one accent `Unlock` button with `Enter` support. A muted line about DPAPI silent
  unlock when available.

## 7. Motion & feedback

Reactor exposes `fade`/`duration` — use them sparingly: 150–200 ms fades on detail-pane change and
on inline toasts; a `ProgressRing` for unlock/load/unload that already runs off-thread; button
press states. No motion longer than 250 ms, no parallax, no bounce.

## 8. Must not break (acceptance)

* `cargo test --workspace` and `--release` green (currently 481), `clippy -D warnings`, `fmt --check`.
* `wsecret-app --smoke --store <temp> --passphrase pw` exits 0 with the `SMOKE …` lines **unchanged**
  in shape (the tests assert them), and `paint_ms` stays under 400.
* Security invariants: capture exclusion applied before any secret can render (fail-closed),
  clipboard auto-clear with verified-clear semantics, no secrets in `Debug`/logs/panics, all
  vault/agent work off the UI thread, reveal hides on focus loss.
* `cargo tree -p wsecret-app` still shows `windows-reactor 0.100.0` and **no** `windows` crate.
* Non-Windows still compiles (`cfg_attr(windows, …)` discipline).

## 9. Deliverable evidence

1. Before/after screenshots of **every** screen (vault list+detail, TOTP detail, SSH page, unlock,
   empty state) in `docs/evidence-ui-after/`, captured the way `tools/` shows (note: the vault
   window is capture-excluded in normal mode — screenshot with `--smoke`, or temporarily assert the
   exclusion flag and restore it; never ship with exclusion off).
2. A short `docs/UI-DESIGN-IMPL.md`: the token table as implemented, which glyph mechanism worked,
   which reactor widgets were used vs hand-rolled, and anything the pinned API blocked.
3. New tests where behaviour is testable (token constants, row/type-badge mapping, status chip
   mapping, clipboard countdown formatting) — visual polish itself is not testable here.

## 10. Working rules

MiMo-V2.6-Pro-RL codes; DeepSeek audits afterwards (never the same model). Temp stores only,
`SECRET_NO_CONSOLE=1` + explicit stdin + `timeout` on every shell invocation (PROJECT.md §6.1),
no git, no new dependencies, no crate edits outside `crates/wsecret-app`, and leave no
`wsecret*` processes running.

## 11. Orchestration decisions (post-audit, binding)

These resolve the judgement calls in `docs/UI-AUDIT.md` §6. Implement exactly this:

* **Unlock error must persist.** It is cleared only on: successful unlock, an explicit dismiss
  (`DismissUnlockError`), or the start of a *new* unlock attempt. Never by a keystroke.
  Additionally: **ignore echo round-trips** — `Msg::PassphraseChanged` whose payload equals the
  current passphrase must return early (the field's own re-render emits it; that is the loop that
  currently wipes the error within one frame).
* **`Enter` must never copy a secret.** Remove the `Msg::Copy` accelerator from the detail pane
  (`views.rs:617`). Keep `Enter` = Unlock on the unlock screen only. Copy stays a deliberate click.
  Rationale: a keystroke that silently writes secret material to the clipboard — even one that
  auto-clears — is an accidental-leak vector, and a password manager should not make secret
  exfiltration cheap. Reconcile `docs/APP-UX.md` §2/§6 with the truth: the pinned toolkit binds
  `Enter` and `Ctrl+R` only; Copy is mouse-only **by design**, not by limitation.
* **No raw paths on screen.** Apply the existing `shorten_paths` to the status bar and the
  `vault.rs` InfoBar too (the audit measured full paths still reaching the screen).
* **SSH column must fill its column** (cards hug content at 554 DIP in a 790 DIP column; the
  expander is 137 DIP wide). Content width = column width.
* **Budget is enforced, not aspirational:** `tests/output.rs` must assert `paint_ms < 400`, and the
  tail must be cut (audit measured ≥ 400 in 6/29 runs, max 487). If the tail is contention in the
  harness, make the assertion a threshold over several runs and state the measured distribution.
* **`TickReport` must not derive `Debug` over the live TOTP code** (pre-existing; redact it).

## 12. Revision (owner decision, `docs/DEVIATIONS.md` D22): one UI, minimal

The separate minimal window (`apps/wsecret-vault`) is gone; its design language is the app's:
**monochrome chrome, two states, one quiet list.** This section supersedes §2–§4 where they
disagree.

* **Chrome**: no accent, no success/warning hue. The only fixed colours are the primary pair
  (`#F2F2F2`/`#1B1B1B` dark, inverted in light), the two pointer steps of a surface, and the text
  field's fill/border. Chips are neutral plates; the primary action is the inverted pair.
* **Shell**: the `NavigationView` pane is replaced by a two-item switch (`Vault` / `SSH keys`) in a
  32 px top bar, with the residual-risk chip and the `Lock` action at its right end. No Settings
  placeholder.
* **Rows**: names only — no type glyph, no badge, no chevron. One resting plate per row (36 px
  pitch, 4 px gaps), a hover and a pressed step, and a monochrome selected step. Type is shown in
  the detail pane.
* **Footer**: the status bar no longer carries a state chip, counts or the store name (the caption
  subtitle names the store, the list has its own count line). It shows only what the user must act
  on: a non-default `opslimit`, unreadable entries, an eviction failure, the TOTP error.
* **Unlock**: one 330 px form — label, field, inline error line, full-width `Unlock`; no display
  title, no card, no InfoBar.
* **Fields**: explicit fill + resting border, monochrome 2 px focus border; the monochrome ring is
  applied through the zero-padding `Button` wrapper (§2 limitation).
* **Known residue**: the system's own list selection (accent rail + fill) cannot be recoloured
  through the pinned toolkit; it is the one non-neutral pixel left, and it only appears while a row
  is selected.

### 12.1 Shape (D26): the window is a tray bar
The window is 420 DIP wide and 60 % of the work area tall, anchored bottom-right above the taskbar,
with a tray icon that toggles it. Content is one column: the page switch, the search field, the names-only list with its count
line, and the detail card under it. The list is the tall part; the detail card hugs its content at
the bottom.

## 13. Revision (owner spec, `docs/UI-REDESIGN.md` + `DEVIATIONS.md` D31): glass + Fluent at 420 DIP

`docs/UI-REDESIGN.md` supersedes §2–§4 and §12 wherever they disagree, and it was executed in
`crates/wsecret-app/src/ui/` (steps S0–S9). What changed, in one place, so a later reader does not
have to diff four documents:

* **Material**: `WindowBackdrop::Acrylic` (measured first frame 47 ms, app paint median 184 ms of a
  400 ms budget — decision 2 keeps Acrylic, no Mica fallback). Depth is an opacity ladder —
  `CHROME` bar + `SEAM`, `CARD` + hairline + one dark-only top rim, opaque `WELL` — plus 4/8 radii.
  No shadow, no halo, no per-panel frost: the toolkit cannot express them. Round 3 makes the dark
  card a **content surface** (`#B32E2E2E`, a neutral at 70 % opacity) instead of the toolkit's white
  5 %, which let the wallpaper through as a violet drift (`docs/DEVIATIONS.md` D36 §4).
* **Tokens**: type ramp 12/14/14 SB/20 SB/28 SB (`Mono`/`MonoLarge` deleted), spacing 4/8/12/16/24/32
  (20 deleted), radius 4/8 (`Pill`, 12 deleted), `CONTROL_H` 32, `ROW_PITCH` 40 (`ROW_PLATE` 36),
  `DETAIL_MAX_HEIGHT` 200, motion 120 ms press (0.985 scale) + 150 ms exit fade, one muted tone
  (0.62; 0.45 deleted) and **one chromatic exception**: `DANGER` on the failed-unlock and
  capture-refused lines.
* **Lock screen**: the content column (16 DIP gutters; 388 DIP is the arithmetic for a 420 DIP
  client — `docs/UI-QA-R5.md` D-2), no card, opaque well, `Caption 12` label, `DANGER` error that
  persists, 32 DIP `Unlock`. Round 3: the DPAPI note is **not** a paragraph — the `Passphrase`
  label's tooltip carries its full text, so "the passphrase is always required" stays discoverable
  without three engineering lines on the first screen (`docs/DEVIATIONS.md` D36). The caption bar
  shows `wsecret` alone for the default store and `wsecret · <name>` otherwise.
* **Bar**: full-bleed chrome with the page switch and `Lock`; the `⚠ residual risk` chip and the
  Refresh button are deleted (the risk sentence moved into the SSH agent card and the `Copy`
  tooltip; refresh happens once per show and on `Ctrl+R`).
* **Vault**: rows are ground (no rest fill) on a 40 DIP pitch, selection is the **native** fill +
  accent rail, the count line is gone (the search placeholder says `Search N entries` /
  `Search n of N · Vault`), and there is no detail card until a row is selected. Round 3: the row is
  `Grid[Star, Auto]` — name left, the vault as a trailing `Caption` on the right — so every name
  starts on one edge (`docs/DEVIATIONS.md` D36). **Round 7 (D39, owner ask): the vault page is two
  levels** — the list shows **groups** (name left; muted member count + `· TOTP` marker right; vault
  caption trailing under `All`), and entering a group (click/`Enter`) swaps in that group's entries
  **labelled by role** with the password entry auto-selected, the existing detail card underneath,
  and one 32 DIP monochrome `← groups` button in a back row (`Esc` cannot be bound — the pinned
  `AcceleratorKey` has no Escape variant). The count line is back, level-shaped — `5 groups ·
  9 entries` / `4 entries in gmail` — and the placeholder names the level (`Search groups` /
  `Search entries in gmail`), superseding the count-in-placeholder rule above for this page.
* **Detail**: badge instead of the kind sentence, masked value in the opaque well, TOTP as a
  `Rectangle` track + `21 s left of 30 s`, the copy countdown in the 28 DIP status bar.
* **One primary plate per screen** (round 3): white is only ever the action — `Unlock`,
  `Copy secret`/`Copy code`, and `Load` while the key is not loaded. The selected page segment and
  the selected vault chip are the `HOVER` step plus a 1 DIP `WELL_LINE` hairline and semibold ink
  (`tokens::selected_overrides`), and `Lock` is a quiet button
  (`docs/UI-CRITIQUE-R6.md` §2 item 2, `docs/DEVIATIONS.md` D36).
* **SSH**: agent card carries the risk line, no `Last action` InfoBar, selectable public-key line,
  compact cards.
* **Dismissal**: click-away auto-hide (250 ms `GetForegroundWindow`), since `Escape` cannot be bound.

The measured screen set, the per-step pins and the six acknowledged deviations (card brush source,
count placement, no SSH fingerprint, TOTP caption placement, `Mono` removal, smoke-only theme pin)
are in `docs/DEVIATIONS.md` D31; the implementation map is `docs/UI-DESIGN-IMPL.md` §10.
