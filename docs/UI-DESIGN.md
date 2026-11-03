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
