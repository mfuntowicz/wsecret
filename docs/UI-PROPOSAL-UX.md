# UI-PROPOSAL-UX — flow and simplification

Design only: **no code in this round.** Scope is `crates/wsecret-app` (the D26 tray bar) and the copy
surface it shares with `wsecret-session` (D24/D25); `docs/APP-UX.md` §3–§4 and `--smoke` (output shape,
`paint_ms`) stay intact. Owner direction read literally: modern, glass, Fluent, Windows 11 standard —
**and above all simple**. This is the flow/simplification angle; token work stays in `UI-DESIGN.md`.

## 0. Thesis

1. **The bar opens as a filter.** Search focused, list under it, one card at the bottom: typing is the
   primary navigation, the mouse is reserved for what must be deliberate (Copy, Reveal, agent writes).
2. **Glass = one material layer, one hairline, fewer opaque fills.** The window backdrop shows through a
   transparent page; plates are `CardBackground` + 1 px `CardStroke`. Per-card translucency does not
   exist here (§0.2), so glassmorphism means *less ink*, not more blur.
3. **Chrome must earn a click.** Anything that is a *sentence* (risk note, kind line, empty-card hint,
   last-action bar) moves to where the moment happens — tooltip, toast, status line — or dies (§5).

Kept without exception: capture exclusion fail-closed before any secret renders; verified 30 s clipboard
clear + teardown clear; reveal hides on focus loss, non-selectable; TOTP digits non-selectable; no secret
in `Debug`/logs/errors; store/agent work off the UI thread; the D29 passphrase write path
(`password_optional`); Lock drops the session before it asks the agent.

### 0.2 Toolkit facts (grepped in `windows-reactor-0.100.0/src/generated.rs`)

| Fact | Consequence |
|---|---|
| `AcceleratorKey` = `R`, `NumberPad0-9`, `Divide`, `Multiply`, `Subtract`, `Add`, `Decimal`, `Enter`; modifiers `None`/`Control` | no `Escape`, `F1`, `F`, `L` — §4 says so instead of pretending |
| `WindowBackdrop` = `None`/`Mica`/`MicaAlt`/`Acrylic` | the glass layer must come from the **window**, not from a brush |
| `ThemeBrush`: 8 variants only (no translucent, no secondary text) | translucent overrides render nothing (measured) → `CardBackground` + `CardStroke` is the whole recipe |
| no `Flyout`, `MenuFlyout`, `Popup` type | no menus, no overflow `⋯`, no context menus: every action is visible or a tooltip |
| `SelectorBar` + `SelectorBarItem` exist | the Win11 control for the chip row — **probe first** (`CommandBar` also looked fine and crashes) |
| `ListViewSelectionMode::None` exists | a fully monochrome list is possible, at the cost of arrow keys (§0.3) |

Unchanged (`docs/APP-UX.md` §6): `CommandBar` crashes, `ProgressRing` is accent-only, `Border` tooltips crash.

### 0.3 Four decisions for the owner

1. **One colour exception:** keep monochrome chrome (D22) except `SystemCritical` on the failed-unlock
   line only — Fluent errors are coloured and "did it work?" must answer at a glance.
2. **Selection:** recommended = native `Single` (arrow keys work; an accent rail on the selected row *is*
   the Win11 affordance). Alternative = `None` + our own monochrome plate, which costs ↑/↓.
3. **Click-away auto-hide** (250 ms `GetForegroundWindow` poll, the proven `reveal.rs` pattern,
   suspended while a reveal window is open): the only route to "dismiss" without Esc (§4).
4. **Sole-match auto-select** (§1) — it starts a TOTP decrypt tick without a click.

## 1. The three most common tasks

A *step* = one deliberate input: a click, or one keyboard action beyond Tab (a typed query is one
step, however many characters it has).

### 1.1 Copy a password

| Path | Today | Proposed | Steps |
|---|---|---|---|
| cold (after logon) | tray icon → type passphrase → `Enter` → click row → `Copy secret` | identical, except the row click disappears once the query narrows to one entry | **5 → 5**, 3 clicks → 2 |
| warm, bar hidden | tray icon → click row → `Copy secret` (3 clicks) | tray icon → type `git` → `Copy secret` (2 clicks; search is focused, sole match auto-selected) | **3 → 2** |
| warm, bar open | click row → `Copy secret` | type → `Copy secret` | **2 → 1** |

Mouse-only users lose nothing: tray → row → Copy still works (4 steps, 3 clicks). The step cut is
*selection* — a name, never a secret. `Copy` stays one click on a labelled button, 30 s verified clear.

### 1.2 Read a TOTP code

Today: tray icon → click the TOTP row → read (2 clicks). Proposed: tray icon → type `git` → `Enter`
(selects the first match, §4) → read `123 456` / `18 s left of 30 s` — **0 clicks after opening** (until
the first tick lands the card shows `computing the next code…`). Safety: one seed decrypt per second,
wiped each tick, six digits to the UI — exactly what a click does today; the digits stay non-selectable,
inside the capture-excluded window, and `Copy code` stays a click.

### 1.3 Lock the vault

Today 1 click; proposed 1 click, same corner, icon padlock with the tooltip `Lock — clears the vault key
and evicts this store's SSH keys`. No accelerator exists (`L` is not in `AcceleratorKey`) and none is
wanted: a lock reachable by a stray keystroke while typing a query teaches people to distrust the state.
We cut the **need**, not the click: auto-lock after the bar has been hidden for 15 min and on
`WTS_SESSION_LOCK` (the signal `wsecret-session` already handles) — but never merely because the bar hid,
which is click-away and would put a passphrase prompt in front of every copy.

### 1.4 What we deliberately do NOT simplify

* **The passphrase step.** No DPAPI/Hello tier ships in this crate (`APP-UX.md` §7); without it there is
  no gate at all. This task stays 2 steps.
* **`Copy` becoming a key, a row double-click, or a hover button.** Any cheap path from a keystroke or an
  accidental double-click to secret material on the clipboard is the one exfiltration route we can close
  for free (D22 / `UI-DESIGN.md` §11 fix 2): one labelled button, one click. Likewise `Reveal…` stays its
  own action — it is the shoulder-surfing surface and needs its own window lifetime and focus-loss close.
* **The failed-unlock wording** (`none of the N entries … decrypt`): "wrong passphrase" alone hides the
  swapped-store case (D29, `SECURITY-R1.md` §4.5). **The 30 s clipboard timer** (shorter breaks "paste
  into a website", longer is a leak window) and the explicit `Load`/`Unload`/`Generate`/`Import` actions.

## 2. Vault chips, search, row labels — 4 vaults vs 40

Principle: **the chip row is a filter, never navigation** — no drill-down level (one more step), no flyout (none exists).

| Vaults | Chip row |
|---|---|
| 0–1 | **no row at all** (today's rule, kept) |
| 2–6 | one line: `All` + every vault (`SelectorBar` after a probe, else today's plates) |
| 7–15 | one line, ordered by entry count desc then A–Z, labels truncated at 12 chars (full name in the tooltip), `All` first; horizontal scroll is a fallback, never the expectation |
| 16–40 | `All` + the 6 largest + the selected vault. Once a query is typed only vaults **with a match** are drawn (usually 1–2) — 40 vaults never render 40 chips |

**Search.** Focused on open (`ElementRef::request_focus` already exists on `search_focus`); everything in
§1 depends on that. The placeholder carries the count (`Search 240 entries`, replacing §5.3); while
filtered, the count moves to the right end of the toolbar row (`12 of 240 · Dev`). Matching stays live,
ASCII-case-insensitive and on the **full** name — so a vault name already filters by vault (`dev` finds
`Dev/github`) and no `vault:` syntax has to be invented. No re-sorting: rows keep store order, so nothing
moves under the cursor while typing (D28 writes `<vault>/<title>` before `/username`, `/notes` …).

**Row labels** stay names-only, no glyphs, no badges (D22): the vault caption appears only with `All`
selected (full name at 4 vaults, 10 chars + ellipsis + tooltip at 40); sub-entries render after a muted
middot (`gmail · notes`) with an 8 DIP indent; TOTP keeps `· TOTP` in the same muted slot. In a 234-entry
import four rows out of five are sub-entries, so **weight is what makes the password row findable**.

## 3. Empty, first-run and error states — the words

| State | On screen |
|---|---|
| **No vault on this PC** | `No vault on this PC` / `Create one in Windows Terminal: wsecret init. Then click the tray icon again.` No in-app button: there is nothing to click. |
| **Vault is empty** (unlocks, 0 entries) | `Nothing stored yet` / `Add one with wsecret set in Windows Terminal.` Never the passphrase wording — an empty store is not a wrong passphrase (`SECURITY-R1.md` §4.5). |
| **Wrong passphrase** | `None of the 234 entries in <store> decrypt with that passphrase: it is wrong, or this store was written with a different one.` Inline under the field, field keeps its text (typo-fixable), 2 px `SystemCritical` left rail (§0.3). |
| **Store held by the CLI** (D10) | `Another wsecret has this store open — the CLI, or a second copy of this app. Wait a second, then click Unlock again.` `Unlock` stays enabled, passphrase kept: after `wsecret import --apply` this is expected, not a failure. |
| **Unreadable entries** (decrypt, do not decode) | one muted fragment on the single count slot (the placeholder when unfiltered, the toolbar row's right end when filtered): `240 entries · 2 unreadable`, tooltip `2 entries decrypted but do not decode; wsecret list reports the same count.` No banner: the list is not wrong and the fix is the CLI. |
| **No search matches** | `No entry matches “zzz”` / `Clear the search box to see all 240.` Chip row collapses to `All` (no row of dead chips). |
| **TOTP seed unreadable** | `This code cannot be generated: <reason>.` `Copy code` disabled, list untouched. |
| **Agent not running** (SSH page) | `The OpenSSH agent is not running. Start it once with Start-Service ssh-agent (admin), then press Ctrl+R.` `Load`/`Unload` disabled; `Export public` stays enabled (it never touches the agent). |
| **Capture guard refused** | keep the existing sentence verbatim — the only explanation of a window that refuses to work; never shorten it to "something went wrong". |
| **Nothing selected** | **no card at all**: the list takes the height, and a newcomer learns "click a row" from the first hover instead of from a sentence. |

## 4. Keyboard map — what works, what cannot, what is mouse-only

| Key | Where | Action | How |
|---|---|---|---|
| `Tab` / `Shift+Tab` | everywhere | focus traversal | native WinUI, no binding |
| `Enter` | unlock | `Unlock` | existing accelerator |
| `Enter` | vault | **select the first match** of the query (moves the card up; never copies) | new accelerator on the toolbar `Grid`; extend `fix2_enter_is_never_bound_to_copy` to "no accelerator maps to `Msg::Copy`" |
| `Enter` / `Space` | focused control | native button activation | WinUI default, unavoidable and click-equivalent — the user deliberately tabbed there |
| `↑` / `↓` | vault list | move selection, card follows | native `ListView`; the reason selection stays `Single` (§0.3) |
| `Ctrl+R` | workspace | refresh | existing; also auto-refresh when the bar is shown, so this covers "a script wrote to the store" |
| `Ctrl+F` | — | **cannot exist, and is no longer needed** | no `F` in `AcceleratorKey`; search has focus on open |
| `Esc` | — | **not bindable** | no `Escape` in `AcceleratorKey`: the outcome comes from click-away auto-hide (§0.3) plus the tray icon — document that instead of faking a binding |
| `F1` | — | **not bound, not planned** | three tasks, ≤2 clicks, verbs on every label; a help window would be the fourth thing to learn. Anything needing explanation goes in a tooltip |
| `Ctrl+C` | in the app | copies the *search query* only | masked value and TOTP digits are non-selectable; nothing else in the window is text |

**Mouse-only, by policy:** `Copy secret`, `Copy code`, `Reveal…`, `Load`, `Unload`, `Generate`, `Import`,
`Export public`, `Lock`. One rule generates it: *nothing that writes secret material to the clipboard, or
hands a key to the agent, is reachable without a deliberate click.*

## 5. What to remove (and what the pixels buy)

| # | Remove | Where | Replaced by |
|---|---|---|---|
| 1 | the `⚠` residual-risk chip | `views.rs` `risk_chip`, `Surface::Risk` | the sentence belongs where the risk is: the SSH agent card keeps it, the `Copy` tooltip keeps the clipboard half. Buys the top bar's right side: `Vault │ SSH keys … 🔒` |
| 2 | the `Refresh` icon button | `views.rs` `icon_button`, `Surface::Refresh` | auto-refresh when the bar is shown and after `Generate`/`Import`; `Ctrl+R` for the script case |
| 3 | the count line under the list | `shell.rs` `count_label` row | one count slot only: the placeholder (`Search 240 entries`) unfiltered, the toolbar row's right end when filtered (`12 of 240 · Dev`, plus `· 2 unreadable`) — buys one list row |
| 4 | the detail card's kind line + type chip | `views.rs` `entry_detail` `meta` | the card already shows a code or a mask and the button says `Copy code`; the row label carries `· TOTP` |
| 5 | the `Select an entry — Pick a row to copy it…` card | `views.rs` `entry_detail` early return | no card until a row is selected — buys ~100 DIP of list |
| 6 | the SSH `Last action` InfoBar | `views.rs` `ssh_page` | the existing single status line |
| 7 | the SSH page's three-paragraph hints | `SSH_HINT`, expander hint | one muted line (`Load hands the key to the Windows OpenSSH agent, where any process of yours can use it without asking.`) + labels `Name` / `Key file (Import)` |
| 8 | dead `Surface::Search` and its focus-button state | `shell.rs` | focus-on-open (§2) |

Kept on purpose: the two-item page switch (SSH must be reachable and no flyout exists to hide it in),
`Lock`, `Reveal…`, the copy countdown toast and the §3 empty states. After 4 + 5 the detail-card cap drops
from 220 to ~180 DIP; the TOTP card still fits code + countdown + `Copy code`. The material itself
(Acrylic/MicaAlt under the wallpaper) shows in every screenshot; no separate proof needed.

## 6. The five screenshots that would prove it

All from the real binary in `--smoke` (the documented capture exception) against a throwaway store, after
`spike/ui-probe/wake.ps1`, via `spike/ui-probe/shotbytitle.ps1`, into `docs/evidence-ui-after/`. Needs two
state-only smoke hooks (printing nothing, so the `SMOKE …` shape is unchanged):
`WSECRET_SMOKE_ACTION=solo` (a query leaving exactly one match) and a 40-vault fixture store.

| File | Must show | Proves |
|---|---|---|
| `ux-40-vaults.png` | 40 vaults / 240 entries, `All` selected, bounded chip row, 10-char muted captions, a sub-entry after its middot, `Search 240 entries` | §2 at scale |
| `ux-copy.png` | sole match selected without a mouse, masked card, `Copy secret` primary, toast `clipboard clears in 27 s` | task 1 in 2 clicks; the clear is visible |
| `ux-totp.png` | TOTP row selected without a mouse, `123 456`, `18 s left of 30 s`, `Copy code` | task 2 with zero clicks after typing |
| `ux-states.png` | 2×2 montage of four real captures: failed unlock (critical rail + the "none of the N entries" sentence), no vault on this PC, no matches, `240 entries · 2 unreadable` | §3 in one image (declared a montage) |
| `ux-ssh.png` | agent card carrying the risk sentence, key cards, one-line add-key hint, no InfoBar, no risk chip, quiet status bar | §5 visible to a reviewer |

## 7. Risk and cost — what to probe first

* **Probe `SelectorBar`** before building on it (`CommandBar` existed and crashed); fallback is today's
  plate chips, no design loss. **`WindowBackdrop::Acrylic`**: verify `paint_ms` median stays under 400
  (`UI-DESIGN-IMPL.md` §7) and that it does not disturb `WDA_EXCLUDEFROMCAPTURE`; else `MicaAlt`, then `Mica`.
* **Two new state machines** in `shell.rs` need tests: `auto_select_only_when_exactly_one_match` and
  `auto_lock_never_fires_while_the_bar_is_visible`. Focus-on-open must be requested once per show/unlock,
  never per render — the D29 lesson about writing widget state on every frame.
* **Removing the risk chip is a security-review item**: its sentence must survive in the SSH agent card and
  the `Copy` tooltip, or the review will (rightly) reopen it.
