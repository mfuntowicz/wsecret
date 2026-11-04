# UI evidence — the glass/Fluent redesign (`docs/UI-REDESIGN.md`, `DEVIATIONS.md` D31)

Machine: Windows 11 aarch64, ~200 % DPI, dark theme, Acrylic backdrop. The tray bar is **420 DIP of
client** wide and 60 % of the work area tall, so every application shot is **840 × 1250 physical =
420 × 625 DIP** — the *client area*, because `spike/ui-probe/shotbytitle.ps1` crops the
`PrintWindow` grab to `GetClientRect` (the OS frame is 26 × 13 physical = 13 × 6.5 DIP around it;
`docs/UI-QA-R5.md` §13.1, `DEVIATIONS.md` D34). Pixel (0,0) of an image is the page's top-left
corner, so every measurement below is client-relative. The probe shots are 866 × 1351 because the
probe window is 420 × 640 DIP plus its caption, and `after-tray-panel.png` is the session flyout
(600 × 920), not the app.
Column geometry as shot: 16 DIP gutter, so the content column is the spec's **388 DIP** and every
plate — chip (16.0 … 53.5), search well (16.0 … 404.0), row plate (16.0 … 403.0), native selection
rect (16.0 … 404.0), card fill (17.0 … 402.5, inside its stroke and rim) — starts on it.

## How these were captured (reproducible)

```text
spike/ui-probe/wake.ps1                       # an idle display paints captures solid black
SECRET_NO_CONSOLE=1 WSECRET_SMOKE_HOLD_MS=9000 WSECRET_SMOKE_ACTION=<state> \
  ./target/debug/wsecret-app.exe --smoke \
  --store C:\Users\momo-\AppData\Local\Temp\ui-vaults\store --passphrase hunter2
spike/ui-probe/wake.ps1                       # again, immediately before the grab
spike/ui-probe/shotbytitle.ps1 wsecret <out.png>     # PrintWindow, by exact window title
```

`spike/ui-probe/shotstate.ps1 -Out <file.png> -Action <state> [-Vault Dev] [-Theme light]` wraps the
steps above in one call (added by the R5 review; it sets nothing but the documented smoke knobs);
`spike/ui-probe/reshoot.sh` is the batch that re-took this whole directory (UI round 2, re-run for
round 3). The flyout is **not** part of that batch: `spike/ui-probe/traypanel.sh <out.png>
unlocked|locked` starts the real `wsecret-session` helper with `WSECRET_SESSION_PANEL=1`, captures
the panel by window class (`grab.ps1`, a screen grab) and by title (`shotbytitle.ps1`, a
`PrintWindow`), and stops it again; for the unlocked state it enrols a temporary DPAPI store key
(`--enrol-dpapi`, `docs/RUNBOOK.md`) and **deletes** it afterwards, so the passphrase-tier fixture
is left exactly as found. `spike/ui-probe/cropzoom.ps1 <in> <out> [x y w h scale]` is the
nearest-neighbour zoom used for the corner shots. Two
measurement helpers go with them: `spike/ui-probe/clientsize.ps1 <title>` prints the outer/client/
frame rect in physical pixels *and* DIP (the client is what the spec pins), and
`spike/ui-probe/rowruns.ps1 <png> <y>` prints the colour runs of one image row, so a plate's edges
can be measured instead of eyeballed (e.g. `rowruns.ps1 r5/r5-select.png 395` shows the selection
rect at x=32..808 px = 16.0 … 404.0 DIP).
The second throwaway store behind `r5/r5-totp-unreadable.png` was made with the repo's own CLI,
no code change (`SECRET_STORE=…/ui-vaults/store-broken`, `SECRET_NO_CONSOLE=1`): `wsecret init`
with the two stdin lines `hunter2`, `hunter2`, then `wsecret set totp32/Dev/broken` with the three
lines `hunter2`, `hunter2`, `not-base32!!` — one entry whose seed is the text `not-base32!!`, which
no TOTP implementation can read. The store behind the new `store-missing` shots does not exist on
purpose (`…/ui-vaults/no-such-store`).

On a host whose machine policy disables script files, every one of these commands needs
`powershell -NoProfile -ExecutionPolicy Bypass -File …` — that is how the R5 captures were taken.

**Final verification (`docs/DEVIATIONS.md` D38, `docs/UI-QA-R5.md` §15).** Ten of these states were
re-captured independently with the same scripts (`shotstate.ps1` for vault `All`/`Dev`, the selected
entry, TOTP, SSH, locked, failed unlock, store-missing and the light column; `traypanel.sh` for both
flyout states). They reproduce the committed shots in every measured pair (card fill `rgb(45,45,45)` on
a page of `rgb(43,43,43)`), with three environmental differences that are *not* regressions: this host's
desktop wallpaper is green now, so the Acrylic page band tints with it where the committed shots are
grey; the TOTP code and countdown are live values; and the host SSH agent held the fixture key for
`r5/r5-ssh.png` (`loaded`, 2 keys) but not for `after-ssh.png` (`not loaded`, 1 key), so those two are
the two states of one plate. The four **tray-panel** PNGs were re-taken and replaced (the row rendering
changed there); the app shots were left as they are, because re-photographing a wallpaper is not new
evidence.

The fixture store is a throwaway `$TEMP` store (passphrase `hunter2`) with four vaults —
`Private/gmail`, `Private/gmail/notes`, `Dev/github`, `Dev/github/username`, `totp32/Dev/github`,
`Shared/amazon`, `Shared/amazon/username`, `Games/steam` — plus the SSH key `work`. The TOTP seed is
the RFC 6238 test vector. **No real secret is in any shot**: the detail card masks, the reveal window
is capture-excluded by the app itself, and the one visible TOTP code comes from the test-vector seed.
`capture_excluded=false` in the smoke output is the documented smoke constant
(`docs/APP-UX.md` §5.2), not a failed read-back.

## Shots

| File | State | What it proves |
|---|---|---|
| `after-none.png` | vault, `All` chip, nothing selected | rows are **ground** (no rest fill) on a 40 DIP pitch and each row is `Grid[Star, Auto]` — name on one left edge, the vault as a trailing muted caption (`Other` for `work`) — so no two rows start on different columns; the count lives in the search placeholder (`Search 9 entries`); the chips row is 32 DIP r4 plates and the selected chip/segment is the `HOVER` plate + hairline, **not** a white plate; `Lock` is a quiet button; there is **no risk chip and no Refresh button**; the full-bleed chrome bar with its seam sits above the page |
| `after-vaults.png` | `Dev` chip selected | the placeholder becomes `Search 3 of 9 · Dev`, the rows drop the redundant trailing vault caption, and the names stay on the same left edge as with `All` (24.5 DIP, measured) |
| `after-select.png` | `gmail` selected | the native selection (fill + accent rail) is the only chromatic ink; the detail card is r8 with the `password` badge, an **opaque** well, and a 32/32 action row; the card has no "kind" sentence. Round 2: the selection rect sits on the 16 DIP column with the wells and the hover plate, and one `ROW_PITCH` of bottom padding keeps a clipped row off the card (`docs/UI-QA-R5.md` §13.1/§13.3). Round 3: the card is a **neutral** `#2E2E2E`-at-70 % surface (`rgb(45,45,45)` on a `rgb(43,43,43)` page, no violet drift), located by its hairline and top rim, and `Copy secret` is the **only** white plate on the screen |
| `after-store-missing.png`, `r5/r5-store-missing.png` | the store path does not exist | the §3 first-run state, decided **before** a passphrase is asked for: padlock glyph, `No vault on this PC` (20 SB), the looked-for path shortened to `…\ui-vaults\no-such-store` (full path in the tooltip), the muted `wsecret init` hint; no form, no box (`docs/UI-QA-R5.md` D-3/§13.2). The run behind it is the unchanged smoke path, which still reports `SMOKE list_query=failed reason=no store at …` |
| `after-totp.png` | `totp32/Dev/github` selected | 28 DIP code, the `Rectangle` countdown track (4 DIP, r2, filled `remaining/period`) and `N s left of 30 s` inside the well; no `ProgressRing`/`ProgressBar` |
| `after-nomatch.png` | search `zzz` | the "no matches" state is one heading + one muted hint, never a box |
| `after-ssh.png` | SSH page | the agent card carries the risk sentence as one muted line and its headline is `Agent running · 2 keys` (the identity census is the tooltip), the key card is r8 pad 12 with the `loaded`/`not loaded` badge and a selectable public-key line, the add-a-key expander is full-bleed, and there is **no `Last action` InfoBar** |
| `after-lock.png` | locked (after `Lock`) | the form across the content column: `Caption 12` label, opaque well **exactly as wide as the `Unlock` button below it** (16 DIP gutter on both sides), 32 DIP `Unlock`, and the status bar says **`Locked`**. Round 3: the DPAPI note is **not** on screen — the `Passphrase` label's tooltip carries its full text (a tooltip cannot be photographed on this host; `the_unlock_note_is_always_discoverable` pins it) |
| `after-failed-unlock.png` | wrong passphrase + `retype` | the failure line in `DANGER` (the one chromatic exception), wrapped, **persisting after retyping** (`WSECRET_SMOKE_ACTION=retype` queues keystroke-sized messages); the sentence names the store's entry count (D29's diagnosis aid) and carries no path |
| `after-hover.png` / `after-press.png` | row 1 hovered / row 2 pressed | the 6 % hover overlay and the 10 % press overlay (with the `0.985` scale) on a ground row, covering the **full 36 DIP plate** — measured after the R5-P polish pass at 15.5 … 390 DIP, i.e. the same rectangle the native selection fill paints (16.0 … 391.0) and the same left edge as the chips and the wells (`docs/UI-QA-R5.md` D-1, D-2, D-10b) |
| `after-nofx.png` | locked, `WSECRET_SMOKE_NOFX=1` | the **transparency-off fallback** (`WindowBackdrop::None`): the lock form on a solid page, with the opaque well still readable — the risk-C1 proof |
| `after-light-select.png`, `after-light-lock.png` | same states with `WSECRET_SMOKE_THEME=light` (final pass: opaque white card + 12 % hairline, measured 1.03:1 fill and an edge that carries the shape) | the light column of the token table: inverted primary pair, light `WELL` `#EAEAEA`, muted tone, seam. The vault caption on the **selected** row is full-strength ink, measured `#161616` on `#D4D4D4` = **12.2:1** (it was the muted tone at 4.44:1; `docs/UI-QA-R5.md` D-6a) |
| `zoom-card-corner.png` | 6× crop of the card's top-left corner (`r5/r5-select.png`) | the 8 DIP radius, the 1 DIP hairline `rgb(39,39,39)`, the dark-only top rim `rgb(74,74,74)` — and the neutral card fill that replaced the violet plate |
| `zoom-row-corner.png` | 6× crop of the selected row's corner (`r5/r5-select.png`) | the 4 DIP native selection radius, the accent rail (`rgb(76,194,255)`) and the selection fill on the 16 DIP column |
| `probe-acrylic-dark.png` | `spike/ui-probe/fluent-probe/src/bin/redesign-probe.rs` | the five new toolkit facts in one window: Acrylic, full-bleed chrome + seam, ground/hover/pressed rows, a `Rectangle` track, an opaque well, and the dark-only top rim (`PROBE backdrop=acrylic paint_ms=47`) |
| `probe-none.png` | the same probe with `PROBE_BACKDROP=none` | the solid fallback renders identically (`paint_ms=43`), which is why decision 2 keeps Acrylic |
| `after-tray-panel.png` | `wsecret-session` flyout, **unlocked** (`traypanel.sh … unlocked`) | the D24/D36/D38 flyout: 300 × 460 DIP = 600 × 920 physical, monochrome, names only, the app's own type ramp (14/600 title, 14 rows, 12 state/footer), 4 DIP `RoundRect` row bands (the hovered `amazon/username` row shows one). **Re-taken by the final verification (D38)**: a row now reads like the window's row — `gmail` with the vault `Private` as a muted trailing caption, `github · TOTP` with `Dev`, `work` with `Other` — instead of the raw store names (`Private/gmail`, `totp32/Dev/github`) that the previous capture showed. The label starts on one 16 DIP column and the caption ends at 284 DIP; the copy path still uses the **full** store name (`panel::tests::a_copy_still_uses_the_full_store_name`) |
| `after-tray-panel-locked.png` | the same flyout while the helper cannot re-unlock (passphrase tier) | the **content-sized** locked state: 300 × **120** DIP = 600 × 240 physical — header (`wsecret` / `locked`), one footer line, no 360 DIP void. Re-taken with the D38 build (the locked state itself did not change) |
| `after-tray-panel-screen.png` | a real screen grab of the unlocked flyout's window rect (re-taken with the D38 build) | the DWM-rounded corner and the shadow-free frame as the compositor draws them; the desktop's "Activate Windows" overlay shows inside it, which is why the clean shot above is a `PrintWindow` |
| `zoom-tray-corner.png` | 8× crop of the flyout's top-left corner (screen grab) | the rounded corner: the desktop shows through up to ~11 px at y=0, 4 px at y=4 and 2 px at y=40 — the old capture had fill at pixel (2,2) |
| `r5/r5-vault-default.png`, `after-vault-default.png` | the store opened **as the default one** (`shotstate.ps1 -AsDefault`, i.e. `SECRET_STORE` = the store path) | the caption bar reads **`wsecret` alone**; `wsecret · store` appears only for a non-default store (`r5-vault-all.png`). The Win32 window title stays `wsecret` (capture exclusion) |
| `r5/r5-totp-unreadable.png` | TOTP entry whose stored seed is not base32 (`totp32/Dev/broken`, a second throwaway store) | the §3 error state, now in the product's voice: **`This entry's key is not a TOTP secret.`** in the well (the cause is the tooltip) with **`Copy code` disabled** at the 0.36 step and `Reveal…` still enabled; the placeholder reads **`Search 1 entry`** (the grammar fix) |
| `r5/r5-select-reveal-disabled.png` | entry selected, reveal window open (`WSECRET_SMOKE_ACTION=reveal`) | a **disabled quiet button**: `Reveal…` renders its label at the 0.36 blend instead of full strength (`docs/UI-QA-R5.md` D-5). This action leaves the process alive (the reveal window keeps the loop running), so this shot was grabbed and the process then killed, not taken through `shotstate.ps1` |
| `r5/r5-*.png` | the independent R5 QA captures — vault `All`, `Dev` filtered, password detail, TOTP detail, no-match, SSH, locked, failed unlock, the fix-verified hover/press pair, the light column, the unreadable-TOTP state, a disabled quiet button **and the new store-missing state** | the same states, captured a second time by the reviewer from the same binary and fixture, so every claim in this table can be checked against an independent capture. `docs/UI-QA-R5.md` is that review; every file was re-taken at the 420 DIP client for UI round 2 (§13) |
| `after-ssh.png` also stands in for `r2-verify-ssh.png`; `after-lock.png` for `r2-verify-locked.png` | — | the two R2 re-verification shots were re-taken under those names (`r2-verify-locked.png`, `r2-verify-ssh.png`) with the same content |

**Kept from earlier rounds** (behaviour, not skin): `before-vault.png`, `before-ssh.png` (the v1 app),
`r2-verify-copy-countdown.png`, `r2-verify-enter-nocopy.png`, `r2-verify-enter-unlock.png`,
`r2-verify-fail-*.png`, `r2-verify-nopath*.png`.

### Round 7 — the two-level list (`DEVIATIONS.md` D39, owner ask)

Captured with the same recipe (`shotstate.ps1`, fixture store `…\ui-vaults\store`, `hunter2`,
`wake.ps1` before each grab); `shotstate.ps1` grew `-Group` (`WSECRET_SMOKE_GROUP`).

| File | State | What it proves |
|---|---|---|
| `r7/r7-groups-all.png` | group list, `All` chip | the first level: one row per group — name left, muted member count + `· TOTP` marker right, vault caption trailing (`Other` for `work`) — over the same flush row/native-selection list; `Search groups` placeholder and the level's count line `5 groups · 9 entries` |
| `r7/r7-groups-dev.png` | `Dev` chip selected | the vault filter keeps the two-level shape: `1 of 5 groups · 3 of 9 entries · Dev`, the redundant vault caption leaves the rows, chips stay the `HOVER`-plate style |
| `r7/r7-group-password.png` | entered `gmail`, password selected | the second level: the `← groups` back row, `Search entries in gmail`, `2 entries in gmail`, the entries labelled by role (`Password`, `Notes`) with the group's password entry auto-selected (native fill + accent rail), and the unchanged detail card underneath |
| `r7/r7-group-totp.png` | entered `github`, TOTP selected | the role labels `Password`/`Username`/`One-time password` in store order (bare first, TOTP last) and the unchanged TOTP card (code, track, `N s left of M s`, `Copy code`) |
| `r7/r7-search-groups.png` | search `zzz` at the group level | the query filters the current level: `0 of 5 groups · 0 of 9 entries`, `No group matches “zzz”` / `Clear the search box to see all 5.` |
| `r7/r7-search-entries.png` | search `zzz` inside `github` | the entry level's own filter: `0 of 3 entries in github`, `No entry matches “zzz”` / `Clear the search box to see all 3.` |
| `r7/r7-locked.png` | locked | the lock screen after `Lock`; a lock leaves any entered group (state and view) |

### Round 8 — polish (`DEVIATIONS.md` D39 round-8 block, `docs/UI-QA-R6.md` §8)

The affected states re-captured after the polish pass (`shotstate.ps1`, same fixture store,
`hunter2`, `wake.ps1` before each grab — an idle display paints captures solid black). The
unaffected r7 shots (`r7-groups-dev.png`, `r7-locked.png`, and the r7-verify set) still stand.

| File | State | What it proves |
|---|---|---|
| `r8/r8-groups-all.png` | group list, `All` chip | the group row's dense right cell is closed as spacing: the trailing vault caption is its own `Grid` cell at the row's 8 DIP column gap, so `3 · TOTP` (one cluster, 4 DIP inner rhythm) and `Dev` read as two labels, not three glued tokens |
| `r8/r8-group-password.png` | entered `gmail`, password selected | the detail card's head carries **no `password` plate** (and no `· TOTP`-style suffix): the name alone, then the opaque well and the action row — the plate is only for the kinds the well cannot say (`docs/UI-CRITIQUE-R6.md` §2 item 7) |
| `r8/r8-group-totp.png` | entered `github`, TOTP selected | the TOTP card head is `github` + one `TOTP` plate (was `github · TOTP` + `TOTP` — the critique's "two identical words" in one head) |
| `r8/r8-search-groups.png` | search `zzz` at the group level | the query-miss state is heading + hint with **no padlock** (a query miss is not a locked vault) and the hint names its noun: `Clear the search box to see all 5 groups.` |
| `r8/r8-search-entries.png` | search `zzz` inside `github` | the same at the entry level: `No entry matches “zzz”` / `Clear the search box to see all 3 entries.` |
| `r8/r8-light-groups-all.png`, `r8/r8-light-group-password.png` | the same two levels with `WSECRET_SMOKE_THEME=light` | the light column of the two new levels (half of `docs/UI-QA-R6.md` §7 item 3): hierarchy, the de-densified right cell and the plate-less card head all read in light; the full light set of every state stays future work |

### Windows Hello plate (`DEVIATIONS.md` D41, plan step 3)

The lock screen's three Hello states, forced with `WSECRET_SMOKE_HELLO` (no Hello hardware is
involved — the knob pins the plate state and the real probe is ignored while it is set). Same
fixture store `…\Temp\ui-vaults\store`, passphrase `hunter2`, captured as every round before:

```text
powershell -NoProfile -ExecutionPolicy Bypass -File spike/ui-probe/wake.ps1
SECRET_NO_CONSOLE=1 WSECRET_SMOKE_HOLD_MS=9000 WSECRET_SMOKE_ACTION=lock WSECRET_SMOKE_HELLO=<state> \
  ./target/debug/wsecret-app.exe --smoke \
  --store C:\Users\momo-\AppData\Local\Temp\ui-vaults\store --passphrase hunter2
powershell -NoProfile -ExecutionPolicy Bypass -File spike/ui-probe/wake.ps1   # immediately before the grab
powershell -NoProfile -ExecutionPolicy Bypass -File spike/ui-probe/shotbytitle.ps1 wsecret <out.png>
```

(`WSECRET_SMOKE_ACTION=lock` unlocks, prints the unchanged `SMOKE …` lines and lands back on
the lock screen; a black PNG means the display idled — wake and re-shoot.)

| File | State (`WSECRET_SMOKE_HELLO`) | What it proves |
|---|---|---|
| `hello-usable.png` | `usable` | the plate renders — one quiet 32 DIP `Unlock with Windows Hello` above the `Passphrase` label (quiet, not primary: `Unlock` keeps D36's one-primary plate), with the enrol command in its tooltip |
| `hello-enrolled.png` | `enrolled` | an enrolment the status does **not** call usable (stale blob, unproven gate, substituted key): no plate — the form stays exactly as it is |
| `hello-gone.png` | `gone` | the 'key gone' state: no plate, and the existing inline error line names the reason and the way out — `Windows Hello cannot unlock this vault: the enrolled key is gone … Type the passphrase — run wsecret-session --enrol-hello to enrol again.` |

The plate's and the note's tooltips are invisible in a screenshot by definition; they are pinned
by `the_hello_plate_tooltip_names_the_enrol_command` and
`the_unlock_note_is_always_discoverable` (`src/ui/widgets.rs` tests).

## The header logo (`docs/LOGO-HEADER.md`, `DEVIATIONS.md` D42)

The `logo-*` files capture the embedded symbol + wordmark header — one 52 DIP box under the
caption band, identical on the locked screen and the unlocked workspace, swapped in place when
the theme flips (`ColorScheme::Light` → black mark, `Dark` → white). Same capture recipe as the
batch above (`shotstate.ps1`, which wakes the display and grabs by exact title),
`WSECRET_SMOKE_THEME=light|dark` for the theme.

| File | State | What it proves |
|---|---|---|
| `logo-lock-dark.png` | lock screen, dark | the white mark on the dark page (never white-on-white), centred under the caption; the form below keeps its centring |
| `logo-lock-light.png` | lock screen, `WSECRET_SMOKE_THEME=light` | the black mark on the light page, same position, same ink size — the R3 pixel-stable swap (ink 52 px = 26.0 DIP in **both** shots, measured by stdlib PNG decode; widths 125.0/121.5 DIP, centres x 419.5/420.0 of 840) |
| `logo-workspace-dark.png` | workspace, `gmail` entry selected, dark | the row is at the identical position on the unlocked screen; chrome band (48 + 1 seam), rows and the detail card are unchanged below it |
| `logo-workspace-light.png` | same, light | the swap on the workspace; the detail card measures 150 DIP ≤ the untouched 200 DIP cap (y 918..1217 px), rows region 186.5 DIP ≈ 4 row pitches (≈ 3 at the worst-case card) |
| `logo-groups-dark.png` | groups level, nothing selected | the list keeps its rows at the **other** level too: 5/5 groups at the 40 DIP pitch with the chips row, search and count line |
| `logo-header-zoom.png` | 4× nearest-neighbour crop of the header in `logo-lock-dark.png` | R1 downscale quality at 200 % DPI (clean 2–4 px antialiasing) and R2: the white ink carries no baked glow over the page |

The row's cost is measured against the pre-change batch: the chrome band's top edge moved
65 → 185 px (`after-none.png` → `logo-workspace-dark.png`) = exactly 60.0 DIP (`HEADER_H` 52 +
`HEADER_GAP` 8). The caption band above it measures 32.5 DIP on this build — that is unchanged
and pre-dates the logo (`TitleBar`'s `Tall` option renders 32 here, not the 48 the spec's budget
assumed).

### Header-logo verification re-shoot (`docs/UI-QA-R8.md`)

The independent verifier re-took every logo state into `r8/r8-logo-*.png` (same recipe, run
**sequentially** — two parallel `shotstate.ps1` runs collide on the shared `wsecret` window
title and cross-capture) and reproduced the numbers above pixel-for-pixel: ink 243/250 px ×
52 px, centres x 420.5/420.0 of 840, row cost 60.0 DIP (chrome top 65 → 185 px), card
150 DIP. `r8-logo-groups-light.png` adds the groups level in the light column;
`r8-logo-hello-usable-dark.png` shows the untouched Hello plate beside the header. Full table
and measurements in `docs/UI-QA-R8.md`.

## Not captured, and why

| Missing | Reason |
|---|---|
| `after-acrylic-bright.png` / a shot over a bright wallpaper | changing the desktop wallpaper from automation is out of scope for this harness; the contrast risk is covered by `after-nofx.png` (no transparency at all) plus the `tokens.rs` contrast test on the declared composites |
| `reveal-flat.png` | the reveal window is **capture-excluded by the app itself** (`WDA_EXCLUDEFROMCAPTURE`, read back before the secret is drawn), so `PrintWindow` returns solid black by design — photographing it would be the defect. Its cosmetic change (no glass, secret on an opaque plate) is in `ui/reveal.rs` and unchanged in behaviour |
| `focus-walk-*.png` | keystrokes cannot be injected into WinUI from automation on this host (measured: `SetCursorPos` + `mouse_event` never reaches the window, `PostMessageW(WM_KEYDOWN)` is not delivered to WinUI's input sink). The bindings are pinned structurally by `tests/ui-fixes.rs` and the state transitions by the `Shell` unit tests |
| `state-montage.png` | the individual states above are the same pixels; a montage would add a composed image with no extra evidence |
| `after-totp-ring.png`, `after-ssh-filled.png` (earlier rounds) | the ring is gone by decision 14, and the page is now a single STAR column, so `after-ssh.png` supersedes the latter |
