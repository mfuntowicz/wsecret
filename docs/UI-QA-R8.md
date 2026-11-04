# UI-QA-R8 — independent verification: the header logo (`docs/LOGO-HEADER.md`, `DEVIATIONS.md` D42)

Verifier run of the header-logo change (`crates/wsecret-app/src/ui/{tokens,widgets,views}.rs`).
No git commands used; no new dependencies; no secret material captured or printed (the smoke
runs print counts and the store path only).

**Method.** Captures taken by the verifier with `spike/ui-probe/wake.ps1` +
`shotstate.ps1` (which wraps `shotbytitle.ps1`) at 200 % DPI — 840×1250 px client = 420×625 DIP,
2 px = 1 DIP — against the fixture store `…\Temp\ui-vaults\store`. Ink measured by stdlib PNG
decode of the captures: ink = pixels whose luma differs from the region background by > 40 in
the header band `y 66..184 px`; the rendered canvas box is reconstructed from the measured ink
box via the §1 asset ink boxes (1964×413 @ (106,162) of 2172×724; 1799×383 @ (124,195) of
2048×768).

## 1. Gates

| gate | result |
|---|---|
| `cargo test --workspace` | **PASS** — every suite green; app lib 102/102 (incl. the 3 header tests) |
| `cargo clippy --workspace --all-targets -- -D warnings` | **PASS** — clean, no warnings |
| `cargo fmt --all --check` | **PASS** |
| `bash scripts/dist.sh` | **PASS** — `wsecret.exe` 360,448 B (CONSOLE ✓), `wsecret-session.exe` 274,432 B (GUI ✓), `wsecret-app.exe` **2,720,256 B** of 3,000,000 (90.7 % — under budget), "all artifacts valid" |

The three header tests pass individually:
`the_theme_swap_picks_one_header_and_never_the_other`,
`the_display_boxes_follow_the_real_header_pixels`,
`the_header_source_scan_pins_uniform_stretch` (3 passed, 99 filtered).

## 2. The owner's rules, measured from the pixels (my captures)

| rule (`assets/README.txt`) | measured on my captures | verdict |
|---|---|---|
| preserve the ratio | reconstructed rendered canvas: black **138.2×45.6 DIP** (ratio 3.033 vs the asset's 2172/724 = 3.000); white **138.3×52.1 DIP** (2.653 vs 2048/768 = 2.667) — sub-1.1 % deviation = edge-threshold noise; `Stretch::Uniform` + source-scan test pin it structurally | **PASS** |
| black = light UI, white = dark UI | light theme: ink avg `(7,7,7)` on page `(249,249,249)` / `(218,218,218)` (lock); dark theme: ink avg `(248,248,248)` on page `(44,44,44)` — identical on lock, groups and workspace states | **PASS** |
| never white-on-white | no capture shows white ink on a light surface; the only white plate on a light screen is the primary `Copy secret` button (pre-existing) | **PASS** |
| centred | ink centre x **420.0 px** (black) / **420.5 px** (white) of 840 — ±0.25 DIP of the client's mid (§1 allows ±2 px) | **PASS** |
| swap pixel-stable (46/52 DIP rule) | ink height **52 px = 26.0 DIP in both themes** on every state (uniform-52 would be 59 vs 52 px); ink widths 250/243 px = 125.0/121.5 DIP; the row box is fixed — chrome band top edge 65 → 185 px vs pre-change `after-none.png` = exactly **60.0 DIP** (52 + 8), identical below the row in both themes | **PASS** |
| a header, not a banner | ink 26.0 DIP tall, 121.5–125.0 DIP wide = 29–30 % of the 420 DIP client, one compact symbol+wordmark lockup in its own row directly under the caption band; wordmark cap ≈ 13 DIP (vs Subtitle 20) | **PASS** (subjective — see §6) |

Per-capture ink measurements (header band `y 66..184`, threshold 40 luma):

| capture | ink box px | ink box DIP | ink avg on bg | centre x |
|---|---|---|---|---|
| `r8/r8-logo-lock-dark.png` | 243×52 @ (299,91) | 121.5×26.0 | (248,248,248) on (44,44,44) | 420.5 |
| `r8/r8-logo-lock-light.png` | 250×52 @ (295,92) | 125.0×26.0 | (7,7,7) on (218,218,218) | 420.0 |
| `r8/r8-logo-workspace-dark.png` | 243×52 @ (299,91) | 121.5×26.0 | (248,248,248) on (44,44,44) | 420.5 |
| `r8/r8-logo-workspace-light.png` | 250×52 @ (295,92) | 125.0×26.0 | (7,7,7) on (249,249,249) | 420.0 |
| `r8/r8-logo-groups-dark.png` | 243×52 @ (299,91) | 121.5×26.0 | (248,248,248) on (44,44,44) | 420.5 |
| `r8/r8-logo-groups-light.png` | 250×52 @ (295,92) | 125.0×26.0 | (7,7,7) on (249,249,249) | 420.0 |

The ink box is **pixel-identical across all three screens** in each theme (position claim of
§3 confirmed: one insertion point, nothing moves between locked/unlocked/groups states).

## 3. Layout regressions

| check | measured | verdict |
|---|---|---|
| rows at both levels | groups level: 5/5 rows (`r8-logo-groups-{dark,light}.png`), pitch 79–80 px = 40 DIP; entries level: 2/2 rows (`Password`, `Notes`) beside the card (`r8-logo-workspace-*.png`) | **PASS** |
| detail card ≤ 200 DIP | y **918..1217 px = 150 DIP** (top rim 918–922, bottom hairline 1216–1218) — matches the implementer's numbers exactly; `DETAIL_MAX_HEIGHT` 200 untouched | **PASS** |
| Hello plate untouched | `r8/r8-logo-hello-usable-dark.png` vs pre-change `hello-usable.png`: the quiet 32 DIP `Unlock with Windows Hello` plate renders identically above the `Passphrase` label (same 65 px plate→label gap), the form block only re-centres (+60 px = +30 DIP — exactly "the form keeps centring in the space below the header row", §3) | **PASS** |
| grouping untouched | chips row (`All/Other/Dev/Games/Private/Shared`), group rows with counts + vault captions, count line `5 groups · 9 entries`, search box — identical to the pre-change `r8/r8-groups-all.png` shape | **PASS** |
| nothing clipped at 420 DIP | all content within the 840 px client at every state (rows/search x 33..803, chips end x ≈ 693, card 33..803, status line fully visible); no overflow of the header box (156/138.7 DIP box inside 420) | **PASS** |

## 4. Failure mode (corrupted/missing source)

Read through, both sides:

* **App** (`widgets.rs::header`): `.on_failed(|| {})` — the failed decode is acknowledged and the
  element is left empty. No `unwrap`/`expect`/`panic!`/`unsafe` in the header code; the source is
  `include_bytes!` compile-time bytes, so "missing file" cannot occur and a corrupt asset is a
  decode failure, not a crash.
* **Toolkit** (`windows-reactor-0.100.0`, registry source read directly):
  `native/winui/mod.rs::start_bitmap_decode` — `SetSourceAsync` returning `Err` routes to
  `enqueue_image_decode_event(node, EventId::ImageImageFailed)` → the app's `on_failed` callback;
  there is no unwrap/panic on the content path. Only OS-level plumbing errors (stream/writer
  creation) reach `report_image_decode_error` → `HostEvent::Error`, which `include_bytes!` makes
  unreachable.
* **Existing tests**: `the_header_source_scan_pins_uniform_stretch` pins the single builder route
  (no stray `Image::`/`Stretch::` outside it) and the swap test pins the sources; a runtime
  corrupt-bytes proof would require editing `assets/` (owner-locked) — not done.

**Verdict: PASS** (by construction + code read on both app and pinned toolkit).

## 5. Docs consistency

`docs/LOGO-HEADER.md` §8, `docs/DEVIATIONS.md` D42 and `docs/evidence-ui-after/README.md` all
agree with what I measured:

| claim | my measurement | agrees |
|---|---|---|
| ink 243×52 px = 121.5×26.0 DIP (dark) / 250×52 = 125.0×26.0 (light) | exactly those numbers | ✓ |
| ink centres x 420.0 / 419.5 of 840 | 420.5 / 420.0 (±0.5 px — different edge threshold; both ≈ mid) | ✓ |
| row cost exactly 60.0 DIP, chrome top 65 → 185 px vs `after-none.png` | 65 → 185 px reproduced independently | ✓ |
| caption band 32.5 DIP (spec §3's 48 was wrong) | chrome top at 65 px pre-change = 32.5 DIP | ✓ |
| detail card 150 DIP (y 918..1217 px) | y 918..1217 px = 150 DIP | ✓ |
| `wsecret-app.exe` 2,720,256 B of 3,000,000 | dist.sh printed 2,720,256 B | ✓ |
| tokens `HEADER_H 52 / HEADER_H_BLACK 46 / HEADER_H_WHITE 52 / HEADER_W_BLACK 156.0 / HEADER_W_WHITE 138.7 / HEADER_GAP = SPACE_2` | read in `tokens.rs`, matches | ✓ |
| rows `[Auto, Auto, STAR, Auto]`, child 1 = `Border` pinning `HEADER_H + HEADER_GAP` over `w::header(self.scheme)` | read in `views.rs::root`, matches | ✓ |

## 6. Defects

**Found → fixed: none in the product.** No wrong size/variant/position, no ratio violation, no
off margin, no doc/code mismatch — nothing needed changing, so the shipped code and docs are
left byte-identical.

**Method traps found while capturing** (recorded so the next verifier does not repeat them —
these are capture-harness issues, not app defects):

1. **Never run two `shotstate.ps1` captures in parallel** — both app instances are titled
   `wsecret`, and `shotbytitle.ps1`'s `FindWindowW` can grab the *other* instance (two of my
   shots came out crossed). All captures must be sequential.
2. **A solid-black PNG = an idle display** (the known PrintWindow failure), even though
   `shotstate.ps1` wakes first — wake, re-run, and confirm the capture has content before
   trusting it.
3. **State names are not action names.** `-Action none` is the unlocked **groups list** (and
   `-Action lock` is the lock screen); `-Action group` does **not** shoot the groups list — it
   *enters* the first group, and with this fixture that state is pixel-identical to
   `-Action select` (the group's password entry auto-selects). Verify each shot's state, and
   md5-compare captures that claim to differ.

**Left for the owner (not defects):**

* the "reads as a header rather than a banner" call is subjective — see `r8/r8-logo-lock-*.png`;
  the mark is 26 DIP tall and ~30 % of the client width, one row under the caption band;
* the black mark's ink sits 1 px lower than the white one's (the asset's own 13 px low ink,
  §1 — measured y 92..143 vs 91..142; ≈ 0.5 DIP, spec says ignore);
* white mark over a **bright wallpaper** with acrylic is still uncaptured (wallpaper change is
  out of the harness's reach — pre-existing gap, `after-nofx.png` covers the opaque fallback).

## 7. Evidence (this run, `docs/evidence-ui-after/r8/`)

| file | state | proves |
|---|---|---|
| `r8-logo-lock-dark.png` | lock screen, dark | white mark on the dark page, centred; form keeps its centring below |
| `r8-logo-lock-light.png` | lock screen, `-Theme light` | black mark on the light page, same position, same 26.0 DIP ink |
| `r8-logo-workspace-dark.png` | workspace, `gmail`/`Password` selected, dark | the row is at the identical position unlocked; rows 2/2; card 150 DIP |
| `r8-logo-workspace-light.png` | same, `-Theme light` | the swap on the workspace; layout identical between themes |
| `r8-logo-groups-dark.png` | groups level, dark | rows at the other level: 5/5 groups, 40 DIP pitch |
| `r8-logo-groups-light.png` | groups level, light | the same in the light column |
| `r8-logo-hello-usable-dark.png` | lock screen, `WSECRET_SMOKE_HELLO=usable`, dark | the Hello plate is untouched above the re-centred form |

Captured with `wake.ps1` + `shotstate.ps1` (sequentially — see §6), fixture store
`…\Temp\ui-vaults\store`, `hunter2`, 200 % DPI. Implementer evidence (`logo-*` in the parent
folder) remains the canonical batch; this run re-took every state independently and reproduced
its numbers.
