# LOGO-HEADER — header-logo integration spec (locked + unlocked screens)

Docs-only spec; the implementer executes §5 verbatim after `crates/wsecret-app` is free. Numbers measured: stdlib PNG decode of `assets/*.png` (§1), samples from `docs/evidence-ui-after/` (§6).

## 1. Assets and ink boxes (alpha>128; full-alpha>8 bbox differs ≤ 4 px)

| file | canvas | ink box | margins L/R/T/B | ink rel. | wordmark ink |
|---|---|---|---|---|---|
| `wsecret-header-black.png` | 2172×724 | 1964×413 @(106,162) | 106/102/162/149 | 90.4 % × **57.0 %** | 215 px |
| `wsecret-header-white.png` | 2048×768 | 1799×383 @(124,195) | 124/125/195/190 | 87.8 % × **49.9 %** | 197 px |
| `wsecret-logo-black.png` | 1254² | 956×535 @(146,382) | 146/152/382/337 | symbol only | – |

* Headers = **symbol + lowercase wordmark `wsecret`**: rounded key-fob symbol (two dots + bar, ink ratio ≈ 1.76) left, wordmark right, 60–80 px gap. Pure black / pure white ink on transparent canvas, **no baked glow** (edge alpha 0→255 within 2–4 px).
* Both lockups horizontally centred (±2 px); black ink 13 px low (≈ 0.9 DIP at §3's height — ignore). Padding is **inconsistent across files** (57.0 % vs 49.9 % canvas height) → uniform height makes black 14 % taller / 16 % wider; remedy in §6 R3.
* `wsecret-logo-*` = symbol alone on the README's square canvas — tray/caption follow-up (§5.6).

## 2. Toolkit image API (windows-reactor 0.100.0, names verified in the pinned crate)

* Element `windows_reactor::Image` (props `source`+`stretch`; `From<Image> for View`). `ImageIcon` is the icon variant — not ours.
* In-memory source (**the** choice — dist ships single exes, `scripts/dist.sh`): `Image::source_data(EncodedImage::from_static(bytes: &'static [u8]))` (`src/element.rs`; `EncodedImage::new(Arc<[u8]>)` also exists). Decode (`native/winui/mod.rs` `start_encoded_image`/`start_bitmap_decode`): bytes → `InMemoryRandomAccessStream`+`DataWriter` → `BitmapImage::SetSourceAsync` → `Image.SetSource`. Rejected: `source(uri)`/`source_file(abs)` → `BitmapImage::SetUriSource` — a missing file renders empty (no crash) but a copied exe loses it; no extract-to-`%LOCALAPPDATA%` fallback needed, embedding is first-class.
* `Stretch::{None, Fill, Uniform, UniformToFill}` (= WinUI `Media.Stretch`); set `.stretch(Some(Stretch::Uniform))` explicitly (README: preserve ratio). Sizing via `LayoutControl` ext (`element.rs`): `.width/.height/.margin`, `.horizontal_alignment(HorizontalAlignment::{Left,Center,Right,Stretch})`, `.vertical_alignment` — set width **and** height (deterministic).
* Failure modes: undecodable/missing source → `ImageImageFailed` → `Image::on_failed`, element renders **empty, no crash**. Only WinRT plumbing errors escalate (`report_image_decode_error` → `HostEvent::Error` → `PumpError::EventReadFailed` → `ui::run()` exits) — unreachable with `include_bytes!` constants. That is why embedding beats files.
* Runtime swap: diffing compares `Image.source` (`EncodedImage: PartialEq` = ptr/bytes); change → `Command::SetProperty(PropertyId::ImageSource, EncodedImage)` → `native/winui/mod.rs:1860` cancels the in-flight decode and decodes the new bytes. **Black↔white swap at runtime works**; decode is async → possible one blank frame, fixed box ⇒ no layout jump.

## 3. Placement (420 DIP client × ≈625 DIP = 60 % work area)

**One header row in `Shell::root()`, directly under the caption band** ("above the top bar"): one insertion point covers locked, unlocked and no-store screens; identical position on both screens (nothing jumps at unlock); the chrome band stays a 48 DIP control band (inside it, it would grow to ≈96 and crowd the segments); "between band and content" differs per screen and eats list rows mid-layout. The lock form keeps `VerticalAlignment::Center` below — the header absorbs the 253 DIP top void `UI-CRITIQUE-R6` §2 item 9 flagged, as the brand mark that item proposed.
Numbers (4-DIP grid): box **`HEADER_H = 52`** DIP, widths `156.0` black / `138.7` white (ratios 2172/724 = 3.000, 2048/768 = 2.667 preserved), `Uniform`, `HorizontalAlignment::Center`. Ink renders 141×30 DIP (black) / 123×26 (white); wordmark ≈ 15/13 DIP — a header, not a banner (Subtitle = 20). Row = 52 + `HEADER_GAP` 8 below, 0 above (the ink box carries 11.6/10.6 DIP of transparent margin; the caption band is the upper separation). Budget (625 window): caption 48 + row 60 ⇒ screen 517 (489 with the 28 DIP status bar); workspace body inner = 517 − 49 (band+seam) − 28 = 440. Worst case (chips-or-back 32 + search 32 + count 16 + gaps 24 + detail 200 = 304): **list = 128 DIP ≈ 3 rows** (100 ≈ 2.5 with status); nothing selected: **336 ≈ 8 rows**. Pre-change 188/396 — the header costs ~1.5 rows. `DETAIL_MAX_HEIGHT` 200 and the D-10 one-pitch row reserve stay untouched.

```text
UNLOCK — form keeps centring in the 517 DIP below the header row
┌ 420 ─────────────────────────────────┐
│ wsecret              TitleBar 48     │
│       ┌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌┐              │
│       ╎▭▭▭▭ wsecret    ╎ 52 DIP box  │ row 60 = 52 + 8 gap
│       └╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌┘ black 156×52 │ white 139×52, centred
│ Passphrase            Caption 12     │ ┐ centred in the
│ ┌──────────────────────────────────┐ │ │ remaining 517
│ │ ••••••••          32 r4 WELL     │ │ │ (489 with status)
│ └──────────────────────────────────┘ │ │
│ ┌──────────────────────────────────┐ │ │
│ │              Unlock          32  │ │ │
│ └──────────────────────────────────┘ │ ┘
│ status 28 — only when non-empty      │
└──────────────────────────────────────┘
WORKSPACE — same header row; chrome band unchanged
┌ 420 ─────────────────────────────────┐
│ wsecret · store      TitleBar 48     │
│       ┌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌┐              │
│       ╎▭▭▭▭ wsecret    ╎ 52  row 60  │
│       └╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌┘              │
│ ┌──────────────────────────────────┐ │
│ │ [Vault][SSH keys]        [Lock] 32│ │ band 48 + 1 seam
│ ├──────────────────────────────────┤ │ body inner 440
│ │ (All)(Dev)…32 · search 32 · count│ │ rows STAR =
│ │ ▎Dev  github            40 pitch │ │ 128 → 3 rows
│ │ ┌ detail card r8, max 200 ─────┐ │ │ (8 rows, no card)
│ │ └──────────────────────────────┘ │ │
│ └──────────────────────────────────┘ │
│ status 28 (conditional)              │
└──────────────────────────────────────┘
```

## 4. Theme / swap rule

`ColorScheme::Light → wsecret-header-black.png`, `ColorScheme::Dark → wsecret-header-white.png` (`assets/README.txt`: black ink for light UI, white for dark, never white-on-white). Keyed on `Shell::scheme` **only**, never on backdrop availability — measured classes hold in all four combos: light acrylic `#D6E0DB…#F9F9F9`, dark acrylic `#2C2C2C`, transparency-off dark `#000000`, light-off ≈ `#F3F3F3`; every light-class surface takes the black mark. Mechanics: `Msg::ColorSchemeChanged` already sets `self.scheme` and re-renders; the new `source_data` differs by bytes → §2's `SetProperty` path swaps the bitmap in place. `forced_theme` already funnels into `scheme`, so `--theme` and `WSECRET_SMOKE_NOFX=1` need no special case.

## 5. Implementation checklist

1. `crates/wsecret-app/src/ui/tokens.rs`: `pub const HEADER_H: f64 = 52.0;`, `pub const HEADER_W_BLACK: f64 = 156.0;` (2172/724·52), `pub const HEADER_W_WHITE: f64 = 138.7;` (2048/768·52), `pub const HEADER_GAP: f64 = SPACE_2;`.
2. `crates/wsecret-app/src/ui/widgets.rs` — imports add `EncodedImage, Image, Stretch`:

```rust
static HEADER_BLACK_PNG: &[u8] =
    include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../assets/wsecret-header-black.png"));
static HEADER_WHITE_PNG: &[u8] =
    include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../assets/wsecret-header-white.png"));
/// Symbol + wordmark header; black for light UI, white for dark (assets/README.txt).
pub fn header_logo(scheme: ColorScheme) -> View {
    let (bytes, width) = match scheme {
        ColorScheme::Light => (HEADER_BLACK_PNG, t::HEADER_W_BLACK),
        ColorScheme::Dark => (HEADER_WHITE_PNG, t::HEADER_W_WHITE),
    };
    Image::new()
        .source_data(EncodedImage::from_static(bytes))
        .stretch(Some(Stretch::Uniform))
        .width(width)
        .height(t::HEADER_H)
        .horizontal_alignment(HorizontalAlignment::Center)
        .into()
}
```

3. `crates/wsecret-app/src/ui/views.rs` `Shell::root()` — rows `[Auto, Auto, STAR, Auto]`; child 0 = `caption_bar()` (row 0), child 1 = `Border::new().grid_row(1)` `.padding(Thickness::new(0.0, 0.0, 0.0, t::HEADER_GAP)).content(w::header_logo(self.scheme))`, child 2 = screen (row 2), child 3 = `status_bar()` (row 3).
4. Nothing else. No new deps (all API already public); `assets/` untouched; tests counting `root()` children now expect 4.
5. Verify with `scripts/dist.sh`: `wsecret-app.exe` ≈ 2.69 MB (1,413,120 today + 198,746 + 1,074,515 = **+1.27 MB**) vs the script's 3,000,000 B budget → ≈ 89 %. If it ever trips, the budget line is a one-line `dist.sh` edit — ask the owner first.
6. Follow-up, not now: `wsecret-logo-*.png` (symbol only) for tray icon + caption; needs an .ico/RC story and +566 KB — keep out of this change.

## 6. Risks

* **R1 DPI ≥ 200 %** — pure downscale (2172 px → 312 px physical at 200 %); Fant resampling handles 7× supersampling; no scale ever upsizes. Prove with §7.2 zoom crop.
* **R2 white over glass** — no baked glow (measured), white on `#2C2C2C` ≈ 13:1. Only failure mode: a lying `ColorScheme` (toolkit has no high-contrast signal — a limitation the UI already accepts). Do not add a manual override.
* **R3 inconsistent ink padding (measured)** — uniform 52 renders black ink 29.7 vs white 25.9 DIP (+14 % h / +15 % w): the mark visibly resizes on every theme swap. Exact remedy if the owner objects: `HEADER_H_BLACK = 46.0` / `HEADER_H_WHITE = 52.0` → ink 26.0/26.0 DIP, ink widths 123.7/121.6 — pixel-stable swap. Ship uniform first (owner's rule), numbers are ready.
* **R4 async decode** — swap is `SetSourceAsync`; one blank frame possible; fixed box ⇒ no jump (contrast `UI-CRITIQUE-R6` "nothing may jump on failure").
* **R5 size budget** — +1.27 MB (white PNG alone = 1.05 MB); exe at ≈ 89 % of budget. Do not also embed the square logos.
* **R6 name duplication** — caption `wsecret` + wordmark 60 DIP apart. Caption is the OS title (must stay `wsecret`, `UI-REDESIGN.md` §8 C3); header owns identity. If the owner objects, that is the caption-subtitle question (`UI-CRITIQUE-R6` §3 item 2), not this change.

## 7. Evidence list (200 % DPI, client-cropped)

1. `docs/evidence-logo/after-logo-{lock,vault}-{dark,light}.png` — the four required states.
2. Header zoom crop at 200 % — downscale quality (R1), no glow (R2).
3. Theme-swap pair of one screen before/after a system theme toggle — measure ink px height in both (uniform 52 ⇒ 59/52 px; R3 remedy ⇒ 52/52 px).
4. `WSECRET_SMOKE_NOFX=1` lock screen, dark + light — header over the opaque fallback.
5. `scripts/dist.sh` output (subsystem + size budget lines) after the change.
6. Re-run of the §1 stdlib ink-box script — keeps the measurement reproducible.

## 8. Implemented (`DEVIATIONS.md` D42)

Built as §5 specifies, with one ordering change: the R3 remedy shipped **first** (the executor
brief locked the pixel-stable swap), so the §3 uniform-52 variant was never displayed. Numbers
below are stdlib PNG decodes of the captured shots at 200 % DPI (2 px = 1 DIP), the same
measurement method as §1.

**What matched the spec**

* §5.1 tokens: `HEADER_H = 52`, `HEADER_W_BLACK = 156.0`, `HEADER_W_WHITE = 138.7`,
  `HEADER_GAP = SPACE_2`, plus the R3 pair `HEADER_H_BLACK = 46.0` / `HEADER_H_WHITE = 52.0`.
* §5.2 construction verbatim: `include_bytes!` via
  `concat!(env!("CARGO_MANIFEST_DIR"), "/../../assets/…")` →
  `Image::source_data(EncodedImage::from_static(...))`, explicit width **and** height,
  `HorizontalAlignment::Center`, `Stretch::Uniform` — all behind one builder,
  `widgets::header(scheme)` (the brief's name; §5.2 drafted `header_logo`).
* §5.3 placement: `Shell::root()` rows `[Auto, Auto, STAR, Auto]`, child 1 = `Border` with
  `padding(0, 0, 0, HEADER_GAP)` over `w::header(self.scheme)` — one insertion point, so locked,
  unlocked and no-store screens carry the row at the identical position.
* §4 swap rule: keyed on `Shell::scheme` only (never the backdrop), swapped in place on
  `Msg::ColorSchemeChanged` through the toolkit's `SetProperty(ImageSource)` diff; `--theme` and
  `WSECRET_SMOKE_THEME` funnel into `scheme` and need no special case.
* §2 failure mode: a bad source is `ImageImageFailed` → `on_failed` (wired to a no-op) and an
  **empty element**, never a crash; with `include_bytes!` constants the failure is unreachable.
* R4: one fixed box — the wrapper `Border` pins `HEADER_H + HEADER_GAP`, so the 46/52 swap and
  the async decode cannot move anything below the row (one blank frame at most).
* §5.4/§5.6: no new dependencies, `assets/` untouched, the square logos stay out.

**What deviated (recorded as `DEVIATIONS.md` D42)**

* **R3 remedy first.** The box *widths* are the §3 numbers (156.0 / 138.7, each PNG's ratio at
  52 DIP); the *display heights* are 46 / 52, so `Stretch::Uniform` renders black at 138×46
  inside its 156-wide box and white at 138.7×52 — every PNG keeps its own ratio (README rule)
  and the ink never changes size on a theme flip. Uniform-52 was never shipped (the brief's
  gate).
* Evidence lives in `docs/evidence-ui-after/logo-*.png` + `logo-header-zoom.png`, not §7.1's
  `docs/evidence-logo/` (the brief's location). §7.3's theme-swap ink measurement is folded
  into the two lock shots; §7.4's `WSECRET_SMOKE_NOFX` pair was not re-shot (the swap rule is
  backdrop-independent by construction and by §4's four measured classes).

**Measured on the evidence (840 × 1250 px = 420 × 625 DIP client)**

| item | dark → white mark | light → black mark | spec predicted |
|---|---|---|---|
| ink box (`alpha` threshold) | 243×52 px = 121.5×**26.0** DIP | 250×52 px = 125.0×**26.0** DIP | 121.6/26.0 and 123.7/26.0 (R3) |
| ink centre | x 420.0 px | x 419.5 px | ±2 px (§1) |

* **Pixel-stable swap holds**: ink height 52 px (26.0 DIP) in both themes (uniform 52 would
  have been 59 vs 52 px); widths are within 1.3 DIP of R3's estimate. Zoom crop
  (`logo-header-zoom.png`, 4×) shows clean 2–4 px antialiasing and no glow (R1/R2).
* **Vertical budget — the row costs exactly 60.0 DIP**: the chrome band's top edge moved
  65 → 185 px against the pre-change `after-none.png` (+120 px = `HEADER_H` 52 + `HEADER_GAP`
  8). The caption band measures **32.5 DIP** on this build (it always did — §3's budget
  assumed 48, so the screen below the row is 533/505 DIP, not 517/489); chrome 48 + seam 1 and
  the body's 483.5 DIP are unchanged.
* **Rows at both levels**: groups 5/5 at the 40 DIP pitch (`logo-groups-dark.png`), entries 2/2
  beside the card (`logo-workspace-*.png`). The rows region with a card measures 186.5 DIP
  ≈ 4 pitches and ≈ 136 DIP ≈ 3 rows at the 200 DIP worst case — §3's "128 ≈ 3 rows".
* **Detail card** 150 DIP (y 918..1217 px) ≤ `DETAIL_MAX_HEIGHT` 200 — the cap and the D-10
  one-pitch row reserve are untouched.
* **`scripts/dist.sh`**: `wsecret-app.exe` **2,720,256 B** vs the 3,000,000 B budget (≈ 91 %;
  §5.5 predicted ≈ 2.69 MB), subsystem GUI, all artifacts valid.
