# Refined Passwords verification

## Result

**Pass for WI-01 through WI-12 on the final integrated `target/debug/wsecret-app.exe`.**
The real backend, record names, IDs, values, encrypted-store behavior, and application identity are preserved. No records were migrated, merged, renamed for presentation, or reclassified on disk. The final native Core and 234-record Performance runs completed without failed checks. All 196 Rust tests and all-target Clippy with `-D warnings` pass.

Display scale for the captures below is **200%** (`GetDpiForWindow = 192`), locale `en-US`. Screenshots are real application captures, not generated mockups.

## Per-work-item evidence

| Work item | Implementation | Verification and remaining limits |
|---|---|---|
| **WI-01 — Record identity and credential semantics** | `contracts.rs`, `services.rs`, `app.rs`, `vault/model.rs`, `vault/detail.rs` | Confirmed the real schema is untyped flat `name -> secret`. Real entries use `Secret`/`Value` labels and `Secret copied.`; typed Password fixtures remain distinct. Root selection resolves native indices against the published ID snapshot; detail Copy/Edit guards require the expected selected ID. Repeated renames carry `previous_id` through save/merge. Core passed rapid selection, stale-action rejection, exact URL-shaped value reveal/clipboard/edit, Secret filter/counts, and immediate repeated renames without duplicates. |
| **WI-02 — Selection, hover, and focus** | `shell/navigation.rs`, `design/controls.rs`, `vault/model.rs` | Selected fill and leading indicator use stable parent surfaces; native custom brushes are selection-independent. Native ListView Single selection and focus outlines remain. Rapid alternation and the 234-record run show one selected record matching the detail. Hover remains less prominent and row bounds are stable. See `selection-hover-focus.png` and `performance-234.png`. |
| **WI-03 — Slash-separated names** | `vault/view.rs`, `vault/list.rs`, `vault/detail.rs` | `title_parts` is presentation-only. List rows show leaf plus useful parent context; detail shows a quiet parent breadcrumb and leaf heading. Full original title remains in search, editing, and accessible Button text. No aggregation or title reconstruction occurs. Same-parent records remain independently selectable. Unicode/long-name cases passed, including accented parent and full-name searches. |
| **WI-04 — Timestamp and usage presentation** | `contracts.rs`, `services.rs`, `vault/store.rs`, `vault/view.rs`, `vault/detail.rs`, `sys.rs` | Added explicit creation/modification/usage-history knowledge flags. Unknown real-store metadata is omitted instead of displaying 1970. Known epoch and historical dates remain valid. Confirmed non-use differs from unavailable history. Locale dates use `GetDateFormatW` with UTC fallback. Verification found and fixed the missing Unix-to-Windows FILETIME offset; current and epoch conversion tests pass. |
| **WI-05 — Compact header and creation** | `vault/list.rs`, `vault/view.rs` | Header is approximately 177 DIP: compact heading/count, 44-DIP search, 36-DIP sort with current field/direction, and one labeled **New item** action. Separate Search/Sort labels and duplicate creation actions are gone. Filtered counts, empty results, and creation behavior passed. |
| **WI-06 — Row geometry and density** | `vault/list.rs`, `design/controls.rs` | Rows share 84-DIP geometry, 56-DIP tiles, consistent inset/radius, full-row hit targets, stable state bounds, and parent-path secondary text. No title-based icon inference or dimension shifts. A real 234-record store passed unlock, exact/prefix search, 24 alternating selections, full-list restoration, and native End-key scroll to `Perf/Record233`. |
| **WI-07 — Detail hierarchy and credentials** | `vault/detail.rs` | Detail now has supported-only identity/fields, quiet breadcrumbs, Secret/Password-specific read-only values, long-title/value wrapping, and quiet metadata. Duplicate New item and ambiguous Vault toolbar text are removed. Long values and actions remain within bounds; edit Cancel and repeated edits preserve values. |
| **WI-08 — Shell, navigation, and vault context** | `shell/navigation.rs`, `shell/title_bar.rs`, `shell/mod.rs`, `supporting/view.rs` | Packaged wsecret logo uses correct Light/Dark variants and native caption controls remain. Settings occupies a divider-separated bottom region and **Lock now** uses the existing lock transition. Old selected wrapper/indicator duplication is removed. Theme follows System by default; explicit Dark and Light remain. No profile, sync, or health content was invented. |
| **WI-09 — Dark material hierarchy** | `design/palette.rs`, `design/tokens.rs`, `design/controls.rs`, `shell/*` | Central resources now distinguish foundation, smoky navigation/title, list, detail, porcelain cards, and raised icon tiles, with opaque fallbacks and restrained blue. Light and ContrastSafe retain their prior semantics. Native per-process title color changes were verified while another Passwords process was open. See final `default-dark.png`, `light.png`, and `large-desktop.png`. |
| **WI-10 — Controls and feedback** | `design/controls.rs`, `supporting/view.rs`, `vault/list.rs` | Shared controls use consistent 44-DIP actions, rounded geometry, focus/hover/pressed/disabled states, Automation names, and useful tooltips. Reveal/hide describes the next action and copy confirmation is nonmodal without secret values. Copy/reveal/Edit behavior and reveal reset on selection/lock passed. |
| **WI-11 — Responsive layouts, themes, accessibility** | `shell/state.rs`, `shell/mod.rs`, `supporting/view.rs`, `app.rs` | Wide three-pane, medium compact navigation, and narrow Back/list routing preserve selection, search, filter, sort, and compact-pane state. System/Dark/Light switching preserves edits/navigation. ContrastSafe replaces unreadable native ComboBoxes with equivalent labeled 44-DIP option buttons; Normal restoration and Lock now passed. Real re-unlock opens the Vault page after locking from Settings. One-minute auto-lock and narrow keyboard navigation passed. |
| **WI-12 — Integrated validation** | Full source plus native harnesses | 196 Rust tests, all-target Clippy, 59 appearance checks, 84 real-Core checks, and 9 Performance checks all have no remaining failures in final artifacts. Core includes exact stored-value equality, stale actions, Unicode, repeated renames, lock/re-unlock, and Settings Lock now. Performance unlock was 3,488 ms; prefix search 410 ms; End-key scroll settle 727 ms; 24 selections 340 ms. |

## Final screenshots

Before: `docs/passwords-prototype-evidence/dark/default-dark.png` and `dark/light.png`.

After, all under `docs/passwords-prototype-evidence/refined/`:

- `default-dark.png` — refined default dark three-pane layout.
- `light.png` — the same layout in Light, with correct selected row.
- `large-desktop.png` — larger desktop proportions and material hierarchy.
- `medium.png` — medium compact navigation.
- `narrow-list.png` and `narrow-detail.png` — narrow list/detail navigation.
- `long-title-detail.png` — long slash-separated title and wrapped value.
- `editor.png` and `real-edit-dialog.png` — editor surfaces.
- `prototype-locked.png` and `locked.png` — locked states without vault content.
- `selection-hover-focus.png` — independent selection and focus vocabulary.
- `performance-234.png` — real 234-record list after scrolling/selection.
- `contrast-safe-reduced-motion.png` and `contrast-safe-reduced-motion-screen.png` — readable contrast-safe option buttons and reduced motion.

Machine-readable results are in `visual-results.json`, `real-core-results.json`, and `real-performance-results.json`; those final files contain no failed checks.

## Remaining limitations

1. **No usable Windows Hello gesture was exercised.** The throwaway stores had no enrolled Hello credential, so only readiness and safe absence were verified. A real Hello-ready action and authentication gesture remain untested.
2. **Dark/Light captures are client-area `PrintWindow` images, not full-outer desktop captures.** Native outer bounds were measured separately with Win32. ContrastSafe additionally has a successful screen-DC capture.
3. **Optional DWM color getters 34–36 returned `E_INVALIDARG`.** `DWMWA_USE_IMMERSIVE_DARK_MODE` (20) was verified for Dark and Light; other caption colors were reviewed visually.
4. **No complete platform accessibility audit is claimed.** In-app contrast-safe and reduced-motion controls passed, but system High Contrast, Narrator announcements, every display scale/text-size setting, and animation timing were not exhaustively tested.
5. **Only documented metadata is shown.** Real wsecret files do not persist creation/modification/usage timestamps, favorites, websites, or account-field types. Session-observed edits and usage remain in memory; unavailable history is not presented as confirmed non-use.
