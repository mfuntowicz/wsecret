# Passwords prototype — build validation

## Provenance

There is no separate `passwords-prototype` target or application root. By default,
the app opens the real production vault and asks for its passphrase. Only an
explicit `--prototype` mounts the fictional `PasswordsApp` as a whole-window
child, bypassing default-store resolution and production startup work;
`--store <path>` selects a specific production vault.

- Binary: `target/debug/wsecret-app.exe`
- SHA-256: `28d359b35c72eea773182713367544cec24d81fd764cfac0ae4e56d691615f46`
- OS: Windows 11 `10.0.28000.0`
- Rust: `1.99.1` on `aarch64-pc-windows-msvc`
- UI: `windows-reactor = "=0.100.0"` / WinUI 3
- Windows App Runtime: `2.6.4.0` ARM64 (minimum supported by the stack: 2.4)
- Display scaling during captures: 200%; native caption/frame extra: 58 px

## Successful checks

| Check | Result |
|---|---|
| `cargo build -p wsecret-app --bin wsecret-app` | Pass |
| `cargo test -p wsecret-app --bin wsecret-app` | 52 passed, 0 failed |
| `cargo test -p wsecret-app` | 170 passed, 0 failed across the prototype, production app, and app integration tests |
| `cargo clippy --workspace --all-targets -- -D warnings` | Pass |
| `cargo fmt --all --check` | Pass |
| Native filters and filtered New Save | Pass; no invalid ListView selection or process failure |
| Full native workflow | Pass; overflow, real clipboard, editor, favorites, passkey, lock and focus flows |
| Modal forward/reverse navigation | Pass; initial Title focus and background containment |
| Opaque/Contrast-safe and reduced-motion controls | Pass; native title/caption controls readable |
| Dirty-editor manual lock | Pass; dialogs and unsaved drafts hidden |
| Compact Back and selected-row focus | Pass |
| Real inactivity lock | Pass after 60.6 seconds at the real one-minute setting |
| Process cleanup | No `wsecret-app` prototype process left running |

The independent reviewer reports **no remaining release blocker**:
`docs/PASSWORDS-PROTOTYPE-VERIFICATION.md`.

Actual native screenshots are in `docs/passwords-prototype-evidence/` and are not
mockups. The independent harness is
`crates/wsecret-app/tests/passwords-prototype/uia_verify.ps1`.

## Unrelated workspace result

`cargo test --workspace` also runs the existing `wsecret-cli` tests. Five of those
CLI tests fail outside this prototype's code and are not masked by this report:

- `r2_1_max_opslimit_refuses_while_the_default_only_warns` — expected exit 1, observed 255.
- `init_takes_an_opslimit_and_rejects_a_small_one` — expected `>=100` text, observed `>=10000`.
- `init_writes_exactly_one_header_block` — expected 10000 encoded, observed 100000 encoded.
- `r4_05_a_patched_opslimit_is_named_on_stderr` — expected exit 0, observed exit 1.
- `r2_2_show_prints_nothing_for_an_unprintable_totp_secret` — expected exit 0, observed exit 1.

The prototype and the complete `wsecret-app` package pass independently. No unrelated
CLI behavior was changed to make the UI result look cleaner.

## Remaining limitations

- The supplied new reference image is absent, so visual comparison uses the written
  visual specification and actual application captures rather than a pixel-for-pixel
  reference comparison.
- The custom light modal is not a native `ContentDialog`; native `WindowPattern.IsModal`
  and Narrator dialogue announcements are unverified. Background controls are contained
  in tested forward/reverse keyboard flows, while native caption/Lock actions remain available.
- Narrator/live announcements, Windows text-size changes, other display scales, and a
  complete runtime-resize sequence were not exercised.
- OS-level High Contrast/transparency/animation changes were not made. In-app preference
  controls pass, but system-color reproduction and actual transition timing are not claimed.
- Demonstration website launch and clipboard/website failure paths were not induced.
- Contrast-safe retains some native visual differences (blue toggle, pale-blue selection,
  and title-surface seams); these are documented cosmetic limitations, not blockers.
