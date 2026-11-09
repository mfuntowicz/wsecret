# Passwords prototype — final independent verification

## Sign-off

**Approved for the final single-binary integrated milestone. No remaining release blocker was
identified.** V-09 is resolved: interactive `--store <path>` now selects the production vault UI,
while no-store launch retains the isolated fictional prototype. Final source inspection confirms
the corrected decision and interactive regression test; the coordinator also reports a real
throwaway-store launch displayed the production `wsecret` window and was closed. No additional
native run was needed for this closure. The final Shell-mounted architecture also shows no
integration blocker: prototype view composition precedes production window declarations, startup
returns before production probes/auto-hide, and default store-path resolution is bypassed.

The earlier native blockers—invalid ListView selection during growth, no-op overflow actions,
background focus escape, input-host Tab duplication, compact-route focus loss, and unreadable
caption controls—are resolved in the current source/evidence. Final native PASS results and Clippy
results are coordinator-reported; this closure pass inspected the final source and refreshed real
captures and did **not** rerun those checks.

The comparison target remains the written contract/visual specification because the new reference
image is absent. Older wsecret screenshots were not used. All reviewed images are real application
captures, not generated mockups.

## Evidence basis

| Check | Final status | Evidence basis |
|---|---|---|
| `cargo build -p wsecret-app --bin wsecret-app` | PASS | Coordinator final single-binary result; not rerun in closure |
| App-package tests, including production smoke and launch-mode tests | 170 passed | Coordinator final result; interactive `--store fixture` regression now covers V-09 |
| Interactive production launch with throwaway nonexistent store | PASS | Coordinator observed the production `wsecret` window and closed it |
| Native `filters` | PASS | Coordinator final result; previous failure independently reproduced before fix |
| Native filtered New Save / `add` | PASS | Coordinator final result; previous native `Some(5)` failure independently reproduced before fix |
| Native full `workflow` | PASS | Coordinator final result; includes overflow Copy/Edit, clipboard, editor, passkey, focus, and lock flows |
| Native `modal` | PASS | Coordinator final result; initial Title focus, forward/reverse containment, Cancel close |
| Native `narrow` | PASS | Coordinator final result; Back/list and selected-row focus |
| Native `settings` | PASS | Coordinator final result; final Opaque/Contrast-safe captures also inspected |
| Native `lockdialog` | PASS | Coordinator final result; earlier independent run also passed |
| Native real inactivity | PASS, 60.6 seconds | Coordinator final result; earlier independent run passed at 60.4 seconds |
| Prototype Clippy | PASS | Coordinator final result |
| `cargo clippy --workspace --all-targets -- -D warnings` | PASS | Coordinator final result |
| Formatter | PASS | Coordinator final single-binary result; not rerun in closure |

The black-box harness remains at
`crates/wsecret-app/tests/passwords-prototype/uia_verify.ps1`. It defaults to
`target/debug/wsecret-app.exe` with no store argument, drives the real application through Windows
UIA/native input and the real clipboard, uses bounded serialized processes, and does not import
binary-private modules or substitute a mock store. `crates/wsecret-app/Cargo.toml` contains only
the `wsecret-app` manifest target and no standalone prototype launcher remains.
`ui/passwords/mod.rs` re-exports `PasswordsApp`; `ui::run` always enters the existing `shell::run`,
whose `ShellInput` carries `Option<PrototypeOptions>` and mounts the component when present.

## Final Shell-mount integration review

No additional integration defect was found in the requested final architecture:

- `crates/wsecret-app/src/ui/mod.rs:28-30` always calls the existing `shell::run`.
- `crates/wsecret-app/src/ui/shell.rs:167-174` carries `Option<PrototypeOptions>` in `ShellInput`.
- `shell.rs:2345-2368` uses an empty path in prototype mode rather than resolving the user's default
  store, and only production smoke mode parks a smoke passphrase.
- `Shell::create` at `shell.rs:1736-1739` returns `base_shell` immediately in prototype mode, before
  Hello/store/window probes, metadata checks, or auto-hide scheduling.
- `Shell::view` at `shell.rs:2054-2057` returns
  `View::component::<PasswordsApp>(options.clone())` before production title, theme, Acrylic, size,
  and color-scheme declarations. This avoids duplicate window declarations and nested chrome.
- `ui/passwords/mod.rs` exports `PasswordsApp` directly. The refreshed initial capture shows only
  the prototype Passwords chrome and three-pane content; the production interactive `--store`
  launch and full native workflow are coordinator-reported PASS with 170 app-package tests,
  workspace Clippy, and fmt.

## Resolved findings

| ID | Resolution | Final source/evidence |
|---|---|---|
| V-01 List growth emitted fatal `ListViewSelectedIndex` | **Resolved.** Native selection is two-phase: clear while rows change, then restore after publication. Natural filter growth and filtered New Save now pass. | Root native row/selection tracking and readiness in `app.rs`; final `filters`, `add`, and workflow PASS |
| V-02 Overflow commands were no-ops | **Resolved.** Overflow now uses an idempotently opened mounted porcelain panel with direct buttons, avoiding native menu revision races. Close/Edit/selection/lock dismiss it and More focus is restored without crossing dialogs. | `vault/detail.rs` `overflow_menu`; `vault/model.rs` overflow state; final full native workflow on `wsecret-app.exe` PASS |
| V-03 Modal Tab reached vault background | **Resolved for the tested keyboard workflow.** A disabled native ListBox contains the background workspace; forward/reverse Tab no longer reaches vault controls. Intentional native caption actions, including manual Lock, remain available. | `shell/mod.rs` `disabled_workspace`; final `modal` PASS |
| V-04 Opaque/Contrast-safe caption controls unreadable | **Resolved for readability.** The title identity uses a 75% surface and a zero-layout-width Canvas paints beneath native caption buttons. Final real captures show Passwords, Lock, Minimize, Maximize, and Close. | `shell/title_bar.rs`; refreshed `opaque-screen.png` and `contrast-safe-reduced-motion-screen.png` |
| V-05 Button input hosts duplicated Tab/UIA stops | **Resolved.** TextBox/PasswordBox are direct native inputs inside a noninteractive Border; the interactive Button host is gone. | `design/controls.rs` `input_host` and field implementations; final modal focus checks PASS |
| V-06 Initial/compact focus was lost | **Resolved in tested flows.** Editor initial focus has a deferred retry, close focus is deferred, compact detail focuses Back, and selected-list focus is restored after publication. | `supporting/view.rs`, `app.rs` focus messages, `shell/mod.rs`, `vault/list.rs`; final `modal` and `narrow` PASS |
| V-07 Inputs missed the rounded full-field treatment | **Resolved in refreshed captures.** Search and editor fields show full native bordered wells; focus and actions remain visible. | Final `initial-1440x900.png` and `editor.png`; direct native input composition |
| V-08 Contrast-safe native styling was incomplete | **Closed as a release blocker, with residual visual limitations below.** Caption controls and field boundaries are readable, selection retains non-color indicators and accessible state, and in-app controls pass. Exact native-control palette uniformity is still not claimed. | Final Contrast-safe capture and native settings PASS |
| V-09 Interactive `--store` selects the wrong UI | **Resolved.** `production = smoke || store.is_some()` now disables prototype mode for both production paths. The regression uses interactive `--store fixture` without `--smoke`, and a real throwaway-store launch displayed production `wsecret`. | `crates/wsecret-app/src/cli.rs:185-192,270-274`; coordinator interactive launch |

### V-09 — Interactive production dispatch is corrected

Final inspection at `crates/wsecret-app/src/cli.rs:185-192` confirms:

```rust
let production = smoke || store.is_some();
Ok(Parsed::Run(Options {
    store,
    smoke,
    passphrase,
    prototype: if production { None } else { Some(prototype) },
}))
```

Thus the Shell-mounted dispatch receives `prototype=None` for both interactive and smoke production
launches, while no-store invocation still carries the fictional configuration. The updated
`an_explicit_store_selects_the_production_ui` test at `cli.rs:270-274` now parses interactive
`--store fixture` without `--smoke` and asserts `options.prototype.is_none()`. The separate
no-store test continues to assert fictional mode. Coordinator evidence reports all 170 app-package
tests pass and a real interactive throwaway-store launch displayed the production `wsecret` window
and was closed.

### Important modal qualification

The custom in-window modal is **not a native `ContentDialog`**. The passing check proves that vault
background controls leave the Tab order and that the tested initial/close focus behavior works. It
does not prove native `WindowPattern.IsModal`, native ContentDialog semantics, or Narrator dialogue
announcement. Native caption actions are intentionally included in the allowed focus cycle so a
user can always lock or close the prototype.

## Final real-capture review

All coordinator captures were refreshed at **200% display scale**, with `HEIGHT_EXTRA_PX=58`.
This is DPI scaling, not 200% Windows text scaling.

| Actual capture | Native client pixels | Client DIP at 200% | Final review |
|---|---:|---:|---|
| `docs/passwords-prototype-evidence/initial-1440x900.png` | 2880×1858 | 1440×929 | Wide 22/29/49 panes; native title/caption readable; full Search well |
| `docs/passwords-prototype-evidence/medium-1152x800.png` | 2304×1658 | 1152×829 | 72 DIP rail, 320 DIP list, remaining detail |
| `docs/passwords-prototype-evidence/narrow-900x720.png` | 1800×1498 | 900×749 | Compact rail plus one list pane |
| `docs/passwords-prototype-evidence/narrow-detail-900x720.png` | 1800×1498 | 900×749 | Compact Back and detail; selected Work email |
| `docs/passwords-prototype-evidence/editor.png` | 2880×1858 | 1440×929 | Real custom light editor, full bordered fields, visible Save/Cancel, scrolling content |
| `docs/passwords-prototype-evidence/locked.png` | 2880×1858 | 1440×929 | Locked-only surface; no vault panes or item content |

The filename contains requested launch dimensions; the table records measured native client size.
The additional 58 px equals 29 DIP at this scale. Pixel comparisons must use the same scale and
must not downsample a capture to disguise the distinction.

Additional real captures under
`crates/wsecret-app/tests/passwords-prototype/evidence/` include both PrintWindow and independent
CopyFromScreen evidence for in-app material preferences. The final versions show readable native
caption buttons, including Close.

## Precise remaining limitations

1. **Narrator and live announcements are unverified.** UIA presence of validation/copy text does
   not prove that errors or transient status are announced once and at the correct time. The custom
   modal's screen-reader role, modal announcement, and focus narration still require a Narrator
   pass. No live-region claim is made.
2. **Text scaling and other display scales are unverified.** No Windows text-size setting was
   changed, and no 100%/125%/150% capture series was produced. Fixed-height rows/badges, enlarged
   labels/errors, and combined 200% text with narrow/contrast layouts still need coverage.
3. **Runtime resize coverage is incomplete.** Startup wide/medium/narrow states and compact Back
   passed, but a full live-resize sequence preserving search, selection, independent scroll, and
   dialog state was not rerun in final verification.
4. **OS accessibility preference integration is not fully verified.** No system-wide High Contrast,
   transparency, animation, or reduced-motion setting was changed. In-app Opaque/Contrast-safe and
   Reduce motion controls passed, but static images do not prove 120–180 ms timing or transition
   removal. ContrastSafe remains a deterministic fallback, not reproduction of custom system
   colors.
5. **Failure-service and website behavior is incomplete.** No demonstration website was opened in
   this review, no network success was assumed, and clipboard/website failure paths were not
   induced. Their visible error feedback is not claimed as runtime-verified.
6. **Some residual native visual differences remain.** The final Contrast-safe capture retains a
   native blue ToggleSwitch and pale-blue selected-row fill rather than complete black/white/yellow
   palette uniformity. Opaque/Contrast-safe title surfaces also show dark seams around the native
   title/caption surface. These are cosmetic follow-ups, not release blockers in this milestone:
   caption actions are readable and selected/current state is not conveyed by color alone.
7. **Final execution provenance is explicit.** Final native PASS, 170-test, Clippy, and fmt results
   were supplied by the coordinator and inspected against current source/evidence, not independently
   rerun in this closure pass. V-09 is source-confirmed resolved with an interactive unit regression
   and coordinator-observed production launch.

## Ownership

Verification changed only `docs/PASSWORDS-PROTOTYPE-VERIFICATION.md` and files under
`crates/wsecret-app/tests/passwords-prototype/**`, including its real-capture evidence. No
production module or coordinator file was edited by the verification role.
