# `spike/ui-probe` — UI stack probe

Standalone workspace (its own `[workspace]` root) so none of it joins the repository
workspace: `cargo test --workspace` / `cargo clippy --workspace` at the repo root still
see exactly `hydrogen-sys`, `wsecret-core`, `wsecret-ssh`.

Findings and numbers: [`docs/UI-STACK.md`](../../docs/UI-STACK.md).

## Probes

| Crate | What it is | Deps |
|---|---|---|
| `reactor-probe` | WinUI 3 via `windows-reactor` 0.100. `src/main.rs` is the README counter, verbatim. `src/bin/reactor-mica.rs` adds a Mica backdrop + title. `src/bin/reactor-capture.rs` applies `WDA_EXCLUDEFROMCAPTURE` to the WinUI HWND from a second thread. | `windows-reactor = "=0.100.0"` |
| `win32-probe` | `CreateWindowExW` + message loop + DWM dark title bar / rounded corners / Mica / extended frame, plus `SetWindowDisplayAffinity` with read-back. Self-closing (`WPROBE_HOLD_MS` to keep it up). | `windows 0.62` |
| `tray-probe` | Tray icon + context menu with **zero** dependencies: raw `extern "system"`, hidden window, `Shell_NotifyIconW` v4, `TrackPopupMenu`, `TaskbarCreated` re-add, clean exit. Self-driving: opens the menu on a timer, proves it appeared, `EndMenu`s it, exits 0. | none |

## Run

```bash
cargo build --manifest-path spike/ui-probe/Cargo.toml --release
cargo build --manifest-path spike/ui-probe/Cargo.toml --profile dist   # shipped sizes

target/release/tray-probe.exe    # self-terminating, exit 0
target/release/win32-probe.exe   # self-terminating, exit 0

# Opens a WinUI window and does not exit — kill it when done:
target/release/reactor-probe.exe
target/release/reactor-mica.exe     # Mica backdrop
target/release/reactor-capture.exe  # capture-excluded while running
```

Env knobs used for measurements:

* `win32-probe`: `WPROBE_HOLD_MS` (default 1500), `WPROBE_MODE=none|backdrop|extend|backdrop+extend`,
  `WPROBE_NO_AFFINITY=1` (keeps the window visible to screen capture).
* `tray-probe`: `TRAY_HOLD_MS=<ms>` keeps the icon on the bar and suppresses the menu.

## Helper scripts (measurement only, not part of the product)

* `grab.ps1 <window-class|@screen> <out.png>` — DPI-aware desktop grab (a `PrintWindow`
  cannot show a DWM backdrop).
* `shot.ps1 <window-class> <out.png>` — `PrintWindow`; shows black when the window is
  capture-excluded.
* `startup.ps1 <exe> <window-class> [runs]` — time from process start to the process
  owning a window of that class (PID-filtered: other WinUI apps on this box share the
  class name).

`evidence/` holds the screenshots referenced by `docs/UI-STACK.md`.
