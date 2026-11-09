# Passwords — native UI prototype

A fictional, in-memory Windows 11 password-manager prototype built into
`wsecret-app.exe`. The default launch opens the real production vault and asks
for its passphrase. Use `--prototype` to select the isolated fictional demo;
`--store <path>` selects a specific production vault. The two modes never share
credential data.

## Exact dependencies

| Dependency | Version / requirement |
|---|---|
| Rust toolchain | Workspace MSRV `1.95`; verified host toolchain recorded in the validation report |
| UI binding | `windows-reactor = "=0.100.0"` |
| Native UI | WinUI 3 / Windows App Runtime 2.4 or newer |
| Platform | Windows 11 on the Rust `*-pc-windows-msvc` target |
| Compiler/linker | Visual Studio 2026 Build Tools with MSVC ARM64 tools and Windows SDK |
| Additional crates | None for this prototype |

The repository's `docs/UI-STACK.md` records the measured Windows App Runtime
requirement. The prototype does not use C#, XAML files, MSIX, a network service,
a browser control or a generated mockup.

## Build and run

Initialize the Visual Studio 2026 ARM64 environment, then run from the repository
root:

```powershell
& "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\Common7\Tools\Launch-VsDevShell.ps1" `
    -Arch arm64 -HostArch arm64 -SkipAutomaticLocation

cargo build -p wsecret-app --bin wsecret-app
cargo run -p wsecret-app --bin wsecret-app
```

Or launch the built executable directly:

```powershell
.\target\debug\wsecret-app.exe
```

The default client size is 1440×900 DIPs. Supported capture/run options:

```text
--size WIDTHxHEIGHT   Initial client size in DIPs; minimum 720x640
--state STATE        initial, detail, editor, or locked
--hold-ms N          Close automatically after N milliseconds
```

Examples:

```powershell
# Medium icon-rail layout
.\target\debug\wsecret-app.exe --size 1152x800

# Narrow list/detail layout
.\target\debug\wsecret-app.exe --size 900x720

# Locked state
.\target\debug\wsecret-app.exe --state locked
```

## Tests and actual-window captures

```powershell
cargo test -p wsecret-app --bin wsecret-app

# Each capture runs the real native binary and records its DIP/pixel ratio.
powershell -NoProfile -ExecutionPolicy Bypass -File spike/ui-probe/shotpasswords.ps1 `
  -Out docs/passwords-prototype-evidence/initial-1440x900.png -Size 1440x900
powershell -NoProfile -ExecutionPolicy Bypass -File spike/ui-probe/shotpasswords.ps1 `
  -Out docs/passwords-prototype-evidence/medium-1152x800.png -Size 1152x800
powershell -NoProfile -ExecutionPolicy Bypass -File spike/ui-probe/shotpasswords.ps1 `
  -Out docs/passwords-prototype-evidence/narrow-900x720.png -Size 900x720
powershell -NoProfile -ExecutionPolicy Bypass -File spike/ui-probe/shotpasswords.ps1 `
  -Out docs/passwords-prototype-evidence/narrow-detail-900x720.png -Size 900x720 -State detail
powershell -NoProfile -ExecutionPolicy Bypass -File spike/ui-probe/shotpasswords.ps1 `
  -Out docs/passwords-prototype-evidence/editor.png -State editor
powershell -NoProfile -ExecutionPolicy Bypass -File spike/ui-probe/shotpasswords.ps1 `
  -Out docs/passwords-prototype-evidence/locked.png -State locked
```

## Actual-window evidence

The `docs/passwords-prototype-evidence/` directory contains real `PrintWindow`
captures of this implementation: initial 1440×900, medium 1152×800, narrow
900×720, narrow detail with Back, light editor, and locked states. Captures were
recorded at **200% display scaling**: 1440 DIPs produced 2880 pixels horizontally.
The native client capture includes an additional 58-pixel vertical caption/frame
band; this is recorded as `HEIGHT_EXTRA_PX=58` by the capture script rather than
being misreported as a different display scale.

## Scope

Included: native three-pane/responsive UI, navigation, search/filter/sort,
favorites, item details, copy/reveal feedback, fictional website launching,
create/edit validation, settings, profile/vault flyouts, manual/inactivity lock,
demo passkey dialog and accessibility preferences.

Excluded by design: real credential storage, encryption, synchronization,
authentication and passkey operations. Alex and every vault item are fixtures.
The passkey dialog and vault-health status are explicitly demonstrations.
Clipboard operations copy only fictional values.

## Architecture

- `contracts.rs`: item model, authoritative store interface/events, shared
  selection/search/filter/sort/lock state and platform-service contracts.
- `shell.rs` / `views.rs`: the existing application `Shell::view` mounts
  `PasswordsApp` as a whole-window child in prototype mode, bypassing all
  production titles, visuals, store probes and startup tasks.
- `app.rs`: nested prototype component, dependency wiring, message/effect routing
  and lock coordination.
- `sys.rs`: read-only `SPI_GETHIGHCONTRAST` and `SPI_GETCLIENTAREAANIMATION`
  queries documented by Microsoft Win32 accessibility guidance.
- `design/`: visual tokens, palette/motion, Fluent glyphs and reusable controls.
- `shell/`: native title treatment, navigation and responsive layout.
- `vault/`: in-memory store, fixtures, vault reducer/list/detail views.
- `supporting/`: editor, settings, lock/passkey dialogs and profile/vault flyouts.

See `PASSWORDS-PROTOTYPE-CONTRACT.md` for ownership/integration rules and
`PASSWORDS-PROTOTYPE-VISUAL-SPEC.md` for the concrete visual system.
