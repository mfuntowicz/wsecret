# UI stack — measured on this machine

Answers `docs/SSH-ON-WINDOWS.md` §7 with numbers instead of assumptions.
Everything below was executed here; nothing is quoted from a blog post.

**Machine used:** Windows 11 build 28000 (26H1, UBR 3231, QA image `OEMQAJ 766_MIS
"Product Name EV2"`, unactivated), `aarch64-pc-windows-msvc`, rustc/cargo 1.99.1,
24 GB RAM, ~200 % display scale (3270×2180 physical).

**Spike code:** `spike/ui-probe/` (standalone workspace — its own `[workspace]` root,
so the repository workspace still resolves to exactly `hydrogen-sys`, `wsecret-core`,
`wsecret-ssh`; verified with `cargo metadata --no-deps`). Nothing under `crates/` was
touched.

---

## 0. Answer in two sentences

WinUI 3 through **`windows-reactor` 0.100.0 builds and runs here** (13 s clean build,
1.61 MiB stripped binary, Mica and Fluent controls working, no MSIX needed) as long as
the **Windows App Runtime 2.4+** framework package is installed — it is on this box, and
it is the one deployment assumption we cannot control. The tray needs plain Win32 either
way, which is proven separately in a **zero-dependency 117 KiB** binary, so the stack
should be *WinUI 3 for the window + raw Win32 (no `windows` crate) for the tray and the
headless helper*.

---

## 1. What actually built (and ran)

| Probe | Dependency | Deps pulled | Clean build | `release` exe | `dist` exe¹ | Ran? |
|---|---|---|---|---|---|---|
| `reactor-probe` (README counter) | `windows-reactor` **0.100.0** | 12 crates (`windows-{collections,core,future,link,numerics,reference,result,strings,threading,time}` 0.100.0, `rustc-hash` 2.1.3) | 14.0 s alone / 13.3 s for all probes together² | 2 711 040 B (2.59 MiB) | **1 689 600 B (1.61 MiB)** | ✅ window + Fluent button + click |
| `reactor-mica` (same + `WindowBackdrop::Mica`) | ″ | ″ | ″ | 2 711 040 B | 1 689 600 B | ✅ Mica painted |
| `reactor-capture` (same + capture exclusion) | ″ | ″ | ″ | 2 737 664 B | 1 709 056 B | ✅ exclusion applied to the WinUI HWND |
| `win32-probe` (`CreateWindowExW` + message loop + DWM) | `windows` **0.62.2**, 6 features | 15 crates (incl. 4 proc-macro: `syn`, `quote`, `proc-macro2`, `unicode-ident`) | ″ | 146 432 B (143 KiB) | **124 416 B (122 KiB)** | ✅ |
| `tray-probe` (tray + menu, raw `extern "system"`) | **none** | 1 (itself) | ″ | 141 824 B (139 KiB) | **119 808 B (117 KiB)** | ✅ icon + real popup menu |

¹ `[profile.dist]` = `release` + `lto = true`, `codegen-units = 1`, `panic = "abort"`,
`strip = true` — identical to the root `Cargo.toml` sheet, so these are the sizes we
would ship. Clean `dist` build of all five binaries: **32.2 s**.

² 13.29 s is cargo's own number for a from-empty-`target/` release build of all five
binaries on this machine. A from-empty-`target/` **debug** build of the same five is
**10.8 s**. Incremental rebuilds: 0.3 s.

Reproduce:

```bash
cargo build --manifest-path spike/ui-probe/Cargo.toml --release
cargo build --manifest-path spike/ui-probe/Cargo.toml --profile dist
spike/ui-probe/target/release/tray-probe.exe          # exits 0 by itself
spike/ui-probe/target/release/win32-probe.exe          # exits 0 by itself
spike/ui-probe/target/release/reactor-probe.exe        # window; kill it when done
```

### 1.1 Runtime prerequisites (measured, not guessed)

* `windows-reactor` 0.100 is **framework-dependent**: it needs the framework package
  family **`Microsoft.WindowsAppRuntime.2`** version **≥ 2.4.0.0** for the process
  architecture (`WINDOWSAPPSDK_RUNTIME_VERSION_*` = 2.4.0.0 in `src/native/winui/bootstrap.rs`).
  Installed here: `2.4.0.0`, `2.5.1.0`, `2.6.4.0` (arm64; x64/x86 too) — plus WinAppSDK
  1.7/1.8 for other apps, and two other WinUI 3 apps are running on this box
  (`LlamaApp`, `SurfaceApp.Desktop`), so the runtime is genuinely present.
* **No bootstrapper DLL, no MSIX, no installer, no manifest.** The crate resolves the
  package itself at startup with `TryCreatePackageDependency` + `AddPackageDependency`
  (process-lifetime dependency) and only then creates the XAML application. Our binaries
  were plain unpackaged `cargo build` output with no file next to them.
* It also does the boring things we would otherwise forget: `SetProcessDpiAwarenessContext(PER_MONITOR_AWARE_V2)`
  and `CoInitializeEx(COINIT_APARTMENTTHREADED)` — **WinUI requires an STA thread** and
  errors with `RPC_E_CHANGED_MODE` if `main` already initialised MTA.
* If the runtime is missing: `STATEREPOSITORY_E_DEPENDENCY_NOT_RESOLVED` (`0x80670016`)
  plus a **`MessageBoxW` offering to open the WinAppSDK download page**. That is the
  whole error path — no silent blank window.
* Self-contained deployment (drop `Microsoft.WindowsAppRuntime.dll` next to the exe, add
  a manifest resource beside the marker `windows-reactor-self-contained`) is implemented
  in the crate's `bootstrap_runtime()` but was **not** exercised here.
* `win32-probe` / `tray-probe`: nothing to install. OS DLLs only (`user32`, `shell32`,
  `dwmapi`) — both are statically-linked single exes with no runtime dependency.

### 1.2 Evidence (screenshots in `spike/ui-probe/evidence/`)

| File | What it shows |
|---|---|
| `reactor-counter-window.png` | The README counter rendering: "Count: 0", dark Fluent `Increment` button (`PrintWindow`, so no DWM backdrop). |
| `reactor-mica-window.png` | Same app with `WindowVisuals::new().backdrop(WindowBackdrop::Mica)`: dark Mica material, dark caption, rounded corners. **Mica works.** |
| `winui-capture-excluded.png` | Full desktop capture while `reactor-capture` runs: the WinUI window is **not in the picture at all** — `WDA_EXCLUDEFROMCAPTURE` took effect on a WinUI window. |
| `win32-probe-window.png` | Raw Win32 window: dark title bar applied, white client (nothing painted). |
| `win32-probe-capture-excluded.png` | `PrintWindow` of the same window while capture-excluded: **solid black** — the only direct proof that the flag bites. |
| `win32-probe-mica-not-painted.png` | DPI-correct screen grab with `DWMWA_SYSTEMBACKDROP_TYPE = Mica` after `DwmSetWindowAttribute` returned `S_OK` and `DwmGetWindowAttribute` read back `2`: the client is still **solid**. |
| `tray-icon-crop.png` | Taskbar after `Shell_NotifyIconW(NIM_ADD)` succeeded: the icon is **not** in the visible area — on Win11 new icons land in the overflow flyout. |

Measured start-up (process start → window exists, warm file cache, 3 runs each,
filtered by PID because other WinUI apps share the class name):

| | runs |
|---|---|
| WinUI 3 (`reactor-mica`, dist) | 254 / 171 / 187 ms |
| plain Win32 (`win32-probe`, dist) | 196 / 122 / 140 ms |

So WinUI costs roughly **+50–70 ms** on top of process start. Not a logon-time problem
for a tray-first app, which does not show a window on the hot path.

---

## 2. What works, in detail

### 2.1 `windows-reactor` 0.100 (WinUI 3)

* Builds on stable Rust 1.99.1 (crate is edition 2024, MSRV 1.95; our probe crates are
  edition 2021 and that is fine).
* The Component/Input/Message/View model from the README does what it says: 30 lines
  gives a window with a real Fluent `Button` and click→message→re-render.
* `WindowVisuals` covers what we need at window level: `backdrop(None|Mica|MicaAlt|Acrylic)`,
  `client_size`, `constraints`, `icon`, `theme`; plus `window_title`, `on_window_size`,
  `on_color_scheme` on `ViewContext`. Backdrop is implemented with WinAppSDK's
  `Window::SetSystemBackdrop` (not the `DWMWA_*` attribute) — that is why it works where
  the raw Win32 attribute does not (§2.3).
* Default window title is `"WinUI Desktop"`, window class
  `WinUIDesktopWin32WindowClass` — that class name is the only handle we have (§2.2).

### 2.2 Two real papercuts in `windows-reactor` 0.100

1. **No HWND anywhere in the public API.** `WindowRef` only exposes `request_close()`.
   Screenshot protection (`SetWindowDisplayAffinity`) therefore needs the Win32 interop
   path, which I proved works: from a second thread,
   `FindWindowW(L"WinUIDesktopWin32WindowClass")` → `SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE)`
   returns success and `GetWindowDisplayAffinity` reads back `0x0011`, and the window
   disappears from a desktop capture. It is a hack (first-window-wins if we ever open a
   second window), and it belongs behind one function in the app crate.
2. **`windows-core` 0.100 has no matching `windows` crate.** The all-API `windows` crate
   on crates.io tops out at **0.62.2** and pulls `windows-core 0.62.2`. Adding both to one
   crate gives two parallel `windows-*` families and two incompatible sets of COM/`HWND`
   types. Consequence for the layout in §4: **do not put `windows` in the UI crate**;
   write the handful of Win32 calls as `extern "system"` (as `tray-probe` does), or keep
   them in a crate the UI does not depend on.

Everything else about the crate is a maturity risk, not a technical blocker: **one
usable release ever** (`0.100.0`, 2026-09-03, 6.3 k downloads; the only other version is
the `0.0.0` placeholder from 2026-04-27), pre-1.0 with no compatibility promise.

### 2.3 Win32 path (`windows` 0.62 + `CreateWindowExW`)

Everything a "pretty but dependency-free" shell needs, measured on this build:

| Call | Result |
|---|---|
| `CreateWindowExW` + `GetMessageW`/`DispatchMessageW` loop, clean `WM_QUIT` | ✅ |
| `DwmSetWindowAttribute(DWMWA_USE_IMMERSIVE_DARK_MODE, 1)` | ✅ dark caption visibly applied |
| `DwmSetWindowAttribute(DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND)` | ✅ corners visibly rounded |
| `DwmSetWindowAttribute(DWMWA_SYSTEMBACKDROP_TYPE, DWMSBT_MAINWINDOW)` | ⚠️ `S_OK`, read back `2`, **nothing painted** |
| `DwmExtendFrameIntoClientArea(-1)` | ✅ `S_OK`, no visual change alone |
| `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` | ✅ `S_OK`, read back `0x0011`, `PrintWindow` → black |

Tried four combinations (`none`, `backdrop`, `extend`, `backdrop+extend`) with a null
class background brush and no paint handler; the client area stayed solid in all of them,
while the *same* material on this machine renders fine through WinUI/WinAppSDK. **Mica on
a raw Win32 window is therefore not a freebie here: budget for painting the background
yourself** (or accept that raw Win32 gets dark title bar + rounded corners + your own
artwork, which is what Windows Terminal and Rufus do).

### 2.4 Tray (`Shell_NotifyIconW`, zero dependencies)

`spike/ui-probe/tray-probe/` — raw `extern "system"` declarations, no `windows` crate,
no `.ico` file (`LoadIconW(NULL, IDI_APPLICATION)`), 117 KiB stripped:

```
WINDOW_CREATED hidden=true message_only=false
TRAY_ADD ok=1 err=0
TRAY_SETVERSION v4 ok=1
SPIKE opening menu without user input
MENU_WINDOW_FOUND true
MENU_RETURN id=0 visible_was=true
TRAY_DELETE ok=1
EXIT_CLEAN hwnd_slot_cleared=true
```

Design decisions worth keeping (they cost a rewrite if we get them wrong):

* **Hidden top-level window, not `HWND_MESSAGE`.** A message-only window cannot be made
  foreground, and the standard tray-menu recipe is: `SetForegroundWindow(owner)` →
  `TrackPopupMenu(TPM_RETURNCMD)` → done. (The spike uses `WS_POPUP` + `WS_EX_TOOLWINDOW`,
  never `WS_VISIBLE`.)
* **`NOTIFYICON_VERSION_4`** (`NIM_ADD` then `NIM_SETVERSION`), so the callback carries the
  real click coordinates in `wParam` and the event in `LOWORD(lParam)`; the spike still
  accepts the legacy `lParam == WM_RBUTTONUP` form.
* **`RegisterWindowMessageW("TaskbarCreated")` and re-add the icon**: Explorer restarts
  and takes every tray icon with it. The spike has the handler wired.
* **`WM_QUERYENDSESSION`/`WM_ENDSESSION`** are the only reliable "we are logging off"
  signal for eviction — handled (this is where keys get pushed out / tray removed).
* Menu dismissal and "click elsewhere hides the menu" only behave if the notification
  callback owns a real window and the window is brought to the foreground first.
* **UX finding:** `NIM_ADD` succeeds, but on Windows 11 the new icon is placed in the
  **overflow flyout**, not the always-visible strip (`evidence/tray-icon-crop.png`). A
  first-run hint ("pin the wsecret icon") or a balloon/`NIF_INFO` on first launch is
  needed, or users will never find the app again after closing the window.
* I could not test the icon rendered *inside* the flyout without injecting input; the
  icon handle, `NIM_ADD`/`NIM_SETVERSION`/`NIM_DELETE` return values and the popup-menu
  window (`#32768` found, menu closed by `EndMenu`) are the measured proof.

---

## 3. Blocker list (measured)

| # | Item | Verdict |
|---|---|---|
| 1 | Windows App SDK runtime installed? | **Yes** — `Microsoft.WindowsAppRuntime.2` 2.4.0.0 / 2.5.1.0 / 2.6.4.0 arm64 present *before* the spike; nothing was installed for this test. Not guaranteed on customer machines: 2.x is **not** the 1.7/1.8 line most apps currently ship. |
| 2 | MSIX packaging needed? | **No** — unpackaged bootstrap via `TryCreatePackageDependency`/`AddPackageDependency`; plain `cargo build` output ran. |
| 3 | Separate bootstrapper DLL / installer step? | **No** for windows-reactor (it calls the OS API directly). A Microsoft "Windows App Runtime" installer is still needed on machines that lack the package. |
| 4 | Mica / Composition support | **Yes through WinUI** (`WindowBackdrop::Mica` visibly painted). **Not** on a raw Win32 window (attribute accepted, nothing painted) on this build. |
| 5 | `windows-reactor` build/run problems | **None observed.** MSRV 1.95 ≤ 1.99.1, edition 2024 fine, 13 s clean build. |
| 6 | `windows-reactor` API access to the HWND | **Blocked for now** — no `hwnd()` accessor. Worked around and verified with `FindWindowW` by class name. |
| 7 | Mixing `windows-reactor` with the `windows` crate | **Would pull two `windows-core` generations** (0.100 vs 0.62.2). Avoided by using raw `extern "system"` for Win32. |
| 8 | `SetWindowDisplayAffinity` (screenshot protection) | **Works**, verified on both a plain Win32 window and a WinUI window (desktop capture shows the window missing). Must be called in-process. |
| 9 | Tray icon | **Works**, zero dependencies — but lands in the Win11 overflow flyout. |
| 10 | Start-up cost of WinUI | **+50–70 ms** over raw Win32 (171–254 ms vs 122–196 ms to first window). |
| 11 | Crate maturity | `windows-reactor` 0.100.0 is its **only** release (2026-09-03, 6.3 k downloads, pre-1.0). No second release to pin to, no LTS, API may move in 0.101. |

---

## 4. Recommendation

### 4.1 Stack

**WinUI 3 for the app window (`windows-reactor`), raw Win32 for the tray and the headless
helper.** Not "WinUI for everything" (WinUI has no tray API, §2.4 shows the Win32 one is
117 KiB and dependency-free), and not pure Win32 for the window (it costs us Mica and all
Fluent controls, which is most of the "beautiful" budget).

Trade-offs for a small secrets manager, with the measurements that decide them:

| | WinUI 3 via `windows-reactor` | raw Win32 shell |
|---|---|---|
| Look | Mica, Fluent controls, dark/light, rounded corners — for free | dark caption + rounded corners; everything else hand-drawn |
| Ship size | 1.61 MiB exe **+ WinAppSDK 2.4+ framework package on the machine** (tens of MB, shared) | 122 KiB exe, nothing else |
| "Single exe, no telemetry" | *one* machine-wide Microsoft runtime dependency (self-contained mode exists in the crate, untested here) | literally single exe, no runtime, no services |
| Code cost | UI is declarative; ~30 lines for a working window | every control, layout, hit-test, accessibility story by hand |
| Screenshot protection | ✅ verified (interop) | ✅ verified (first-class) |
| Risk | one pre-1.0 release, 2 months old; WinAppSDK 2.x deployment | nothing moves under us; more of our own code to trust |
| Tray | Win32 anyway | Win32 anyway |

Given that the app is the *only* thing that would link a UI toolkit, and that the whole
secret-handling core (`wsecret-core`, `wsecret-ssh`, `wsecret-session`) stays Win32-only,
I recommend shipping **WinUI 3 for `crates/wsecret-app`** with three conditions attached:

1. **Pin exactly `windows-reactor = "=0.100.0"`** and keep it behind one module
   (`crates/wsecret-app/src/ui/`) whose public surface is "render a `View` from state +
   forward events". If 0.101 breaks us, or the crate stalls, swapping in a hand-painted
   Win32 shell is a contained change, and the tests never see the UI.
2. **Zero `windows` crate anywhere in the workspace.** All Win32 is raw
   `extern "system"` in `sys` modules (`wsecret-session::sys`, `wsecret-app::sys`), which
   also avoids the `windows-core` 0.100-vs-0.62 split (§2.2).
3. **Decide deployment now, not later:** either accept "requires Windows App Runtime 2.4+"
   and have the update/lock-screen story say so, or spend half a day proving the
   self-contained path (drop `Microsoft.WindowsAppRuntime.dll` + the manifest resource
   marker next to the exe) before the UI wave starts. Until that is proven, assume the
   framework package is required.

Fallback if the orchestrator weighs "single exe, no dependency" above "Mica": the raw
Win32 shell is fully de-risked (§2.3) and is the cheaper binary — it just costs UI code.

If we do go WinUI, add the `docs/DEVIATIONS.md` entry required by PROJECT.md §3.9 for
`windows-reactor` (new dependency: version `=0.100.0`, why: it is the only WinUI 3 binding
in Rust that works, and the alternative is hand-painting a Win32 UI).

### 4.2 Crate layout

```
crates/
  hydrogen-sys      (unchanged, fixed)
  wsecret-core      (unchanged)
  wsecret-ssh       (unchanged)
  wsecret-session/          # headless logon helper: the tray lives here (PROJECT.md §2)
    Cargo.toml              # [dependencies] wsecret-core, wsecret-ssh  -- nothing else
    src/main.rs             # windows_subsystem = "windows", single thread + message loop
    src/sys/mod.rs          # extern "system" decls: NotifyIcon, menus, WTS session notify
    src/tray.rs             # hidden HWND + NIM_*/TrackPopupMenu/ TaskbarCreated (as spike)
    src/lifecycle.rs        # unlock -> push -> watch (WM_QUERYENDSESSION/lock/idle) -> evict
    src/ipc.rs              # named pipe server for the UI ("status", "unlock", "evict one")
  wsecret-app/              # WinUI 3 window only
    Cargo.toml              # [dependencies] wsecret-core, windows-reactor = "=0.100.0"
    src/main.rs             # App::run_component::<Shell>(()) on the STA main thread
    src/ui/                 # the only place windows-reactor types appear
    src/sys.rs              # capture exclusion via FindWindowW(class)+SetWindowDisplayAffinity
    src/ipc.rs              # named pipe client to wsecret-session
  wsecret-cli               # unchanged plan
```

Rules that follow from the measurements:

* `wsecret-session` has **no UI toolkit dependency and no third-party crates** — proven
  feasible (`tray-probe`: zero deps, 117 KiB, exits cleanly). It must stay that way: it
  is the process that survives logon and holds the unlock state.
* `wsecret-app` must **not** depend on `wsecret-session` (that would drag the tray code
  and its message loop into a WinUI process and create two tray icons); the two talk over
  a named pipe owned by `wsecret-core`/`session`.
* `wsecret-app` must **not** add the `windows` crate (§2.2); put the two or three Win32
  calls in `src/sys.rs` as raw `extern "system"`.
* `unsafe` stays confined: PROJECT.md §3.5 currently allows it only in `hydrogen-sys` and
  `wsecret-core::sys`. This layout wants `wsecret-session::sys` and `wsecret-app::sys` as
  well — that is a one-line `docs/DEVIATIONS.md` entry, and each `unsafe` block gets the
  usual `// SAFETY:` comment (the spike does this throughout).
* Nothing in either crate renders secrets without `SetWindowDisplayAffinity` first; the
  WinUI window is an ordinary `WinUIDesktopWin32WindowClass` HWND, so the same call works
  (§2.2/§2.3), and "no clipboard by default, reveal gated behind Hello" stay UI-layer
  policy with no toolkit support needed.
* Logon-time tray: the session helper is `windows_subsystem = "windows"`, creates its
  hidden window, `NIM_ADD`, then sleeps on the message loop — no WinUI, no WinAppSDK, no
  start-up cost, which is exactly what a logon task needs.

---

## 5. What this spike did not prove (follow-up list)

1. **Self-contained WinAppSDK deployment** (`Microsoft.WindowsAppRuntime.dll` + manifest
   marker next to the exe): implemented in `windows-reactor`, never exercised here.
2. **A machine without the Windows App Runtime 2.x.** I could not uninstall it; the
   documented failure path is `0x80670016` + a download prompt. Test it in a clean VM
   before promising "works on any Windows 11".
3. **Mica on raw Win32** — accepted-but-not-painted here; needs a hand-painted client or
   a different material if we ever take the Win32-only path seriously.
4. **Tray icon visual inside the Win11 overflow flyout** (needs input injection), and
   tray behaviour across an Explorer restart (the `TaskbarCreated` re-add is wired but
   was not triggered).
5. **Multi-monitor / mixed-DPI** behaviour of either path (single 200 % display here).
6. `windows-reactor` with more than one window, popups/`ContentDialog`, drag & drop,
   and its own `feature = "test"` harness (the crate ships component/pump tests, which is
   a good sign but says nothing about our usage).
