# Deviations from angt/secret

Each entry: what changed, why it was an absolute necessity, and what would break without it.

## D1 — `agent` command replaced by Windows SSH-key custody
Upstream keeps a trusted zone by handing the store key to a `socketpair` datagram that only
descendants of `exec`'d shell can peek. Windows has no `exec`, no `socketpair`, and no
`PR_SET_DUMPABLE` equivalent, so the mechanism cannot be translated — it can only be replaced.
Replacement: keys are pushed into the native OpenSSH agent and evicted on lock/logoff/idle.
Impact: no `secret agent CMD`; store format, crypto and every other command are unchanged.
See `SSH-ON-WINDOWS.md`.

## D2 — No constrained agent keys (platform limitation)
The Windows OpenSSH agent rejects `SSH2_AGENTC_ADD_ID_CONSTRAINED` (verified on Win11 28000), so
no lifetime and no per-use confirmation can be attached. wsecret therefore owns the lifecycle
itself: it is the only component that can evict.

## D3 — Unlock tiers (Windows Hello / DPAPI) in addition to passphrase
Upstream derives the store key straight from a passphrase. For a logon-time product that is
unusable, so two Windows-native wrappers exist around the same store key. The passphrase path is
retained for portability and parity; the store format is identical in all three cases.

## D4 — No `PR_SET_DUMPABLE` equivalent
Windows offers no per-process "not dumpable" switch. Mitigations (process DACL denying
`PROCESS_VM_READ`, `WerRegisterExcludedMemoryBlock`, `VirtualLock`) are best effort. Documented as
a weaker guarantee rather than silently dropped.

## D5 — ASCII case folding in `list NEEDLE`
`strcasestr` is locale-dependent; the Rust port folds ASCII only so behaviour is deterministic.
Non-ASCII needles may match differently from glibc.

## D6 — A UI exists
Upstream is CLI-only. The UI is an additional binary that calls the same core library; it never
reimplements logic and never holds key material in the same process as the UI toolkit.

## D7 — `ed25519-dalek` (feature `keygen`, optional)
Generating SSH keys in-process is required by "no plaintext key on disk" (shelling out to
`ssh-keygen` writes files by design). Hand-rolling Ed25519 is unacceptable in a security tool, so
the audited pure-Rust implementation is used, behind an optional feature. Parsing/serialisation of
OpenSSH containers stays hand-written (no crate).

## D8 — UI dependencies: `windows-reactor =0.100.0` (WinUI 3) for the window, raw Win32 for the tray
Upstream has no GUI. v1 ships one, and the spike proved `windows-reactor` 0.100 builds and paints
here (1.61 MiB `dist` exe, Mica works, `WDA_EXCLUDEFROMCAPTURE` works via
`FindWindowW(L"WinUIDesktopWin32WindowClass")`) — but it requires the **Windows App Runtime 2.4+**
at runtime, has no tray API, and exposes no `HWND`. Therefore: WinUI 3 only inside
`crates/wsecret-app/src/ui/`, pinned exactly; the tray and the headless helper
(`crates/wsecret-session`) stay dependency-free raw Win32. The `windows` crate must never enter
the graph (it would pull `windows-core` 0.62 next to 0.100). Evidence: `docs/UI-STACK.md`.

## D9 — `unsafe` allowed in `wsecret-session::sys` and `wsecret-app::sys`
Win32 tray (`Shell_NotifyIconW`), session notifications (`WTSRegisterSessionNotification`),
DPAPI/Hello unlock and `SetWindowDisplayAffinity` have no std equivalent. Confined to per-crate
`sys` modules with `// SAFETY:` comments; crate roots keep `#![deny(unsafe_code)]` and allow it
only there, exactly as `wsecret-core` does today.
