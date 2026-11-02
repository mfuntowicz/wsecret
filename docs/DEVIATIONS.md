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
