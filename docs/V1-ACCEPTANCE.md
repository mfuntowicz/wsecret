# v1 acceptance criteria (definition of "solid")

The graph loop stops when **all** of the following hold, and two consecutive review rounds produce
zero BLOCKER / MAJOR / HIGH findings.

## 1. Functional

| # | Criterion | How it is proven |
|---|---|---|
| F1 | `init list show dump new set renew update pass version` behave like upstream (same output bytes, same exit codes, same `help` protocol) | CLI integration tests + a side-by-side transcript against the upstream binary |
| F2 | A real store written by the Linux/upstream binary opens here and vice versa | fixture store checked in under `tests/fixtures/`, exercised by a test |
| F3 | `ssh gen / import / load / status / unload / export` work against the live Windows agent | live integration test (adds one `wsecret-selftest-*` key, removes it in a `Drop` guard) |
| F4 | Keys are never written to disk in cleartext, ever | code audit of every write path + a test that greps the process for temp-file creation is not enough: the security round must sign off |
| F5 | Session helper: unlock at logon, push keys, evict on lock/logoff/idle | manual runbook in `docs/RUNBOOK.md` + `WTS_SESSION_*` handling tests where possible |
| F6 | Tray icon with state (locked/unlocked/keys loaded) and menu actions | manual + spike-proven `Shell_NotifyIconW` path |
| F7 | UI window: vault list, reveal gated, copy gated, screenshot protection on | manual checklist; `WDA_EXCLUDEFROMCAPTURE` asserted by a PrintWindow test |
| F8 | Unlock tiers: passphrase (parity), DPAPI (silent), Windows Hello | each independently testable; Hello falls back cleanly when unavailable |

## 2. Parity guardrails (non-negotiable, PROJECT.md §1)

* 512-byte blocks, 476-byte plaintext, header layout, contexts `MASTER`/`SECRET`/`PASSWD`,
  `msg_id = 0`, `memlimit = 0`, `threads = 1`.
* `pass` printable mapping **including** the <25-character quirk.
* `DELETED:` first-slot reuse; undecryptable entries skipped, never fatal.
* The golden derivation value `8bf57b3e…022af96` keeps passing.
* Any additional deviation has a `docs/DEVIATIONS.md` entry stating why it was *necessary*.

## 3. Security gates

| # | Gate |
|---|---|
| S1 | No open CRITICAL/HIGH finding. |
| S2 | Every MEDIUM either fixed or explicitly accepted with a written rationale and a user-visible note. |
| S3 | Untrusted-input paths (store file, SSH container, agent replies) are fuzz-smoke-tested: no panic, no over-allocation, no hang. |
| S4 | `opslimit` from the header is bounded before use (DoS guard) while still accepting upstream stores. |
| S5 | All secret material zeroized on drop; no secrets in `Debug`/`Display`/errors/logs; constant-time compares. |
| S6 | Residual risks documented in the README in plain language: same-user malware can use the agent silently, the agent holds plaintext keys in a SYSTEM process, pagefile/hiberfil caveat, single-user assumption for the keystore ACL. |

## 4. Quality gates

* `cargo test --workspace` and `cargo test --workspace --release` green.
* `cargo clippy --workspace --all-targets -- -D warnings` clean.
* `cargo fmt --all --check` clean.
* No `unwrap`/`expect`/`panic!` outside tests and `sys` FFI shims.
* `unsafe` only in `sys` modules, each block with `// SAFETY:`.

## 5. Performance budget (release, measured in tests)

| Operation | Budget | Current |
|---|---|---|
| unlock + scan 1 000 entries | < 50 ms | 8.35 ms |
| single entry encrypt + decrypt | < 1 ms | 21.5 µs |
| SSH agent add or remove | < 20 ms | 1.4–2.6 ms |
| app window start-to-paint | < 400 ms | 171–254 ms (WinUI, measured) |
| `dist` exe sizes | session/tray < 300 KB, app < 3 MB | 120 KB / 1.61 MiB (spike) |
