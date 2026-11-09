# wsecret — v1 engineering contract

Windows 11 secret store in Rust: keeps the *principles and the file format* of
[angt/secret](https://github.com/angt/secret) (single public-shareable store file, encrypted names,
no configuration, native TOTP, deterministic derived passwords) and adds what Windows needs:
native SSH-key custody (keys go to the OpenSSH agent, never to disk) and a real UI.

**Every agent working on this repo must read this file first, then `docs/`.**

---

## 1. Non-negotiables (parity contract)

Drift from `angt/secret` is a defect unless listed in `docs/DEVIATIONS.md` with a justification
that says *why it was an absolute necessity*. The store format is the hard part: a `wsecret` store
must open in the upstream Linux binary and vice versa.

### 1.1 Store file

A flat sequence of 512-byte blocks. No header/footer counts, no metadata block.

```
block 0 (plaintext header, 512 B):
  [0]       version          = 0
  [1..33]   master key       32 B random, PLAINTEXT (this is what makes the file shareable)
  [33..41]  opslimit         u64 LE, default 100000 (init argument)
  [41..512] zero
block N (encrypted entry, 512 B):
  [0..36]   secretbox header: 20 B SIV + 16 B MAC
  [36..512] ciphertext       = 476 B plaintext
plaintext (476 B):
  [0..2]    secret length    u16 LE
  [2..]     key (UTF-8, no NUL) + NUL + secret bytes + random filler to 476
```

* Encrypt: `secretbox(msg_id = 0, ctx = "SECRET")` with the store key.
* Store key: `pwhash_deterministic(32, passphrase, ctx = "MASTER", master_key = header[1..33],
  opslimit = header[33..41], memlimit = 0, threads = 1)`.
* Contexts are the 8-byte NUL-padded strings `"MASTER"`, `"SECRET"`, `"PASSWD"`.
* Deletion = rename key to `DELETED:*`; **the first `DELETED:` slot is reused** by the next write.
* Undecryptable entries are skipped silently; no whole-file integrity (upstream behaviour).
* Key rules: non-empty, ≤ 255 bytes, **no byte ≤ `' '`** (so no spaces, no control chars).

### 1.2 Behaviour that must be preserved

* `pass KEY [SUBKEY…]`: chain `pwhash_deterministic(32, arg, ctx = "PASSWD", key = previous)`
  starting from the store key.
* Printable mapping: keep a random byte only if `b < 188`, emit `'!' + b % 94`, stop at 25 chars.
  **Known upstream quirk to keep: for `pass`, 32 input bytes often yield < 25 characters**
  (verified: `me5@domain.com` → 20 chars). Fixing this would change users' derived passwords.
* TOTP: hand-rolled SHA-1, 30 s step, 6 digits, selected when the *key name contains* `totp32`
  (base32) or `totp` (raw). No new crypto crates for this.
* Empty interactive input aborts with exit code 0; `argz`-style errors exit 255.
* `update` with empty stdin keeps the previous secret length/content.

### 1.3 Crypto

Only libhydrogen and the `angt/secret` 0.21 shared primitives, via `crates/hydrogen-sys`
(vendored C: libhydrogen `6c58976`, secret `bc582b032b4c3b9420968936f251ba4d89bd3403`).
Golden value that must keep passing:
`master = 00..1f`, `opslimit = 10000`, `"correct horse battery staple"` →
`8bf57b3e8a755a10ac458f932aaacbfd0d5dc2c5c18ac973cbe6bf3f5722af96`.

---

## 2. v1 scope

| Crate | Responsibility | Status |
|---|---|---|
| `crates/hydrogen-sys` | vendored libhydrogen + angt/secret 0.21 shared primitives, safe serialized FFI | pinned native boundary |
| `crates/wsecret-core` | store format, entry codec, key derivation, name rules, TOTP, zeroizing buffers | implement |
| `crates/wsecret-ssh` | SSH agent client (named pipe), OpenSSH wire/container format, key generation | implement |
| `crates/wsecret-ops` | store reads + the verified-clear clipboard shared by the two binaries (`DEVIATIONS.md` D25) | implement |
| `crates/wsecret-session` | logon helper: unlock, push keys, watch session, evict; Win32 tray + quick-copy flyout (`DEVIATIONS.md` D24) | later wave |
| `crates/wsecret-app` | WinUI 3 UI (Rust) | implemented — monochrome minimal shell (`docs/DEVIATIONS.md` D22) |
| `crates/wsecret-import` | 1Password `.1pux` import: hand-written ZIP + DEFLATE reader and the item mapping (`DEVIATIONS.md` D27/D28) | implemented |
| `crates/wsecret-cli` | command surface (`init list show dump new set renew update pass version ssh import …`) | later wave |

Out of scope for v1: browser integration, password autofill, cloud sync, macOS/Linux polish
(the core must stay portable, but only Windows is tested).

### 2.1 UI stack decision (settled, from `docs/UI-STACK.md`)

* App window: `windows-reactor = "=0.100.0"` (WinUI 3), pinned exactly, **only** under
  `crates/wsecret-app/src/ui/`. Requires Windows App Runtime 2.4+ (present on this machine).
* Tray + logon helper: raw Win32, **zero dependencies**, in `crates/wsecret-session` — never link a
  UI toolkit into the process that holds key material.
* Never add the `windows` crate: it pulls `windows-core` 0.62 alongside 0.100.
* Mica does not paint on raw Win32 here (measured), so it is a WinUI-only feature; Win32 windows
  get the dark caption + rounded corners fallback.
* Anything showing a secret must call `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)`;
  for WinUI reach the HWND via `FindWindowW(L"WinUIDesktopWin32WindowClass")`.

---

## 3. Security rules (review gate)

These are enforced by review, not just by lint:

1. **Never log, `Display`, `Debug` or `panic!` with secret bytes.** `Debug` for any type holding key
   material must print a redaction.
2. Secret buffers are zeroized on drop (`Zeroizing`-style wrapper around `hydrogen_sys::memzero`).
3. Comparisons of secrets/tags go through `hydrogen_sys::equal` (constant time). No `==` on key material.
4. No temp files, no writing plaintext keys, no shelling out to `ssh-keygen`/`ssh-add`.
5. `unsafe` only in `hydrogen-sys` and in `wsecret-core::sys` (Win32 calls), each block with a
   `// SAFETY:` comment stating the invariant. `#![forbid(unsafe_code)]` everywhere else.
6. No `unwrap`/`expect`/`panic!` on any path reachable from user input (workspace lints deny them;
   tests may opt out locally with `#[allow]`).
7. Error messages must be actionable and leak nothing (no key names, no ciphertext, no lengths of
   secrets beyond what upstream prints).
8. File access: the store must be opened with no sharing for writes and byte-range locked
   (`LockFileEx`) around a 512-byte write.
9. New dependencies require a `docs/DEVIATIONS.md` entry with the reason, the version and why a
   hand-rolled alternative was rejected.

---

## 4. Correctness, performance, tests

* Every module ships unit tests. `cargo test --workspace` must be green.
* `cargo clippy --workspace --all-targets -- -D warnings` and `cargo fmt --all --check` must pass.
* Tests must not depend on the network or on the user's real secrets. Live integrations (the SSH
  agent) must be written so they add exactly one clearly-named key and remove it in a `Drop` guard,
  and skip with a printed reason if the agent is unavailable.
* Performance targets (release profile, asserted in tests where practical):
  * open + verify a 1 000-entry store: **< 50 ms**
  * single entry encrypt/decrypt: **< 1 ms**
  * SSH agent add or remove round-trip: **< 20 ms**
* No `Vec` churn per entry when scanning; reuse one 512-byte buffer.

---

## 5. Documented deviations already agreed

Recorded in `docs/DEVIATIONS.md`; agents must not add new ones without clearing them with the
orchestrator.

1. The POSIX `agent` command is **replaced** by Windows SSH-key custody
   (`docs/SSH-ON-WINDOWS.md`): no `socketpair`, no `exec`, no trusted-zone concept.
2. SSH keys are pushed into the Windows OpenSSH agent (`\\.\pipe\openssh-ssh-agent`) and evicted on
   lock/logoff/idle, because the Windows agent supports **no** `ADD_ID_CONSTRAINED` (verified).
3. Unlock tiers: Windows Hello (`KeyCredentialManager`, TPM-bound) → DPAPI (silent) → passphrase
   (upstream behaviour, kept).
4. No `prctl(PR_SET_DUMPABLE, 0)` equivalent: mitigated with DACL + `WerRegisterExcludedMemoryBlock`
   + `VirtualLock`, documented as a weaker guarantee.
5. `list NEEDLE` uses ASCII case folding instead of locale-dependent `strcasestr`.
6. A UI exists at all — upstream is CLI-only. It is an additional binary, never a fork of the logic.

---

## 6. Working agreements for agents

* Stay inside your assigned crate. Never edit `crates/hydrogen-sys`, other agents' crates, or
  `upstream/` (read-only reference).
* No `git` commands (the orchestrator commits). No publishing.
* Prefer std over crates; if a crate is truly needed, justify it in `docs/DEVIATIONS.md`.
* Windows-first: `cfg!(windows)` paths may use raw Win32 `extern "system"` declarations; keep a
  non-Windows fallback that returns a clear `Unsupported` error rather than failing to compile.
* Model routing for waves is fixed by `docs/MODEL-ROLES.md`: **MiMo-V2.6-Pro-RL for coding,
  DeepSeek-V4.1-Flash-1017 for security review/investigation, Kimi K3 as judge**. The author and the
  auditor of a change must never be the same model.
* Report back: what you built, test names + counts, clippy/fmt status, anything you deliberately
  left out, and any new deviation.

### 6.1 Automation rule (learned the hard way)

`wsecret` prompts on `CONIN$` — the Windows equivalent of upstream's `/dev/tty` — so in a script or
an agent shell there is nobody to type and the process **blocks forever**. Two agents lost ~1 hour
to this. Every non-interactive invocation must be:

```bash
export SECRET_NO_CONSOLE=1                      # prompt state comes from stdin
timeout 30 ./target/release/wsecret.exe list < /dev/null      # explicit stdin + timeout
printf 'pass
' | timeout 30 ./target/release/wsecret.exe show key   # when a passphrase is needed
```

* always set `SECRET_NO_CONSOLE=1`, always give stdin explicitly, always wrap in `timeout`;
* a fresh store's first `set` needs **three** lines (passphrase, confirmation, secret);
* binaries that keep running by design (`wsecret-session` tray, `wsecret-app` window) must be run
  with `--no-tray --once` / `--smoke` and a `timeout`, and the process must be confirmed gone;
* `scripts/smoke.sh` is the reference run: copy its pattern instead of inventing a new one;
* if a command hangs, kill the *whole* `bash -c` tree, not just the child, or the script simply
  advances to the next blocking command.
