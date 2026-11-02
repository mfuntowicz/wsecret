# Feasibility: `secret` for Windows in Rust

Analysis of recreating https://github.com/angt/secret — same features, same principles — as a
Windows-native Rust tool, plus an assessment of the suggested UI stack
(microsoft/windows-rs#4483).

Reference source: `upstream/` (secret `0.19`, 828 LOC C + vendored `libhydrogen` + `argz`).

---

## 1. Verdict

| Scope | Verdict | Confidence |
|---|---|---|
| CLI, 100% feature + **file-format** parity, pure Rust | **Feasible, ~3 weeks** | High |
| Passphrase prompt / tty behaviour on Windows | Feasible, minor UX deviations | High |
| `agent` (trusted zone) | Feasible, but **the architecture must change** | Medium |
| Anti-dump / anti-debug (`prctl(PR_SET_DUMPABLE,0)`) | **No equivalent** — partial mitigation only | Low |
| UI with windows-reactor (WinUI 3) | Feasible, but **wrong fit for this project** | Medium |
| UI with raw Win32 (`windows` 0.62) | Feasible, small | High |

**Recommendation:** build the CLI first and treat byte-identical store compatibility as the
headline feature (a Windows `secret` that shares `~/.secret` with the same user's WSL/macOS/Linux
copy is the real win). Ship the UI — if at all — as a separate optional binary, and **not** on
WinUI 3.

---

## 2. What the original actually is

Small enough to port deliberately rather than reimplement loosely.

| Piece | Size | Notes |
|---|---|---|
| `secret.c` | 828 LOC | all logic, incl. hand-rolled SHA-1/TOTP and base32 |
| `libhydrogen` | ~2.6k LOC C | **only** used for: Gimli permutation, `hydro_secretbox`, `hydro_pwhash`, `hydro_random_buf`, `hydro_memzero/equal` |
| `argz` | 294 LOC | argv command dispatch + the tab-completion protocol |

11 commands: `init list show dump new set renew update pass agent version`, plus the `help`
pseudo-command.

### 2.1 Store format (must be reproduced byte-for-byte)

The store is **not** a record file with a private header block — it is a flat sequence of
512-byte blocks, encrypted individually:

```
block 0   : header (plaintext, 512 B)
              [0]      version = 0
              [1..33]  master key (32 B, random)      <-- plaintext, by design ("shareable")
              [33..41] opslimit (u64 LE, default 10000)
              [41..]   zero
block 1..n: entry (512 B encrypted)
              [0..20]   secretbox SIV (20 B)
              [20..36]  secretbox MAC (16 B)
              [36..]    ciphertext (476 B) = u16 LE secret length
                                          + key (UTF-8) + '\0'
                                          + secret
                                          + random filler
```

* 1 secret = 1 block. Max key 255 B; `key + secret + 1 <= 474`.
* Encrypted with `hydro_secretbox(msg_id = 0, ctx = "SECRET")`.
* Store key = `hydro_pwhash_deterministic(len 32, passphrase, ctx="MASTER",
  master_key=header[1..33], opslimit=header.opslimit, memlimit=0, threads=1)`.
* `pass KEY [SUBKEY...]` chains the same pwhash with `ctx="PASSWD"` over each argument, starting
  from the store key.
* Deletion is by renaming to `DELETED:...`; the first such slot is reused on the next `set/new`.
* No whole-file integrity: an attacker with write access can drop, reorder or roll back blocks
  (each is authenticated individually; undecryptable blocks are silently skipped).

**Consequence:** a faithful port is file-compatible in both directions, so a Windows store can be
opened on Linux and vice versa. This is the single strongest argument for exact parity over a
"modernised" format.

### 2.2 The crypto is very portable — the port is smaller than it looks

`hydro_pwhash_deterministic` is only ~120 lines of real work: a Gimli-hash/KMAC absorb of
`(passwd_len, passwd, salt(zeros), alg, threads, memlimit, h_len)` keyed with the header master
key, then `opslimit` Gimli permutations with a zeroed rate and a LE counter, output taken from the
capacity. `hydro_secretbox` is a SIV construction over the same permutation
(`impl/secretbox.h`, 236 LOC; `gimli-core/portable.h`, 39 LOC; `impl/hash.h`, 142 LOC).

So a **pure-Rust, zero-dependency port is realistically 500–700 LOC** for
Gimli + KMAC + secretbox + pwhash — feasible, but not the chosen route.

**Decision (see `WINDOWS-MAPPING.md` §0): all logic in Rust, libhydrogen kept as the single C
primitive behind a thin home-grown `-sys` binding** (~40 lines, `cc` + `extern "C"`, submodule
pinned by commit). This is the most faithful translation of the upstream principle "depends only
on libhydrogen", and it is verified working under MSVC in `spike/hydro-spike`.

Two findings that shape this:

* the high-level `libhydrogen` crate has **no `pwhash` module**, so it cannot derive the store
  key or implement `pass` — the `-sys` layer is mandatory;
* `libhydrogen-sys` 0.9.5 additionally requires **bindgen → libclang** at build time, which is a
  heavy prerequisite (and is absent on this machine), so vendoring our own 40-line binding is
  preferable. Its vendored C is cryptographically identical to the submodule anyway.

Keep the primitive behind a trait so a pure-Rust port remains a swap, not a rewrite.

---

## 3. The UI question (microsoft/windows-rs#4483)

**The issue you linked is not a UI proposal — it is the "Rust for Windows – May 2026" newsletter.**
The UI story inside it is the announcement of **`windows-reactor`**: a declarative WinUI 3 library
for Rust. Three findings matter:

1. **It exists and is published** — `windows-reactor` 0.100.0 (2026-09-03), plus the `0.100`
   split-out crates (`windows-core`, `windows-future`, `windows-time`, `windows-reference`).
2. **The API is not what the newsletter describes.** The newsletter advertises the hooks model
   (`use_state`, `use_effect`, …). The published 0.100 README shows an Elm-style
   `Component { type Input; type Message; update(); view() -> View }` model with
   `App::run_component::<T>(())`. It is pre-1.0 and already churned once between announcement and
   release.
3. **It is WinUI 3**, so it inherits the Windows App SDK prerequisite (the newsletter states
   Windows App SDK *2.0.1+ runtime*), MSIX/bootstrapper deployment concerns, and a ~100 MB working
   set.

That last point collides head-on with the project's stated principles ("requires only one file",
"no configuration, no directory", "small, simple, auditable"). A GUI also *weakens the threat
model* the tool is built around: clipboard exposure, screen capture, focus stealing, and a much
larger attack surface (WinUI, XAML, COM) than a 828-line C program.

**My recommendation, in order of preference:**

1. **CLI only, feature-complete.** This is what makes the tool trustworthy and scriptable
   (`secret show x | pbcopy`-style pipelines are the point).
2. **If a GUI is genuinely wanted:** a separate ~200–400 LOC binary using raw Win32 via
   `windows` 0.62 (`TaskDialogIndirect` for the passphrase prompt, a small list window,
   clipboard with auto-clear). Single self-contained `.exe`, no runtime, no MSIX, ~300 KB. This
   delivers 90 % of the perceived value of a GUI at 5 % of the risk.
3. **`windows-reactor`** only if you specifically want the declarative model for a rich UI, and
   accept the Windows App SDK dependency and pre-1.0 churn. Isolate it completely: the UI must be
   a *client* of the core library, never a fork of the logic.

---

## 4. Platform mapping (POSIX → Windows)

| Original | Windows approach | Difficulty |
|---|---|---|
| `/dev/tty` for prompts | `CONIN$` / `CONOUT$` via `CreateFileW` (works when stdio is redirected, same as `/dev/tty`) | Easy |
| `flock`/`fcntl` on tty to serialise prompts | open `CONIN$` with `dwShareMode = 0` (exclusive) | Easy |
| `termios` echo off | `SetConsoleMode(~ENABLE_ECHO_INPUT)` | Easy |
| `fcntl(F_SETLK)` per-entry write lock | `LockFileEx` with explicit `OVERLAPPED` offset (mandatory, so slightly stronger) | Easy |
| `isatty(1)` gating of trailing `\n` and of `show`'s fallback | `std::io::IsTerminal` (`GetConsoleMode`) — **note:** MSYS2/mintty and some CI wrappers report *false*, which changes output bytes | Medium |
| `open(..., O_CREAT\|O_EXCL, 0600)` | `CREATE_NEW`; profile ACLs already restrict to the user (+SYSTEM/Administrators) | Easy |
| `$HOME/.secret`, `$SECRET_STORE` | `%USERPROFILE%\.secret`, keep `SECRET_STORE` (identical semantics) | Easy |
| `argv` as UTF-8 bytes | Win32 argv is UTF-16 → convert to UTF-8; keep keys as UTF-8 bytes on the wire (keeps stores interchangeable) | Medium |
| `strcasestr` for `list NEEDLE` | ASCII-only case folding (deterministic; `strcasestr` is locale-dependent, so this is a *fix*, but it is a behavioural difference) | Easy |
| `SIG*` handlers set to no-ops | `SetConsoleCtrlHandler(TRUE)` / ignore Ctrl-C during prompts | Easy |
| `hydro_random_buf` | `BCryptGenRandom` (one hand-written `extern "system"` binding ⇒ still zero crates) or `getrandom` | Easy |
| `prctl(PR_SET_DUMPABLE, 0)` | **no equivalent.** Partial: deny `PROCESS_VM_READ` in the process DACL, `WerRegisterExcludedMemoryBlock` (keeps the key out of WER dump files), `VirtualLock` (keeps it out of the pagefile) | **Hard / partial** |

### 4.1 The `agent` command needs a redesign — this is the main architectural risk

The Linux agent works by `execvp("<shell>")` after pushing the key struct into a
`socketpair(AF_UNIX, SOCK_DGRAM)` datagram that descendants pick up with
`MSG_PEEK|MSG_DONTWAIT` (peek ⇒ the key is never consumed, so sibling processes can read it too).
The child validates the first 41 header bytes against the store to bind the key to the file.

Three Windows problems, in increasing order of nastiness:

1. **No `exec`.** The parent cannot be replaced by the shell, so it either stays resident or exits
   after spawning the shell.
2. **No `socketpair()`.** `AF_UNIX` exists (Win10 1803+) but there is no `socketpair` API and
   `MSG_PEEK` on `SOCK_DGRAM` AF_UNIX has no documented guarantee. Use an **inheritable file
   mapping** (`CreateFileMapping(INVALID_HANDLE_VALUE, …, PAGE_READONLY)`, handle marked
   inheritable, handle value passed in `SECRET_AGENT`) — every descendant can map the same bytes,
   which reproduces the "peek, don't consume" semantics exactly.
3. **Handle inheritance is a footgun.** `std::process::Command` always spawns with
   `bInheritHandles = TRUE` (verified in `library/std/src/sys/process/windows.rs`), and std's own
   comment points at the classic race (KB315939): an inheritable handle can be picked up by *any*
   process spawned concurrently by *any* thread of the shell. To be safe the agent must call
   `CreateProcessW` itself with `STARTUPINFOEX` +
   `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` so only the intended handle is transferred.

Two viable designs:

* **A — parity (recommended):** `secret agent` creates the inheritable section, spawns the shell
  with an explicit handle list, sets `SECRET_AGENT`, and **exits**. No resident process, semantics
  identical to Linux, including "any descendant can read it".
* **B — supervisor:** the agent stays resident and serves key requests over the pipe. The key then
  lives in *one* process instead of every descendant's address space (strictly better security),
  but it is a real background process — a deviation from the original principles, and a taskkill
  away from breaking the session.

Note the honest caveat either way: the original's claim "trusts subprocesses, not all processes of
the same user" is weaker in practice than it reads (on Linux a same-UID process can reach
`/proc/<shell>/fd/N`). Windows does not let us do better without a separate low-privilege account
or AppContainer, which would break the "no configuration" principle.

---

## 5. What "exactly the same features" requires — including the undocumented bits

These are behavioural details that must be preserved, and are easy to lose in a rewrite:

* **Completion protocol** (`argz`): the shell glue runs `secret <cmd> help` with stdout piped and
  reads candidate lines; the special tokens `CMD`, `DIR`, `FILE` mean "let the shell expand".
  `secret init help` prints the default `opslimit`. On Windows the glue is
  `Register-ArgumentCompleter` in PowerShell (and optionally `bash`/`zsh` glue for Git Bash, which
  can reuse the upstream scripts nearly verbatim). The *binary* side is platform independent —
  good news.
* `secret` with no arguments prints the command list (`argz_print`), not "usage error".
* `argc`/exit codes: `argz_main` returns `argc - a`; negative results are passed to `exit()`
  (⇒ 255), empty input calls `s_exit(0)`.
* `update` with empty input keeps the previous secret (`slen` from the old entry).
* Piped input is **not** newline-trimmed; interactive input is (exactly one trailing `\n` removed).
* Keys reject bytes `<= ' '` (so spaces are illegal inside keys) and are capped at 255 bytes.
* Passphrase confirmation logic: "No secrets stored with this passphrase. Please, retype it to
  confirm:" only when nothing decrypted and the store is not empty.
* `totp` / `totp32` are selected by *substring of the key name*, not by an explicit flag.
* **Known quirk to preserve:** `s_normalize_and_show` keeps a random byte only when `b < 188` and
  maps it with `mod 94`. For `new` (512 random bytes) this always yields 25 chars, but for `pass`
  (32 bytes) the expected yield is ~23.5, so **`secret pass` sometimes prints fewer than 25
  characters**. Fixing this would change every user's derived passwords — preserve it, and document
  it. (The modulo has no bias: 188 = 2 × 94.)

---

## 6. Effort estimate

One experienced Rust dev, CLI only:

| Phase | Work | Days |
|---|---|---|
| 0 | Build the reference in WSL; golden fixtures (store files + stdout/stderr/exit codes for a scripted scenario) | 0.5–1 |
| 1 | Gimli + KMAC + secretbox + pwhash port; byte-identical round-trip against fixtures | 2–4 |
| 2 | Store I/O (512-byte blocks, header, slot reuse, locking) + all 11 commands | 3–5 |
| 3 | Windows tty/passphrase path (`CONIN$`, echo off, exclusive open), stdin/pipe semantics | 2–3 |
| 4 | `agent` via inheritable section + `CreateProcessW`/handle list | 2–4 |
| 5 | Completion (PowerShell + Git Bash), `help` protocol, packaging, CI | 1–2 |
| 6 | Hardening: WER exclusion, DACL, `VirtualLock`, zeroize-on-exit | 1–2 |
| — | **Total** | **11–21 (≈3 weeks)** |

Optional GUI: +3–5 days (Win32 dialog), +8–15 days (windows-reactor, incl. Windows App SDK
packaging and API churn). Bonus that is nearly free: `wasm32-wasip1` build, matching the upstream
`secret.wasm` artefact.

Binary size: with `opt-level = "z"`, `lto = true`, `panic = "abort"`, `strip = true` and zero
crates, expect ~200–400 KB — comparable to the original and far below the ~3 MB WinUI binary the
newsletter touts.

---

## 7. Risks, ranked

| # | Risk | Impact | Mitigation |
|---|---|---|---|
| 1 | Crypto not byte-identical → silent data loss on existing stores | Critical | Bind the pinned libhydrogen submodule (no reimplementation); assert derivation goldens (`8bf57b3e…`) and two-way store interop; ship a `secret verify` self-check |
| 1b | Hand-written `extern "C"` prototypes silently wrong (`hydro_equal`→`bool`, `hydro_random_buf`→`void`) | High | Generate once with bindgen, commit the output, CI-check signatures against `hydrogen.h` |
| 2 | `agent` handle inheritance leaks the key to unrelated processes (KB315939 race) | High | Raw `CreateProcessW` + `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`; never `std::process::Command` |
| 3 | No `PR_SET_DUMPABLE` equivalent; EDR/DLL injection can read the key | High | Document the weaker guarantee; DACL deny `PROCESS_VM_READ` + `WerRegisterExcludedMemoryBlock` + `VirtualLock`; consider design B |
| 4 | Terminal edge cases (mintty, ConPTY, redirected stdio) change output bytes | Medium | Reuse `IsTerminal` faithfully; snapshot tests for tty vs pipe |
| 5 | UTF-16 argv vs UTF-8 keys | Medium | Convert at the boundary; test non-ASCII keys against a Linux-written store |
| 6 | `strcasestr` locale dependence | Low | ASCII folding, documented as a deviation |
| 7 | UI stack churn (pre-1.0) + Windows App SDK runtime | Medium (GUI only) | Keep UI a thin client of the core lib; prefer Win32 |

---

## 8. Recommended shape

```
wsecrets/
  crates/
    hydrogen-sys/    # ~40 LOC: cc build of vendored libhydrogen + reviewed extern "C" decls
    secret-core/     # store format, entry codec, key derivation; logic 100% Rust
    secret-cli/      # argv dispatch (argz port), tty prompts, agent, completion protocol
    secret-agent/    # (optional, design B only) resident key supervisor
    secret-gui/      # (optional) Win32 or windows-reactor client, never contains logic
  tests/fixtures/    # goldens generated from the Linux reference
```

Principles preserved: one file (`%USERPROFILE%\.secret`), no config, no directory, names
encrypted, deterministic `pass`, native TOTP, a trusted zone, and — now — a cross-OS store.

Deliberately **not** in scope for v1 (each is a principle change, not a port detail): Windows
Hello/DPAPI unlock, cloud sync, a tray daemon, an authenticated whole-file manifest.

---

## 9. Suggested next step

Before writing product code, build the oracle: in WSL (Ubuntu is installed here), compile
`upstream/` with `make`, run a scripted scenario (init → set/new → totp → pass → update →
DELETED slot reuse → list/needle → piped round-trip), and capture the store bytes plus
stdout/stderr/exit codes as fixtures. Everything after that is measurable progress toward
"exactly the same", and phase 1 becomes a red/green loop against real data.
