# `wsecret`: Linux → Windows feature mapping

Companion to `FEASIBILITY.md`. Assumes the decision: **all logic in Rust**, with vendored
**libhydrogen** kept as the single C primitive behind a thin `-sys` binding.

Reference: `upstream/secret.c` @ 0.19 (828 LOC), `upstream/libhydrogen` @ `6c58976`,
`upstream/argz` @ `9aeb9e0`.

Legend: **P** = byte-exact parity possible · **A** = approximates, documented deviation ·
**X** = no equivalent, needs a design change or an explicit documented downgrade.

---

## 0. Decision check: is the libhydrogen binding route OK?

**Yes — but with three findings from actually trying it.**

### 0.1 The high-level `libhydrogen` crate cannot do this job

`libhydrogen` 0.4.7 (the "hydrogen-rs" crate) exposes: `errors, hash, kdf, kx, random,
secretbox, sign, utils, version`. **There is no `pwhash` module at all.**
`hydro_pwhash_deterministic` is the single primitive that produces the store key *and* every
`secret pass` value, so the high-level crate is insufficient — you must bind `-sys` regardless.

### 0.2 `libhydrogen-sys` 0.9.5 works but drags in bindgen → libclang

Its `build.rs` runs `cc` **and** `bindgen 0.71`. bindgen needs `libclang.dll` on the build
machine; it is not present here (no LLVM install, no `LIBCLANG_PATH`), so the crate fails to
build out of the box on this machine. That is an unpleasant prerequisite for every contributor
and CI runner, and it adds ~20 build dependencies to a project whose selling point is
"depends only on libhydrogen".

Its **vendored C is fine**: I diffed it against the upstream submodule — `hydrogen.h`,
`hydrogen.c`, `impl/{core,secretbox,pwhash,hash}.h`, `impl/gimli-core/{,portable}.h` are
identical modulo CRLF, with only three real deltas: CHERIoT `#ifdef`s in `common.h`/`random.h`
and an `out_len == 0` guard in `hash.h`. Cryptographically interchangeable.

### 0.3 Recommended: a ~40-line `hydrogen-sys` of our own

`cc` + `extern "C"` declarations + the submodule pinned by commit. Verified working on this
machine (MSVC 14.51 via `cc`'s auto-discovery, `advapi32` for `RtlGenRandom`):

```rust
// build.rs
cc::Build::new().file("libhydrogen/hydrogen.c").opt_level(3).warnings(false).compile("hydrogen");
println!("cargo:rustc-link-lib=advapi32");   // impl/random/windows.h -> SystemFunction036
```

**Caution learned the hard way** (the spike failed on exactly this): hand-written prototypes go
wrong silently. From `hydrogen.h`:

| function | returns | trap |
|---|---|---|
| `hydro_equal` | `bool` (1 byte) | declaring `-> i32` reads garbage in the upper bits |
| `hydro_random_buf` | `void` | declaring `-> i32` reads an arbitrary register (`17991968` in the spike) |
| `hydro_memzero` | `void` | — |
| `hydro_init`, `hydro_secretbox_*`, `hydro_pwhash_deterministic` | `int` | — |

Mitigation: generate the bindings **once** with bindgen and commit the output (no libclang at
build time), then have a test assert the six signatures against a checked-in C `sizeof`/type
probe. This is cheap and removes the whole class of error.

### 0.4 Verified in the spike (`spike/hydro-spike`, builds + tests green)

* libhydrogen compiles under MSVC through `cc`, no bindgen, no libclang.
* Store key derivation is reproducible. Golden value:
  `master = 00..1f`, `opslimit = 10000`, passphrase `correct horse battery staple` →
  `8bf57b3e8a755a10ac458f932aaacbfd0d5dc2c5c18ac973cbe6bf3f5722af96`
* A 476-byte entry (`u16 LE len`, key, `NUL`, secret, random filler) encrypts to exactly
  **512 bytes** with `ctx="SECRET"`, `msg_id=0`, and round-trips.
* The `pass` quirk is real and frequent: of 40 sample subkeys, ~half produced passwords shorter
  than 25 chars (18–24, e.g. `me5@domain.com` → 20 chars). Reproduce it, do not "fix" it.

Note: ciphertext is **not** reproducible (secretbox draws a random IV), so fixtures must be
one-directional: C-produced store → Rust must open it; Rust-produced store → C must open it.
Only the *derivation* and the *476-byte plaintext layout* are golden values.

### 0.5 Pure Rust as an alternative, kept on the shelf

Porting Gimli + KMAC + secretbox + pwhash is ~500–700 LOC (the pwhash core is ~120). Keep the
primitive behind a trait so this stays a swap, not a rewrite. Not the default because you asked
for libhydrogen, and because "depends only on libhydrogen" *is* the upstream principle.

---

## 1. Process start-up

| # | Linux (`secret.c`) | Semantics | Windows implementation | P/A/X |
|---|---|---|---|---|
| 1.1 | `hydro_init()` | seed CSPRNG, TLS ratchet state | unchanged | **P** |
| 1.2 | `prctl(PR_SET_DUMPABLE, 0)` / `procctl(PROC_TRACE_CTL_DISABLE_EXEC)` / `ptrace(PT_DENY_ATTACH)` | same-user processes cannot read our memory | **no equivalent.** Best effort: (a) `SetSecurityInfo(GetCurrentProcess(), SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, …)` with a DACL denying `PROCESS_VM_READ`/`PROCESS_VM_WRITE` to the user SID and `Everyone`; (b) `WerRegisterExcludedMemoryBlock(ptr, len)` keeps the key out of WER minidumps; (c) `VirtualLock` + `SetProcessWorkingSetSize` keep it out of the pagefile | **X** |
| 1.3 | `sigaction()` no-ops for HUP/INT/QUIT/USR1/USR2/PIPE/ALRM/TERM | survive Ctrl-C and hangups while prompting; writes to a dead pipe fail silently | `SetConsoleCtrlHandler(Some(handler_returning_TRUE), TRUE)` (Ctrl-C/Ctrl-Break ignored). `USR1/USR2/ALRM/HUP` do not exist. Broken pipe surfaces as `ERROR_BROKEN_PIPE`/`ERROR_NO_DATA` on `WriteFile` → ignore, as `s_write` does | **A** |
| 1.4 | `s_set_path()`: `$SECRET_STORE` else `$HOME/.secret` | one file, no config | `SECRET_STORE` else `%USERPROFILE%\.secret` (`env::var_os("USERPROFILE")`). Add `\\?\` prefix for >260-char paths | **P** |
| 1.5 | `hydro_random_buf` | store header master key, entry padding, secretbox IV | unchanged via libhydrogen (`impl/random/windows.h` → `RtlGenRandom`/`advapi32`) | **P** |
| 1.6 | `hydro_memzero`, `s_exit` wipes the whole state struct | key gone from memory at exit | same calls; add `VirtualLock`ed buffers so the wipe is meaningful (otherwise pages may already be swapped) | **A** |
| 1.7 | `time(NULL)` for TOTP | wall clock, 30 s step | `SystemTime::now().duration_since(UNIX_EPOCH).as_secs()` | **P** |

## 2. Store file

| # | Linux | Semantics | Windows | P/A/X |
|---|---|---|---|---|
| 2.1 | `open(path, O_RDWR\|O_CREAT\|O_EXCL, 0600)` | fail if exists; owner-only | `CreateFileW(.., GENERIC_READ\|GENERIC_WRITE, 0, NULL, CREATE_NEW, ..)`. ACLs: profile DACL already restricts to the user (+SYSTEM/Administrators, same as root); optionally tighten with `SetNamedSecurityInfo` | **P** |
| 2.2 | `s_read`/`s_write` loop over `EAGAIN`/`EINTR` + `poll()` | handle partial I/O; 200 ms poll for pipes | `ReadFile`/`WriteFile` with a `while done < len` loop. Anonymous pipes block, so the `poll` timeout is only needed if you keep the "don't hang on empty pipe" behaviour → `PeekNamedPipe` + `WaitForSingleObject(h, 200)` | **A** |
| 2.3 | 512-byte fixed blocks, header block + N entries (`lseek`/`read` sequentially) | format | identical; `File::seek` + `read_exact` | **P** |
| 2.4 | `fcntl(F_SETLK, F_WRLCK, l_len=512)` at the write offset | serialise concurrent writers on one entry | `LockFileEx(h, LOCKFILE_EXCLUSIVE_LOCK\|LOCKFILE_FAIL_IMMEDIATELY, 0, 512, 0, &OVERLAPPED{Offset, OffsetHigh})`. Windows locks are **mandatory**, so a concurrent reader of that range fails instead of reading a torn block — slightly safer, still a deviation to document. Released on close/handle close | **A** |
| 2.5 | seek to the first `DELETED:` slot, else append | slot reuse | identical | **P** |
| 2.6 | `errno` → `strerror` in `Fatal:` messages | user-visible text | `io::Error::raw_os_error()`/`Display`; map `ERROR_FILE_NOT_FOUND`→"doesn't exist", `ERROR_FILE_EXISTS`→"already exists", `ERROR_SHARING_VIOLATION`→"locked" | **A** (wording) |
| 2.7 | no `fsync` | torn 512-byte write on crash = one silently skipped entry | same; **recommend** adding `FlushFileBuffers` on close (a deliberate improvement — changes durability, not format) | **A** |
| 2.8 | `0600` mode | — | add `FILE_ATTRIBUTE_HIDDEN` so Explorer stops showing `%USERPROFILE%\.secret` (cosmetic, opt-out) | — |

## 3. Terminal interaction (the fiddliest area)

| # | Linux | Semantics | Windows | P/A/X |
|---|---|---|---|---|
| 3.1 | `open("/dev/tty", O_RDWR\|O_NOCTTY)` | prompt works even when stdin/stdout are pipes (`secret show x \| …`) | `CreateFileW(L"CONIN$", GENERIC_READ\|GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL)`; output via `CONOUT$` or `WriteConsoleW`. Fallback to stdin when `CONIN$` is unavailable (mintty/MSYS2, some CI wrappers) with a one-line warning | **A** |
| 3.2 | `fcntl(F_SETLKW)` on the tty = blocks until the prompt is free | no interleaved prompts from concurrent invocations | `dwShareMode = 0` on `CONIN$` **is** the lock: a second process fails with `ERROR_SHARING_VIOLATION`. `flock` blocks, so retry-loop every 50–200 ms (`ERROR_SHARING_VIOLATION`) until acquired | **A** |
| 3.3 | `tcsetattr`: clear `ECHO\|ECHONL`, keep `ICANON`, `ICRNL` | passphrase not echoed, line-buffered | `GetConsoleMode` → `SetConsoleMode(mode & !ENABLE_ECHO_INPUT)`, restore in a guard (Drop) so a panic cannot leave the console silent | **P** |
| 3.4 | `read(fd, buf, 128)`, require trailing `\n`, strip exactly one, reject any byte `< ' '` | passphrase/secret validation | `ReadConsoleW` (UTF-16) → strip trailing `\r\n` → UTF-8 bytes → same validation. >128 chars without a newline ⇒ "Input too long!" | **A** |
| 3.5 | `isatty(1)` adds a trailing `\n` and switches `show` to the key-listing fallback | output bytes differ by tty-ness | `std::io::IsTerminal` (`GetConsoleMode`). **Deviation:** MSYS2/mintty and some wrappers report `false`, so piped-style output appears — document it, and offer `SECRET_FORCE_TTY=1` | **A** |
| 3.6 | `isatty(0)` selects `"Secret: "` prompt vs raw stdin read | `echo x \| secret set k` etc. | `stdin().is_terminal()`; when false, read raw bytes from stdin exactly like `s_read(0, …)` (no newline trimming) | **P** |
| 3.7 | writing arbitrary bytes to a terminal | `show`/`dump` of binary secrets | a console handle interprets bytes in the active code page → mangling. Detect console and `SetConsoleOutputCP(CP_UTF8)`; for `dump` recommend redirection. Same limitation as any byte-stream to a console | **A** |

## 4. Argument handling

| # | Linux | Semantics | Windows | P/A/X |
|---|---|---|---|---|
| 4.1 | `argv` = UTF-8 bytes | keys compared as bytes | Win32 gives UTF-16 → convert to UTF-8 (`args_os` + `to_str`, error out on invalid). Keys stay UTF-8 on the wire, so stores stay interchangeable | **A** |
| 4.2 | `argz` dispatch: first token names a command; `help` anywhere prints the group; `argc==1` prints the list | CLI surface | mechanical port (~150 LOC) | **P** |
| 4.3 | `argz_print` columns `"  %-14s  %s\n"` | help layout | identical `format!` | **P** |
| 4.4 | `exit(argz_main(...))`, negatives truncated to 8 bits; empty input → `exit(0)` | exit codes | `argz` returns `-2` for the `help` protocol, so `help` exits **254**; every other negative is 255 (REVIEW-R2 R2-3) | **P** |
| 4.5 | `strcasestr` for `list NEEDLE` | case-insensitive substring | ASCII-only folding (locale-independent). Non-ASCII needles differ from glibc → documented deviation | **A** |

## 5. Commands

| Command | Portability notes |
|---|---|
| `init [opslimit]` | **P** — `CREATE_NEW`, random 32-byte master, LE opslimit |
| `list [needle]` | **P** — see 4.5 |
| `show KEY`, `dump KEY` | **P** — `totp`/`totp32` chosen by substring of the key name; hand-rolled SHA-1/base32 port as-is (~120 LOC, no crates) |
| `new KEY` | **P** — 512 random bytes → 25 printable chars (always 25 here) |
| `set KEY [NEWKEY]` | **P** — stdin vs `"Secret: "` prompt per 3.6 |
| `renew KEY` | **P** |
| `update KEY [NEWKEY]` | **P** — empty input keeps the old length from `slen` |
| `pass KEY [SUBKEY…]` | **P** — chained pwhash, `ctx="PASSWD"`; **keep the <25-char quirk** (verified above) |
| `agent CMD…` | **X → redesign**, see §6 |
| `version` | **P** |

## 6. `agent` — the one feature that needs new architecture

Linux: `socketpair(AF_UNIX, SOCK_DGRAM)` → `send()` the 73-byte `{hdr, key}` → `execvp(shell)`
with `SECRET_AGENT=<fd>`; every descendant does `recv(MSG_PEEK|MSG_DONTWAIT)` (peek, so the key
is never consumed) and validates the 41-byte header against the store.

| # | Linux piece | Windows reality | Replacement |
|---|---|---|---|
| 6.1 | `execvp(shell, …)` (process is *replaced*) | **no `exec`**; `CreateProcessW` always leaves the parent alive | Parent spawns the shell, then exits immediately. Semantics preserved: one shell, no resident daemon |
| 6.2 | `socketpair(AF_UNIX, SOCK_DGRAM)` | no `socketpair()`; `AF_UNIX` exists (Win10 1803+) but `MSG_PEEK` on `SOCK_DGRAM` is undocumented | **inheritable file mapping** holding the same 73 bytes: `CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READONLY, 0, 73, None)` + `MapViewOfFile`; pass the handle value in `SECRET_AGENT`. Every descendant maps the same bytes ⇒ exact "peek, don't consume" semantics |
| 6.3 | fd inheritance (children of the agent only) | inheritance is process-wide | `SetHandleInformation(mapping, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT)` **and** `CreateProcessW` with `EXTENDED_STARTUPINFO_PRESENT` + `InitializeProcThreadAttributeList`/`UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_HANDLE_LIST)`. **Do not use `std::process::Command`**: std always spawns with `bInheritHandles = TRUE`, and its own source cites KB315939 — an inheritable handle can leak to *any* concurrently spawned process. Note the handle list must also contain the std handles, otherwise `STARTF_USESTDHANDLES` breaks |
| 6.4 | child validates `memcmp(enc, &hdr, 41)` | identical | `MapViewOfFile` → compare the first 41 bytes; mismatch ⇒ clear key, `pass_ok = 0` |
| 6.5 | "already running" guard via `getenv(SECRET_AGENT)` | identical | same env var |

**Alternative (stronger, deviates):** keep the agent resident and serve key requests over the
pipe, so the key lives in one process instead of every descendant's address space. Rejected as
default because it introduces a background process, contrary to "no daemon, one file".

## 7. Ecosystem

| # | Linux upstream | Windows |
|---|---|---|
| 7.1 | `make install` → `/usr/local/bin` | `cargo install --path crates/secret-cli`, or a zip into `%LOCALAPPDATA%\Programs\secret` + user `PATH`; ship a scoop/winget manifest |
| 7.2 | `.github/workflows/build.yml` cross-builds 4 targets with `zig cc`, gzips, `gh release create` | `cargo build --release --target {x86_64,aarch64}-pc-windows-msvc`; cross-compiling from Linux via `cargo-zigbuild`/`xwin` (the `cc` crate needs a target C compiler for libhydrogen). Keep MSVC as the supported toolchain — no MinGW support promise |
| 7.3 | `secret.wasm` (`zig cc -target wasm32-wasi`) | `--target wasm32-wasip1`; gate tty/agent behind `cfg` exactly like the original's `__wasi__`; libhydrogen has a `random/wasi.h` path |
| 7.4 | completion: `argz.bash`, `.zsh`, `.yash` (run `<cmd> help`, read lines; `CMD`/`DIR`/`FILE` tokens) | binary side unchanged — it is a pure argv/stdout protocol. New glue: `Register-ArgumentCompleter -Native` in PowerShell 7 (PS 5.1 has no `-Native`; document PS7 or a `TabExpansion2` shim). Git Bash users can reuse the upstream `.bash` script verbatim |
| 7.5 | man page / `secret help` | `secret help` only; optionally a `--help` alias |

## 8. Parity test matrix (what to assert per row)

| Test | Assertion |
|---|---|
| store interop | C(Linux, WSL) writes a store → Rust opens, lists, shows, updates it; then C reads the Rust-modified store. **Done:** `crates/wsecret-core/tests/fixtures/upstream.secret` + `tests/upstream_fixture.rs` (C-written bytes, pinned master/opslimit/entries/`pass` output) |
| crypto goldens | fixed `(master, opslimit, passphrase)` ⇒ the verified key `8bf57b3e…022af96`; `pass` chain matches C bit-for-bit |
| tty vs pipe | same commands under `IsTerminal = true/false` produce the exact upstream byte difference (trailing `\n`) |
| prompt lock | two concurrent `show` calls serialise; second waits, no interleaved output — **not achieved:** `CreateFileW(CONIN$, share 0)` does not exclude a second open on Win11 28000 (CLI report, decision 8) |
| entry lock | **deviation D10:** the store is opened with `dwShareMode = 0` for writes, so a second writer (or a reader) gets `Fatal: the secret store is open in another wsecret process; wait for it to finish and retry` instead of upstream's per-block `fcntl` serialisation. Two concurrent `set`s on *distinct* keys do **not** both persist |
| `help` protocol | `secret help`, `secret show help` (piped) output identical to upstream |
| exit codes | 0 / 1 / 254 (`help`) / 255 cases match `argz_main` (REVIEW-R2 R2-3) |
| binary secrets | 32 random bytes through `set` → `dump` → `cmp` is byte-identical (pipe path) |
| console hygiene | after Ctrl-C mid-prompt, `ENABLE_ECHO_INPUT` is restored (Drop guard) |
| agent | key reachable in shell, in a child, and in a grandchild; not in an unrelated process |

---

## 9. Summary of deliberate deviations

1. **No `PR_SET_DUMPABLE` equivalent** — best-effort DACL + WER exclusion + `VirtualLock`.
   Documented as a weaker guarantee on Windows; this is the biggest single caveat.
2. **`agent` transport** — inheritable file mapping instead of an `AF_UNIX` datagram; explicit
   handle list instead of ambient inheritance; parent exits instead of `exec`.
3. **`IsTerminal` false negatives** under mintty/MSYS2 change output bytes → escape hatch env var.
4. **ASCII-only** case folding for `list NEEDLE`.
5. **Mandatory** byte-range locks (Windows) vs advisory (POSIX) — same code path, stronger.
6. Optional additions that do not change the format: `FlushFileBuffers` on close, hidden file
   attribute, `CP_UTF8` console output.
7. Preserved on purpose: the `pass` <25-char quirk, the `help`-as-completion protocol, one 512-byte
   block per secret, `DELETED:` slot reuse, exit-code conventions.
8. **Exclusive store open** (no sharing) instead of per-block `fcntl` serialisation →
   `docs/DEVIATIONS.md` D10.
9. **Torn trailing block** is repaired rather than desynchronising the grid → D12.
10. **`opslimit` bounded** on create and open (upstream accepts any value) → D13.
11. **Owner-only DACL** at creation, the `0600` equivalent → D14.
