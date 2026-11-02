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

## D10 — The store is opened exclusively, not serialised per 512-byte block
Upstream opens the file once and takes a `fcntl(F_SETLK)` write lock around each entry write, so
two concurrent `set`s on *different* keys both persist. `PROJECT.md` §3.8 mandates "no sharing for
writes", so wsecret opens with `CreateFileW(.., dwShareMode = 0, ..)` and adds a byte-range
`LockFileEx` on top. Consequence: while one wsecret holds the store, a second *writer*, and any
reader while a *writer* holds it, fail immediately with
`Fatal: the secret store is open in another wsecret process; wait for it to finish and retry`.
Necessity: the byte-range lock alone would still let a reader open the file and read a half-written
block (Windows locks are mandatory, but the *open* is what the lock cannot protect), and the store is
the single copy of the user's secrets — a torn read is worse than a clear "busy, retry". Two
concurrent *readers* both succeed (that is what `FILE_SHARE_READ` buys, and it is pinned by
`sec_r1_l04_a_reader_blocks_writers_but_not_other_readers`); the sentence above used to claim
otherwise (REVIEW-R2 R2-7).
Readers now share `FILE_SHARE_READ` only (no write, no delete), so a swap/rename mid-scan is
refused (SECURITY-R1 L-04). Without this deviation, `docs/WINDOWS-MAPPING.md` §2.4's mandatory-lock
model would have to be replaced by advisory semantics, which Windows cannot express.

## D11 — `update KEY NEWKEY` refuses to rename onto an existing name
Upstream writes the entry under `NEWKEY` in the old entry's slot even when `NEWKEY` already exists,
producing two entries with that name and losing the old one. wsecret checks `Store::exists(NEWKEY)`
*before* writing and fails with `Fatal: secret already exists`, leaving the store byte-identical.
Necessity: `PROJECT.md`'s "an error must never cost data" and §3.7 (actionable errors) cannot both
hold with upstream's behaviour; the check is one lookup and removes a silent data-loss path. Every
non-colliding rename is byte-for-byte upstream's (`Store::replace_at`).

## D12 — A torn trailing block is repaired, not skipped
Upstream appends at end-of-file after a short read, so a crash mid-write leaves a partial block and
every later write lands at a non-multiple-of-512 offset, desynchronising the grid for good. wsecret
appends after the last *whole* block (`Store::append_offset`), overwriting the torn tail.
Necessity: the alternative is silent, permanent corruption of every entry written after one crash.
No legitimate store is affected (a store is always a whole number of blocks).

## D13 — `opslimit` has upstream's floor, no ceiling in the parser, and a *policy* ceiling for
unattended callers

`opslimit` lives in the plaintext header of a shareable file, so whoever can write the file chooses
it. Upstream derives with it unbounded: `2^64-1` hangs every unlock for ~10^11 years, and `0`/`1`
turns the KDF into microseconds per passphrase guess (SECURITY-R1 H-01, measured).

**The floor is upstream's, exactly.** `argz_ull opslimit.min = 100` in `upstream/secret.c`, so no
store upstream can create carries less. `Header::parse` and `Store::create` refuse `< 100` with a
typed error before any derivation (`format::MIN_OPSLIMIT`). This kills the `0`/`1` downgrade.

**There is no ceiling in the parser, because upstream has none.** `argz_ull` has no `.max`, so
`secret init opslimit 50000000` creates a legitimate store that the upstream binary reads happily.
An earlier revision of this deviation capped the value at `2^24` in `Header::parse` and claimed "no
legitimate store or `init` value is refused" — that claim was false, and the cap made wsecret refuse
a store upstream had just created (REVIEW-R2 R2-1). The parser now accepts any `u64 >= 100`.

**What replaces the cap** (three pieces, all visible to the user):

| where | behaviour |
|---|---|
| `wsecret` (interactive) | no ceiling; one `warning: this store's opslimit is N, above 16777216; every unlock will take a long time` on stderr when `N > 2^24` (`format::WARN_OPSLIMIT`) |
| `wsecret --max-opslimit N` / `WSECRET_MAX_OPSLIMIT=N` | explicit opt-in ceiling for scripted use; above it the command fails with `the store's opslimit is above the configured limit of N; refusing to derive a key (raise it with --max-opslimit …)` |
| `wsecret-session` (unattended) | `Policy::max_opslimit` defaults to `2^24` (`format::DEFAULT_MAX_OPSLIMIT`); `--max-opslimit N` moves it, `0` removes it. The helper refuses with exit 1 and the same actionable message |

Necessity: a logon helper unlocks with nobody watching, so a hostile or fat-fingered header must not
keep it deriving for hours — that is what the policy ceiling is for. Parity is what the *parser*
provides, and it is what the interop contract (`PROJECT.md` §1) needs. The golden
`master/opslimit = 10000` value is unchanged, and no store format byte moved.

Residual, stated plainly because it is parity-forced: an attacker who can swap the store file can
still set `opslimit = 100`, which is 100× cheaper per passphrase guess than the default 10 000. The
floor blocks the downgrade *to nothing*, not every downgrade; refusing 100 would refuse stores
upstream creates.

## D14 — `init` creates the store with an explicit owner-only DACL
Upstream creates the file `0600`. Windows has no mode bits, and an inherited ACL from a synced or
shared directory can grant other accounts read access to every secret. `init` therefore creates the
file with the protected descriptor `D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)` — the creating user,
`SYSTEM` and `Administrators` only (SECURITY-R1 M-03). Necessity: without it, `SECRET_STORE` pointing
into a shared folder silently publishes the store; the DACL is the only equivalent of `0600`.
Consequence: a store is not readable by other non-admin accounts even where the directory would
allow it, which is the point.

## D15 — `list` reports unreadable entries on stderr
Upstream either fatals on a key name it cannot parse (`s_print_keys` → `s_keylen`) or trusts a
corrupt length; wsecret keeps skipping them (no whole-file integrity, `PROJECT.md` §1.1) but prints
`warning: N of M entries could not be read and are missing from this list` to stderr when a block
decrypts and still does not decode (REVIEW-R1 R1-5). Necessity: silently hiding user data is
indistinguishable from "the entry was never there", which is exactly the confusion a tampered store
relies on. stdout is unchanged, so scripted consumers see upstream's bytes.

## D16 — The SSH agent endpoint is not taken from `SSH_AUTH_SOCK`
`SSH_AUTH_SOCK` is user-writable and inherited by every child process; honouring it meant a
same-user stealer could `setx SSH_AUTH_SOCK \.\pipe\evil` and receive the next
`SSH2_AGENTC_ADD_IDENTITY` — whose payload *is* the 64-byte private key (SECURITY-R1 H-02). wsecret
now connects to `\.\pipe\openssh-ssh-agent` only, and additionally refuses to connect at all unless
the `ssh-agent` service is `RUNNING` (while it is stopped, the well-known pipe name is unowned and
any process may squat it). A non-default endpoint must be requested explicitly with
`WSECRET_SSH_AUTH_SOCK` (the service check is skipped there, because that endpoint is the user's own
choice). Necessity: there is no way to authenticate an agent pipe, so the only defensible design is
"one hard-coded name, owned by a running service". Consequence: a user who points `SSH_AUTH_SOCK` at
a custom agent (Pageant bridge, forwarded socket) must also set `WSECRET_SSH_AUTH_SOCK`; nothing else
changes, and `ssh`/`ssh-add` keep honouring `SSH_AUTH_SOCK` as before.

## D17 — Four `wsecret`-only command-line additions (and the two env vars behind them)

Upstream's `argz` surface is reproduced byte for byte, so anything wsecret adds lives *outside* it
and is documented here (REVIEW-R2 R2-10 asked for this; the two `--` options are what REVIEW-R2
R2-1/R2-4 decided).

| addition | why | parity impact |
|---|---|---|
| `init 12000` (bare number) | a lone number is unambiguous; upstream only takes `init opslimit 12000` | none: the option form is unchanged, and a non-numeric bare token is still `Option x is unknown` |
| `--max-opslimit N` / `WSECRET_MAX_OPSLIMIT` | the opt-in `opslimit` ceiling (D13) | none: stripped from `argv` before `argz` sees it, so every upstream command line behaves identically |
| `--non-interactive` / `WSECRET_NONINTERACTIVE` | a prompt that would need a human fails immediately with exit 1 and a message naming the alternatives, instead of blocking a script or an agent forever | none: without the flag nothing changes |
| `SECRET_NO_CONSOLE` / `SECRET_FORCE_TTY` | CI/automation switches for the console and the `isatty(1)` decisions (`docs/WINDOWS-MAPPING.md` §3.1, §3.5) | none: unset by default |

`SECRET_NO_CONSOLE=1` with a terminal on stdin is now a hard error rather than a silently echoed
passphrase (REVIEW-R2 R2-4): the whole point of the switch is unattended input, and a pipe is the
only unattended input there is.
