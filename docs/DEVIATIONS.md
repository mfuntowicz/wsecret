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
| `wsecret` (interactive) | no *numeric* ceiling; a **wall-clock budget** of 60 s for one derivation (D19) refuses a header it could never unlock in time, and any `opslimit` other than 10 000 is announced on stderr (R4-05, `format::opslimit_warning`) |
| `wsecret --max-opslimit N` / `WSECRET_MAX_OPSLIMIT=N` | explicit opt-in numeric ceiling for scripted use; above it the command fails with `the store's opslimit is above the configured limit of N; refusing to derive a key (raise it with --max-opslimit …)`. Naming a number replaces the time budget with that number; `0` means "no numeric ceiling" in both binaries (R4-16), and then the time budget stays in force |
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

## D16 — The SSH agent endpoint is never taken from the environment (revised, round 4)

`SSH_AUTH_SOCK` is user-writable and inherited by every child process; honouring it meant a same-user
stealer could `setx SSH_AUTH_SOCK \\.\pipe\evil` and receive the next `SSH2_AGENTC_ADD_IDENTITY` —
whose payload *is* the 64-byte private key (SECURITY-R1 H-02). Round 1 therefore ignored it and
introduced `WSECRET_SSH_AUTH_SOCK` as an "explicit override".

**Round 4 showed that the override was the same hole with our own name on it (R4-01, HIGH,
`docs/ATTACK-A.md` A-01).** `setx WSECRET_SSH_AUTH_SOCK \\.\pipe\stealer` is one command, needs no
elevation, survives the next logon, and is inherited by the logon helper — which then pushed every
stored key into the attacker's pipe unattended. The reasoning "the user's own choice" was wrong:

> **An environment variable is not consent.** It is inherited (by every child, by the helper, by the
> next shell), it can be made persistent (`setx`), it is invisible in the command line, and it can be
> set by any process that can already run as the user. Consent has to be given *per invocation*, in
> the argv of the command the user is running.

What the product does now:

| path | endpoint |
|---|---|
| `wsecret ssh load` (default) | `\\.\pipe\openssh-ssh-agent`, and only while the `ssh-agent` service is `RUNNING` (a stopped service leaves the well-known name to a squatter) |
| `wsecret ssh load --agent <pipe>` | that pipe, **per invocation**; the service check still applies when the path is the default one. `--help` says in as many words that this sends private keys there |
| `wsecret-session` (resident and `--once`) | the default pipe + service check, **unconditionally** — the process that pushes keys unattended cannot be redirected at all |
| `wsecret ssh status` / `unload`, the app's SSH page | the default pipe + service check (no key material travels; they follow the same rule so there is exactly one answer to "where is the agent") |

`WSECRET_SSH_AUTH_SOCK` is still *read* (so the decision is testable) and then ignored; the constant
stays in `wsecret-ssh` so this deviation can name what is refused. `SSH_AUTH_SOCK` remains ignored,
and `ssh`/`ssh-add` keep honouring it as before.

Necessity: there is no way to authenticate an agent pipe, so the only defensible design is "one
hard-coded name, owned by a running service, movable only by an explicit flag". Consequence for the
Pageant/forwarded-socket user: `wsecret ssh load --agent \\.\pipe\pageant` works; a `setx` does not,
and the app never pushes to a non-default endpoint (use the CLI for that).

Regression evidence: `tools/poc-r4/r4_fakeagent.py` must see **zero** connections while
`WSECRET_SSH_AUTH_SOCK` points at it, for both `ssh load` and the helper, and `--agent` must still
connect; `wsecret-ssh`'s `r4_01_*` and `wsecret-cli`'s `r4_01_*` tests pin the same rule.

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

## D19 — The interactive KDF is bounded by *time*, not by an `opslimit` ceiling

Round 4 (R4-04, `docs/ATTACK-A.md` A-04 + `docs/ATTACK-B.md` B-02) confirmed that a header patched to
`opslimit = 2^64-1` wedges the interactive CLI forever, because the parser has no ceiling (D13) and
only the unattended helper applied one. The obvious fix — give the CLI the helper's `2^24` ceiling —
is **not** available: it would re-break REVIEW-R2 R2-1, where we established that a store created by
`secret init opslimit 50000000` (upstream has no `.max`) must open here. A ceiling of 2^24 refuses
exactly that store.

So the interactive front ends bound the **wall-clock cost** instead:

* `format::KDF_NANOS_PER_ITERATION = 152` — measured on this machine with the shipped binary
  (1.52 ms per 10 000 iterations, i.e. the default; 7.6 s for 50 000 000). The KDF is a plain
  iteration count with no memory hardness, so cost is linear and the estimate is honest.
* `format::DEFAULT_KDF_BUDGET = 60 s` — about 394 million iterations. `format::check_kdf_budget`
  (via `Store::check_kdf_budget` / `Header::check_budget`) refuses anything above it with
  `Error::OpslimitTooSlow { opslimit, budget_secs }`, whose message names the value, the estimate and
  the escape hatch. The refusal happens *before* the prompt and before any derivation: a hostile
  header costs one file read (microseconds), not a hang.
* The check is applied by `wsecret` (`Vault::open`, `init`) and `wsecret-app` (`vault::unlock`); the
  helper additionally announces the warning (R4-05). The **unattended** helper keeps its own numeric
  ceiling (D13): it faces no human, so a hard 2^24 is the better default there.

Escape hatch, and why it is shaped this way: an explicit `--max-opslimit N` (or
`WSECRET_MAX_OPSLIMIT=N`) *replaces* the budget with that number — typing the number the store holds
is the user saying "I accept this cost". `--max-opslimit 0` means "no numeric ceiling" (R4-16 made the
CLI agree with the helper here; it used to deny every store), and the time budget then stays in force.
There is deliberately no environment variable that *raises* the budget: D16's rule ("an environment
variable is not consent") applies to spending the user's CPU on a hostile header too.

Consequence, stated plainly: a legitimate store with an `opslimit` above ~394 million (a >60 s
unlock) needs `--max-opslimit <value>` or `--max-opslimit 0`. Upstream accepts such a store without
any flag; wsecret now refuses it with an actionable message instead of appearing to hang, which is a
deliberate availability-for-usability trade, and the reason it is recorded here rather than hidden.
The store format, the golden derivation value and the parser are untouched.

## D20 — Device names are refused as store paths

`SECRET_STORE=CON` (or `--store CON`) used to hang all three binaries forever with no diagnostic
(R4-03): `CON` is the console, so opening it for reading waits for input that will never come, and a
`SECRET_NO_CONSOLE`/service context makes that "forever". `NUL` is worse in the other direction: it
accepts writes and discards them, so a store there silently loses every secret.

`wsecret_core::store::validate_path` therefore refuses, at path resolution (before any `CreateFileW`,
in `default_path_from`, `Store::open_*` and `Store::create`):

* the reserved device names, in any directory and with any extension — `CON`, `PRN`, `AUX`, `NUL`,
  `CONIN$`, `CONOUT$`, `CLOCK$`, `COM1-9`, `LPT1-9` (Windows ignores everything after the first dot,
  so `CON.txt` is the device too), case-insensitively;
* the Win32 device namespace: any path starting `\\.\` (also spelled `//./`).

Necessity: this is the same class as the existing UNC/exclusive-open handling — an untrusted *name*
must not be able to wedge a process (V1-ACCEPTANCE S3) or silently discard a secret. Consequence: a
Unix file literally named `CON` is refused as well; one rule for all three binaries was worth more
than that edge case, and it keeps the check unit-testable everywhere. Ordinary paths, UNC shares and
relative paths behave exactly as before (`store::tests::r4_03_*`).

## D21 — `-h`/`--help` first-argument usage; unknown `--…` options are rejected before the store is opened (V-R4-1)

Upstream's `argz` has no option syntax at all: every token that is not a command name is a key
name, so `secret show --help` is a lookup of a key called `--help`. On Windows that lookup is the
defect V-R4-1 measured (`docs/VERIFY-R4.md` §5): the command opens the store and prompts for the
passphrase on `CONIN$`, and in a script or an agent shell there is nobody to answer — the process
blocks forever holding the console, so every other invocation is stuck too (rc 124 under
`timeout`). A mistyped `--flag` silently becoming a key name is exactly the mistake that must not
reach the store.

The rule wsecret adds (implemented in `App::pre_parse`, `crates/wsecret-cli/src/lib.rs`):

* **`-h`/`--help` as the first argument** after any (sub-)command prints that command's usage on
  stdout and exits **0** — no store access, no prompt. The root (`wsecret -h`, `wsecret --help`)
  prints the command table. This is the *only* special case for a single-dash token.
* **An unknown double-dash option is rejected in any argument slot, before the store is opened**:
  a token beginning with `--` that is not an option the command accepts there — and is not the
  value of one — is refused with `Option <token> is unknown` on stderr and exit **255**, upstream's
  existing unknown-option wording. The options that keep working are exactly the documented
  wsecret ones: `--max-opslimit`/`--non-interactive` (D17/D19, stripped before parsing),
  `ssh load --agent <pipe>` / `--agent=<pipe>` (D16; the value slot is data),
  `ssh import … --shred` and `ssh export … --public-only` in their existing flag slots, and
  `init opslimit <n>`'s numeric value.
* **Single-dash tokens are never options**: upstream treats `-x` as a key name and a stored key may
  legally begin with `-`, so `show -x`, `set -dash-key`, `pass -x`, `update -a -b` keep working
  byte for byte. `-h` is the single-dash exception, and only in the first argument slot.
* **Upstream's `help` token protocol wins over both rules** and is reproduced byte for byte: when a
  literal `help` token is anywhere in the arguments nothing above applies (`wsecret help` → 254
  with the table, `show help` on a terminal prints `Usage: show KEY` and exits 255, the piped
  completion path exits 0, `ssh gen help` keeps its R2-9 shape, …).

Parity cost, stated plainly: the `--`-prefixed namespace is now reserved for options. A stored key
that begins with `--` (the store format allows one) is still stored and still listed by `list`, but
no argument slot will hand it to `show`/`set`/`update`/`pass`/`ssh …` any more, and a `--`-prefixed
subkey in `pass KEY --SUBKEY`, rename target in `update KEY --NEWKEY`, needle in `list --NEEDLE`,
or import path in `ssh import NAME --PATH` is rejected instead of used (single-dash names and
values are fully unaffected). Necessity: with a human at the console those are the only casualties,
and in automation every one of those shapes is today's rc 124 hang or an error; there is no way to
make `--help`/`--bogus` fast-fail that does not claim the same namespace, and an unrecognised
option must never silently become a key name. Rules 1–3 change no input that upstream can express
without `--`-prefixed names, no store-format byte and no exit code upstream defines.

Pins: `crates/wsecret-cli/tests/cli.rs` — `v_r4_1_help_flags_print_usage_without_touching_the_store`
(every sub-command, `--help` and `-h`, store never opened),
`v_r4_1_unknown_double_dash_options_fail_fast_without_a_prompt` (the twelve formerly-hanging
commands, stdin closed, hard harness deadline, well under a second),
`v_r4_1_unknown_options_are_rejected_in_any_slot_and_agent_still_takes_a_value`,
`v_r4_1_a_key_named_dash_key_still_round_trips` (the single-dash decision is real) and
`v_r4_1_the_upstream_help_token_protocol_is_unchanged`.
