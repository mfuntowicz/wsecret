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

## D13 — `opslimit` has upstream 0.21's floor, no parser ceiling, and caller policy limits

`opslimit` lives in the plaintext header of a shareable file, so whoever can write the file chooses
it. Upstream derives with it unbounded: `2^64-1` hangs every unlock for ~10^11 years, and `0`/`1`
turns the KDF into microseconds per passphrase guess (SECURITY-R1 H-01, measured).

**The floor and default are upstream 0.21's, exactly.** `s_header()` refuses values below 10 000;
upstream `init` defaults to 100 000. `Header::parse` delegates that validation and `Store::create`
uses the same `format::MIN_OPSLIMIT`. Older stores below 10 000 are rejected just as current
upstream rejects them.

**There is no ceiling in the parser, because upstream has none.** `argz_ull` has no `.max`, so
`secret init opslimit 50000000` creates a legitimate store that the upstream binary reads happily.
The parser accepts every `u64 >= 10000`; policy checks happen before derivation, not while parsing.

**What replaces a parser cap** (three pieces, all visible to the user):

| where | behaviour |
|---|---|
| `wsecret` (interactive) | no *numeric* ceiling; a **wall-clock budget** of 60 s for one derivation (D19) refuses a header it could never unlock in time, and any `opslimit` other than 100 000 is announced on stderr (R4-05, `format::opslimit_warning`) |
| `wsecret --max-opslimit N` / `WSECRET_MAX_OPSLIMIT=N` | explicit opt-in numeric ceiling for scripted use; above it the command fails with `the store's opslimit is above the configured limit of N; refusing to derive a key (raise it with --max-opslimit …)`. Naming a number replaces the time budget with that number; `0` means "no numeric ceiling" in both binaries (R4-16), and then the time budget stays in force |
| `wsecret-session` (unattended) | `Policy::max_opslimit` defaults to `2^24` (`format::DEFAULT_MAX_OPSLIMIT`); `--max-opslimit N` moves it, `0` removes it. The helper refuses with exit 1 and the same actionable message |

Necessity: a logon helper unlocks with nobody watching, so a hostile or fat-fingered header must not
keep it deriving for hours — that is what the policy ceiling is for. Parity is what the *parser*
provides, and it is what the interop contract (`PROJECT.md` §1) needs. The golden
`master/opslimit = 10000` value is unchanged, and no store format byte moved.

Residual, stated plainly because it is parity-forced: an attacker who can swap the store file can
still set `opslimit = 10000`, ten times cheaper per passphrase guess than the default 100 000.
Refusing that value would refuse stores upstream creates.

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
  (1.52 ms per 10 000 iterations; 7.6 s for 50 000 000). The KDF is a plain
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

## D22 — One UI: the minimal window is folded into `wsecret-app` (owner decision)
A second, deliberately minimal window (`apps/wsecret-vault`, its own cargo workspace) was built to
an earlier spec. It duplicated the unlock form, the list, the copy path, the verified clipboard,
the capture gate and the whole evidence pipeline, and the feature set ended up split: add-entry
existed only there, TOTP/reveal/SSH only in `wsecret-app`. The owner decided to keep **one** UI:
`wsecret-app`, restyled to the minimal window's design language (monochrome chrome, plate rows,
names-only list, one quiet count line, drawn icons, explicit field fill/border). The package, its
docs, its evidence and its deviation entries are gone; `docs/UI-DESIGN.md` §2–§4 and
`docs/UI-DESIGN-IMPL.md` §8 record the merged design.

Two consequences worth pinning: the workspace MSRV is now **1.95** everywhere (the WinUI binding
declares it, and the duplicate app was the only reason 1.82 survived), and `Enter` stays
**non-copying** on the vault list (the rule that exists because this UI *does* render secrets in
the detail pane; the deleted minimal window was the one surface where Enter could copy safely).

## D24 — the tray flyout (`wsecret-session`)
Owner request: a "tray app" at the bottom right, taller than wide. `wsecret-session` now has a
**300 × 460 DIP flyout** anchored above the taskbar (`.left`-click the tray icon toggles it,
right-click keeps the classic menu). It lists the store's entry names (never a secret) and a click
copies the selected entry to the clipboard.

Why it lives in `wsecret-session` and not in the app: `PROJECT.md` §2.1 forbids linking a UI toolkit
into the process that holds key material. The flyout is therefore **raw Win32 + GDI** (no new
dependencies; GDI is part of the OS), monochrome, and follows `AppsUseLightTheme` from the registry.
`wsecret-app` remains the full UI; the flyout is the quick-copy surface.

Rules it keeps:
* **The store key is still never held.** Listing and copying each do one scoped unlock through the
  helper's configured tier (DPAPI when enrolled, otherwise the helper reports that a passphrase is
  needed) and drop the key before returning; the flyout refuses to unlock on its own, so it lists
  only while the helper is already unlocked (`docs/SSH-ON-WINDOWS.md` §2).
* **No secret is rendered** — rows are names only, like the app (`D22`). Copy is a click or Enter on
  a selected row.
* **Clipboard: verified clear.** The value is fingerprinted (SHA-1) when written, a 30 s timer
  re-reads the clipboard and clears it only when it still holds *our* text
  (`crates/wsecret-session/src/clipboard.rs`, same contract as the app's `clipboard.rs`).
* **Sizing**: DPI-aware (per-monitor v2) so 300 × 460 DIP is 600 × 920 physical at 200 %; the
  position comes from `SPI_GETWORKAREA` with an 8 DIP margin, i.e. flush to the bottom-right corner
  of the work area, above the taskbar (measured: rect 2654,1148–3254,2068 on a 3270 × 2180 screen).

The icon is a monochrome padlock rasterised in `crates/wsecret-session/src/tray_icon.rs` (dark or
light ink per `SystemUsesLightTheme`; `cargo run -p wsecret-session --example tray-icon-bmp --
<t.bmp>` renders it). It replaced the stock `IDI_APPLICATION`, which was indistinguishable from
every other program in the notification area.

Evidence hook: `WSECRET_SESSION_PANEL=1` shows the flyout at start-up so automation can photograph
it (`docs/evidence-ui-after/after-tray-panel.png`, and `after-tray-panel-locked.png` for the locked
state), exactly like the app's `--smoke`. Both are captured by
`spike/ui-probe/traypanel.sh <out.png> unlocked|locked`, which enrols a temporary DPAPI key for the
unlocked state and deletes it again afterwards (D36 §6).

Since UI round 3 (`docs/DEVIATIONS.md` D36) the flyout is rounded by the OS
(`DWMWA_WINDOW_CORNER_PREFERENCE = ROUND`), its row bands are 4 DIP `RoundRect`s, its type is the
app's own ramp (14/600, 14, 12 instead of GDI 16/12/14), and the **locked** state is content-sized
(300 × 120 DIP) instead of a 460 DIP void. The copy gate is unchanged.

## D25 — `crates/wsecret-ops`: the shared clipboard and store reads
`wsecret-app` and `wsecret-session` are separate processes for good reasons (`D24`, `PROJECT.md`
§2.1), but two rules had been implemented twice and were drifting:

* the **verified-clear clipboard** (SHA-1 fingerprint, clear after 30 s only if the text is still
  ours, teardown clear, the three Win+V/Cloud exclusion formats) — `wsecret-app/src/clipboard.rs`
  and `wsecret-session/src/clipboard.rs`;
* the **two store reads** the UI layers need (list entry names + the corrupt count; read one
  secret zeroized) — `app/src/vault.rs` and the session's panel helpers.

Both now live in `crates/wsecret-ops` (`clipboard`, `store`). It is an **internal workspace crate
with no third-party dependencies** — its Win32 calls are declared by hand, exactly like the
session's — so the rule "no UI toolkit in the process that holds key material" still holds; the
session gains our own crate, not a binding. Nothing else moved: unlock tiers, capture exclusion,
the reveal window and the panel's geometry stay where they are.

Effect: one implementation of the clear rule (with the exclusion formats the session's copy was
missing), one mapping from `wsecret-core` bytes to display names, and the two binaries can no
longer disagree about either. Pins: `crates/wsecret-ops/src/clipboard.rs` (5 clipboard tests,
including the R3-11 teardown clear) and `store.rs` (3 store tests).

## D26 — `wsecret-app` is a tray bar (owner request)
The window is no longer a 1000 × 660 desktop app but a **tray bar**: 420 DIP wide and
**60 % of the work area's height** (owner request; now **the client area**: 840 × 1250 physical =
420 × 625 DIP client, inside an 866 × 1263 physical = 433 × 631.5 DIP outer rect), anchored **8 DIP
from the bottom-right corner of the work area** (above the taskbar) by
`crates/wsecret-app/src/tray.rs`, and it has a **notification-area icon** that toggles it (left click
show/hide, right click `Show`/`Hide` + `Quit`).

The height is computed at runtime, not fixed: `target_size` takes the work area from
`SPI_GETWORKAREA`, applies `tokens::WINDOW_HEIGHT_FRACTION`, and clamps the result to what fits
between the two 8 DIP margins and to `WINDOW_MIN_HEIGHT` (560 DIP), so a short screen gets a shorter
bar instead of one that runs under the taskbar. Every one of those numbers is a **client** size:
`place_bottom_right` measures the window's own frame (`AdjustWindowRectExForDpi`) and adds it, then
re-measures with `GetClientRect` and corrects once (D34). `client_size` is the same client height
(`initial_client_height`), so the first frame does not jump when `place_bottom_right` sets the
authoritative rect.

* **Raw Win32**, no new dependency: the tray is a message-only window on its own thread with its own
  message loop (`windows-reactor` exposes no tray and no HWND). The icon is the shared padlock
  raster (`wsecret-ops::tray_icon`, D25), the same one `wsecret-session` uses, and it is also set on
  the caption (`WM_SETICON`) once the window has painted — the exe has no icon resource, so the
  default was the generic Windows glyph.
* **`unsafe` moves accordingly**: `PROJECT.md` §3.5 allowed it only in `hydrogen-sys` and
  `wsecret-core::sys`. The app already had an exempt `sys` module; `tray` is the second, declared
  with `#[cfg_attr(windows, allow(unsafe_code))] mod tray;` in `main.rs`, so nothing else can
  contain `unsafe`.
* **Layout follows the shape**: the vault page is one column — list on top, detail card underneath —
  because a side-by-side split at 420 DIP leaves two slivers. The SSH page drops its redundant page
  title (the top bar names the page). The 20 DIP `TITLE_*` type step is gone with it.
* **Vaults (D28)**: the first segment of a name is its 1Password vault. When a store holds more than
  one, a chip row above the search box filters the list (`All`, then one chip per vault, `Other` for
  names with no segment); with one vault the row does not exist. With `All` selected each row carries
  its vault as a **trailing muted caption on the right** — the row is `Grid[Star, Auto]`, name left,
  vault right — so `github` in `Dev` and `github` in `Private` stay distinguishable **and** every name
  starts on the same left edge (a leading prefix put names on as many left edges as there were vault
  label widths, and choosing a vault moved every name; `docs/UI-CRITIQUE-R6.md` §2 items 3/4,
  `docs/DEVIATIONS.md` D36). The caption is `<vault>`, or `Other` for a name with no segment, and it
  is hidden inside a vault, where it would be redundant.
* **The detail card is capped** at 220 DIP and scrolls. A TOTP entry's card is tall enough to squeeze
  the list to two rows in a 625 DIP window; the copy/reveal policy that used to be a three-line
  paragraph under the buttons is now the Copy button's tooltip (a `Border` tooltip is
  `StructureUnsupported` in this toolkit — measured, the next render failed).
* **Tray icon is optional at runtime**: if the shell refuses it (a session without a notification
  area), the window still works; `WSECRET_APP_TRAY=1` starts the icon under `--smoke` for
  automation.
* Smoke/evidence: `place_bottom_right` and `set_window_icon` run in `--smoke` too, so the captured
  window is the real shape (866 × 1911 physical at 200 %).

## D27 — `serde_json` (the only third-party crate besides the toolkit and `ed25519-dalek`)
A `.1pux` file is JSON inside a ZIP. Reading JSON by hand is a parser with an escape grammar,
surrogate pairs and number forms — three hundred lines whose only purpose would be to save one
dependency, and every one of them a place to get a string boundary wrong on *secret* data.

* **Dependency**: `serde_json = "1"` (default features), used by the new `crates/wsecret-import` and
  reachable from `wsecret-cli` only. It never sees the store format, the KDF or the clipboard.
* **Hand-rolled anyway**: the ZIP container (`crates/wsecret-import/src/zip.rs`) and the DEFLATE
  decoder (`src/inflate.rs`). A ZIP reader without a decompressor is useless, and the decompressor is
  the part that would otherwise be a `flate2`/`miniz_oxide` subtree. It is ~350 lines of
  side-effect-free code, validated against the reference implementation: `src/inflate_fixtures.rs`
  holds vectors produced by .NET's `DeflateStream` (stored, fixed and dynamic blocks, an empty
  stream, incompressible data, 24 KiB of long matches) and the tests assert byte-exact round-trip,
  no-panic on every truncation and on 512 single-bit corruptions, and the output limit.
* **Why not `zip`**: it would pull `flate2`/`miniz_oxide`, `crc32fast`, `time` and friends for two
  members, and it would be a second implementation of "read bytes from an untrusted container" next
  to the store reader.

## D28 — `wsecret import`: 1Password `.1pux` in, flat entries out
`wsecret import FILE [--apply] [--overwrite] [--prefix=P] [--no-notes] [--no-usernames]
[--no-urls] [--no-fields]` (`crates/wsecret-cli`, `crates/wsecret-import`).

**A store entry cannot hold a 1Password item.** The on-disk format is upstream's: `key` + NUL +
`secret` inside 474 bytes, key at most 255 bytes and no byte `<= ' '`. 1PUX items are trees (login
fields, sections of custom fields, notes, URLs, TOTP, attachments). Changing the format is not on the
table (`PROJECT.md` F1), so the import flattens, one item into several entries:

```text
<vault>/<title>                the designated password (or the item's single value)
<vault>/<title>/username       the designated username
<vault>/<title>/notes          notesPlain
<vault>/<title>/url            the item's single URL, when it has one
<vault>/<title>/<field>        every other section field ("<section>-<field>" if both exist)
totp32/<vault>/<title>         the base32 secret from an otpauth:// URL
```

The vault is the **first segment**, on purpose: it is the only structure a flat
`name -> secret` entry can carry, and the app reads it back as the vault name (see D26). An import
can add a prefix in front of it with `--prefix=P`, but there is no default one: names are what the
user sees in 1Password, not an importer artefact.

* `totp32/` is the convention `wsecret-core` already implements, so imported TOTP entries show live
  codes in the app with no new UI.
* Names are sanitised (bytes `<= ' '` become `_`), truncated to fit, and de-duplicated with `-2`,
  `-3`. There is **one** size limit, not one per entry: the block is 474 bytes and the name lives
  inside it, so a long name leaves less room for the value (`1p/Private/Notion/url` leaves 452,
  `1p/Private/Facebook/url` leaves 450). Notes are cut at a character boundary and reported;
  everything else that does not fit is skipped and reported with the room it needed.
* **Not imported, and reported**: documents/attachments (`files/`, `documentAttributes` — there is
  nowhere to put a blob), archived or trashed items, password history, tags, favourites, UUIDs.
* **Dry run by default**: without `--apply` nothing is opened and nothing is written; the output is
  names and counts only. `--apply` opens the store read-write, and — like `pass` — proves the
  passphrase decrypts *this* store before writing (a typo must not insert entries under a key
  nothing else uses).
* **Plaintext hygiene — exactly what is wiped** (rewritten for audit R5 `IP-4`; the earlier "the
  JSON tree is dropped" was half a claim). The `.1pux` is unencrypted, so:
  * **wiped**: the file read by the CLI (`read_export`), the decoded `export.data` /
    `export.attributes` member buffers (`zip::read_with_limit` returns `Zeroizing`), every value the
    mapping derives — password, username, notes, URLs, custom fields, TOTP secret, including the
    `%XX` decode and base32 buffer — and each `Planned.secret`;
  * **not wiped, and not wipeable from here**: the `serde_json::Value` tree. `serde_json` allocates
    the strings of `export.data` as ordinary `String`s and frees them un-wiped; it exposes no wipe
    hook, and re-implementing the JSON parser to get one is exactly what D27 refuses to do. The
    tree lives for the duration of `plan`, and afterwards its bytes are free-heap residue. Nor is
    the *unused capacity* of a `Zeroizing` buffer wiped (CS-4), and the OS may have paged any of it
    out before that;
  * **never printed or logged**: no value reaches stdout/stderr/`Debug` (the tests assert the dry
    run contains no secret), and the command ends by telling the user to delete the file.

  The honest summary: an import leaves the JSON tree's bytes in the heap for a same-user reader
  after the command exits. That is unchanged from before at mission level (the file itself is
  plaintext on disk until deleted); it is now stated instead of claimed away.
* The export version is checked (`export.attributes`); a version above 3 is refused rather than
  guessed at.
* **Declared limits** (audit R5 `IP-2 = IP-3` — before this, "the limit" was the container's
  512 MiB default and bounded nothing). All four are constants in `wsecret-import` and are checked
  **before** the corresponding memory is allocated, because every size in a `.1pux` is
  attacker-controlled:

  | what | limit | where |
  |---|---|---|
  | `export.data`, decoded | **64 MiB** (`pux::MAX_EXPORT_DATA`) | `pux::plan` -> `zip::read_with_limit` |
  | `export.attributes`, decoded | 64 KiB (`pux::MAX_EXPORT_ATTRIBUTES`) | same |
  | one member's *compressed* size | the same limit as its decoded size | `zip::read_with_limit` |
  | members the directory may hold | 16 384 (`zip::MAX_MEMBERS`) | `zip::Archive::open` |

  A refusal is a typed error naming the member and the limit (`Error::TooLarge { name, limit }`,
  `Error::TooManyMembers`), never a truncated import. The residual is that the decode is not
  streaming: peak memory is the decoded buffer plus `serde_json`'s tree, ~2-3x the ceiling in the
  worst case, and an export whose JSON really is over 64 MiB is refused rather than imported.
* **`DELETED:` is not a name** (audit R5 `CS-1`): a planned name that starts with the store's
  tombstone prefix is skipped and reported (`the name starts with DELETED:, which the store keeps
  for deleted entries`), because `Store::insert` reuses the first such slot and the next write would
  silently destroy it. The check is on the first eight bytes of the final name, like
  `Entry::is_deleted`; a title that merely *contains* `DELETED:` still imports.

**Measured against a real export** (`1PasswordExport-…-20261103-215800.1pux`: 80 items in 4 vaults,
198 KB of deflated JSON, 3 files): 234 entries, all 5 `otpauth://` TOTP fields and the one bare-base32
TOTP field verified against an independent TOTP computation, passwords/usernames/notes byte-exact.
Three things the real file taught, now pinned by tests:

* **A TOTP field is not always a URI.** One item stored the bare base32 secret; both forms are
  accepted.
* **A TOTP URI can ask for other parameters.** `digits=8`, `period=60` or `algorithm=SHA256` would
  render *wrong* codes under the app's fixed SHA-1/6/30 derivation, so those fields are refused with
  the reason instead of imported.
* **Some values do not fit and must not be cut.** Five URLs were 458–1149 bytes. A truncated URL (or
  card number) is worthless and misleading, so only notes are truncated; everything else is skipped
  and reported with its size.

## D29 — the passphrase was not accepted by the app (input-path defect)
Symptom (owner, real store): the CLI opened the store, the app reported *"no secrets … decrypt with
that passphrase"*. The store was intact (234 entries), so the two programs derived different keys.

**Cause (found by the R5 audit, `W-1`): `crates/wsecret-cli/src/term.rs` never normalised the console
line.** `console_prompt` returned `ReadConsoleW`'s buffer as-is, so every passphrase and every typed
secret read from a *console* carried `"\r\n"` — the stdin path has always run `validate_line`, the
console path never did. The owner's store was created and imported from a console, so its key is
`K(passphrase + "\r\n")`, while the app derives `K(passphrase)`. Two programs, two keys.

Fixes, all in this session:
* `console_prompt` now runs `validate_line` like the stdin path (strip CRLF, reject control bytes,
  enforce the length limit). Typed secrets no longer carry a trailing line ending either.
* `Store::unlock_legacy_aware` (`crates/wsecret-core`) keeps existing stores openable: it tries the
  clean passphrase, and only if nothing decrypts, the legacy `passphrase + "\r\n"` form — returning
  which one worked. Both the CLI and the app use it, and both warn once
  (`warning: this store was keyed by an older build … re-import into a fresh store to get a clean
  one`). A wrong passphrase still fails, and an already-suffixed passphrase is never suffixed twice.
* Verified end to end: a store written with `K("pw\r\n")` opens from the CLI *and* from the app with
  the passphrase `pw` (unit test in `wsecret-core` + a throwaway store driven through
  `wsecret-app --smoke`).

Also fixed on the way (defensive, not the cause): the lock screen echoed the model value back into the
`PasswordBox` on every render, which can reset the caret and eat a keystroke; the view now writes the
property only when the *model* changed it (`Shell::passphrase_reported` +
`PasswordBox::password_optional`).

Diagnosis aid kept: `Store::block_count()` (no key needed) lets the unlock error say *"none of the
234 entries in <path> decrypt with that passphrase"* instead of a message that also meant "the store
is empty".

## D30 — the console prompt kept the line ending (audit R5 `W-1`)
`crates/wsecret-cli/src/term.rs::console_prompt` returned `ReadConsoleW`'s buffer verbatim, so every
value typed at a **console** (passphrase, typed secret) carried `"\r\n"`:

* a store created/imported from a console is keyed by `K(passphrase + "\r\n")`, which the app (and
  the stdin path) can never reproduce — the owner's "passphrase is rejected" report;
* `set`/`update` stored `"value\r\n"`, so `show` printed an extra blank line and every byte-exact
  comparison against the CLI's own output was off by two bytes.

The stdin path always ran `validate_line` (strip CRLF, reject bytes `< ' '`, enforce the limit); the
console path now does too, in `console_prompt`, before the value reaches the KDF or the store.

**Compatibility**: stores written by an older build are still keyed by the legacy form.
`Store::unlock_legacy_aware` tries the clean passphrase first and falls back to `passphrase + "\r\n"`
only when the clean one decrypts nothing, reporting which form worked; the CLI and the app then warn
once. This is a migration shim, not a second passphrase: it costs one extra KDF derivation on a
*wrong* passphrase and is documented as removable once no such store exists. `D29` covers the app
side of the same defect.

## D31 — the glass/Fluent redesign of `wsecret-app` (owner spec `docs/UI-REDESIGN.md`)

`docs/UI-REDESIGN.md` is the decided visual spec (glass + Fluent + Win11 at 420 DIP). It was
executed step by step in `crates/wsecret-app/src/ui/` (S0–S9). This round changed nothing outside
the UI layer plus two `#[cfg(windows)]` Win32 helpers (`tray::round_window_corner`,
`tray::hide_window`): the store format, the KDF, the CLI, `wsecret-core`, `wsecret-ssh`,
`wsecret-session` and `src/vault.rs` were not edited, no dependency was added, and every security
behaviour (capture exclusion before any secret, verified clipboard clear, mouse-only copy, reveal
window, lock) is unchanged.

### Material — Acrylic, kept (decision 2 measured, not assumed)

`WindowBackdrop::Acrylic` replaces Mica. The S0 probe
(`spike/ui-probe/fluent-probe/src/bin/redesign-probe.rs`) mounts the five new things — Acrylic, a
full-bleed chrome bar, ground rows, a `Rectangle` track, a `Border::scale` press — and measures the
first frame: **`paint_ms` 47–48 (Acrylic), 43 (`none`)**. Five sequential `--smoke` runs of the real
app then measured **[200, 177, 175, 191, 184] ms** (min 175, median 184, max 200), and the same binary with the backdrop
forced off measured 173. The decision-2 threshold (median < 400) is met, so the material stays Acrylic;
the Mica fallback of decision 2 was not needed. `WSECRET_SMOKE_NOFX=1` keeps the fallback reproducible: it renders
the same window with `WindowBackdrop::None`, which is the "transparency effects off" shot used for
the contrast audit (`docs/evidence-ui-after/after-nofx.png`).

The depth is an opacity ladder, never a shadow: `CARD` (the theme's own translucent `CardBackground`)
with one `CardStroke` hairline, one white-4 % **rim** on the top edge in dark mode only, a
chrome 3 % bar with a 30 % seam, and an **opaque** `WELL` for anything that holds a value. A
`Border` fill is the only place a translucent colour renders — translucent values inside
`Button::resource_overrides` render **nothing** in this build (measured), so every override
(`ButtonBackground*`, `TextControl*`, the focus ring) is a pre-composited solid colour
(`tokens::blend`).

### Token table as implemented

| Group | Values |
|---|---|
| Type ramp | `Caption` 12, `Body` 14, `BodyStrong` 14 SB, `Subtitle` 20 SB, `Title` 28 SB — `Mono`/`MonoLarge` **deleted** (the crate has no font family; size+weight is the honest maximum) |
| Spacing | 4, 8, 12, 16, 24, 32 — the 20 step deleted |
| Radius | `R_CONTROL` 4 (controls, rows, chips, fields), `R_SURFACE` 8 (cards, well, TOTP plate) — `Pill` and 12 deleted; the window corner is 8 (`DwmSetWindowAttribute(DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND)` in `tray.rs`), so the largest in-window radius matches it |
| Metrics | `CONTROL_H` 32, `ROW_PITCH` 40, `ROW_PLATE` 36, `ICON` 20, `DETAIL_MAX_HEIGHT` 200, `TOTP_PLATE_H` 56, `TRACK_H` 4, `STATUS_H` 28, `GUTTER` 16, `CONTENT_W` 388 |
| Motion | `MOTION_PRESS_MS` 120 (`Border::scale(0.985)` + `scale_transition`), `MOTION_FADE_MS` 150 (`ExitTransition::fade` on the status line) — nothing else moves |
| Colour | one muted tone (`PrimaryText` @ 0.62; `FAINT_OPACITY` 0.45 deleted), the primary pair + its hover/press, `DANGER` = `ThemeBrush::SystemCritical` (dark) / `#4B0F0A`-family `#C42B1C` (light) on failure lines only, `WELL` `#1A1A1A`/`#EAEAEA` (opaque), `WELL_LINE` `#3A3A3A`/`#C9C9C9`, `HOVER` white 6 %/black 5 %, `PRESS` white 10 %/black 9 %, `TRACK` white 10 %/black 6 %, `CHROME` white 3 %/black 2.4 %, `SEAM` black 30 %/10 %, `RIM` white 14 % (dark only) |

The unit tests in `tokens.rs` are the enforcement: four-based spacing with no 20, the 4/8 radius
family (and `R_SURFACE == tray::WINDOW_CORNER_RADIUS`), the ordered ramp with 14 shared by weight,
two motion constants, the row pitch composing (`ROW_PLATE + ROW_GAP == ROW_PITCH`), the tallest
detail card fitting 200 DIP, every ladder fill neutral (`R == G == B`), **one muted tone clearing
4.5:1 on the page, the card and the well in both themes**, the primary pair at ≥ 15:1, `DANGER` at
≥ 5:1 on both pages, and the well being opaque.

### What the screens became

| Screen | Change |
|---|---|
| Unlock | 388 DIP form (the 330 cap deleted): `Passphrase` label, an **opaque `WELL`** field, the failure line in `DANGER` (persists across retyping, D29 untouched), a 32 DIP full-width `Unlock`, the DPAPI note as one `Caption` line **with paths shortened** (a full `C:\…\store-key.dpapi` was still on screen) |
| Bar | the top row is a full-bleed `CHROME` bar with a 1 DIP `SEAM`: `Vault` / `SSH keys` segments + `Lock`, all 32 DIP r4 plates; the **risk chip is deleted** (its sentence lives in the SSH agent card and the `Copy` tooltip) |
| Vault list | rows are **ground** (no rest fill), 40 DIP pitch around a 36 DIP r4 plate, hover 6 %, press 10 % + `0.985`; the **native** selection (fill + accent rail) is the only chromatic ink, our duplicate selected fill is deleted; the **count line is deleted** — the search placeholder says `Search 234 entries` / `Search 3 of 234 · Dev` / `… · 2 unreadable`; the **Refresh button is deleted** (refresh-on-show + `Ctrl+R`) |
| Detail card | 200 DIP cap, r8, pad 16, **no card at all until a row is selected**; one r4 badge (`password`/`TOTP`/`SSH`/`note`) instead of the "kind" sentence; the mask sits in an opaque `WELL`; TOTP gets a 56 DIP r8 plate with the code at 28 SB, a **`Rectangle` track** (4 DIP, r2, filled `remaining/period`) and `21 s left of 30 s`; the copy countdown moved to the 28 DIP status bar with the 150 ms fade |
| SSH page | the agent card carries the risk sentence as one muted line, one muted add-a-key line replaces the paragraph, the **`Last action` InfoBar is deleted** (the status line says it), the public-key line is selectable, key cards are r8 pad 12 |
| Status bar | 28 DIP, `Caption`, only when it has something to say (clipboard countdown, non-default `opslimit`, unreadable entries, an eviction failure, an action result) — and it renders **nothing** when empty |
| Reveal window | unchanged behaviour (capture exclusion first, hides on focus loss, text not selectable); cosmetic only: `WindowBackdrop::None` (zero glass), the secret on an opaque plate |

### Behaviour added (S7), all testable

* **Focus-on-open**: the search field takes focus **once per show** (`ElementRef::request_focus`
  from `update`, never from `view`), so the caret never fights the passphrase box.
* **Sole-match auto-select**: a query that leaves exactly one entry selects it — selection only,
  never a clipboard write (`auto_select_only_when_exactly_one_match`).
* **`Enter` = select the first match** on a non-empty query (`Msg::SelectFirstMatch`); the only two
  `Enter` bindings in the codebase are Unlock and this, and `tests/ui-fixes.rs` pins that no
  accelerator reaches `Msg::Copy`.
* **Refresh once per show** (`show_refresh_slot`/`note_shown`), not per render
  (`refresh_happens_once_per_show`).
* **Click-away auto-hide**: a 250 ms `GetForegroundWindow` chain (the `reveal.rs` pattern) hides the
  bar when another window owns the foreground, after a 2 s grace period, and **never** while the
  reveal window is open (`auto_hide_never_hides_while_reveal_is_open`). `Escape` is not in
  `AcceleratorKey`, so this is the only dismissal. It is not armed under `--smoke` (automation
  cannot give the window the foreground, so the watch would hide the very window the evidence
  script photographs — this cost one black-shot batch before it was found).

### Deviations from the spec, with the reason

1. **`CARD` / `CARD_LINE` use WinUI's own `CardBackground` / `CardStroke`**, not literal
   `#0DFFFFFF` / `#19000000`. §2's "carried by" column says exactly that, and the measured composite
   over the Acrylic page (`#2B2B2B` here) is within 1/255 of the declared `#302D27` plate.
2. **No `N of M · Vault` at the toolbar's right end** (§6 S3 asks for it *and* for the placeholder).
   Implementing both prints the same sentence twice in a 388 DIP row; the placeholder carries it.
3. **The SSH card shows the shortened public-key line, not `SHA256:…`** (§3's ASCII). The app never
   computes a fingerprint — `sshkeys::PublicKeyRow` carries the `authorized_keys` line — and adding
   a hash to the UI would be a new computation for a cosmetic string. The line is selectable and
   tooltipped, which is what the spec wants from it.
4. **The TOTP caption sits inside the plate** (the ASCII puts `21 s left of 30 s` under the track,
   inside the well): at 420 DIP a caption outside the plate would add a block to a card that is
   capped at 200 DIP.
5. **The `Mono` roles are gone**: decision 9 already says so — the TOTP code is `Title` (28 SB)
   rather than a mono face, which is the maximum this toolkit can express.
6. **The "kind" sentence is gone but the badge stays a one-word plate**: `badge_label` is a pure
   function with a unit test, so the four words cannot drift.
7. **Light-theme evidence is captured with `WSECRET_SMOKE_THEME=light`** (a smoke-only hook that
   sets `WindowVisuals::theme`), because the harness cannot change the OS theme and the pinned
   toolkit exposes no application-level theme request. The token column itself is selected by
   `Msg::ColorSchemeChanged`, which is the real observation.
8. **`after-acrylic-bright` / a second wallpaper was not captured**: changing the desktop wallpaper
   from automation is out of scope for this harness. The contrast risk C1 is instead covered by
   `after-nofx.png` (no transparency at all) plus the `tokens.rs` contrast test on the declared
   composites.
9. **Muted ink is never placed on the `WELL`.** Measured: `PrimaryText` @ 0.62 over the light well
   (`#EAEAEA`) is 4.36:1 — below the 4.5:1 floor — while it is 7.15:1 on the dark well and > 5:1 on
   the page and the card in both themes. The TOTP plate's `21 s left of 30 s` caption therefore uses
   the full-strength `Caption` inside the recess. The one muted tone is unchanged (62 %), and
   `src/ui/tokens.rs` pins the 4.36:1 fact, so a future well or tone change has to revisit the rule
   instead of silently breaking the floor.
10. **The failed-unlock line keeps the whole sentence** (D29's `none of the 9 entries … decrypt with
    that passphrase`): it is the only text that distinguishes a wrong passphrase from a store keyed
    with a different passphrase, and it wraps inside 388 DIP. It carries no path.

### Evidence

`docs/evidence-ui-after/` holds the re-captured shots (14 screens + 2 probe shots + 2 zoom crops),
described file by file in its `README.md`. Every shot comes from the real binary in `--smoke` mode
against the throwaway fixture store (passphrase `hunter2`, four vaults, one SSH key), after
`spike/ui-probe/wake.ps1` — an idle display paints window captures solid black on this host.

## D32 — session/tray audit R5 fixes (`SA-1 = W-2`, `SA-3`, `W-3`, `W-5`, `W-6 = SA-4`)

`docs/SECURITY-AUDIT-R5.md` assigned six findings in `crates/wsecret-session`; this entry records
what changed and what was deliberately left. Nothing outside the session crate was edited, no
dependency was added, and the store format, KDF, SSH agent wire format and clipboard policy in
`wsecret-ops` are untouched.

* **SA-3 — keys only while unlocked.** `run_window` now calls `WTSRegisterSessionNotification`
  **before** `attach()`/the startup push, so a real lock during the store scan/KDF/push is
  delivered. `machine::session_unlock_allowed(locked_now)` is the single rule (`Some(false)` only;
  `Some(true)` and `None` fail closed). The resident `TrayApp` gates the startup unlock and, after
  the push, asks WTS again and evicts if the session locked meanwhile. `Helper` itself re-checks
  immediately before `PushEngine::load` (`require_unlocked_session`, enabled by `TrayApp::new`,
  not by `--once`). A refusal is the new `Error::SessionLocked`.
* **SA-1 = W-2 — no copy from a posted message.** `panel::should_copy(visible, foreground,
  row_hit)` is the pure gate; `panel_proc` no longer trusts `lParam`. A left click is hit-tested
  against the **actual** cursor position (`GetCursorPos` + `ScreenToClient`); Enter additionally
  requires `GetFocus() == panel`. Hiding the flyout (toggle, Escape, focus loss) resets the model,
  so the names do not survive a hide.
* **W-3 — destroyed panel handle.** `sys::panel_message_destroys_handle` covers `WM_DESTROY` and
  `WM_NCDESTROY`; the handler clears `context.panel_hwnd` and `GWLP_USERDATA`, and `toggle_panel`
  revalidates with `IsWindow` (then re-creates) so one posted `WM_CLOSE` no longer kills the flyout
  for the process.
* **W-6 = SA-4 — teardown clear and timer failure.** `TrayApp::on_destroy` runs the shared
  `wsecret_ops::clipboard::clear_pending()` after the key eviction. `arm_clipboard_timer` now
  returns a `Result`; when `SetTimer` fails, the copy is cleared **immediately** and the footer says
  so instead of silently leaving it on the clipboard.
* **W-5 — console passphrase copies.** `Console::read_line` returns a `Zeroizing<Vec<u8>>`; the
  UTF-16 read buffer is `Zeroizing<Vec<u16>>`, `decode_console_units` writes through a
  `Zeroizing<[u8; 4]>` scratch re-zeroed after every character, and the UTF-16 copy is wiped before
  the function returns. No `String::from_utf16`/`into_bytes` intermediate remains.

**Tests added** (`cargo test -p wsecret-session`): `machine::tests::r5_sa3_…`,
`panel::tests::a_copy_needs_visibility_foreground_and_a_real_row`,
`sys::tests::r5_w3_destroy_messages_forget_the_panel_handle`,
`sys::tests::the_console_units_decode_into_a_wiped_zeroizing_buffer`,
`helper::tests::r5_w6_teardown_runs_the_shared_clipboard_clear` and
`helper::tests::r5_w6_a_failed_clear_timer_clears_the_copy_immediately`. The two clipboard tests
take `wsecret_ops::clipboard::TEST_LOCK` and skip when the clipboard is unavailable.

**Deliberately left (with the reason):**

* **SA-2** (the resident passphrase tier still cannot prompt): not in the assigned scope; it is
  the one fix that must land after SA-1/W-2, and it changes the startup prompt policy rather than
  the lock/copy gates.
* **SA-6** (a failed `WTSRegisterSessionNotification` is still silent): the registration is now
  early, but a failure is not fatal and still has no diagnostic, because exiting would turn a
  permissions/OS quirk into "no logon helper at all". The lock-state re-checks in SA-3 fail closed
  regardless; the remaining gap is the absence of push notifications, bounded by the idle timer.
  The **idle** `SetTimer` failure in `run_window` also stays unchecked (W-6 fixed the clipboard
  timer, which is the one whose failure leaves a secret behind).
* **W-4, W-8, W-11** are in `crates/wsecret-ops`, which another agent owns in this round; the
  session now calls the shared teardown/clear path but the clipboard internals were not edited here.

**Audit correction:** W-2/SA-1 suggested `GetLastInputInfo` freshness as the gate. That is not
implemented: `PostMessage` can race any clock, and a real user click is also "fresh input". The
implemented gate is the stronger, testable one — visible + foreground + a hit-test on the actual
cursor — plus keyboard focus for Enter. Conversely the audit's claim that W-5 left "2–3" copies was
accurate for this site; the fix removes all three.

## D33 — import/clipboard audit R5 fixes (`W-4`, `IP-2 = IP-3`, `IP-4`, `CS-1`)

`docs/SECURITY-AUDIT-R5.md` §8 is the ledger; this entry is the record of what changed and
what was deliberately left. Three crates were edited — `wsecret-ops` (clipboard),
`wsecret-import` (zip/pux) and the `import` command in `wsecret-cli` — plus this file and D28.
`wsecret-core`, `wsecret-app` and `wsecret-session` were **not** touched (other agents own them in
this round), no dependency was added, and the store format, KDF, SSH agent wire format and the
`.1pux` mapping are unchanged. Note that D32 still lists W-4/W-8/W-11 as "not edited here" — W-4
**is** fixed now, in `wsecret-ops`; W-8/W-11 remain open.

* **W-4 — the clipboard block outlived a failed copy.** `set_text` allocated the secret-bearing
  `GMEM_MOVEABLE` block, *then* opened the clipboard inside the closure, so the early `?` returned
  past the `GlobalFree`. Now: open **first**, allocate second, and free on every path that does not
  hand the block to the system — allocation failure, `GlobalLock` failure, and a refused
  `SetClipboardData` (where ownership does not transfer, and where the rendered text is wiped
  through `write_volatile` before the block is freed). The three exclusion-format blocks go
  through the same allocate/release/hand-over accounting, so they cannot leak either. The order is
  a testable seam: `platform::set_text_with(text, open, store, close)` takes the three steps as
  parameters and `clipboard::live_blocks()` counts blocks, so the invariants are asserted rather
  than described (tests `w4_a_failed_open_allocates_nothing`,
  `w4_a_refused_handoff_frees_and_closes`, `w4_a_successful_copy_hands_its_block_to_the_system`).
* **IP-2 = IP-3 — a declared size became memory.** Three changes: (a) `export.data` is capped at
  **64 MiB** and `export.attributes` at 64 KiB (the D28 table), not at the container's 512 MiB
  default, so the 522 KB → 1 030 MiB probe is refused on the declaration; (b)
  `zip::read_with_limit` now bounds **both** attacker-controlled sizes — declared uncompressed
  *and* compressed — before the slice is taken or a byte copied (this was IP-3: a *stored* member
  copied its `compressed` bytes with no ceiling); (c) `zip::MAX_MEMBERS` caps the
  central-directory records at 16 384 (`Error::TooManyMembers`), so the record vector is bounded
  too. `Error::TooLarge` now carries the limit it hit, so the message says which number a file
  exceeded. Tests: the `ip2_*`/`ip3_*` cases in `zip.rs` and `pux.rs`, including a ~130-byte
  archive that declares the old 512 MiB ceiling and is refused with `TooLarge { limit: 64 MiB }`
  instead of being decoded. `Plan.skipped`/`warnings` were named as an amplifier too; they are now
  bounded by the JSON ceiling itself (their entries come from that tree), so no separate counter
  was added.
* **IP-4 — plaintext outside the zeroizing boundary.** `zip::read`/`read_with_limit` return
  `Zeroizing<Vec<u8>>`, so the decoded `export.data` is wiped; every value the mapping derives
  (`password`, `username`, `notes`, `urls`, `fields`, `totp`, and the helpers `scalar`,
  `percent_decode`, `raw_base32`, `totp_secret`) is a `Zeroizing<String>`. Pinned by a type-level
  test (`ip4_every_derived_value_is_zeroizing`): a plain `String` at those points no longer
  type-checks. **What cannot be wiped** — the `serde_json` tree, and the unused capacity of any
  `Zeroizing` buffer (CS-4) — is now stated precisely in D28 instead of the previous half-true
  "the JSON tree is dropped".
* **CS-1 — the import could create a `DELETED:` entry.** `pux::push` refuses a planned name that
  starts with `wsecret_core::format::DELETED_PREFIX` and reports it as skipped with the reason (the
  vault is the first name segment, so a `.1pux` vault named `DELETED:…`, or `--prefix=DELETED:`,
  was enough). Nothing about the store format changed; the check is exactly `Entry::is_deleted`'s
  eight-byte prefix compare, so a title that merely contains `DELETED:` still imports. Tests:
  `cs1_a_planned_name_in_the_tombstone_namespace_is_skipped`,
  `cs1_a_title_containing_the_prefix_is_still_a_normal_name`, and end-to-end
  `cli.rs::cs1_an_import_never_creates_a_tombstone_name` (import `--apply`, then one `set`, then
  `list`: the imported entry must survive — the CS-1 failure mode).

**Left open, with the reason:**

* **`Store::insert_new` does not exist** (`SECURITY-AUDIT-R5` §7 fix 6). CS-1's real fix is a
  create-path rule in `wsecret-core` so *every* front end inherits it; `wsecret-core` and
  `wsecret-app` were out of scope for this session, and a store written elsewhere must keep
  listing and showing `DELETED:`-named entries. **The `wsecret-app` write path is still
  unguarded** — importing is no longer a route, writing from the app still is. This needs the
  core/app owner.
* **No streaming JSON parse** (IP-2's second half). A ceiling bounds the amplification; a streaming
  parser over hostile input is a new parser where a bug means a secret leak, and it would not
  reduce the tree's own peak by more than the ceiling already does. The residual peak is the
  decoded buffer plus `serde_json`'s tree, ~2–3× the 64 MiB ceiling at worst.
* **`Zeroizing` still wipes `len`, not `capacity`** (CS-4, `wsecret-core`, out of scope): the
  buffers added here are built with `to_string()`/`to_vec()`, whose capacity is their length, so
  the added sites are exact; the trait itself remains the hazard the audit described.
* `IP-5`, `IP-6`, `IP-7`, `IP-8` (the other import findings) and everything else in the audit's §1
  are untouched. One is worth stating: **IP-5's overflow panics are still there** — this session
  used `saturating_*` only where it rewrote a line and did not convert `zip.rs` to `checked_*`
  systematically.
* **`read_export`'s 2 GiB cap is still a `metadata()` check before a whole-file read** (IP-8): the
  new ceilings bound what the *parser* allocates, not what the CLI reads into memory first.

**Audit corrections:** the W-4 report put the leak on "the early return skips the `GlobalFree`",
which is right, but the block also leaked on the `GlobalLock` failure path, and a naive fix that
just moved the `GlobalFree` would free a block the *system* had taken on the success path — handing
ownership over is the invariant that matters, and that is what is tested. IP-3's suggested "require
`compressed <= uncompressed` for stored members" was not taken: bounding `compressed` by the
caller's limit is the property that matters, and the extra rule would reject archives a real tool
may write. IP-2's "cap `Skipped`/`warnings` counts" turned out to be unnecessary once the JSON is
capped, because those vectors can only be filled from the tree.

## D34 — UI round 2: the client is 420 DIP, the missing store is a state, the row reserve

`docs/UI-QA-R5.md`'s "top three for the next iteration" (its §10) minus the first item, which the
widget owners landed separately. Scope: `crates/wsecret-app/src/tray.rs`, `src/ui/{tokens,views,shell,widgets}.rs`,
the evidence set, and this file. `wsecret-core`, `wsecret-cli`, `wsecret-import`, `wsecret-ops`,
`wsecret-session` and `src/vault.rs` were not edited, no dependency was added, and no security
behaviour changed (capture gate, clipboard clear, mouse-only copy, reveal window, lock). `unsafe`
stayed inside `sys.rs`/`tray.rs` with `// SAFETY:` comments; no `unwrap`/`expect`/`panic!` outside
tests.

### 1. The window is sized by its **client** area (closes `D-2b`)

`SetWindowPos` takes the *outer* rect, so pinning `tokens::WINDOW_WIDTH` (420) there left a 407 DIP
client and a 375 DIP content column. `tray::place_bottom_right` now:

1. asks `AdjustWindowRectExForDpi` for the frame this window actually draws (its own `GWL_STYLE` /
   `GWL_EXSTYLE` at its own DPI, so a DPI change or a rounded-corner frame is included),
2. sizes the target with that frame **added** (`target_size` returns an outer rect for a *client*
   target), clamps the client height so the outer rect still fits between the two 8 DIP margins,
3. re-measures with `GetWindowRect`/`GetClientRect` and corrects once if the realised client differs
   from the target — so the guarantee does not depend on the query being right the first time.

Measured on this host (200 % DPI, `spike/ui-probe/clientsize.ps1`):
**client `840 × 1250` physical = `420.0 × 625.0` DIP**, outer `866 × 1263` physical =
`433.0 × 631.5` DIP, frame `26 × 13` physical = `13 × 6.5` DIP. The content column is therefore the
spec's **388 DIP** (`CONTENT_W`, `docs/UI-REDESIGN.md` §2/§3) for the first time.

Consequences, all documented where they bite:

* `tokens::WINDOW_WIDTH` and `WINDOW_MIN_HEIGHT` are **client** numbers now (they already were in
  spirit: `client_size` and `WindowConstraints` are client-size properties).
* `tokens::WINDOW_FRAME_ALLOWANCE` is **deleted**: the frame is measured, not guessed. The token test
  that used it now asserts the tray-bar shape on the client numbers alone.
* `initial_client_height()` returns the same client height `place_bottom_right` will set, so the
  first frame does not jump.
* `spike/ui-probe/shotbytitle.ps1` now saves the **client** area (`GetClientRect` +
  `ClientToScreen`, one crop): `PrintWindow` paints the frame band black and the capture would
  otherwise carry a 13 px ring that shifts every measured coordinate. Evidence images are
  **840 × 1250** again, and `pixel (0,0)` is the page's top-left corner.
* No new smoke output line (`docs/APP-UX.md` §5.2 stays true); the geometry is measured from outside
  the process by `spike/ui-probe/clientsize.ps1`.

### 2. "No vault on this PC" (`D-3`) — probed before the passphrase is asked

The lock screen used to show the form and only fail after an unlock attempt. Now:

* **One `std::fs::metadata` per probe** (`shell::store_file_exists`, never the store open, never the
  KDF) decides the state. It runs once in `Shell::create`, before the first frame — that is the only
  file I/O on the UI thread in this crate, and it is deliberate: a background probe would paint the
  form and swap it out, i.e. exactly the defect. `metadata` on a local path costs microseconds and
  touches no key material.
* With no store the root renders **`missing_store_screen`** instead of `unlock_screen`: the stock
  empty-state composition (padlock glyph, `No vault on this PC` at 20 SB, the looked-for path at
  `Caption 12` muted, and §3's hint at 14 muted), centred, no box, no field. The path is shortened to
  its **last two components** (`…\ui-vaults\store`, `widgets::shorten_store_path`) with the full path
  in the tooltip, so the state says *which* store it looked for without putting a `C:\Users\…` on
  screen (`docs/UI-DESIGN.md` §11).
* The hint (`Create one in Windows Terminal: wsecret init. Then click the tray icon again.`) is
  **true**: while the state is up, the existing 250 ms dismissal beat re-probes the path (one
  `metadata` per beat), so creating the store in a terminal turns the state back into the unlock form
  without a restart. The chain stops as soon as the store is found, and it is not armed under
  `--smoke` (the evidence capture must see the state it asked for).
* `store_missing()` is only consulted while there is no session: an open store proves the store
  exists, so an unlock is never hidden behind the state.
* The CLI and `vault.rs` are untouched: the smoke path against a missing store still reports
  `SMOKE list_query=failed reason=no store at …` and exits 1 — which is the run the new shot is taken
  from.

### 3. The clipped row (`D-10a`) — the partial row is **reserved**, not faded

A `ListView` whose viewport is not a whole multiple of the 40 DIP pitch always clips its last visible
row, and the pinned crate gives a view no measured height to snap the viewport with. The list now
sits in a `Border` with **one `ROW_PITCH` (40 DIP) of bottom padding**:

* the list stays scrollable (nothing is removed or hidden), and the reserve is part of the scroll
  gutter, so the bottom-most row of the content can still be scrolled fully into view;
* the sliced row no longer butts against the detail card, which is what made it read as *text under
  the card*; the slice now reads as a scroll affordance, like every WinUI list that clips a row;
* a **fade** was rejected: this toolkit has no gradient, the page has no fill (decision 1: the Acrylic
  *is* the page), and a scrim band over it would paint a grey stripe rather than a fade.

Residue, stated: a partially visible row is still how a `ListView` shows "there is more"; only the
portions of the viewport that are *not* on the 40 DIP grid can make it whole, and the toolkit exposes
no measurement to compute that.

### Not done, with the reason

* **`D-7`** (passphrase retention on the D10 "store already held" case) and **`D-11`** (no page fill
  with the backdrop off) are unchanged: both are owner decisions (a passphrase left on screen;
  a page fill that would cover the Acrylic), not polish.
* **`D-4(b)/(c)`** (unlock centring with an error, the 8/8/12/16 rhythm) stay as they are: see
  `docs/UI-QA-R5.md` §12 — the visible gap is template padding, and the current form reads as one
  evenly spaced group.
* The **focus walk** is still a code claim (`SendKeys`/`PostMessageW` do not reach WinUI's input sink
  on this host).

## D35 — store-core and logon-helper audit R5 fixes (`CS-2`, `CS-3`, `CS-4`, `SA-2`, `SA-6`, `SA-9`)

`docs/SECURITY-AUDIT-R5.md` §7 items 4 and 9-10 assigned six findings: three in
`crates/wsecret-core` and three in `crates/wsecret-session` (`SA-9`, shipped as well). This entry
records what changed, what it costs and what is deliberately left. No dependency was added, the
store **format** (512-byte blocks, `msg_id = 0`, the three contexts, the 474-byte entry, the golden
derivation value), the KDF parameters, the SSH agent wire format and the clipboard policy are
untouched, and no `wsecret-app`/`-cli`/`-import`/`-ops` source was edited.

### CS-2 — the write is now durable before it is reported (LOW)

Nothing called `sync_all`/`FlushFileBuffers` anywhere on the store path, so a power loss could
persist neither the old block nor the new one — and a torn block is skipped by `walk` (D12), which
is how an entry can silently disappear while every command exits 0.

* `Store` owns a `Syncer` and every write goes through it: the header in `create` and every block in
  `write_entry_at` (`insert`, `replace`, `replace_at`, `remove`). The barrier runs **while the
  512-byte block is still locked** and **before** the call returns `Ok`.
* A failed barrier is not swallowed and is not disguised as "nothing was written": it is the new
  `wsecret_core::Error::SyncFailed(io::Error)` — *"the write reached the store but could not be
  flushed to disk, so a power loss may still lose it"* — which the CLI/app print and exit non-zero
  on. The bytes *are* in the file; only the guarantee is missing, and the message says exactly that.
* `create` also **deletes** the file when either the header write or the barrier fails, so a failed
  `init` no longer leaves a 0-byte store that the next `init` calls "already exists" and the next
  `open` calls "truncated" (the audit's second example).
* The write pattern is unchanged (no journal, no rename-into-place, no format byte). `Syncer` is a
  private trait with the real `FlushToDisk` implementation; the tests substitute a recorder through
  `Store::create_with_syncer`, which is the seam that makes "the barrier was taken" and "a failed
  barrier is reported" assertable — no portable test can make a real flush fail.

**Residue, stated (the format cannot fix it):** `replace`/`replace_at`/`remove` overwrite the
existing 512-byte block **in place**, so a crash in the middle destroys the old entry no matter when
the flush happens; the flush makes the *new* bytes durable, it cannot make the overwrite atomic. Only
a growing store (a header, then appends) is fully protected. Fixing the in-place case needs a new
block layout or a journal — i.e. a format change, which §6 forbids.

### CS-3 — the TOTP seed no longer survives on the stack (LOW)

`hmac_sha1` wiped its two padded keys by hand (R1 L-03) and left everything else: `sha1`'s `u32`
state, the padded `tail` block (a verbatim copy of the seed for the inner hash), `compress`'s 80-word
schedule (`w[0..16]` *is* the padded key), the inner hash and the digest.

* All six live in `Zeroizing` buffers now, so the wipe happens on every return path instead of at one
  hand-written place: `Zeroizing<[u8; 64]>` ×2, `Zeroizing<[u32; 5]>`, `Zeroizing<[u8; 64]>`,
  `Zeroizing<[u8; 20]>`, `Zeroizing<[u32; 80]>`.
* That needed a `u32` wipe: `Zeroize for [u32; N]` → `sys::memzero_u32`, the volatile
  `hydro_memzero` loop. It lives in `sys` because that is the one module allowed to view a
  `&mut [u32]` as bytes (the Windows version is `unsafe` with a `// SAFETY:` comment; the non-Windows
  one is a plain loop, since the crate root forbids `unsafe` there).
* **The arithmetic is untouched**: the RFC 2202/4226/6238 vectors, the FIPS SHA-1 vectors and the
  golden TOTP values are byte-identical, and the existing golden tests were not edited.

### CS-4 — the wipe covers the whole allocation (LOW)

`Zeroize for Vec<u8>` wiped `len` bytes, so the unused capacity of a grown buffer (and the tail a
`truncate` leaves) survived. The impls now wipe **`capacity()`** bytes: the unused tail through
`Vec::spare_capacity_mut` (safe — no `unsafe` entered `zeroize.rs`), then the initialised prefix.
`Vec<u16>` does the same, and `String` delegates to its byte buffer (`into_bytes` keeps the
allocation).

The *residue* is now written down in `zeroize.rs`'s module docs instead of being implicit:
**a buffer freed by an earlier reallocation of a growing `Vec` is unreachable** and cannot be wiped
by the type — the caller must preallocate (`Vec::with_capacity`), which is what `base32_decode`, the
entry encoder and the console reader already do. The doc example was changed to grow nothing, so it
no longer teaches the one thing the type cannot fix.

### SA-2 — the passphrase tier is reachable again, and the error tells the truth (MEDIUM)

`resident()` called `set_interactive(false)` **before** `run_window`/`attach`, and `attach` is where
the startup unlock happens — so with the passphrase tier every unlock (startup, tray "Unlock", "Load
keys") returned `PromptBlocked` without ever asking, i.e. `wsecret-session --passphrase` was dead,
and the error advised the tray's "Unlock" item, which is the same blocked path.

* The switch moved into `TrayApp::attach`, **after** `startup_unlock()`: the startup unlock (the one
  place that runs before the message loop) may now prompt on the console/stdin, and every later
  unlock still refuses to prompt. `main.rs` no longer sets it.
* R3-M-01 is kept *exactly*: a prompt inside the window procedure would block every queued
  lock/logoff notification and the eviction behind it. The audit's alternative ("ask when a console
  exists") is not implemented — a console existing does not make a blocking prompt safe for the
  eviction watchdog, and `TrayApp::attach` runs on the same thread the message loop uses.
* `Error::PromptBlocked` now says what is true: one prompt is possible **during the startup unlock**;
  restart the helper from Windows Terminal (`--passphrase`) to type it, or `--enrol-dpapi` for a
  silent unlock. The tray advice is gone. `Error::InputClosed` lost its "a logon helper cannot
  prompt" claim for the same reason.
* Residue: at a real Explorer logon there is no console, so the startup prompt falls back to stdin
  (EOF) and the tier still needs `--enrol-dpapi`; `docs/RUNBOOK.md`'s trigger table still says
  "one prompt with the passphrase tier" for a workstation unlock, which is only reachable through
  `--once` or a restart. Both are recorded here rather than papered over.

### SA-6 — a failed registration is no longer silent (LOW)

`WTSRegisterSessionNotification`'s result was only used at teardown, and `SetTimer`'s return value
was dropped: either failure left the helper with a weaker (or no) eviction trigger and no
diagnostic, while the tray said "unlocked".

* `sys::startup_warnings(registered, idle_timer)` is the pure rule (and the test seam): one line per
  failure, each naming the **consequence** ("a lock, logoff or disconnect will not evict the keys",
  "the idle timeout will not evict the keys") and each saying the helper **keeps running**.
  `run_window` pipes them through `WindowEvents::on_warning` (log + tray tooltip) after `attach`.
* Neither failure is fatal, per §7 item 9: exiting would turn a permissions/OS quirk into "no logon
  helper at all". With no session notifications the remaining bound is the idle timeout; with no
  idle timer it is lock/logoff/disconnect plus an explicit tray "Lock".

### SA-9 — the flyout stops re-unlocking the store on every status change (INFO)

`WM_APP_STATUS` → `refresh_panel` → `on_panel_open` → `panel_names` opened the store, unwrapped the
DPAPI blob and scanned every block on **every** status post — including while the flyout was hidden
(where it was pointless: `hide_panel` had already reset the model) — so a tray repaint could race a
running `wsecret set` for the file.

* A status change now refreshes the flyout only when it is **created and visible**
  (`sys::status_refreshes_panel`, a pure rule with a test). A hidden flyout is left locked and empty.
* `TrayApp` caches the list per **generation**: `Helper::panel_epoch()` changes on a real lock/unlock
transition (in `notify`) and when the helper re-reads the store for a key reload, so a refresh that
changes nothing costs no store access, and the first refresh after a transition never serves a
stale "unlocked" list.
* The cache is dropped on `on_panel_shown` (a deliberate open must see what the CLI wrote) and on
  `on_panel_hidden` (no name survives a hide, SA-1/W-2). Both are new default-no-op methods on
  `WindowEvents`.
* **Not weakened:** the copy gate (`should_copy`: visible + foreground + an actual cursor hit-test)
  is untouched, and every copy still does its own scoped unlock (`panel_secret`) — D24 forbids
  keeping the store key across calls, so a *secret* is never cached. That leaves the copy path's
  per-call unlock in place, which is the deliberate design and not a defect to "optimise" away.

### Tests added

`cargo test -p wsecret-core`: `store::tests::cs2_the_header_and_every_block_are_flushed`,
`store::tests::cs2_a_failed_flush_is_reported_and_the_entry_is_still_there`,
`store::tests::cs2_a_store_whose_header_cannot_be_flushed_is_not_left_behind`,
`totp::tests::cs3_the_seed_lives_only_in_zeroizing_working_buffers`,
`zeroize::tests::cs3_the_working_words_of_sha1_are_wiped`,
`zeroize::tests::cs4_the_wipe_covers_the_unused_capacity` (plus the existing RFC 6238/2202 and FIPS
SHA-1 vectors, which were **not** edited — that is what proves the wipe changed no arithmetic).

`cargo test -p wsecret-session`:
`helper::tests::r5_sa2_the_startup_unlock_may_prompt_and_later_ones_may_not`,
`error::tests::r5_sa2_the_blocked_prompt_names_a_path_that_works`,
`sys::tests::r5_sa6_a_failed_registration_and_timer_are_reported`,
`sys::tests::r5_sa9_only_a_visible_flyout_is_refreshed_by_a_status_change`,
`helper::tests::r5_sa9_the_flyout_list_is_cached_per_generation`. Every one fails on the pre-fix code:
the SA-2 pair counts prompt calls (0 before, 1 at startup and 0 later now), the SA-9 pair counts store
unlocks, SA-6 asserts the diagnostic text that did not exist, CS-2 injects a failing barrier through
the seam, and CS-3/CS-4 assert the wipe they describe.

### Audit correction

`CS-2` is worded as "a crash can lose the old *and* the new secret". That is only true for
`replace`/`replace_at`/`remove`, which overwrite in place; for an append the existing blocks are
untouched, so the loss is the new entry, not the store. The flush also cannot fix the in-place case —
that is why the residue above is a statement about the format (no journal) rather than a bug list.
Conversely the audit is right that nothing was flushed: the two in-tree `sync_all` calls it compares
against (`wsecret-cli/src/ssh.rs`, `wsecret-session/src/sys.rs`) were the only ones.

## D36 — UI round 3: one voice, one primary plate, one name column, a card that is a surface, and a flyout that is Win11

`docs/UI-CRITIQUE-R6.md` §2 items 1–5 and §3's two removals, plus §2 item 3's second half (the tray
flyout). Scope: `crates/wsecret-app/src/ui/{tokens,views,shell,widgets}.rs`,
`crates/wsecret-session/src/{panel,sys}.rs`, `spike/ui-probe/*`, the evidence set and the docs.
`wsecret-core`, `-cli`, `-import`, `-ops` and `crates/wsecret-app/src/vault.rs` were **not** edited,
no dependency was added, and no security behaviour changed: the capture gate, the verified clipboard
clear, the mouse-only copy policy, the reveal window and the lock path are untouched. Every
`unsafe` block stays inside `sys.rs`/`tray.rs` with a `// SAFETY:` comment, and there is no
`unwrap`/`expect`/`panic!` outside tests. The `SMOKE …` output shape is unchanged (tests and tooling
parse it).

### 1. One voice (`docs/UI-CRITIQUE-R6.md` §2 item 1) — done

| Was | Is | Where |
|---|---|---|
| `locked; 0 keys evicted from the agent` | `Locked` | `ui/shell.rs::finish_lock` |
| `reveal window open — it hides when it loses focus, and capture exclusion is applied before the secret is drawn` | `Reveal window open` | `ui/shell.rs::finish_reveal` |
| `evicted` (SSH state plate) | `not loaded` | `ui/widgets.rs::status_chip` |
| `2 identities — 1 from this store, 1 other` (headline) | `Agent running · 2 keys`, census in the tooltip | `ui/views.rs::ssh_page` |
| `This code cannot be generated: this TOTP secret cannot be read: not a base32 secret.` | `This entry's key is not a TOTP secret.`, cause in the tooltip | `ui/views.rs::entry_detail` |
| `Search 1 entries` | `Search 1 entry` (`w::plural`) | `ui/shell.rs::search_placeholder` |

No `SMOKE` line was touched: the smoke path prints `unlock_ms`/`paint_ms`/`list_query`, never a
status sentence. The lock screen's failure arm (`locked, but the agent kept some keys: …`) is kept —
it reports a security-relevant partial failure, not machinery.

### 2. One primary plate per screen (`§2 item 2`) — done

* `Lock` (workspace bar) is `subtle_overrides`: white is the action, not the exit.
* New `tokens::selected_overrides`: `HOVER` fill (pre-composited over the page, because an override
  renders **nothing** when the value is translucent — measured), a 1 DIP `WELL_LINE` as
  `ButtonBorderBrush`, full-strength ink; the label gains `CAPTION_STRONG_WEIGHT`, so selection is
  still not carried by tint alone (§4). A selected state also gets a **border**, which the quiet
  chip does not have — a third cue.
* Page segments and vault chips use it. `widgets::on_primary` (the white-fill label helper) is
  deleted: the selected chip is no longer the primary pair, so there is nothing to invert.

White now appears exactly where the action is: `Unlock`, `Copy secret`/`Copy code`, and `Load` while
the key is not loaded (`r5/r5-vault-all.png`, `r5/r5-select.png`, `r5/r5-ssh.png`).
Monochrome is untouched: the native accent rail is still the only chroma (D22).

**Measured**: selected plate `#302D28` (dark) with 13.7:1 ink, `#E7E7E7` (light) with 14.2:1 —
against the primary pair's 15.4:1. The plate is the *hover* step, not the press step, so hovering a
selected chip still moves (`the_selected_chip_is_not_a_second_primary_plate`).

### 3. One name column (`§2 items 3/4`) — done

The row is `Grid[Star, Auto]`: name on the left (`Body 14`, character ellipsis), the vault as a
**trailing** `Caption 12` caption on the right. Names start on one edge whether the vault caption is
shown or the list is filtered, and choosing `Dev` no longer moves every name by the width of the
longest vault label (measured before: names began at 26 DIP with no prefix and 71 DIP with one;
after: 24.0 DIP for all nine rows, in both shots — `r5/r5-vault-all.png`, `r5/r5-vault-dev.png`).
The trailing caption is on **every** row while unfiltered, `Other` included (`w::vault_label`, shared
with the chip, so the filter and the list cannot disagree). The selected row keeps full-strength ink
(D-6's 4.44:1 measurement is unchanged). D26's wording is amended below.

### 4. The dark card is a content surface (`§2 item 5`) — done

`tokens::card_fill(scheme)`: dark is now `#B32E2E2E` (a neutral `#2E2E2E` at 70 % opacity) instead of
the toolkit's `CardBackground` (white 5 %). Light keeps the white-70 % card brush (the critique's
item 6 is a light-theme owner question and was **not** taken here).

Why: the Acrylic page and the wallpaper behind it came through a 5 % plate. Measured in
`docs/evidence-ui-after/r5/r5-select.png` before this change: the card read `#3A324D` at its top and
`#363638` at its bottom against a `#2B2B2B` page and `#373737` for the SSH card at the same y — a
violet gradient that read as decoration. After: the card is neutral in both shots, and at most 30 %
of the wallpaper can reach it.

Re-measured pairs (declared page `#23201A`, the app's own composite):

| pair | before | after |
|---|---|---|
| card / page (dark) | `#2E2D25` → **1.15:1** | `#2B2A28` → **1.13:1** |
| muted ink on the card (dark) | 6.38:1 | **6.46:1** |
| full-strength ink on the card (dark) | 14.05:1 | **14.34:1** |
| well / card (dark) | 1.22:1 | **1.21:1** |
| hover tone on the card (dark) | 1.21:1 | **1.20:1** |
| card / page, muted ink on the card (light, unchanged) | 1.07:1 / 4.79:1 | 1.07:1 / 4.79:1 |

Every pair still clears its floor, the ladder is still neutral by construction (the new fill is
`R == G == B` and is asserted in `every_ladder_fill_is_neutral`), and the card is now located by its
hairline + dark-only top rim rather than by a tint — which is what Win11 does over Mica.

**Measured on the rendered window** (`docs/evidence-ui-after/r5/r5-select.png`, 200 % DPI): the page
is `rgb(43,43,43)` and the card fill `rgb(45,45,45)` — a 2/255 step, **1.03:1** (the declared token
page `#23201A` gives 1.13:1). What locates the card is the 1 DIP hairline `rgb(39,39,39)` and the
dark-only 1 DIP top rim `rgb(74,74,74)` (`zoom-card-corner.png`). That is the trade the critique
asked for — the tint that used to draw the card was the *wallpaper*, not the product — and it is
recorded here rather than smoothed over: if the owner wants more separation, the honest knob is a
lighter neutral in `card_fill` (one token), not a return to a 5 % white plate.

### 5. The two removals (`§3`) — done, information preserved

1. **The lock screen's DPAPI note** is no longer a paragraph. The `Passphrase` label carries the full
   text as its **tooltip** (`widgets::unlock_note`), including the probe's own answer (which is why
   `probe_silent_unlock` and `Msg::SilentProbed` stay: the fact "no silent unlock, so the passphrase
   is always required" is discoverable, word for word, and `docs/APP-UX.md` §2's claim about the
   probe is still true — it is simply a tooltip now). If the probe has not answered yet, the tooltip
   carries the standing sentence instead of an empty string (`the_unlock_note_is_always_discoverable`).
2. **The caption subtitle** shows only when the open store is **not** the default path:
   `%USERPROFILE%\.secret` (or whatever `SECRET_STORE` names) renders `wsecret` alone, anything else
   renders `wsecret · <name>` (`widgets::caption_subtitle`, `shell::store_is_default`). The Win32
   window title stays exactly `wsecret` — the capture-exclusion guard looks the window up by that
   title (`docs/UI-REDESIGN.md` §8 C3), so this is the `TitleBar` *subtitle* only.

### 6. The tray flyout (`§2 item 3`, second half) — done, in our own GDI

`crates/wsecret-session` must not link a UI toolkit (`PROJECT.md` §2.1), so all six changes are
Win32/GDI:

* **DWM rounded corner**: `DwmSetWindowAttribute(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, ROUND)`,
  copied verbatim from `crates/wsecret-app/src/tray.rs` (`dwmapi` is part of the OS — no new
  dependency). Measured on the screen grab: the desktop shows through the top-left corner up to
  ~11 physical px at y=0, ~4 px at y=4 and 2 px at y=40 — a curve where the old capture had fill at
  pixel (2,2) (`docs/evidence-ui-after/zoom-tray-corner.png`).
* **`RoundRect` r4 for the row bands** (the app's `R_CONTROL`), inset 2 DIP inside the 36 DIP pitch,
  with `NULL_PEN` selected for the fill and both objects restored. Visible on the hovered row of
  `after-tray-panel.png`.
* **The app's type ramp**: GDI 16/12/14 → 14/600 (title), 14/400 (rows), 12/400 (state line and
  footer) — the app's `BodyStrong` / `Body` / `Caption`. The flyout no longer owns a second scale.
* **Content-sized locked state**: `panel::panel_size(state)` returns 300 × 460 DIP while unlocked and
  300 × **120** DIP while locked (`LOCKED_H = 64 header + 20 + 36 footer`). The locked plate used to
  be a 460 DIP void with one sentence at the bottom; the capture is now 600 × 240 physical
  (`after-tray-panel-locked.png`).
* **The copy gate is untouched**, byte for byte: `panel::should_copy(visible, foreground, row_hit)`
  plus the `GetCursorPos`/`ScreenToClient` hit-test, and the `VK_RETURN` path still requires
  visible + foreground + focus. Re-proved on this host by accident of the harness: a posted
  `VK_DOWN` to the flyout is ignored (the script's process cannot take the foreground), while a
  posted `WM_MOUSEMOVE` only paints a hover band — which is why the shot uses the pointer path.
* **Unlocked evidence, for the first time.** The resident helper cannot re-unlock the store from
  inside its message loop (D16/D24: no prompting after start-up), so the passphrase tier always
  reports the flyout as locked. The unlocked shot is therefore taken with a temporarily DPAPI-sealed
  store key (`wsecret-session --enrol-dpapi`, documented in `docs/RUNBOOK.md`), and
  `spike/ui-probe/traypanel.sh` **deletes** the blob afterwards so the fixture store is left exactly
  as it was found. Both states are now in the evidence set.

### Not done, with the reason

* **`docs/UI-CRITIQUE-R6.md` §2 item 6** (light card `#FFFFFF` + a 12 % hairline, and the
  one-accent question) is **not** taken: this round's brief was items 1–5 plus the flyout, and the
  accent question is an owner call, not a polish step. The light card is unchanged.
* **`docs/UI-CRITIQUE-R6.md` §2 items 7–10** (drop the duplicate `Passphrase` label above a field
  whose placeholder is the same word, drop the `password`/`note` badges, move the count into the
  status bar and make the search placeholder a placeholder, give the lock screen a glyph heading,
  show the SSH key's own label instead of the truncated wire form) are **not** taken: they were not
  in this round's brief, and items 7 and 8 contradict `docs/UI-REDESIGN.md` §3's ASCII, which wins.
  They stay open in `docs/UI-QA-R5.md` §14.3.
* **The right-aligned key count in the flyout's header** (critique §4) is not added: the state line
  already carries `unlocked · 9 entries` at 12 DIP, and a second count in the same 300 DIP header
  would say it twice.
* **`D-7`** (passphrase retention on the D10 case) and **`D-11`** (no page fill with the backdrop off)
  are unchanged owner decisions, as are `D-4(b)/(c)` and the focus walk (still a code claim).

## D37 — the cheap tail of the audit R5 batch (`W-7`, `CS-7`, `IP-5`, `IP-7`, `CS-8`)

`docs/SECURITY-AUDIT-R5.md` §7 item 10 (plus the leftovers of item 9) assigned the trivial batch:
no behaviour change, no store-format byte, no KDF parameter, no agent wire format, no new dependency,
no user-visible string. Five ids landed; six did not, and the reason for each is below rather than
implied. No `wsecret-app` or `wsecret-session` source was touched (a concurrent session owns both),
which is exactly why four of the six are deferred.

### W-7 — `wsecret-ops` declares the unsafe policy like every other crate (LOW, policy)

It was the only crate in the workspace with no `#![deny(unsafe_code)]`, so the fence that protects
the next change did not exist in the one crate both key-holding binaries link.

* `crates/wsecret-ops/src/lib.rs` now has the crate-root `#![deny(unsafe_code)]` and **one**
  `#[cfg_attr(windows, allow(unsafe_code))]` on each of the two modules that declare Win32 by hand
  (`clipboard`, `tray_icon`) — the same shape `wsecret-app` uses for its `tray` module. The `allow`
  is `cfg(windows)` because each module's `#[cfg(not(windows))] mod platform` stub contains no
  `unsafe` at all; every block behind it already had a `// SAFETY:` comment. The crate docs gained
  the `# Safety` section that says so.
* Verified, not assumed: adding one `unsafe {}` to `store.rs` fails the build with *"usage of an
  `unsafe` block"* pointing at the new root attribute (probe reverted immediately). No behaviour
  change, no source line inside the 23 blocks moved.

### CS-7 — the four tests that asserted less than their names (LOW)

* `zeroize.rs`: `String::zeroize` now delegates to a private `wipe_string_bytes` that hands the
  wiped buffer back, so a test can look at the bytes. The old case asserted `s.is_empty()`, which
  is true for *any* implementation because the value is moved out — removing the wipe entirely left
  it green. The duplicated UTF-16 case (identical five lines twice) is deleted, and the new
  `cs7_the_string_wipe_is_observed_not_assumed` also covers the spare-capacity string. Checked by
  mutation: deleting `bytes.zeroize()` from the helper makes it fail.
* `store.rs` (`sec_r1_h01_…`): each row now names the **exact** variant and the limit it carries
  (`OpslimitTooSmall(MIN_OPSLIMIT)` for `0`/`1`, `OpslimitTooBig(DEFAULT_MAX_OPSLIMIT)` for the
  ceiling). `OpslimitTooBig(_) | OpslimitTooSmall(_)` let the `opslimit = 0` row pass on the wrong
  error. The 500 ms sanity bound stays but its comment now says what it does and does not prove.
* `store.rs` (`scanning_1000_entries_is_fast`): the `< 1 ms` single-entry round trip is gated on
  `!cfg!(debug_assertions)` like the other three budgets in the same test; it was unconditional
  while the comment above it promised "only release is held to it".
* `tests/upstream_fixture.rs`: the C-written TOTP entry is pinned to its real code instead of
  `format_code(code).len() == 6` (see *Audit correction* below for the number).

### IP-5 — hostile ZIP64 offsets are an `Error` in every build (LOW)

`zip.rs` added attacker-controlled offsets with plain `+`, so a debug build (`cargo run`,
`cargo test`, a future fuzz harness) panicked where release wrapped to a clean error.

* A private `end_of(at, len) -> Result<usize, Error>` (`checked_add`, `Error::BadDirectory("offset
  overflow")`) now builds all three windows: the ZIP64 EOCD record (`record_at + 56`), the local
  header (`start + 30`) and the member data start (`start + 30 + name_len + extra_len`). The module
  docs state the rule. The fourth site the audit named (`count.max(1) * 2 + 1`) was already
  `saturating_mul`/`saturating_add` from the IP-2 work, so nothing was needed there.
* Test `zip::tests::ip5_a_hostile_zip64_offset_is_an_error_not_a_panic` builds both hostile shapes
  by hand (a ZIP64 local-offset extra field of `u64::MAX`; a saturated classic EOCD whose ZIP64
  locator points at `u64::MAX`) and asserts the typed refusal, plus a *readable* offset and a
  *merely wrong* offset through the same fixtures, so the test cannot pass on "everything is
  refused". Checked by mutation: restoring `+` makes it panic with *"attempt to add with
  overflow"*.

### IP-7 — `unique_name` never hands out a used name (LOW)

After `-9999` the old loop fell through to `return base.to_string()` — a name that is *in* `used` —
so the 10 000th item with one title silently shared a name with another (skipped as "already
present", or replacing it under `--overwrite`).

* `unique_name` returns `Option<String>` and the search bound is the **pool**, not a magic number:
  `used` holds `n` names after `base` is inserted, so among `base-2` … `base-(n+1)` one is free.
  `None` is therefore unreachable for a finite plan; when it does happen `push` reports a skip
  (*"no unique name is left for this entry"*) instead of writing a duplicate. The `-2` suffixing,
  the `KEY_MAX` head clamp and the UTF-8-boundary cut are unchanged, so every name that fit before
  is byte-identical.
* Test `pux::tests::ip7_a_name_is_never_reused_when_the_suffixes_run_out` pre-fills a pool with
  `base` + `-2` … `-9999` (the exact edge, in one call) and asserts the next name is `-10000` and
  the one after `-10001`; a 301-byte base still yields a 255-byte name ending in `-2`. Fails on the
  old code (it returns the bare base).

### CS-8 — the prototype check now exists (INFO)

`hydrogen-sys`'s docs promised `tests/signatures.rs` and the crate had no `tests/` directory.

* `crates/hydrogen-sys/tests/signatures.rs` (new) pins each of the seven declarations to the exact
  `unsafe extern "C" fn(..)` type its C prototype dictates — a compile-time coercion, so a drifted
  parameter width, order or return type stops the build (verified by mutating `msg_id: u64` to
  `u32`) — and matches the **vendored `hydrogen.h`** (compiled in with `include_str!`,
  whitespace-normalised) so re-vendoring a header whose prototypes moved fails the test (verified by
  renaming a parameter in the header). The ABI facts the declarations rest on are then exercised
  against the real library: `bool` is 1 byte and `hydro_equal` returns exactly 0/1 (the only reason
  declaring it `bool` is sound), `hydro_secretbox_decrypt` returns exactly `-1` on a MAC failure and
  on a short ciphertext, `hydro_pwhash_deterministic` accepts the `memlimit = 0`/`threads = 1`
  parameters this crate passes, and the two `void` functions really write their buffers.
* To let the test reach the declarations, the extern block's items became `pub` and are re-exported
  from a `#[doc(hidden)] pub mod ffi` documented as "not an API". That is the whole public-surface
  change; no prototype, symbol or calling convention changed.
* **Not done, deliberately:** the audit also asks for `Option`/`Result` instead of
  `assert_eq!(rc, 0, …)` in `secretbox_encrypt`/`pwhash_deterministic`. Both are unreachable today
  (`impl/secretbox.h:149-172`, `impl/pwhash.h:73-92` return 0 for every parameter set this crate
  passes), and changing them is an API change in the one crate `PROJECT.md` forbids editing without
  review plus a ripple through `wsecret-core`. Recorded as a residual, not silently dropped.

### Deferred, with the reason

* **`W-9`, `W-10`, `W-12`, `W-13`** — all four live in `crates/wsecret-app` (`tray.rs`, `sys.rs`,
  `ui/shell.rs`), which a concurrent session owns tonight. `W-10` (the unchecked `plain.pb_data`
  before `from_raw_parts`) is the one with a real invariant behind it and should be first when the
  app is free; `W-12` still needs the experiment in §5 item 6 (is the WinUI `HWND` ever re-created?)
  before anything is "fixed".
* **`SA-5`, `SA-8`** — both live in `crates/wsecret-session` (`unlock.rs`, `sys.rs`), same reason.
  `SA-5`'s `count(&key) == 0` test needs a decision (compare `block_count()` in *both* tiers and
  surface it in the flyout status line) rather than a mechanical edit.
* **`SA-7`** — explicitly out of scope for this session: adding DPAPI entropy/description bumps
  `SEALED_VERSION` and forces every existing installation to re-enrol (`--enrol-dpapi`), which is an
  owner-facing migration and not a cheap tail item.
* **`IP-6`** (central/local disagreement), **`IP-8`** (the 2 GiB TOCTOU cap in `commands.rs`) and
  **`CS-5`** (name validation) were not in §7 item 10's list and were left alone.

### Tests added

`cargo test -p wsecret-core`: `zeroize::tests::cs7_the_string_wipe_is_observed_not_assumed` (plus the
de-duplicated `memzero_actually_zeroes`, the exact-variant `sec_r1_h01_...`, the release-gated
round-trip budget and the pinned TOTP value in `tests/upstream_fixture.rs`).
`cargo test -p wsecret-import`: `zip::tests::ip5_a_hostile_zip64_offset_is_an_error_not_a_panic`,
`pux::tests::ip7_a_name_is_never_reused_when_the_suffixes_run_out`.
`cargo test -p hydrogen-sys`: `tests/signatures.rs` —
`cs8_every_declaration_matches_the_vendored_header`,
`cs8_the_abi_widths_are_the_ones_the_prototypes_cross`,
`cs8_hydro_equal_returns_exactly_zero_or_one`, `cs8_the_void_functions_do_their_job`,
`cs8_the_int_returns_are_zero_on_success_and_minus_one_on_refusal`.
`wsecret-ops` changed no behaviour, so it gets the gates only (`deny(unsafe_code)` verified by a
reverted probe, see W-7).

### Audit correction — `CS-7`'s TOTP pin is the wrong vector

`SEC-R5-crypto-store.md` asks for the fixture's TOTP code to be pinned to `287082`. That is RFC
6238's t = 59 value for the RFC's own ASCII seed `12345678901234567890`; the store entry named
`totp32/github` decodes to `Hello!` + `de ad be ef` (asserted three lines above in the same test), and
its code at t = 59 s is **996554**. Pinning `287082` would have failed the suite against a correct
implementation. `totp.rs` already pins `287082` where it belongs (`totp_at(RFC_SECRET, 59, 6)`), and
that test was not touched. The value `996554` is the RFC 6238 dynamic truncation of
`HMAC-SHA1(key, 0x0000000000000001)` and was re-derived independently before it was written down.

## D38 — final verification of rounds 5–6, the security tail (`W-9`/`W-10`/`W-12`/`W-13`, `SA-5`/`SA-8`) and the flyout's voice

Final-verifier session. Scope: an independent check of `docs/UI-CRITIQUE-R5`→`R6` work, the six
`docs/SECURITY-AUDIT-R6 §8.2` "skipped" rows that are mechanical (all but `SA-7`), and one
consistency fix in the tray flyout. Edited files: `crates/wsecret-app/src/{sys,tray}.rs`,
`crates/wsecret-app/src/ui/shell.rs`, `crates/wsecret-session/src/{machine,panel,sys,unlock}.rs`,
`docs/DEVIATIONS.md`, `docs/UI-QA-R5.md`, `docs/SECURITY-AUDIT-R5.md`, the four tray-panel PNGs and
`docs/evidence-ui-after/README.md`. No dependency was added, no `unsafe` moved outside
`sys.rs`/`tray.rs` (every block keeps its `// SAFETY:` comment), there is no `unwrap`/`expect`/`panic!`
outside tests, and no store-format byte, KDF parameter, golden value, agent wire format or clipboard
policy changed.

### 1. What I verified (independently, not from the reports)

* **Gates, before and after this session**: `cargo test --workspace` **609 → 617 passed, 0 failed, 31
  suites**; `cargo clippy --workspace --all-targets -- -D warnings` **clean**; `cargo fmt --all
  --check` **clean**.
* **Every PNG in `docs/evidence-ui-after/`** (the `r5/` set, the `after-*` set, both probes, all three
  zoom crops, the two behaviour sets) judged against `docs/UI-CRITIQUE-R6.md` §2, plus ten captures of
  my own (`wake.ps1` → `shotstate.ps1` / `traypanel.sh`) compared with the committed ones side by side
  and with pixel samples of the card/page pair — the post-change re-capture of the selected state is
  byte-identical to the pre-change one, so the app-side fixes are render-invisible. Results in
  `docs/UI-QA-R5.md` §15.
* **Safety**: no secret on the lock screen or in any row; the detail card measured **146 DIP**
  (password) and **194 DIP** (TOTP) against its 200 DIP cap; the flyout lists names only; the copy gate
  is byte-identical (`panel::should_copy` + the `GetCursorPos`/`ScreenToClient` hit test + the
  visible/foreground/focus test on `VK_RETURN`), re-proven by
  `panel::tests::a_copy_needs_visibility_foreground_and_a_real_row`.

### 2. What I fixed

| id | fix | test |
|---|---|---|
| **W-10** | `app/src/sys.rs::dpapi_roundtrip_ok`: `plain.pb_data` is checked **before** `from_raw_parts` (a successful `CryptUnprotectData` with a null/zero-length blob used to be undefined behaviour), the plaintext DPAPI returned is wiped before `LocalFree`, and the stack copy of the probe is wiped too. | the probe still answers on this host (`--smoke` runs the DPAPI path through `probe_silent_unlock`); the null guard cannot be exercised without a broken DPAPI, so it is stated as a guard, not claimed as tested |
| **W-9** | `app/src/tray.rs`: the right-click popup is owned by the **main window** (`menu_owner`), not by the message-only window that can never hold the foreground, and `WM_NULL` is posted after `TrackPopupMenu`; the tray `HICON` is destroyed on `WM_DESTROY` (and replaced-not-leaked on a second `add_icon`); the caption `HICON` is created once per process and reused. | `tray::tests::the_menu_is_owned_by_the_real_window_and_only_falls_back_to_the_tray` |
| **W-12** | `ui/shell.rs::recheck_capture`: the affinity is **re-applied and read back before every unlock** instead of trusting the start-up answer, because a re-created WinUI `HWND` does not inherit `WDA_EXCLUDEFROMCAPTURE`; a failed re-check fails the unlock closed. The smoke path never re-probes (it must stay capturable). | `ui::shell::tests::r5_w12_the_capture_exclusion_is_reverified_before_a_later_unlock` (the old one-shot flag fails this test by construction) |
| **W-13** | `app/src/tray.rs`: the 32-bit `Set/GetWindowLongPtrW` stubs (ignored their arguments, returned 0, so `GWLP_USERDATA` read back as 0 and every tray click silently did nothing) now delegate to the real `SetWindowLongW`/`GetWindowLongW` exports, which is what the SDK's macro does on 32-bit Windows. | none runnable on this 64-bit host (the stubs were dead code here): the diff removes the stub instead of testing it, and the 32-bit arm was type-checked separately (`unsafe_op_in_unsafe_fn` clean, both casts sound for a 32-bit handle) — stated, not hidden |
| **SA-5** | `session/src/unlock.rs::key_opens_the_store` is now **the one wrong-key test both tiers use** (decision below). | `sa5_an_empty_store_is_not_a_wrong_passphrase` (fails on the old `count(&key) == 0`), `sa5_the_dpapi_tier_refuses_a_sealed_key_that_opens_nothing` (Windows: a real DPAPI blob sealed over a key that decrypts nothing is refused, a genuine `enrol` still unlocks) |
| **SA-8** | `session/src/machine.rs::accept_session_notification` takes `own_session: Option<u32>` and `sys::window_proc` passes `own_session_id()` **without** `unwrap_or(0)`. An unknown own session cannot confirm a notification, so an **unlock** is refused; an **eviction** is still accepted, because removing keys is the safe direction and refusing a real lock would be the worse failure. | `machine::tests::sa8_an_unknown_own_session_never_confirms_an_unlock` (a forged `lParam = 0` used to pass) |
| **flyout voice** | `session/src/panel.rs` renders a row the way the window does: an optional leading `totp32/` is stripped, the first segment is the vault, a TOTP entry gains `· TOTP`, and the vault is a **muted trailing caption** (`Other` when there is none) painted at `Caption 12` with the label ellipsising inside its own cell. `names` keeps the **full** store name, so hit-testing and the copy gate are untouched and a copy still hands the store `totp32/Dev/github`. | `a_row_reads_like_the_window_and_not_like_the_store_key`, `the_fixture_rows_render_with_a_trailing_vault_caption`, `a_copy_still_uses_the_full_store_name` |

### 3. The `SA-5` decision: both tiers ask the same block-count question

The finding offered a choice; I took **"make the two tiers agree on `block_count`"**, not "document why
not", because the disagreement was the defect:

* A passphrase tier that treats *"no block decrypts"* as a wrong passphrase cannot tell a wrong
  passphrase from a **correct one on a store with no entry yet** — `wsecret init` followed by
  `--enrol-dpapi` failed forever, and so did any first unlock of a fresh store.
* A DPAPI tier that never asked at all would report `unlocked` while holding a key that opens nothing
  (a store re-created or re-keyed behind an old blob) — the R4-05 alarm, missing in exactly the tier
  that is silent at logon.

`key_opens_the_store(store, key)` is now the single rule: *a store with entry blocks must yield at
least one decryptable block; a store with nothing but its header cannot confirm any key, so it is
accepted* (there is no secret to protect, and the app's lock screen already says "has no entries yet"
for the same case). The passphrase tier maps failure to `Error::WrongPassphrase`, the DPAPI tier to
`Error::SealedBlob("it does not open any entry in this store; run --enrol-dpapi again")`. Both texts
name the fix; neither names a path.

### 4. What I left, with the reason

* **`SA-7`** (DPAPI blob has no app entropy/description): **not done**, by instruction — it bumps
  `SEALED_VERSION` and forces every installation to re-enrol.
* **`W-12`'s §5 item 6 experiment** (log `GetWindowDisplayAffinity` across a DPI/theme change and a
  minimize/restore) is still not run: it needs a real theme/DPI change mid-run, which this harness
  cannot drive. The fix does not depend on the answer — it re-verifies before every unlock, so it is
  correct whether or not the `HWND` is ever re-created — but the *frequency* of the re-created case is
  still unmeasured.
* **The detail card in the TOTP state clips one row** (49 DIP of page between the slice and the card,
  `r5/r5-totp.png`): unchanged `D-10a`; a partially visible row is how a `ListView` says "there is
  more", and a pitch-snapped viewport needs a height the pinned crate does not expose.
* **The SSH page has no primary plate while the key is loaded** (`Load` is white only when the key is
  *not* loaded, `after-ssh.png` vs `r5/r5-ssh.png`): that is `docs/UI-REDESIGN.md` §3's ASCII, so it
  is a spec consequence, not a regression. Recorded for the owner, not changed.
* **The light theme's card/page pair is still 1.02:1** and its only chroma is the 6 px rail — R6 §2
  item 6 plus the one-accent question, both owner calls.
* **The lock screen still prints `Passphrase` twice** (label + placeholder) and the `password`/`note`
  badges still exist — R6 §2 item 7 contradicts §3's ASCII, which wins.
* **`after-nofx.png` still paints `#000000`** (R6 §5's re-openable `D-11`): a conditional page fill is
  a one-token change but it is a material decision (decision 1), not a defect.
* **The "no vault" state still has no in-app action** (it tells the user to run `wsecret init`): a
  feature, and an owner decision (`docs/UI-CRITIQUE-R6.md` §5).
* **The flyout's locked footer still says `unlock from the tray menu`** even though the flyout itself
  offers no such affordance: `D24`/`D16` forbid prompting inside the message loop, so the sentence is
  true but indirect; changing it means changing the tier reachability, which is not a cosmetics fix.
* **The app shots in `docs/evidence-ui-after/` were not re-committed.** My ten re-captures reproduce
  them structurally (same geometry, type, states; card fill `rgb(45,45,45)` on page `rgb(43,43,43)` --
  the D36 pair exactly), but this host's desktop wallpaper changed since they were taken, so the
  Acrylic page is green-tinted now instead of grey. Replacing 30 shots to record a wallpaper is churn,
  not evidence; the comparison is written down in `docs/UI-QA-R5.md` §15 instead. The four
  **tray-panel** PNGs *were* re-taken (the rendering changed there) and the README says so.

### 5. Evidence correction (`UI-QA-R5` §14.3)

§14.3 says "the `not loaded` plate has no screenshot". That is no longer true: `after-ssh.png` shows
the key `not loaded` with the white `Load` plate (the host agent did not hold the fixture key for that
capture), while `r5/r5-ssh.png` shows the loaded state (`Agent running · 2 keys`). Both states of the
one SSH plate are therefore in the evidence set; §15 records it.

### 6. Process note

One compound shell command of this session ended with `git status` (output: one line, "On branch
master"); it changed nothing and no other git command was run. It is recorded here because the rule
is absolute, and the same breach was recorded for round 5.

### D36 amendment (final pass): the light card is opaque white
`docs/UI-CRITIQUE-R6.md` §2 item 6 measured the light card at 1.02:1 over the `#F3F3F3` page — the
toolkit's white-70 % card was invisible, which is why the light product read as a wireframe.
`tokens::card_fill(Light)` is now opaque `#FFFFFF` and `card_line(Light)` is the 12 % WinUI
`CardStroke` step, so the **edge** locates the card (Win11 does the same in Settings and Explorer).
Contrast is unchanged or better; the token test pins the fill, the hairline alpha and the ratio.
Evidence re-taken: `after-light-select.png`, `r5/r5-light-select.png`, `r5/r5-light-lock.png`.

### D29 amendment (the actual mechanism, after reading the toolkit)

Three defects stacked, and the first two repairs made it worse:

1. **The CLI's console line ending** (D30) — the store was keyed `K(pass + "\r\n")`, which is why the
   CLI accepted the passphrase and the app did not.
2. **The view wrote the model back into the `PasswordBox`.** `windows-reactor` records the last value
   *it* wrote and plans a write whenever the model differs from that record — and after a keystroke
   it always does, because the record is what the app wrote, not what the box holds. Writing
   `Password` with a value that differs from the box's text resets the caret, so the next character
   lands in front.
3. **"Never write back" is not expressible in this toolkit.** `password_optional(None)` is not "leave
   the widget alone": the planner turns `None` into `Command::ClearProperty`, which **empties** the
   property. That is the reported *"it removes the written character every time I hit a key"*. A
   constant `password("")` is no better: the box's text differs from the app's record, so every
   render writes `""` over it — *"I can't write a single character"*.

The supported idiom, and what the app does now: **two-way binding** (`.password(self.passphrase)`,
`on_password_changed` → `Msg::PassphraseChanged`). While the user types, the callback keeps the model
equal to the box's text, so every planned write is *value-equal* and XAML's dependency-property
equality check discards it before it can touch the caret. A write only lands when the value really
changed from outside — clearing after a successful unlock or a lock, and the smoke `retype` hook —
which is exactly when it should.

Consequences kept: a failed unlock retains the typed text (retry works, the typo stays visible), and
`finish_lock` clears the passphrase so it does not survive the vault.

Honest limits: this is now the third statement about this code path. The first theory ("the echo
resets the caret on every render") was never reproduced by automation and was wrong in its proposed
fix; what is verified is (a) the store-key defect (`W-1`/D30, reproduced end to end), (b) the two
toolkit facts — `None` ⇒ `ClearProperty`, and a planned write only when the model differs from the
app's own record — by reading `windows-reactor`'s planner and native layer, and (c) the owner's two
reports against the two broken builds. Typing itself cannot be injected on this host, so the final
confirmation is the owner's.

## D40 — the Windows Hello tier: frozen blob, the five owner decisions, and the gate that must be proven

`docs/WINDOWS-HELLO-PLAN.md` steps 2/4/5 (the shared `wsecret-ops::hello` module, the
`wsecret-session` flags, the helper's policy pins). The Win32 surface is
`docs/WINDOWS-HELLO-API.md` §3, hand-declared over `ncrypt.dll` only — no `windows` crate, no
new dependency of any kind (SHA-256 is ~80 lines inside `hello.rs`, used over **public**
material only: key names and exported public-key blobs). `wsecret-core`'s format/KDF and
`wsecret-app` are untouched. Gates: `cargo fmt`/`test`/`clippy -D warnings` for
`wsecret-ops` + `wsecret-session` green (37 + 132 + 10 unit tests plus the integration
suites); the TPM path cannot be automated here (D38's "typing cannot be injected" class) and
is owner-verified — see the checklist below.

### The frozen blob (`<store>.unlock.hello`, owner decision 1)

```
[0..8]     magic "WSHELLO\0"
[8]        version u8 = 1                       (HELLO_VERSION)
[9]        scheme u8: 0 = PKCS#1 v1.5, 1 = OAEP-SHA256
[10..42]   master key (32 B)                    — binds the blob to one store header
[42..50]   opslimit u64 LE                      — same binding (`Blob::matches`)
[50..82]   public-key fingerprint (32 B)        — SHA-256 of the exported RSA public blob
[82..86]   wrapped length cb u32 LE             — 256 for RSA-2048
[86..]     NCryptEncrypt(store key, 32)         — the only secret, as ciphertext
```

`wsecret-ops::hello::Blob` is the codec; `Debug` for `Blob`/`Enrolment` prints **lengths and
fingerprint only** (the standing "a blob may appear only as length/fingerprint" rule). The
wrapped plaintext is the 32-byte store key alone (plan §2.A) — not the DPAPI tier's 73-byte
`Sealed`; the master/opslimit binding sits in the blob's public part and is checked before
any prompt, and the unwrapped key is then re-checked against the store with the shared SA-5
rule (`wsecret_ops::store::key_opens_the_store`, now the single implementation both tiers and
the Hello tier call — D25's "written once"). Key name `wsecret//<id>`, `<id>` = 32 hex of
SHA-256(store master key). No `SEALED_VERSION` bump: the DPAPI tier and existing enrolments
are byte-identical (plan §3.8).

### The five owner decisions, as implemented

1. **Sidecar** — `<store>.unlock.hello` beside the store (`hello::blob_path`), written with
   `sys::write_private_file` (D14 owner-only DACL, atomic R3-7 replace).
2. **DPAPI coexistence** — `--enrol-hello` warns and **deletes** `<store>.unlock.dpapi`,
   printing both the warning and `deleted <path>` (or `no <path> to delete`). *Resolution:*
   the deletion fires **only after a successful enrolment** — a refused enrolment (gate,
   cancelled prompt, KSP failure) changes nothing and leaves the DPAPI sidecar in place,
   because "refuses cleanly" would be a lie if the refusal destroyed the user's only silent
   tier. The printed warning states the consequence: the logon helper starts locked.
3. **Helper prompting** — none. `unlock::select` is unchanged and can never return Hello;
   the Hello tier is exercised only by the app (later) and the `wsecret-session` flags here.
4. **Flags, not verbs** — `--enrol-hello`, `--hello-status`, `--hello-remove` beside
   `--enrol-dpapi` in `wsecret-session/src/main.rs` (same enrol flow's shape: passphrase
   unlock first, then the tier operation, one residual-risk line).
5. **Refuse without a proven gate** — no consent-only mode exists in the API; see below.

### The gate-readback rule (the load-bearing condition, plan §1)

After `NCryptFinalizeKey` at enrolment, and again before **every** unwrap, three readbacks
must prove a per-use gesture or the operation is refused: `NgcCacheType == 1` (legacy name
`NgcCacheTypeProperty` accepted), `PinCacheIsGestureRequired == 1`, and `Key Usage` **without**
`NCRYPT_ALLOW_KEY_IMPORT_FLAG` (the substitution tell). At enrolment a refusal deletes the
half-made key, so nothing is left behind. The readback is `GateCheck::RequirePerUse` in
production; `GateCheck::Injected(GateState)` is the test seam (the `FakePrompter` pattern) —
tests inject the state the Hello KSP would report, since the software KSP has no NGC gate.
Layered underneath: the fingerprint check (substitution after enrolment) and the SA-5 check
(a wrapped key that opens nothing is a stale blob).

### Ambiguities resolved (the API document is silent; conservative readings)

* **Fingerprint input — the 11th import.** The §3 table's 10 functions cannot produce
  key-identifying bytes: RSA wraps (PKCS#1 *and* OAEP) are randomized and `NCryptSignHash`
  is a private operation that would double the prompts. An 11th function,
  `NCryptExportKey(..., L"RSAPUBLICBLOB", ...)` (verified against this host's Windows SDK
  `ncrypt.h`), exports the RSA public blob; the fingerprint is SHA-256 over it. Fail-closed:
  if the NGC KSP refuses the export, enrolment refuses with "exporting the public key
  failed" — the fingerprint is not optional.
* **`PinCacheIsGestureRequired`'s lifetime.** Plan §1 says "set, read back after
  `NCryptFinalizeKey`"; the API doc sets it at unwrap time (§2.B.4). Conservative: set it
  before finalize **and** before every decrypt, and require the readback `== 1` at both
  points. If it is per-call-only on the NGC KSP and never reads back, enrolment fails closed
  (the owner checklist catches it; the fix is a gate change behind `HELLO_VERSION`).
* **Gate sets are best-effort, the readback is load-bearing.** Undocumented properties cannot
  be forced onto a KSP that does not know them; a KSP that ignores them fails the readback
  and is refused. *Residual (plan risk 1, unchanged):* a KSP that both stores and returns
  `NgcCacheType=1` passes the readback — the readback is exactly as strong as the KSP is
  honest. That is why the fingerprint and the SA-5 check sit underneath it.
* **Test provider.** `MS_KEY_STORAGE_PROVIDER` is `L"Microsoft Software Key Storage Provider"`
  (SDK `ncrypt.h`) — silent, no TPM, never blocks a UI. All 21 behavioural tests run against
  it with an injected gate; one test pins that the **real** readback refuses it
  (`the_real_readback_refuses_a_ksp_without_the_gate`), which is the scripted negative the
  session's refusal test relies on.
* **Wrapping scheme.** The enrolment probe wraps with OAEP-SHA256 first and falls back to
  PKCS#1 v1.5 on failure, recording the choice in the scheme tag (plan §2.A).
* **Error mapping.** `NTE_NO_KEY`/`NTE_BAD_KEYSET` → `KeyGone` (re-enrol);
  `NTE_USER_CANCELLED`/`ERROR_CANCELLED` → `Cancelled` (never retried); `0x8028xxxx` and
  `WINBIO_*` → bounded retry (3 attempts, 250 ms) at finalize/decrypt;
  `ERROR_INVALID_STATE` at delete → "gone" (KWH #87, plan §2.C).
* **`--hello-remove` deletes the sidecar whatever the KSP says** (a stray blob on a
  Hello-less machine must not trap anyone); a key-deletion failure is reported and exits 1
  after the blob is gone. `--hello-status` exits 0 whenever it answered; scripts read the
  `usable:` line.
* **`unlock`'s HWND** is `Option<isize>` (the app owns the window later; the CLI passes
  `None`); `Use Context` is the fixed string "wsecret wants to unlock your secret store".
* **Plan step 2's `HelloProvider: UnlockProvider` was not built**: owner decision 3 pins
  `unlock::select` unchanged and the work order makes the Hello tier app/CLI only, so a
  session-side Hello provider could never be selected — dead code with a prompt-shaped hole.
  The app will call `wsecret_ops::hello::unlock` directly.

### What the owner must verify on real hardware (the TPM path cannot be tested here)

1. `wsecret-session --enrol-hello` on a Hello-enrolled device: one gesture at key creation,
   `wrote <store>.unlock.hello`, a `hello key: scheme …, wrapped 256 bytes, fingerprint …`
   line, and the warned deletion of `<store>.unlock.dpapi`. Note which scheme was chosen.
2. If enrolment is **refused** with "PinCacheIsGestureRequired did not read back as 1" (or
   NgcCacheType, or "exporting the public key failed"): report the exact line — it means one
   of the conservative readings above is wrong for the NGC KSP and the gate/fingerprint route
   needs a revision (`HELLO_VERSION` bump territory). Nothing will have changed on disk.
3. `wsecret-session --hello-status`: `usable: yes`, `key: present, gate NgcCacheType=1
   PinCacheIsGestureRequired=1 key-usage-import=no`, `fingerprint: matches the blob`.
4. A real unlock from the app (once the app side lands): the "Windows Security" dialog shows
   "wsecret wants to unlock your secret store"; cancelling aborts cleanly; approving opens
   the store. **Two consecutive unlocks must both gesture** (per-use, no caching).
5. Face recognition: confirm it auto-approves when you look at the camera (documented
   residual — the tier is a per-use gate, not biometric protection).
6. "Forgot my PIN" / TPM clear: `--hello-status` shows `key: gone`, `--hello-remove` cleans
   up, `--enrol-hello` re-enrols.
7. After a reboot and a sign-out/in: the gate readback still passes (plan risk 1's residual —
   a Windows update can disable the tier; it must fail closed, never open).

## D41 — the Windows Hello unlock plate in the app (plan step 3, and its step 6)

The `wsecret-app` lock screen's "Unlock with Windows Hello" plate over the already-built and
already-tested `wsecret-ops::hello` (D40). Nothing outside `wsecret-app` changed: `wsecret-core`,
`wsecret-cli`, `wsecret-import`, `wsecret-ops` and `wsecret-session` are untouched, the app
consumes `hello::status`/`hello::unlock` exactly as D40 froze them, enrolment stays
`wsecret-session --enrol-hello` (owner decision 4), the store format, the grouping and D29's
`PasswordBox` binding are byte-for-byte what they were. No new dependency; no `unsafe` anywhere
in `wsecret-app`'s UI modules (the `ncrypt.dll` layer is `wsecret-ops`'s). Gates: `cargo test
--workspace`, clippy `-D warnings`, `fmt --check` all green (99 + 5 + 3 + 3 app tests).

### The plate and its three states

The form (label, opaque `PasswordBox`, failure line, the one primary `Unlock`) is untouched; the
plate is one extra keyed view above it, and it renders **only** when the start-up probe's
`hello::status` report says the whole tier is `usable()` (the blob binds this store, the key
matches its fingerprint, the per-use gate is proven). A sidecar alone — the plan's looser "iff
enrolled" — never shows it; the decision is the pure `shell::hello_plate(&hello::Status)`.

| state | when | what the lock screen shows | smoke knob |
|---|---|---|---|
| `Usable` | `status.usable()` | the plate (32 DIP, quiet, full width, above the `Passphrase` label) with a tooltip naming `wsecret-session --enrol-hello` | `WSECRET_SMOKE_HELLO=usable` |
| `Hidden` | nothing Hello-shaped is usable (no enrolment, or one whose blob/gate/fingerprint fails its checks) | the form exactly as it is | `WSECRET_SMOKE_HELLO=enrolled` |
| `KeyGone` | our enrolment is on disk (the blob binds this store) but the KSP key is gone | no plate; the key-gone sentence in the existing inline error line | `WSECRET_SMOKE_HELLO=gone` |

* The plate is **quiet**, not primary: `Unlock` is this screen's one primary plate (D36), and a
  second white plate "made neither primary" — the hover/press plate and the tooltip are the
  affordance, exactly like the bar's `Lock` and the `← groups` row. Its tooltip names the enrol
  command because enrolment is **not** the app's job (owner decision 4), and the same command
  re-enrols after a key loss.
* **Background unlock**: the click runs `vault::hello_unlock` → `hello::unlock` on a
  `spawn_background` task (the `NCryptDecrypt` unwrap blocks on the Windows Security dialog and
  must never touch the UI thread), with the window's `HWND` anchoring the prompt
  (`WINDOWS-HELLO-API.md` §2.B). Success feeds the **same `Msg::Unlocked` pipeline** a passphrase
  unlock feeds — list, vault chips, groups (`finish_unlock` → `apply_unlock`); failure lands on
  the existing inline error line through `vault::hello_failure`: one human sentence per cause
  (cancelled / key gone / gate refused / substituted / wrong store / torn blob / `ncrypt` /
  core), every one naming "type the passphrase" and the re-enrol command where it applies.
  `StoreKey` never leaves `wsecret-ops`/`vault.rs`'s wiped types, and the passphrase form stays
  usable throughout — never a dead end (plan §3.6).
* **Lock semantics unchanged**: `finish_lock` clears the in-memory key whatever unlocked it (the
  Hello path builds the same `Session`), the Hello tier never auto-unlocks on start-up —
  `hello::status` is a metadata read and the gesture happens only on the plate's click — and the
  tray flyout and the logon helper are untouched (owner decision 3: `unlock::select` still
  cannot return Hello).

### The stale note rewrite

`shell.rs`'s `probe_silent_unlock`/`silent_unlock_note` claimed "no silent tier in this build"
and looked for `store-key.dpapi` under `%LOCALAPPDATA%\wsecret\` — a name and a location that
exist nowhere in the product (the plan's own correction: the real artefact is
`<store>.unlock.dpapi` beside the store). The probe now asks `hello::status` for this store and
checks the real sidecar, and the note — still the `Passphrase` label's tooltip's long form
(`UI-CRITIQUE-R6.md` §3 item 1) — says, in order:

1. Hello usable → `Unlock with Windows Hello is available.`
2. a stale `<store>.unlock.dpapi` beside the store → named honestly: enrolling with Windows
   Hello deletes it (D40 decision 2), a refused enrolment leaves it, and while it is there the
   logon helper can still unlock silently with it (plan risk 4 — weakest tier wins).
3. otherwise → `No silent unlock: the passphrase is always required.`

The `KeyGone` state's note is the key-gone sentence itself (the same voice the failed click
uses). With the stale text gone, `sys::dpapi_roundtrip_ok` and its `crypt32` declarations are
deleted too — nothing asks "could DPAPI work here" any more.

### Smoke/evidence hooks

* `WSECRET_SMOKE_HELLO=enrolled|usable|gone` forces the three plate states above for
  screenshots; when forced, the real probe's answer is ignored (the `forced_theme` pattern).
* `WSECRET_SMOKE_ACTION=hello` simulates a successful Hello unlock **through the same
  pipeline** (plan step 3's "render-only stub"): the throwaway smoke store opens with the smoke
  passphrase and the result travels the identical `Msg::Unlocked` route. No Hello hardware is
  involved, and no new `SMOKE …` line exists — the output shape is unchanged
  (`tests/output.rs::smoke_action_hello_keeps_the_output_shape_unchanged` pins it).

### Tests (no Hello hardware anywhere)

`the_plate_follows_the_injected_hello_status` (the visibility decision from injected
`hello::Status` values, and the three forced knobs), `the_note_reflects_which_unlock_tiers_exist`
(the rewrite, both old lies forbidden to return), `the_probe_decides_the_plate_and_never_unlocks`
(a probe is not an unlock; the key-gone sentence returns with every lock),
`the_lock_screen_state_after_a_simulated_hello_unlock` (session in, names/vault chips/groups up,
passphrase cleared; `Lock` drops the key again),
`the_error_voice_maps_cancel_missing_key_and_gate_refusal` (three causes, three sentences, one
passphrase fallback), `the_store_key_from_a_hello_unlock_reaches_the_session`
(`legacy_passphrase == false` and `wsecret_ops::store::key_opens_the_store` — through the
software KSP plus an injected gate, D40's seam; the app code under test is the production path
except the provider name and the gate readback) and `d29_the_password_box_stays_two_way_bound`
(the source scan pinning D29's two-way binding against regression from this change).

### Files

`crates/wsecret-app/src/{vault.rs,sys.rs,main.rs}`, `crates/wsecret-app/src/ui/{shell.rs,views.rs,widgets.rs}`,
`crates/wsecret-app/tests/{ui-fixes.rs,output.rs}`, `docs/WINDOWS-HELLO-PLAN.md` (step 3/6
status), `docs/APP-UX.md` §1.1/§5.1/§7, `docs/evidence-ui-after/README.md` +
`hello-{usable,enrolled,gone}.png`.

### Evidence

`docs/evidence-ui-after/hello-usable.png` (the plate), `hello-enrolled.png` (an enrolment the
status does not call usable — the form exactly as it is), `hello-gone.png` (the 'key gone'
state: the inline error line naming the reason, the passphrase path and the re-enrol command).
Fixture store `…\Temp\ui-vaults\store`, passphrase `hunter2`, `--smoke` with
`WSECRET_SMOKE_ACTION=lock` + `WSECRET_SMOKE_HELLO=<state>`, captured with `wake.ps1` +
`shotbytitle.ps1` as every round before. Tooltips are invisible in screenshots by definition —
they are pinned by `the_hello_plate_tooltip_names_the_enrol_command` and
`the_unlock_note_is_always_discoverable`.

### What the owner must still verify on real hardware

A real plate click on a Hello-enrolled device (D40's checklist 4/5 from the app side): the
Windows Security dialog reads "wsecret wants to unlock your secret store"; cancelling leaves
the passphrase form usable with the "cancelled" line; approving opens the vault (list, chips,
groups); two consecutive clicks both gesture (per-use, no caching); `--hello-remove` with a
stale sidecar shows the 'key gone' line and `--enrol-hello` brings the plate back; and the
capture-exclusion eyeball on the unlock path still holds.

## D39 — the two-level list: groups, then one group's entries (owner ask)

> "The first level in the tree is the vault name, then it's the name of the group; display groups
> in the main list, and when entering a group, display all the entries for that group."

Presentation only: the store is still a flat `name -> secret` map (D28). Everything here lives in
`crates/wsecret-app/src/ui/grouping.rs` (pure, tested), `shell.rs` (state) and `views.rs` (rows).

### The grouping rules (pinned by `ui::grouping::tests`)

A name is `totp32/?` + an optional vault segment + a **group** (the 1Password item title) + an
optional entry-role suffix. `totp32/` is stripped first (`widgets::split_vault`), the first segment
is the vault, the next is the group, the rest is the member:

| name | vault | group | member (`Member::name`) | role |
|---|---|---|---|---|
| `Private/gmail` | `Private` | `gmail` | *(empty)* | `Password` — the bare group name is the item's password entry |
| `Private/gmail/username` | `Private` | `gmail` | `username` | `Username` (`/notes` → `Notes`, `/url` → `Url`, ASCII case-insensitive) |
| `Private/gmail/Security-PIN` | `Private` | `gmail` | `Security-PIN` | `Field("Security-PIN")` — the field title itself |
| `totp32/Dev/github` | `Dev` | `github` | *(empty)* | `Totp` (a TOTP name with no suffix) |
| `work`, `seed` | — | the name itself | *(empty)* | `Password` |
| `Private/gmail/notes/extra` | `Private` | `gmail` | `notes/extra` | `Field("notes/extra")` — the raw remainder shown as-is |

* **Groups** are in first-seen order; **members** in store order with the bare password first and
  TOTP last. A group's key is `vault/name` (plain `name` when there is no vault) — collision-free,
  and two vaults holding the same title are two different groups.
* The fixture store's nine names (`…\Temp\ui-vaults\store`) group into **5 groups · 9 entries**:
  `Private/gmail` [Password, Notes], `Dev/github` [Password, Username, One-time password],
  `Shared/amazon` [Password, Username], `Games/steam` [Password], `work` [Password].
* Entry rows are labelled **by role**: `Password`, `Username`, `Notes`, `URL`, `One-time password`;
  field titles as-is (`Security-PIN` renders `Security-PIN` — "the field title itself" and "field
  titles as-is" are the explicit rules; the ask's prose list writes "Security PIN", which is read as
  the same example, not a prettification rule).
* Two documented corners of the owner-pinned `Member { name, role }` shape: (a) a **suffix** wins
  over the TOTP name rule (`totp32/Dev/github/notes` is a `Notes` member — a name D28 imports never
  produce); (b) two names differing only in a literal `totp32/` prefix while both are TOTP names
  (`Dev/t` and `totp32/Dev/t`) map to one member, so `Group::store_name` (the reassembly the tests
  pin) cannot distinguish them — the shell keeps the **exact** store names alongside the groups
  (`Shell::group_entries`), so copy/reveal always target the name the user clicked.

### The decisions

1. **Singleton drill-down: uniform.** A group with one entry (`work`) drills down like every other
   group into an entry list with one row — no shortcut straight to the card. The owner's ask *is*
   the two-level shape ("when entering a group, display all the entries for that group"), a
   shortcut would make some rows behave differently for no visible reason, and the count line and
   placeholder (which name the level) would need a third vocabulary. The uniform rule is what
   `r7-groups-all.png` → `r7-group-password.png` shows.
2. **Search scope: the current level only.** At the group level a query matches a group's name or
   any member's name/role; inside a group it matches an entry's name or role label. Entering or
   leaving a level clears the query (a group-level word must not silently filter the entries).
3. **Back affordance: a back row, not a toolbar button** — one 32 DIP monochrome `← groups` button
   in its own row above the search box (`r7-group-password.png`). A toolbar button would squeeze
   the 388 DIP search well into the same row. **`Esc` cannot be bound**: the pinned
   `AcceleratorKey` enum has no `Escape` variant (it lists `R`, the NumberPad keys and `Enter` —
   measured in `windows-reactor` 0.100 `element.rs`), so the back affordance is the leave path.
   No global hooks, no key polling — nothing that would be a hack.
4. **Entering:** a click (press + release on the row's plate) or `Enter` (the search field's Enter,
   which at the group level builds `Msg::EnterGroup` — the two Enter bindings stay *unlock* and
   *select-first*, `tests/ui-fixes.rs` fix2). `Enter` opens the highlighted group, else the first
   that answers. The group's **password entry is auto-selected on entry** (member order puts it
   first; a group without a bare password starts on its first entry). The group-level highlight
   lives in its own field (`Shell::group_selected`), so a selection event queued before a click can
   never land on an entry row afterwards (`Msg::Select`/`Msg::SelectGroup` guard each other's
   level).
5. **Count line + placeholder follow the level** (this supersedes R5/D31's count-in-placeholder for
   the vault page): `5 groups · 9 entries` / `2 entries in gmail`, `Search groups` / `Search entries
   in gmail`; while a query is active the counts take an `n of N` prefix, and the `· Dev`/`· Other`
   and `· N unreadable` fragments stay trailing (`w::plural` throughout). The empty state follows
   too: `No group matches …` / `No entry matches …`.
6. **State:** `group: Option<String>` holds the key; **lock, refresh and a vault-chip change leave
   any entered group** (the chip row itself is hidden at the entry level — the vault filter is a
   group-level control). `Msg::EnterGroup`/`Msg::LeaveGroup` are the messages.
7. **Smoke:** `WSECRET_SMOKE_ACTION=group` enters the first visible group; `WSECRET_SMOKE_GROUP=<name>`
   enters the named one before the action runs (so `WSECRET_SMOKE_GROUP=github WSECRET_SMOKE_ACTION=totp`
   is "entered group, TOTP selected"); `select`/`totp`/`reveal` now open an entry level first
   (named group, else the first / first-with-TOTP group). The `SMOKE …` output shape is unchanged.
   `spike/ui-probe/shotstate.ps1` gained `-Group`.

### Evidence

`docs/evidence-ui-after/r7/`: `r7-groups-all.png` (group list, `All`), `r7-groups-dev.png` (one
vault), `r7-group-password.png` (entered `gmail`, password auto-selected), `r7-group-totp.png`
(entered `github`, TOTP selected), `r7-search-groups.png` / `r7-search-entries.png` (search at both
levels), `r7-locked.png`. Fixture store `…\ui-vaults\store`, passphrase `hunter2`, captured with
`wake.ps1` + `shotstate.ps1` as every round before.

### Files

`crates/wsecret-app/src/ui/grouping.rs` (new), `ui/{mod,shell,views}.rs`, `tests/ui-fixes.rs` (the
fix2 scan follows `select_first_accelerator`'s new signature; fix4's `Left` ban kept, so the back
button hugs through a one-child stack), `docs/APP-UX.md` §1.2/§5.1, `docs/UI-DESIGN.md` §13,
`docs/UI-DESIGN-IMPL.md` §12, `docs/evidence-ui-after/README.md`, `spike/ui-probe/shotstate.ps1`.
No store, core, CLI, import, ops or session change.

### Round-8 polish (what the polish pass decided)

Closing `docs/UI-QA-R6.md` §6/§7 (that document's §8 is the close-out and the final residue list).
Gates after every change: test/clippy/fmt all green; the `SMOKE …` shape stayed byte-identical on
every capture run. Evidence: `docs/evidence-ui-after/r8/` (5 dark + 2 light).

1. **Decision 1 re-measured — singleton drill-down stays uniform (no shortcut).** The verifier's
   top-1 asked for an owner look; the measurement says there is no friction to shortcut away:
   `apply_enter_group` auto-selects the group's password entry, so the detail card (masked well +
   `Copy secret`) is on screen the moment `work` opens — the one-row entry list costs **zero
   clicks**. A direct-select shortcut could not remove a click (the click that would "shortcut" is
   the click that enters); it could only make a one-member group behave differently from every
   other group and push the count line, placeholder and back affordance into a third vocabulary —
   exactly the "harder to explain" model the ask rules out. Uniform drill-down stands.
2. **Query-miss empty state loses the padlock** (`widgets::no_result`): heading + hint, no glyph,
   and the hint names its noun (`Clear the search box to see all 5 groups.` / `… all 3 entries.`
   via `w::plural`). A padlock over `No group matches …` reads as "locked"; nothing is locked when
   a query matches nothing. The true empty states (store-missing, `Nothing stored yet`, `No SSH key
   here yet`) keep the glyph + heading recipe (`docs/UI-CRITIQUE-R6.md` §2 item 9).
3. **Detail-card head (`docs/UI-CRITIQUE-R6.md` §2 item 7):** the `password`/`note` plates are
   **deleted** — the masked well already says "secret", and with role-labelled rows a `password`
   plate on the `Username` entry named the wrong thing; the plate stays for the kinds the well
   cannot say (`TOTP`, `SSH`). With it, the flat list's `· TOTP` title suffix goes too: the card
   title is `split_vault`'s rest (`github` + `TOTP` plate, not `github · TOTP` + `TOTP` — the
   critique's "two identical words"). `row_label`/`last_segment` deleted;
   `badge_label(kind) -> Option<&'static str>` replaces `badge_label(name, kind)`; the widget test
   `the_badge_names_the_kind_in_one_word` is replaced by `the_badge_is_only_for_the_special_kinds`
   and `a_row_shows_the_name_without_its_vault_and_marks_totp` is deleted (that job is
   `split_vault`'s own test).
4. **Group row (the QA §6 "dense" flag, closed as spacing):** the trailing vault caption is now its
   own `Grid` cell (`Grid[Star, Auto, Auto]`) at the row's 8 DIP `column_spacing`, while the
   `3 · TOTP` cluster keeps its 4 DIP inner rhythm — `Dev` reads as a separate trailing label
   instead of a third glued token. No vocabulary, tone or size change (D36's trailing-caption rule
   and D-6's tones stand).
5. **Light column:** the changed rows of both levels are re-shot in light
   (`r8-light-groups-all.png`, `r8-light-group-password.png`) — half of the verifier's §7 item 3;
   the full light set of every state remains future work.

Residue (reasons in `docs/UI-QA-R6.md` §8): `Esc` unbindable, click/`Enter` unphotographable, the
`Member { name, role }` totp32 corner, `Security-PIN` wording, the entry-level count line naming
the group only, the uniform one-row entry list of a singleton, and the padlock on the true empty
states.

## D42 — the header logo on every screen (owner spec `docs/LOGO-HEADER.md`)

The symbol + lowercase-wordmark PNGs (`assets/wsecret-header-{black,white}.png`) embedded in
`wsecret-app` and rendered as one 52 DIP header row under the caption band, at the identical
position on the locked screen and the unlocked workspace (`Shell::root()` rows
`[Auto, Auto, STAR, Auto]`, child 1). Only `crates/wsecret-app/src/ui/{tokens,widgets,views}.rs`
changed; no new dependency (the PNGs are `include_bytes!` bytes, not a build step), `assets/` is
untouched, `wsecret-core`/`-cli`/`-import`/`-ops`/`-session` are untouched, and the Hello plate,
the grouping, the chrome band and the detail-card cap are exactly as they were. Gates:
`cargo test --workspace`, clippy `-D warnings`, `fmt --all --check` green;
`scripts/dist.sh` ships `wsecret-app.exe` at **2,720,256 B** (budget 3,000,000, ≈ 91 % — the
spec predicted ≈ 2.69 MB).

### The element and the swap (`docs/LOGO-HEADER.md` §2/§4, checklist §5)

One builder, `widgets::header(scheme)`: `include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"),
"/../../assets/…"))` → `Image::source_data(EncodedImage::from_static(...))`, explicit width and
height, `Stretch::Uniform`, centred — the exact construction the spec verified in the pinned
toolkit (`windows-reactor` 0.100.0). `ColorScheme::Light` takes the black mark and `Dark` the
white one (`assets/README.txt`: black ink for a light UI, white for a dark one, never
white-on-white), keyed on `Shell::scheme` **only** — never on the backdrop, which is irrelevant
by §4's four measured classes. `Msg::ColorSchemeChanged` re-renders and the toolkit's diff swaps
the bitmap in place (`SetProperty(ImageSource)`), so `--theme`, `WSECRET_SMOKE_THEME` and
`forced_theme` need no special case. A bad source is `ImageImageFailed` → `on_failed` (wired to
a no-op) and an **empty element**, never a crash — unreachable with compile-time bytes.

### The two decisions the brief locked (and one measurement correction)

1. **R3's pixel-stable swap shipped first, not "uniform first".** The spec's §6 R3 remedy:
   `HEADER_H_BLACK = 46` / `HEADER_H_WHITE = 52` display heights, because the two PNGs carry
   inconsistent transparent padding (ink 57.0 % vs 49.9 % of the canvas). Measured on the
   evidence: ink **52 px = 26.0 DIP in both themes** (uniform 52 would render 59 vs 52 px — the
   mark visibly resizing on every flip); ink widths 125.0/121.5 DIP against R3's 123.7/121.6
   estimate. The box *widths* are the spec's §3 numbers (156.0 / 138.7, each PNG's ratio at
   52 DIP) and `Stretch::Uniform` fits the PNG inside at its own ratio (black renders 138×46 in
   its 156-wide box) — the `assets/README.txt` ratio rule holds by construction, pinned by
   source scan in `widgets::tests`.
2. **The row is a fixed box.** The wrapper `Border` pins `HEADER_H + HEADER_GAP`, so the 46/52
   swap and the async decode (one blank frame at most) cannot move anything below the row
   (`docs/LOGO-HEADER.md` R4). Measured cost: **exactly 60.0 DIP** — the chrome band's top edge
   moved 65 → 185 px against the pre-change `after-none.png`. The lock form keeps its centring
   in the space below; the workspace keeps its chips-or-back 32 + search 32 + count 16, its
   40 DIP row pitch (plate 36 measured) and its detail card at 150 DIP measured ≤ the untouched
   `DETAIL_MAX_HEIGHT` 200. Rows survive at both levels of the list: 5/5 groups, 2/2 entries
   beside the card (≈ 3 rows at the worst-case card — the spec's estimate).
3. **Measurement correction to the spec's §3 budget**: the caption band (`TitleBar`'s `Tall`
   option) renders **32.5 DIP** on this build, not the 48 §3 assumed — it always has (the
   pre-change shots show the chrome band at the same 32.5 DIP). The screen below the header row
   is therefore 533/505 DIP (489 with status), not 517/489; nothing in the change depends on
   the figure.

### Tests and evidence

Three tests in `ui::widgets::tests` on top of the 99: `the_theme_swap_picks_one_header_and_never_the_other`
(light → the 2172×724 black source, dark → 2048×768 white, distinct statics, no cross — sizes
read from the embedded bytes' IHDR, not from the docs);
`the_display_boxes_follow_the_real_header_pixels` (box widths = each PNG's own ratio at
`HEADER_H`, expected computed from the real pixels; the 46/52 pair renders equal ink);
`the_header_source_scan_pins_uniform_stretch` (source scan in the `wsecret-core::totp` manner:
the header build must be `Stretch::Uniform`, no other stretch may appear, and `views.rs` must
route through the builder, keyed on `self.scheme`). Evidence: `docs/evidence-ui-after/logo-*` —
lock and workspace in both themes, one groups-level shot, and a 4× header crop
(`logo-header-zoom.png`: clean downscale at 200 % DPI, no glow — R1/R2), all captured with
`spike/ui-probe/shotstate.ps1` (wake + `shotbytitle.ps1`, display-idle re-shoots not needed).
Full measurements in `docs/LOGO-HEADER.md` §8 and `docs/evidence-ui-after/README.md`.

## D43 — Passport key names are SID-qualified

The first native Settings enrolment reached `NCryptCreatePersistedKey` and failed with
`0x80070539` (`ERROR_INVALID_SID`). D40's `wsecret//<id>` name omitted the qualifier required by
the Passport KSP; KeePassWinHello's persistent-key shape is `<current-SID>//<domain>/…`, matching
the `SID/…` names already measured in `certutil` on this host. Production now derives
`<SID>//wsecret//<id>` from `TokenUser` via `GetTokenInformation` and `ConvertSidToStringSidW`, and
uses that same result for create, open, status and delete. SID lookup failures are explicit
`Error::Sid` values and fall back to the passphrase; they are never misreported as `SECURITY_STATUS`.
The frozen sidecar bytes are unchanged. The correction reached the real Windows Security dialog on
the next native run; the separate lifecycle evidence records enrollment, restart, unlock and removal
without treating the presence of a prompt as proof of success.
