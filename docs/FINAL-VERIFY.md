# FINAL-VERIFY — the v1 ship gate

**Verifier:** the final security verifier (model: **I cannot tell** — this harness exposes only
`PI_CODING_AGENT=true`, no model identifier; I am not claiming a name). I did **not** fix code; I
re-ran everything from outside.
Repo `C:/Users/momo-/workspace/wsecret`, base commit `d2cb7f1` ("round-4 work order 7/7 PASS …
V-R4-1 open"). Binaries: `target/release`, rebuilt/verified with `cargo build --release` (up to date).

**Inputs:** `docs/SECURITY-R4-MERGED.md` (verdict + §4 work order + §5 residual text),
`docs/VERIFY-R4.md` (independent round-4 verification, one open finding V-R4-1),
`docs/REVIEW-R4-RESOLUTION.md` (coder — *claims*, treated as untrusted),
`docs/DEVIATIONS.md` (new **D21**, the coder's V-R4-1 ruling), `docs/RUNBOOK.md` §7,
`docs/V1-ACCEPTANCE.md`, `docs/ATTACK-BRIEF.md`, `tools/poc-r4/*`.

**Rules kept:** temp dirs only (`%TEMP%\fv`, throwaway stores); `SECRET_NO_CONSOLE=1`, explicit
stdin, `timeout` on every product invocation; throwaway `wsecattack-*` probe keys only; the
user's real store `%USERPROFILE%\.secret` never opened (mtime still `2026-11-02 17:19:10`); no crate
edits, no git writes. Baseline `ssh-add -l` = exactly one key
`SHA256:w6689deKDPKBc6cGkRqfUiE+NuMdX4vOUHlfg7qFsbQ momo-@Morgan-RTXSpark (ECDSA)` — re-confirmed
identical at the end (§9).

> **One thing the orchestrator must do before tagging:** the V-R4-1 fix is **uncommitted working-tree
> change** (3 files, +515/−1). `git diff d2cb7f1..HEAD --stat` is empty because HEAD *is* `d2cb7f1`,
> i.e. the commit that still documents V-R4-1 as open. Tag `d2cb7f1` and you ship the defect. Commit
> the working tree first (§4).

---

## 1. Verdict

**SHIP** — on the code as it now stands in the working tree (uncommitted V-R4-1 fix included).

* **V-R4-1 is closed and measured the way it was found**: 18 command shapes × {`--help`, `-h`} all
  exit **0** with usage, **zero 124s**, and the store is never opened (a nonexistent store stays
  nonexistent). `--bogus` exits **255** with `Option --bogus is unknown` on all 18 shapes, zero 124s.
* **R4-01 (the only HIGH) stays closed** — re-proved with the round-4 PoC plus a negative control.
* **No new HIGH and no new MEDIUM** in the diff since `docs/VERIFY-R4.md`.
* Every gate is green with exact counts (§2). All five round-4 PoC attacks are dead (§4).
* S1–S6 and F1–F8 pass as far as is testable here; two items are documented acceptances, not gaps
  (§7). Perf budget met with margin (§6).
* Residual risks are unchanged from round 4 and are already stated in plain language in `README.md`
  and `docs/RUNBOOK.md` §7 (§8). Nothing new must be written before shipping.

Nothing was found that a later round could call a HIGH — if that changes, the honest answer is
"a false SHIP is worse than a late one", so the absences are listed explicitly in §10 instead of
being papered over.

---

## 2. Gate table (exact numbers, this run)

| gate | command | result |
|---|---|---|
| tests, debug | `cargo test --workspace` | **465 passed / 0 failed / 0 ignored** — 19 test binaries (14 unit+integration, 5 doctest sets) |
| tests, release | `cargo test --workspace --release` | **465 passed / 0 failed / 0 ignored** — 19 test binaries |
| clippy | `cargo clippy --workspace --all-targets -- -D warnings` | **rc 0, zero diagnostics.** First run was a cached "Finished in 0.14s", so I ran `cargo clean -p` on all six members (2620 files, 430 MiB) and re-linted for real: `Compiling hydrogen-sys` + `Checking wsecret-core/-ssh/-session/-cli/-app` → `Finished` rc 0 |
| fmt | `cargo fmt --all --check` | **rc 0**, empty output (nothing to reformat) |
| smoke | `bash scripts/smoke.sh` | **RESULT: PASS**, rc 0 — init, set, show, list, pass, version, ssh gen/load/status/unload, `ssh unload` evicted the probe key |
| app smoke | `wsecret-app --smoke --store <temp> --passphrase pw` | **rc 0** — `SMOKE unlock_ms=123 entries=1`; `SMOKE window_painted=true paint_ms=121 capture_excluded=false`; `SMOKE list_query=ok entries=1 corrupt=0` (`capture_excluded=false` is the documented smoke exception, `crates/wsecret-app/src/ui/shell.rs:996` + `docs/APP-UX.md` §5.2; the interactive path blocks if it cannot protect the window) |

Pin counts for the new fix: `crates/wsecret-cli/tests/cli.rs` **16 → 21** tests, workspace
**460 → 465** (`grep -c '^test result: ok'` = 19 in both profiles, totals 465/465).

Whole-workspace `cargo test --workspace r4_` (the named round-4 pins, re-run): **24/24 pass**.

---

## 3. V-R4-1 closure matrix

Method = the method that found it: release `wsecret.exe`, `SECRET_NO_CONSOLE=1`,
`SECRET_STORE=%TEMP%\fv\no-such-store-<pid>` (**nonexistent**), `timeout 5 … </dev/null` — 18
command shapes × 3 invocations (54 runs), per-invocation wall clock 147–219 ms. "stdout" is the
first line.
`STORE_EXISTS_AFTER=NO` — no command in the matrix ever created or opened a store.

| command | `--help` rc | `-h` rc | stdout (`--help` / `-h`) | `--bogus` rc | stderr |
|---|---|---|---|---|---|
| *(root)* | **0** | **0** | command table (`init  Initialize secret` …) | **255** | `Option --bogus is unknown` |
| `init` | 0 | 0 | `Usage: init [opslimit N]` | 255 | same |
| `list` | 0 | 0 | `Usage: list [NEEDLE]` | 255 | same |
| `show` | 0 | 0 | `Usage: show KEY` | 255 | same |
| `dump` | 0 | 0 | `Usage: dump KEY` | 255 | same |
| `new` | 0 | 0 | `Usage: new KEY` | 255 | same |
| `set` | 0 | 0 | `Usage: set KEY` | 255 | same |
| `renew` | 0 | 0 | `Usage: renew KEY` | 255 | same |
| `update` | 0 | 0 | `Usage: update KEY NEWKEY` | 255 | same |
| `pass` | 0 | 0 | `Usage: pass KEY [SUBKEY...]` | 255 | same |
| `version` | 0 | 0 | `Usage: version` | 255 | same |
| `ssh` | 0 | 0 | ssh sub-command table (`gen  Generate an ed25519 key …`) | 255 | same |
| `ssh gen` | 0 | 0 | `Usage: ssh gen NAME` | 255 | same |
| `ssh import` | 0 | 0 | `Usage: ssh import NAME PATH [--shred]` | 255 | same |
| `ssh load` | 0 | 0 | `Usage: ssh load [NAME...] [--agent <pipe>]` | 255 | same |
| `ssh status` | 0 | 0 | `Usage: ssh status` | 255 | same |
| `ssh unload` | 0 | 0 | `Usage: ssh unload [NAME...]` | 255 | same |
| `ssh export` | 0 | 0 | `Usage: ssh export NAME [--public-only]` | 255 | same |

**`HANG_SEEN=0`, `BAD=0`.** No invocation hit rc 124 at `timeout 5` (per-invocation wall clock
147–219 ms). The old defect was rc **124** at `timeout 10` on twelve of these shapes.

Also measured by hand (the V-R4-1 shapes the report called out as separate bugs):

| shape | before the fix (VERIFY-R4 §5) | now |
|---|---|---|
| root `wsecret --help` / `wsecret -h` | `Option --help is unknown`, 255, no usage | **0**, command table |
| `ssh import --help`, `ssh status --help` | 255, **no output at all** | **0** with `Usage: …` |
| `init --help`, `version --help` | 255 `Option --help is unknown` | **0** with `Usage: …` |
| `show --help extra` | fell through to the prompt | **0** with `Usage: show KEY` |
| `show x --help` (not first slot) | swallowed / prompt | **255** `Option --help is unknown` (rule 3, uniform) |
| `list --bogus` … `ssh export --bogus` with stdin closed | prompt/hang | **255** in <1 s, stderr is *exactly* `Option --bogus is unknown\n` — no `Passphrase:` line, so no prompt was reached |

Parity pins (re-measured on the final binary):

| check | expectation | measured |
|---|---|---|
| `wsecret help` | 254 + the table | **rc 254**, table identical to bare `wsecret` (rc 0) |
| `show help`, stdin piped (existing store) | upstream completion path: rc 0, no output | **rc 0, empty stdout, empty stderr** |
| `show help`, `SECRET_FORCE_TTY=1` | 255 + `Usage: show KEY` | **rc 255**, stdout `Usage: show KEY` |
| `show help` on a missing store | store error, rc 1 | **rc 1**, `Fatal: Secret store … doesn't exist` |
| `show --help help` (help token wins) | 255 (R2-3/R2-9 path) | **rc 255** |
| `ssh gen help`, `list help` | help-token protocol untouched | **rc 255** (identical pre-fix: argv with a `help` token makes `pre_parse` a literal no-op) |
| `set`/`show`/`list`/`pass`/`update` a key named **`-dash-key`** | round-trip | `set -dash-key` rc 0 · `show -dash-key` → `DASHVAL` · `list` → `-dash-key` · `pass -dash-key s1` → derived password · `update -dash-key -dash-key2` rc 0, `list` → `-dash-key2`, `show -dash-key2` → `DASHVAL` |
| non-first `-h` stays data | a `-h` subkey, not a flag | `pass k -h` rc 0, derived password (not usage) |
| kept options still work | `--max-opslimit`, `--non-interactive`, `--agent[=]`, `--shred`, `--public-only` | `--max-opslimit 0 list` rc 0 · `--non-interactive list` rc 0 · `ssh export K --public-only` rc 0 · `ssh import N P --shred` reached the shred confirmation (option accepted, rc 1 only because I did not type `yes`) · `ssh load --agent=…` accepted with its warning · `ssh load --agent` without a value → 255 `Option --agent requires a pipe name` |
| `ssh load --agent <pipe>` end to end | consent path intact | 1 connection, 141-byte `ADD_IDENTITY`, warning printed (§4) |

**Documented parity cost (D21, not a regression I found — a ruling I reviewed).** The `--`-prefixed
argument namespace is now reserved for options. A key whose name begins with `--` (legal in the
store format and creatable by upstream, which has no option syntax) is still stored and still shown
by `list`, but no longer addressable by `show`/`set`/`update`/`pass`/`ssh …`, and a `--`-prefixed
`pass` subkey, `update` target, `list` needle or `ssh import` path is refused with 255 instead of
used. Single-dash names are fully unaffected (proved above). `docs/DEVIATIONS.md` **D21** states the
cost, the casualty list and why the rule was necessary (a `--flag` must never silently become a key
name, and there is no way to fast-fail `--help`/`--bogus` without claiming that namespace). V1
§2 ("any additional deviation has a `docs/DEVIATIONS.md` entry stating why it was necessary") is
satisfied. Severity: **LOW, behaviour-only**; no format byte, no exit code upstream defines, no
secret path changes.

---

## 4. Round-4 PoC re-runs against the final binaries

`tools/poc-r4/` was **not** modified (it is tracked evidence). Adaptations were made in temp copies
under `%TEMP%\fv\adapt\`, and only ever to **paths** — no check was weakened, no threshold changed:

1. `b02.py`, `b03.py` — line 4 `R4 = …` repointed to `%TEMP%\fv` (script creates its own store there).
2. `a02.py` — `STORE`/`LOG` repointed; **the probe key name `wsecattack-a-key1` was kept**, so the
   script's own verdict string is unchanged. Store was one I created (`init`, `ssh gen
   wsecattack-a-key1`, `wsecret-session --enrol-dpapi`) so the helper really pushes at startup.
3. `r4_driver.py` (mine, 25 lines) — calls `launch.run()` because bash/MSYS mangles a leading
   `\\.\pipe\` through argv/env; the same trick `launch.py` itself uses (`R4_PIPE_SIMPLE`).
4. `verify_capture.py` — `R4` and `SECRET_STORE` repointed. `r4_passphrase_scan.py` — repointed store
   only, **plus** an opt-in `FV_CONTROL=1` branch that swaps the launched target for the sensitivity
   control (`memcontrol.py`), because the control must be launched as `python <script>`, not
   `<exe> pass …`.

| # | script | attempt | attack works? | observed |
|---|---|---|---|---|
| 1 | `r4_fakeagent.py` | `WSECRET_SSH_AUTH_SOCK=\\.\pipe\fv-stealer` + `wsecret ssh load` (store with `wsecattack-a-key1`) | **NO** | fake pipe log = `ready on …` only → **0 connections, 0 frames**, no `capture1.bin`; key went to the **real** agent (`ssh-add -l` showed `wsecattack-a-key1`), `rc 0` |
| 2 | `r4_fakeagent.py` | same env var + `wsecret-session --once --verbose` (DPAPI store) | **NO** | **0 connections, 0 frames**, no `capture2.bin`; log: `wsecattack-a-key1: pushed into the agent`, `unlocked with dpapi (1 key loaded)`, `evicted 1 key`; `rc 0` |
| 3 | `r4_fakeagent.py` + `r4_driver.py` | `wsecret ssh load --agent \\.\pipe\fv-stealer3` **with the env var also set** (to a different pipe) | **by design** (consent) | `-- connection 1`, `request type 17 len 141`, `SAVED 141-byte ADD_IDENTITY`; stderr: `warning: --agent sends the private keys to \\.\pipe\fv-stealer3; only point it at an agent you own (no environment variable can move the endpoint)` |
| 4 | `verify_capture.py` | re-parse the `--agent` capture against `ssh export` | n/a | `MATCH captured==exported: True`, `derived pub == captured pub: True`, valid ed25519 signature produced from the captured bytes — the consent path really does hand over the private key, which is why the env path must not |
| 5 | *(negative control)* | plain `SSH_AUTH_SOCK=\\.\pipe\fv-stealer4` + `ssh status` | **NO** | **0 connections**, no capture (R1 H-02 fix holds; the round-4 change did not reopen it) |
| 6 | `a02.py` | forged `WTS_SESSION_LOCK` → `WTS_SESSION_UNLOCK` while the session is really unlocked | **NO** | **`A-02 RESULT: attack FAILED (key not back)`**. Log: lone forged UNLOCK → `ignored a session notification that does not match this session's real state`; forged LOCK → `session event Lock: running [Evict]`, `evicted 1 key` (the safe direction); forged UNLOCK after the forged LOCK → nothing pushed. Agent back to the single user key after cleanup |
| 7 | `b02.py` | patch `opslimit` 10000 → 100 | **NO** | `warning: this store's opslimit is 100, below the default 10000; every passphrase guess is about 100x cheaper … treat the store as tampered with …` (**names 100**); exit codes upstream-compatible: `list` **rc 0** empty, `show` **rc 1** `Fatal: Secret not found`; stdout unchanged |
| 8 | `b02.py` | patch `opslimit` → 2^64−1 (the old hang) | **NO** | typed refusal in <1 s: `Fatal: the store's opslimit is 18446744073709551615: the key derivation would take about 18446744073 s, above the 60 s budget; refusing to derive a key …`, **rc 1** (was: 8 s timeout) |
| 9 | `b02.py` | `opslimit 99` | **NO** | `Fatal: opslimit must be at least 100`, rc 1 |
| 10 | `b03.py` | duplicate a block | **NO** (warns) | `warning: 1 key name(s) appear more than once; … may have been tampered with (a replayed or duplicated block)`; list rc 0 |
| 11 | `b03.py` | replay a deleted block / truncate the tail | **YES — accepted residual** | replay resurrects `alpha` and `show alpha` returns `ALPHA-secret`; truncation silently drops `gamma`. R4-07 **LOW**, parity-forced (a fix needs a format change), stated in `README.md` "Tampering, in plain words" |
| 12 | `r4_passphrase_scan.py` (`launch.py` shape) | memory-scan `wsecret pass scan s1…s400` for the passphrase | **NO** | lifetime **635 ms, 19 samples, 0 hits**, `present in the FINAL pass: False` → `attack FAILED (no copy survives the prompt buffer's drop)` |
| 13 | positive control (same scanner body, target that keeps the passphrase) | sensitivity proof | — | **30/31 samples hit**, `LAST HIT 5 ms before exit`, `present in the FINAL pass: True` → the negative in #12 is real, not a blind scanner |

**Scoreboard: 11 attacks dead, 1 accepted residual (#11, R4-07 LOW), 1 consent path intact (#3/#4),
2 sensitivity/negative controls clean.** All captured key material (`capture*.bin`, `exported.pem`,
`probe.pem`) was deleted at the end; the probe keys were unloaded from the real agent (§9).

---

## 5. R4-01 closure (HIGH) and the diff since `docs/VERIFY-R4.md`

### 5.1 R4-01 is genuinely shut

* **Measured, three ways** (table #1, #2, #5 above, plus #3 as the consent contrast): with
  `WSECRET_SSH_AUTH_SOCK` pointed at a live capturing pipe, `ssh load`, the resident helper path
  (`--once`) and the plain-`SSH_AUTH_SOCK` control all produce **zero connections and zero bytes** on
  the attacker pipe; the key always lands in the real agent. `--agent <pipe>` still delivers, with a
  warning, because it is a per-invocation flag and not inherited state.
* **Code-verified.** `crates/wsecret-ssh/src/agent.rs`:
  `resolve_agent_path` reads both env names and returns `DEFAULT_PIPE_PATH` unconditionally ("read
  both, use neither: that is what makes *the env cannot move the endpoint* a test rather than a
  comment"); `connect_default` (the only path used when private key material may travel) always goes
  to the default pipe and keeps the `ssh-agent` service check; `connect_checked` is the
  `--agent` escape hatch. No code was touched in this area by the V-R4-1 fix.
* Docs agree: `docs/DEVIATIONS.md` **D16** was rewritten to say an environment variable is not
  consent, `README.md` states it in the "agent, the helper and the pipe" section, `docs/RUNBOOK.md`
  §7.7 states it.

### 5.2 No new HIGH (or MEDIUM) in the diff

`git diff d2cb7f1..HEAD --stat` → **empty**; the fix lives in the working tree:
`crates/wsecret-cli/src/lib.rs` (+188 −1), `crates/wsecret-cli/tests/cli.rs` (+278),
`docs/DEVIATIONS.md` (+50) — **515 insertions, 1 deletion, 3 files**. I read every hunk:

* `App::dispatch` runs `take_global_options` → `len<=1` table → **new `pre_parse`** → `argz_main`.
  `pre_parse` is: `help`-token no-op → root `-h/--help` table → command-path resolution →
  first-slot `-h/--help` usage → `unknown_option` guard. It returns `Some(Ok(0))` / `Some(Ok(-1))`
  (255) / `None`.
* Nothing in `wsecret-core`, `wsecret-ssh`, `wsecret-session`, `wsecret-app`, `hydrogen-sys`, no
  store-format byte, no crypto parameter, no ACL, no autostart, no agent path, no `unsafe`, no new
  dependency. Pure `std`; no `cfg(windows)`.
* No `unwrap`/`expect`/`panic!`/indexing hazard in the new code (`argv[1]` is guarded by the
  pre-existing `argv.len() <= 1` early return; usage writes are best-effort `let _ =`).
* New output surfaces: static `&'static str` usage lines and `Option <token> is unknown`. The only
  caller-controlled text echoed is the offending `--token` itself — the same class as upstream's
  pre-existing `Option <cmd> is unknown` for an unknown command, so no new disclosure channel and no
  secret can reach it (the string is an argv element the user typed, and it is printed *before* any
  store or passphrase work).
* Direction of the change is fail-closed and *away* from the store: previously a mistyped `--flag`
  became a key name and opened the store; now it is rejected before the store is opened. There is no
  path added that reads key material, opens a pipe, or relaxes a check.

**Conclusion: the diff can neither reopen R4-01 nor create a HIGH.** One MEDIUM (V-R4-1) closed → S2
satisfied.

---

## 6. Parity and parity-adjacent regressions

| check | result |
|---|---|
| golden derivation `8bf57b3e…022af96` | **pass** — `hydrogen_sys::tests::pwhash_golden_matches_secret` ok, `wsecret_core::key::tests::store_key_golden_value` ok (constant at `hydrogen-sys/src/lib.rs:302`, `core/src/key.rs:140`) |
| upstream-written store still opens (F2) | **pass** — `wsecret-core --test upstream_fixture`: 3/3 ok (`r1_3_c_written_store_opens_and_decrypts`, `…_reproduces_the_derived_behaviours`, `r1_3_a_rust_written_store_has_the_c_layout`); fixture `tests/fixtures/upstream.secret` is the C-written file, not a Rust round-trip |
| upstream store with `opslimit 50000000` still opens | **pass** — `init opslimit 50000000` **rc 0 in 157 ms** with `warning: this store's opslimit is 50000000, above 16777216; every unlock will take a long time (that is the store's own setting, and upstream accepts it too)`; `list` **rc 0 in 7 663 ms** |
| `--max-opslimit 0` is "no ceiling", not deny-all | **pass** — `--max-opslimit 0 list` on that store **rc 0 in 7 742 ms** |
| `b02` tamper case warns while exit codes stay upstream-compatible | **pass** — warning names `100`, `list` rc 0 (empty), `show` rc 1 `Fatal: Secret not found`; nothing added to stdout |
| `opslimit` floor | **pass** — `99` → `Fatal: opslimit must be at least 100`, rc 1 |
| `opslimit 2^64−1` | **pass** — typed refusal, rc 1, <1 s (CLI; the app refuses too via the 60 s budget) |
| CLI transcript parity for the 11 upstream commands | **pass via the gate**: `scripts/smoke.sh` PASS + F1 CLI tests + the `help`-token pins (§3) |
| upstream `help` protocol | **pass** — 254 / completion path / tty usage line / `ssh gen help`, all identical (and identical *by construction*: any argv containing a `help` token is a literal no-op in `pre_parse`) |
| `pass` printable mapping incl. the <25-char quirk | **pass** — unchanged code path; `smoke` + `r4_passphrase_scan` runs produced derived passwords of expected shape (e.g. `E%M<*{)FDumBs?3rb79sn'#;V`, `+tFe%Cw%vJK!FBy[g.JEVK%ve]`) |
| single-dash key names, `DELETED:` reuse, skip-undecryptable | **pass** — `-dash-key` round-trip (§3); `b03.py` used `update alpha DELETED:alpha` and the `DELETED:` first-slot reuse worked exactly as upstream |

Perf budget (V1-ACCEPTANCE §5, all measured this run):

| operation | budget | measured |
|---|---|---|
| unlock + scan 1 000 entries | < 50 ms | **8.49 ms** (`store::tests::scanning_1000_entries_is_fast`, release, asserts < 50 ms) |
| single entry encrypt + decrypt | < 1 ms | **22.2 µs** (same test, asserts < 1 ms) |
| SSH agent add / remove | < 20 ms | **2.83 ms add / 1.41 ms remove** (`live_agent`, live Windows agent; sign 2.80 ms) |
| app window start-to-paint | < 400 ms | **121 ms** (smoke, this run) |
| exe sizes | session/tray < 300 KB, app < 3 MB | **session 271 KiB (277 504 B)**, **app 1.88 MiB (2 017 688 B)**, CLI 324 KiB (no budget) |

---

## 7. Judgement against `docs/V1-ACCEPTANCE.md`

**S1 — no open CRITICAL/HIGH: MET.** R4-01 closed (§5.1). Earlier HIGHs stay closed: R1 H-01
(opslimit bounded — now by the 60 s budget, plus the `MIN_OPSLIMIT=100` floor),
R1 H-02 (`SSH_AUTH_SOCK` ignored — re-measured as the negative control in PoC #5),
R3 H-01 (session notifications — re-measured in PoC #6), R3 H-02 (clipboard exclusions — formats
written, OS-side honouring untestable here), R4-01. **No new HIGH in the diff.** The only HIGH-labelled
open items left anywhere are the two **platform** properties in `RUNBOOK.md` §7.1–7.2 (no per-use
consent in the Windows agent; the agent is machine-wide) which no code in this repo can fix, are
accepted-by-design since SECURITY-R1, and are the first two paragraphs of `README.md`.

**S2 — every MEDIUM fixed or explicitly accepted (written rationale + user-visible note): MET.**
R4-02 fixed (PoC #6), R4-03 fixed (`SECRET_STORE=CON` typed refusal, unchanged from round 4, in the
passing `r4_03_*` pins), R4-04 fixed (PoC #8/#9 + app budget), R4-05 fixed (PoC #7/#10),
R4-06 fixed on the CLI (PoC #12 with the #13 control) with the app residual accepted in
`REVIEW-R4-RESOLUTION.md` §6 + `README.md` "Things never to do", **V-R4-1 fixed** (§3) with
`DEVIATIONS.md` D21 and five new pins.

**S3 — untrusted-input paths fuzz-smoke-tested, no panic/over-allocation/hang: MET, unchanged.**
Round 4 re-ran ~250 hostile stores, truncated/scrambled agent frames, declared 0 / `0xFFFFFFFF`
lengths, 4096/4097 identity cap — all typed errors. Nothing in this round's diff touches those paths
(it runs on already-parsed argv, before any store or pipe exists). The one *hang* class that used to
live on an untrusted-ish path (a mistyped option) is now the fail-fast in §3.

**S4 — `opslimit` bounded before use while accepting upstream stores: MET.** 2^64−1 refused in <1 s
(CLI), the app refuses via the same budget, `50000000` still opens in 7.7 s, floor 100 enforced.

**S5 — zeroization / no secrets in Debug/Display/errors/logs / constant-time compares: MET (CLI
path), with the documented app residual.** Memory scan: 0 hits, 19 samples, final pass clean,
sensitivity proven (30/31). New code logs only static strings and the offending `--token`.

**S6 — residual risks documented in the README in plain language: MET.** `README.md` opens with
"The five things that surprise people" (any program can use the loaded keys, incl. other logged-in
accounts; plaintext keys in a SYSTEM process + pagefile/hiberfil; the passphrase is the whole vault
with the ~1.5 ms guess cost and the six-diceware-words advice; the passphrase and store key live in
process memory while unlocked; a suddenly-empty vault is an alarm) plus "Tampering, in plain words",
the agent/helper/pipe section (no env var can redirect the endpoint; `--agent` sends your keys where
you point it; a killed helper leaves keys; DPAPI = convenience tier), "Things never to do"
(`--smoke --passphrase`, device paths, planted stores) and "What the product does do for you". All ten
items of `SECURITY-R4-MERGED.md` §5 are present, none euphemised.

**Functional F1–F8 — as far as is testable in this session:**

| # | status |
|---|---|
| F1 upstream behaviour (same bytes, same exit codes, same `help`) | **PASS** — smoke PASS, F1 CLI tests, `help` protocol pins (§3), `upstream_fixture` parity. Only deviation: D21's `--`-prefixed names (§3) |
| F2 upstream store opens here and vice versa | **PASS** — `tests/fixtures/upstream.secret` (C-written, WSL) opens and reproduces derived behaviours; the Rust layout test passes |
| F3 ssh gen/import/load/status/unload/export against the live agent | **PASS** — smoke ran gen/load/status/unload live; `live_agent` add/sign/verify/remove against the real Windows agent (2.83/2.80/1.41 ms); `ssh export` (private + `--public-only`) and `ssh import … --shred` exercised here |
| F4 keys never written to disk in cleartext | **PASS by audit, unchanged** — SECURITY-R4 signed off; no write path touched. Caveat inherited: the agent/pagefile residual (§8) |
| F5 helper unlock at logon, push, evict on lock/logoff/idle | **PASS (scripted)** — `--enrol-dpapi` silent unlock + push + evict observed live (PoC #2, #6). The real lock/unlock cycle was **not** exercised (it would lock the user's physical session); it is pinned by `machine::tests::r4_02_the_lock_latch_needs_a_wts_verified_lock`, which passes. `RUNBOOK.md` §3 remains the manual proof |
| F6 tray icon with state | **PASS (spike-proven, inherited)** — the tray window was found and messaged live in PoC #6; state/menu behaviour is `RUNBOOK.md` §3 manual |
| F7 UI window, reveal/copy gating, screenshot protection | **PARTIAL here** — smoke reports `window_painted=true paint_ms=121`, and `capture_excluded=false` *in smoke only* (documented exception, `shell.rs:996`); the interactive path refuses to show secrets unless `WDA_EXCLUDEFROMCAPTURE` is applied and read back. The PrintWindow test is not runnable in this headless session; inherited from round 3's measurements |
| F8 unlock tiers: passphrase / DPAPI / Hello | **PASS for passphrase + DPAPI** (both exercised live: prompts work, `--enrol-dpapi` store unlocked silently and pushed). Hello fallback is code-level only (`UI-STACK.md`), not exercised |

---

## 8. Residual risks v1 ships with (plain language — the README/UI must state them)

Source: `docs/SECURITY-R4-MERGED.md` §5 (ten items) and `docs/RUNBOOK.md` §7 (twelve items). All are
already in `README.md` and/or `RUNBOOK.md` — this is the list to keep there, not a list of new work.

**In three lines:**
1. Same-user malware owns the keys: any program running as you (and any other logged-in account on a
   shared machine) can use every key wsecret has loaded, with no prompt, and can force the tray helper
   to evict them or quit — only a screen lock removes the keys.
2. Nothing stays out of memory or off disk: the agent holds your private keys in plaintext inside a
   SYSTEM process (pagefile/hiberfil/crash dumps included), and while unlocked your passphrase and
   the store key sit in process memory readable by anything running as you.
3. The store file is the whole secret and it is not tamper-proof: ~1.5 ms per guess offline means four
   diceware words fall in days (use six words / twelve alphanumerics or better), and anyone with write
   access can change the cost parameter, hide, duplicate or resurrect entries — a vault that suddenly
   looks empty is an alarm, and a leaked store means rotating every secret, TOTP seed and SSH key.

**Checklist the README must keep saying** (verified present this run):

| # | residual | where it is stated | severity |
|---|---|---|---|
| 1 | Any program running as you can use every loaded SSH key silently; the agent pipe grants all authenticated users access; screen lock is the only gate (§5.1) | `README.md` 1, `RUNBOOK.md` §7.1–7.2 | HIGH, platform |
| 2 | Plaintext keys in a SYSTEM service; pagefile / hibernation / crash dumps (§5.2) | `README.md` 2, §7.3 | MEDIUM, inherent |
| 3 | Passphrase = vault; ~1.5 ms/guess, no memory hardness, GPU economics, four words ≈ ten days on 100 GPUs, common passwords <1 s (§5.3) | `README.md` 3, §7.5 | MEDIUM, inherent |
| 4 | Passphrase + store key in process memory while unlocked, visible to any process running as you (§5.4) | `README.md` 4 | MEDIUM |
| 5 | Suddenly-empty / odd vault = alarm; a file writer can change `opslimit` or hide entries; now warned on stderr (§5.5) | `README.md` 5 + "Tampering", §7.6 | MEDIUM, warning only |
| 6 | No tamper-evidence: a deleted entry can be resurrected with an old copy; deleting ≠ revoking; rotate at the service (§5.6) | `README.md` "Tampering", §7.6 | LOW, parity-forced |
| 7 | The tray helper obeys window messages any same-user process can send (forced eviction/quit; no longer forced *load*) (§5.7) | `README.md` agent section, §7.9–7.10 | MEDIUM, platform |
| 8 | DPAPI enrolment lets any process running as you unwrap the store key with no gesture (§5.8) | `README.md` agent section, §7.4 | MEDIUM, opt-in |
| 9 | A killed helper leaves keys in the agent until something evicts them (§5.9) | `README.md` agent section, §7.8 | LOW |
| 10 | `--smoke --passphrase X` is visible in the process list; never use a real passphrase (§5.10) | `README.md` "Things never to do", R4-12 | LOW, smoke-only |
| 11 | Replay/truncation silent (R4-07); ed25519 blob briefly in memory during `ssh export` (R4-08); lying agent eviction (R4-10); `sign()` returns a foreign signature verbatim (R4-11); store path follows symlinks (R4-13); DLL planting (fixed, `/DEPENDENTLOADFLAG`); `--max-opslimit 0` semantics (R4-16); post-compromise total loss (R4-17) | merged §1/§6, `REVIEW-R4-RESOLUTION.md` §6 | LOW/INFO |
| 12 | Parity cost of D21: a key whose name starts with `--` is stored and listed but no longer addressable (§3 above) | `docs/DEVIATIONS.md` D21 (not in the README — it is a CLI-grammar deviation, not a security residual) | LOW |

---

## 9. Machine state at the end

* `C:\Windows\System32\OpenSSH\ssh-add.exe -l` = **exactly one key**:
  `256 SHA256:w6689deKDPKBc6cGkRqfUiE+NuMdX4vOUHlfg7qFsbQ momo-@Morgan-RTXSpark (ECDSA)` —
  byte-identical to the baseline taken before any probe. (Note for the next agent: the MSYS
  `/usr/bin/ssh-add` cannot reach the Windows agent from this shell — it reports "Could not open a
  connection to your authentication agent" because `SSH_AUTH_SOCK` is unset. Use the System32 binary
  or you will mistake a clean agent for a broken one.)
* All probe keys (`wsecattack-a-key1`) unloaded; `wsecret ssh unload` reported `unloaded`.
* No `wsecret*` processes left; all fake-agent servers (`fv-stealer*`) killed; no stray `python`
  servers.
* Captured key material deleted: `capture1/2/3/4.bin`, `capture.bin`, `exported.pem`, `probe.pem`, and
  the throwaway probe stores incl. the DPAPI blob (`store-a02.unlock.dpapi`, `store-fa`, `store-50m`,
  `store-pass`, `b02/`, `b03/`). Only logs, the adapted PoC scripts and my drivers remain under
  `%TEMP%\fv`.
* The user's real store `%USERPROFILE%\.secret` untouched: mtime still `2026-11-02 17:19:10`, same
  size (512 B); every product invocation in this session carried an explicit `SECRET_STORE`.
* Repo clean of my artefacts: `git status --porcelain` shows only the coder's three files
  (`crates/wsecret-cli/src/lib.rs`, `crates/wsecret-cli/tests/cli.rs`, `docs/DEVIATIONS.md`) plus this
  new document. I removed the `tools/poc-r4/__pycache__/` my driver created. No crate edit, no git
  command that writes.

---

## 10. Honest gaps in this verification

* **The fix is not committed** (see the warning at the top). The gate verdict is about the working
  tree; `d2cb7f1` itself is still V-R4-1-broken.
* **`show help` on a missing store** exits 1 with `Fatal: Secret store … doesn't exist`; on an
  existing store the piped form is rc 0 and silent. Both are pre-fix upstream behaviour (a `help`
  token makes `pre_parse` a literal no-op), so this is parity, not a change — I record it because a
  reader of §3 might expect the completion path in both cases.
* **The real lock/unlock push** (R4-02's positive direction) and the live `--uninstall-autostart`
  (R4-14) were **not** run: both mutate the user's session/registry. Both are pinned by passing
  workspace tests (`r4_02_the_lock_latch_needs_a_wts_verified_lock`, `r4_14_*`/`r3_8_*`).
* **Cross-account pipe access** (attack C item 1) still needs elevation / a second account — out of
  reach here, unchanged from the merged doc.
* **The app-side passphrase residual** (R4-06 app) was **not** re-scanned this round: it is the
  documented, README-stated acceptance (§7 S2/S5), and the app's argv/PasswordBox route needs UI
  injection. The CLI side is measured (§4 #12).
* **F7's PrintWindow proof** and **F8's Hello tier** are inherited from earlier rounds; this session
  is headless and cannot drive them.
* **The D21 `--`-named-key casualty** could not be exercised end to end: neither available binary can
  create such a key any more, so it stands on the D21 text and code reading (`list` is unaffected,
  every other command rejects `--` tokens).
* **Which model I am:** the harness exposes only `PI_CODING_AGENT=true`. `docs/MODEL-ROLES.md` puts
  the judge slot on Kimi and the security/verification slots on DeepSeek, but I cannot confirm my own
  weights from inside this session, so I am not claiming a name.

---

**FINAL: SHIP** — v1 (commit the working tree first: 3 files, +515/−1, the V-R4-1 fix), with the
residual risks in §8 stated in the README exactly as they already are. No remaining must-fix set: no
open CRITICAL/HIGH, no open MEDIUM, gates green (465/465 debug and release, clippy clean, fmt clean,
smoke PASS, app smoke rc 0), V-R4-1 closed, R4-01 still shut, all round-4 PoCs dead except the
accepted R4-07 replay/truncation residual.
