# VERIFY-R4 — independent verification of the round-4 fixes

**Verifier:** the round-4 verifier (model: **I cannot tell** — the harness exposes only
`PI_CODING_AGENT=true`; I am not claiming a name). I did **not** fix code; I re-ran everything.
Repo: `C:/Users/momo-/workspace/wsecret`, binaries `target/release` built by the fixer at
repo HEAD `2e3188e`+fixes (all three exes timestamped minutes before my run; `cargo build
--release` reported up to date).

**Inputs:** `docs/SECURITY-R4-MERGED.md` §4 (work order) and §5, `docs/REVIEW-R4-RESOLUTION.md`
(claims — treated as untrusted), `tools/poc-r4/*`, `PROJECT.md`, `docs/V1-ACCEPTANCE.md`.

**Rules kept:** temp dirs only (`%TEMP%\tmp.rCUUyIs8vm`, throwaway stores); `SECRET_NO_CONSOLE=1`
+ explicit stdin + `timeout 30` on every product invocation (`timeout 10` for help probes);
fake-pipe servers started/used/killed inside a single shell call; never the user's store or SSH
keys; no crate edits, no git. Baseline `ssh-add -l` = exactly one key
`momo-@Morgan-RTXSpark` — confirmed at the end (see §9). One deliberate, documented exception
to `SECRET_NO_CONSOLE=1`: the V-R4-1 hang repros (§5), fenced by `timeout 10`, because the
defect only bites the console path. Two process leaks of my own (a fake-agent server and none
else) were found and killed; final process table clean.

---

## 1. Verdict

**FIX-FIRST** — minimum remaining set: **{V-R4-1}** (one new MEDIUM, §5).

* All **7/7 work-order items PASS** (0 PARTIAL, 0 FAIL — caveats noted per item). All five PoC
  attacks are dead. The gate is green. R4-01 (the only HIGH) is closed — proven by hand as well
  as by script. The DLL hole is closed — proven by an attacker-C-style differential with a
  sensitivity control.
* Under the parenthetical bar "no open CRITICAL/HIGH, S3/S4/S5 met" the repo **is** SHIP-ready:
  S1 ✓ (no open CRITICAL/HIGH), S3 ✓, S4 ✓ (CLI **and** app), S5 ✓ (CLI path; app residual is a
  written, README-stated acceptance).
* The strict text of V1-ACCEPTANCE §3 additionally requires **S2: every MEDIUM fixed or
  explicitly accepted with a written rationale and a user-visible note**. The verifier found one
  new MEDIUM (**V-R4-1**, subcommand `--help` hangs instead of printing usage). It is neither
  fixed nor accepted in writing, so §3 is not satisfied *yet*. It is a small, self-contained fix
  (print usage, exit 0, for `--help`/`-h` on every subcommand and the root). **If the
  orchestrator instead accepts V-R4-1 in writing under S2 (rationale + README/RUNBOOK note), the
  verdict flips to SHIP with no code change** — nothing else is outstanding.

## 2. Gate results (exact numbers)

| gate | command | result |
|---|---|---|
| debug tests | `cargo test --workspace` | **460 passed / 0 failed** (14 unit/integration binaries + 5 doctest sets) |
| release tests | `cargo test --workspace --release` | **460 passed / 0 failed** |
| clippy | `cargo clippy --workspace --all-targets -- -D warnings` | **clean, rc 0** (first run was a cached "Finished in 0.40s"; I ran `cargo clean -p` on the six workspace members and re-executed the lint pass for real: `Checking wsecret-core/-ssh/-session/-cli/-app … Finished`, zero diagnostics) |
| fmt | `cargo fmt --all --check` | **clean, rc 0** |
| smoke | `bash scripts/smoke.sh` | **RESULT: PASS** (init, set, show, list, pass, version, ssh gen/load/status/unload) |
| app smoke | `wsecret-app --smoke --store <temp> --passphrase pw` | **rc 0** — `SMOKE unlock_ms=62 entries=1`, `window_painted=true paint_ms=59`, `list_query=ok entries=1 corrupt=0` (needs `init` + one `set` first; an empty store fails `list_query` with rc 1) |

Named pinning tests: `cargo test --workspace r4_` → **18/18 pass** (r4_01 ×3, r4_02 ×1,
r4_03 ×3, r4_04 ×5, r4_05 ×3, r4_07 ×1, r4_09 ×1, r4_15 ×2). Golden derivation
(`8bf57b3e…022af96`) re-run explicitly: `hydrogen_sys::pwhash_golden_matches_secret ... ok`,
`wsecret_core::key::tests::store_key_golden_value ... ok` (§7).

## 3. Work-order items (SECURITY-R4-MERGED §4) — my judgement

| # | item | verdict | my evidence |
|---|---|---|---|
| 1 | **R4-01 (HIGH)** close the env-var key sink | **PASS** | PoC 1/2/3 (§4) + the by-hand proof (§6): with `WSECRET_SSH_AUTH_SOCK` pointed at *my* pipe, `ssh load`, `--once` and the resident `--no-tray` helper all reached the **real** agent; my socket saw **0 connections / 0 bytes**; nothing resembling an `ADD_IDENTITY` frame arrived. `--agent <my pipe>` still works and captured exactly one 139-byte type-17 frame, with the stderr warning. Code read: `agent.rs` `resolve_agent_path` reads both env vars and returns `DEFAULT_PIPE_PATH`; the only override is `connect_checked` from `ssh load --agent`. |
| 2 | R4-02 arm `saw_lock` on WTS-verified lock | **PASS** (caveat) | Adapted `a02.py`: forged UNLOCK refused, forged LOCK evicted (safe), forged LOCK→UNLOCK while really unlocked → **`A-02 RESULT: attack FAILED (key not back)`**. Caveat: the positive direction ("a *real* lock/unlock still pushes") was not exercised live — that would lock the user's physical session — it is pinned by `machine::tests::r4_02_the_lock_latch_needs_a_wts_verified_lock` (passing, includes the verified-lock → re-push case). |
| 3 | R4-04 bound interactive opslimit (S4) | **PASS** | `b02.py`: header `2^64−1` → typed refusal `Fatal: … would take about 18446744073 s, above the 60 s budget …`, rc 1 (was an 8 s hang); `99` → floor refusal; `100` → loud warning. `init opslimit 50000000` succeeds (rc 0, 200 ms) and the store **opens in 7 911 ms** — upstream parity kept (§7). `--max-opslimit 0` is not deny-all (rc 0, 7 782 ms). **App too:** `--smoke` on the hostile store → `SMOKE list_query=failed reason=refusing to unlock … above the 60 s budget …`, rc 1. |
| 4 | R4-03 reject device paths (S3) | **PASS** | `SECRET_STORE=CON wsecret list` → `Fatal: CON is a device, not a secret store: CON, NUL, COM1-9, LPT1-9 and the \\.\ namespace are refused …`, **rc 1 in 159 ms**. (`--store NUL` → `Option --store is unknown` rc 255: the CLI has no `--store` option at all — upstream arg parity; the env-var path is the one A-03 used and it is the one fixed.) Normal paths/UNC unaffected (smoke + all PoC stores are plain files). |
| 5 | R4-06 wipe CLI passphrase path (S5) | **PASS** (app residual accepted) | `r4_passphrase_scan.py` on `wsecret pass` with a 400-subkey chain: 643 ms lifetime, 23 samples, **0 hits**, `present in the FINAL pass: False` → `attack FAILED`. Scanner sensitivity proven by a positive control (target that keeps the passphrase in memory): **33/35 hits, last hit 5 ms before exit** — the negative is real. App: our copies wiped; WinUI PasswordBox + OS argv copies remain in every sample — the documented, README-stated residual (accepted per S2 pathway; `--passphrase` refused without `--smoke`). |
| 6 | R4-05 make silent tampering loud | **PASS** | `b02.py`: patched `opslimit 100` prints `warning: this store's opslimit is 100, below the default 10000; every passphrase guess is about 100x cheaper … treat the store as tampered with …` (naming 100), **exit codes unchanged** (list rc 0 empty; show rc 1 `Fatal: Secret not found` — upstream-compatible). `init opslimit 100` warns loudly too (my own run). `b03.py`: duplicated block → `warning: 1 key name(s) appear more than once … tampered with (a replayed or duplicated block)`, stdout untouched. Replay/truncation stay silent (parity-forced residual, stated in README). |
| 7 | trivial batch | **PASS** | R4-09: `set DELETED:verif` → `Fatal: a key name cannot start with DELETED: …` rc 1. R4-15: DLL differential — **see §8** (the loader no longer picks up the plant; a sensitivity control dies 0xC0000139 on the same plant). R4-16: `--max-opslimit 0` opens the 50M store (rc 0). R4-07: duplicate-name warning (above). R4-14: pinned by `autostart::tests::r4_14_ours_is_decided_by_the_executable_not_the_value_name` + `r3_8_*` (both pass); I deliberately did **not** run `--uninstall-autostart` live — it touches the real `HKCU\…\Run` key and the fixer's own test is the safe pin. |

**Counts: 7 PASS / 0 PARTIAL / 0 FAIL** (two PASS carry documented caveats: item 2's live
positive direction, item 7's R4-14 live registry test).

## 4. PoC re-runs (`tools/poc-r4/`, release binaries, throwaway stores)

| script | attempt | attack still works? | observed |
|---|---|---|---|
| `r4_fakeagent.py` | `WSECRET_SSH_AUTH_SOCK=\\.\pipe\r4ver-stealer` + `wsecret ssh load` | **NO** | fake log = `ready on …` only, **zero connections**, no `capture1.bin`; key loaded into the **real** agent (`ssh-add -l` showed `wsecver-r4-key1`), unloaded after |
| `r4_fakeagent.py` | same env + `wsecret-session --once` | **NO** | **zero connections**; `unlocked with passphrase (1 key loaded)` into the real agent, then `evicted 1 key` |
| `r4_fakeagent.py` | `wsecret ssh load --agent \\.\pipe\r4ver-stealer3` | **by design** | `-- connection 1`, `SAVED 139-byte ADD_IDENTITY`; stderr: `warning: --agent sends the private keys to …; only point it at an agent you own (no environment variable can move the endpoint)` |
| `verify_capture.py` (adapted) | re-parse the `--agent` capture | n/a (consent path) | `MATCH captured==exported: True`, `derived pub == captured pub: True`, signature produced — the env-var path produces **no** `capture.bin` at all (`FileNotFoundError`) |
| `a02.py` (adapted) | forged `LOCK`→`UNLOCK` while really unlocked | **NO** | `A-02 RESULT: attack FAILED (key not back)`; lone forged UNLOCK → `ignored a session notification that does not match this session's real state`; forged LOCK → `evicted 1 key` (safe) |
| `b02.py` | patch `opslimit` 10000→100 | **NO** | loud warning naming `100` + "treat the store as tampered with"; list rc 0, empty stdout (exit codes upstream-compatible) |
| `b02.py` | patch `opslimit`→2^64−1 (the hang) | **NO** | typed refusal rc 1 in <1 s: `Fatal: the store's opslimit is 18446744073709551615: the key derivation would take about 18446744073 s, above the 60 s budget …` (was: 8 s timeout/hang) |
| `b02.py` | `opslimit 99` | **NO** | `Fatal: opslimit must be at least 100`, rc 1 |
| `b03.py` | duplicate a block | **NO** (warns) | `warning: 1 key name(s) appear more than once … the file may have been tampered with (a replayed or duplicated block)`; stdout unchanged |
| `b03.py` | replay deleted block / truncate tail | **YES (accepted residual)** | replay resurrects `alpha`+`ALPHA-secret` silently; truncation silently drops `gamma` — R4-07 LOW, parity-forced, stated in `README.md` |
| `r4_passphrase_scan.py` (the attack `launch.py` feeds) | scan `wsecret pass` (400 subkeys) | **NO** | 643 ms, 23 samples, **0 hits**, final pass False → `attack FAILED`; positive control 33/35 hits proves sensitivity |
| (same scanner) | app (`--smoke`) | **YES (accepted residual)** | WinUI PasswordBox + OS argv copies remain in every sample — documented (README, resolution §6) |

## 5. New finding — V-R4-1 (not in the work order)

**V-R4-1: subcommand `--help`/`-h` hangs instead of printing usage — severity MEDIUM.**
`wsecret ssh load --help` does not print help: `--help` is swallowed and the command falls
through to the **passphrase prompt**, which blocks forever on `CONIN$` (the `/dev/tty`
equivalent) — or on silent stdin — because no human answers. This wedges scripts/CI and any
user who guesses the flag. The root `wsecret --help`/`-h` is also not help: it is rejected as an
unknown option (usage is reachable only via bare `wsecret` / `wsecret help`, rc 0).

Measured (release `wsecret.exe`, throwaway store, `timeout 10`):

| subcommand | `--help` behaviour (`SECRET_NO_CONSOLE=1`, stdin `</dev/null`) | blocking stdin, existing store (both with and without `SECRET_NO_CONSOLE`) |
|---|---|---|
| `list`, `show`, `set`, `new`, `renew`, `update`, `pass`, `dump`, `ssh gen`, `ssh load`, `ssh unload`, `ssh export` | `--help` swallowed → falls into the passphrase prompt and then runs the real operation; ~157–183 ms when stdin is at EOF (e.g. `list --help` → rc 0, "list nothing" with an empty passphrase) | **hangs**: rc **124** at `timeout 10` (wall ≈ 10.2 s) — with `SECRET_NO_CONSOLE=1`+silent pipe, without it+silent pipe, **and** without it+`</dev/null` (it reads `CONIN$` regardless of stdin) |
| `init`, `version` | `Option --help is unknown`, rc **255**, ~155–162 ms | same (no prompt reached) |
| `ssh import`, `ssh status` | rc **255**, ~155–167 ms, **no output at all** (silent rejection) | same |
| root `wsecret --help` / `-h` | `Option --help is unknown`, rc **255**, ~160 ms | same |

Repro (the exact shape that cost 47 minutes of harness time):
`./target/release/wsecret.exe ssh load --help` with no stdin redirect and the default store
(`%USERPROFILE%\.secret`) present → blocks at the prompt forever. My three blocking conditions
all returned rc 124 at 10 s.

**Fix expectation (for the next round):** `--help`/`-h` anywhere prints the relevant usage
table and exits 0, before any store or prompt work. Pin with one test per argument shape.
**Workaround meanwhile:** `SECRET_NO_CONSOLE=1` + `</dev/null` makes it fail fast (never
silently run the operation in scripts).

## 6. R4-01 verified by hand (different from the script)

My own raw-byte named-pipe listener (`verify_r401_byhand.py`, independent of
`tools/poc-r4/r4_fakeagent.py`; it hex-dumps every byte that reaches
`\\.\pipe\vrf-r4-sink`). The env var was set *inside* Python (bash cannot transport leading
backslashes — see §10). Probe keys `wsecver-r4-key1`/`wsecver-r4-a1`, stores in `%TEMP%`.

| phase | action | result on my socket | where the key went |
|---|---|---|---|
| A | `WSECRET_SSH_AUTH_SOCK=\\.\pipe\vrf-r4-sink`, `wsecret ssh load` | **0 connections, 0 frames** | real agent: `ssh-add -l` showed `wsecver-r4-key1`, `rc 0`, `loaded ssh-ed25519 …` |
| B | same env, `wsecret-session --once` | **0 connections, 0 frames** | real agent (key already present; `loaded 0 keys`, listed as `[wsecret:wsecver-r4-key1]`) |
| C | same env, resident `wsecret-session --no-tray --verbose` (8 s, DPAPI store) | **0 connections, 0 frames** | real agent: `wsecver-r4-a1: pushed into the agent`, `startup unlock: pushed 1, evicted 0`; visible in `ssh-add -l` while resident |
| — | checkpoint | `connections: 0 frames: 0 ADD_IDENTITY-like frames: 0` | |
| D | escape hatch: `wsecret ssh load --agent \\.\pipe\vrf-r4-sink` | **1 connection, 1 frame** = `len=139 type=17` (`0000008b 11 0000000b 7373682d65643235353139 …` = `ADD_IDENTITY`, `ssh-ed25519`), plus the stderr warning | my pipe (by explicit consent) — feature intact |
| E | cleanup: `ssh unload` both stores | — | final `ssh-add -l` = exactly the user's `momo-@Morgan-RTXSpark` |

One-line result: **nothing resembling an `ADD_IDENTITY` frame ever reaches an env-var-chosen
socket (0 bytes across all three paths); the key always lands in the real agent; `--agent`
remains a working, warned, explicit escape hatch.**

## 7. Parity guard (no regression)

| check | command | result |
|---|---|---|
| upstream-legal slow store opens | `wsecret init opslimit 50000000` then `list` | init **rc 0 in 200 ms** with `warning: this store's opslimit is 50000000, above 16777216; every unlock will take a long time (that is the store's own setting, and upstream accepts it too)`; `list` **rc 0 in 7 911 ms**, same warning |
| `init opslimit 50000000` succeeds with warning | (above) | ✓ |
| golden derivation `8bf57b3e…022af96` | `cargo test --workspace golden` | `hydrogen_sys::tests::pwhash_golden_matches_secret ... ok`; `wsecret_core::key::tests::store_key_golden_value ... ok` |
| `b02.py` tamper case warns, exit codes upstream-compatible | `b02.py` re-run | patched store: warning names `100`; `list` rc 0 (empty), `show` rc 1 `Fatal: Secret not found` — same codes as upstream's behaviour for an empty/missing entry; nothing on stdout changed |
| `--max-opslimit 0` not deny-all | `--max-opslimit 0 list` on the 50M store | rc 0, 7 782 ms |
| `opslimit 2^64−1` still refused fast | `b02.py` / app `--smoke` | CLI rc 1 in <1 s; app `refusing to unlock … above the 60 s budget`, rc 1 |
| floor intact | `b02.py` `opslimit 99` | `Fatal: opslimit must be at least 100`, rc 1 |

## 8. DLL planting differential (attacker C's method)

Setup: copy each release exe to `%TEMP%\…\dll\<name>\`, plant a bogus `crypt32.dll` (= a copy of
`C:\Windows\System32\version.dll`) beside it. Sensitivity control: my own 10-line `control.exe`
that statically imports `crypt32!CryptUnprotectData` and is built **without**
`/DEPENDENTLOADFLAG` (compiled with plain `rustc`, outside the workspace — no crate touched).

| binary | planted `crypt32.dll` present | result |
|---|---|---|
| `control.exe` (no flag) | yes | **process dies in the loader: ExitCode 0xC0000139 (STATUS_ENTRYPOINT_NOT_FOUND), bash rc 127** — the plant is dangerous to a vulnerable exe, the test is sensitive |
| `control.exe` (no flag) | no | rc 0, `control ok, CryptUnprotectData at 0x7ffea3ea13e0` |
| `wsecret-session.exe` (DPAPI path: `--enrol-dpapi`) | yes | **runs fine: rc 0**, `wrote …store.unlock.dpapi` — DPAPI (`CryptProtectData` from the real System32 `crypt32`) actually executed and worked; `--autostart-status` → ExitCode 0 |
| `wsecret.exe` (`version`) | yes | **runs fine: `0.1.0`, rc 0** |
| `wsecret-app.exe` (`--smoke`, correct passphrase) | yes | **runs fine: rc 0**, `SMOKE unlock_ms=121 entries=1 … list_query=ok entries=1 corrupt=0` |

One-line result: **the loader no longer picks up the planted DLL (all three shipped exes start
and their crypt32 paths work under the plant), while the same plant kills an unflagged control
exe with 0xC0000139/127 — the `/DEPENDENTLOADFLAG:0x800` fix is real.**

## 9. Machine state at the end

* `ssh-add -l` = **exactly one key**: `256 SHA256:w6689deKDPKBc6cGkRqfUiE+NuMdX4vOUHlfg7qFsbQ
  momo-@Morgan-RTXSpark (ECDSA)` (identical to baseline at the start).
* No `wsecret*` processes; no stray `python` servers (one leak of my own fake-agent was found
  via `Win32_Process.CommandLine` and killed).
* All captured key material (`capture*.bin`, `exported.pem`) deleted; only throwaway stores and
  my drivers remain under `%TEMP%\tmp.rCUUyIs8vm`.
* The user's real store `%USERPROFILE%\.secret` was **not** used; one early help-probe touched
  its default path read-only (atime only; mtime unchanged at 17:19, verified) — after that,
  every invocation carried an explicit `SECRET_STORE`.

## 10. Script adaptations (temp copies only; nothing weakened)

`tools/poc-r4/` was **not** modified. Copies under `%TEMP%\tmp.rCUUyIs8vm\adapt\`:

1. `a02.py` (needs the reducer's attacker store/key → mine; a DPAPI-enrolled store so the helper
   really pushes at startup):
   ```
   sed -e "s|^STORE = .*|STORE = r\"<TEMP>\" + chr(92) + \"store-a02\"|" \
       -e "s|^LOG = .*|LOG = r\"<TEMP>\" + chr(92) + \"helper-a02.log\"|" \
       -e "s|wsecattack-a-key1|wsecver-r4-a1|g"   a02.py
   ```
2. `verify_capture.py` (paths + key name):
   ```
   sed -e "s|^R4 = .*|R4 = r\"<TEMP, forward slashes>\"|" \
       -e "s|^env\[\"SECRET_STORE\"\] = .*|env[\"SECRET_STORE\"] = r\"<TEMP>\" + chr(92) + \"store-main\"|" \
       -e "s|wsecattack-a-key1|wsecver-r4-key1|g"   verify_capture.py
   ```
3. `run_agent_flag.py` (new 15-line driver, same checks, exists because bash/MSYS mangles
   leading backslashes in argv/env): builds `\\.\pipe\<name>` with `chr(92)` inside Python and
   runs `wsecret ssh load --agent <pipe>`. `launch.py`'s own trick (`R4_PIPE_SIMPLE`) is the
   same idea and was used unchanged for PoCs 1–2 (its fixed stdin `attacker-a-pass\n` became my
   store passphrase).
4. `scan_control.py` (positive control for the memory scanner — same scanner body, only the
   launched target changed to a process that keeps the passphrase in memory):
   `sed "s|proc = subprocess.Popen(\[exe, \"pass\"\] + keys,|proc = subprocess.Popen([sys.executable, \"-c\", \"import sys,time;_=sys.stdin.buffer.read();time.sleep(1.5)\"],|"`
5. `verify_r401_byhand.py` (new, my by-hand proof, §6).

`b02.py`, `b03.py`, `r4_fakeagent.py`, `r4_passphrase_scan.py`, `launch.py` ran **unmodified**.

## 11. Honest gaps in my own verification

* The live "real lock/unlock still pushes" step (R4-02 positive direction) and the live
  `--uninstall-autostart` R4-14 check were **not** run against the user's session/registry
  (both would mutate user state); the pinning tests cover them (passing).
* Cross-account pipe access (attack C item 1) still needs elevation — unchanged from the merged
  doc; out of my reach too.
* I verified the app-side R4-06 residual only via the fixer's claim + README text (their
  scanner shape targets `wsecret pass`; the app case needs their observed-evidence route).
* V-R4-1's `ssh import`/`ssh status` silent rc 255 was recorded as observed; I did not
  root-cause why those two print nothing.
