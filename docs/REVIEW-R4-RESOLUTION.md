# REVIEW-R4 — resolution

Fixer role: **ROUND-4 FIXER**. Inputs: `docs/SECURITY-R4-MERGED.md` §4 (the work order) and §5 (what
the README/UI must say), `docs/ATTACK-A.md`, `docs/ATTACK-B.md`, `docs/ATTACK-C.md`,
`tools/poc-r4/README.md`, `PROJECT.md`, `docs/V1-ACCEPTANCE.md` §3. Repo HEAD at start: `2e3188e`.

**Model:** the harness exposes only `PI_CODING_AGENT=true`; I cannot tell which model I am. I am not
claiming a name.

**Rules kept:** no store-format change, no crypto-parameter change, `hydrogen-sys` untouched, no test
deleted (three were *rewritten* where the required behaviour changed, and are marked below),
non-Windows still compiles, no `git`.

**Verdict: all seven work-order items are implemented, and every must-fix R4 id (R4-01 … R4-06) plus
the trivial batch (R4-09, R4-14, R4-15, R4-16, optional R4-07) is pinned by a test named after the
finding. The five PoC scripts in `tools/poc-r4/` no longer attack** (table in §3). Two ORCHESTRATOR
decisions replaced the merged doc's literal wording (R4-04 ceiling, R4-01 env override); both are
documented as revised deviations D16/D19 and justified in §5.

---

## 1. Work order → status → file:line → pinning test

| # | Item | Status | What changed (file:line) | Pinning test |
|---|---|---|---|---|
| **1** | **R4-01 (HIGH)** — close the `WSECRET_SSH_AUTH_SOCK` key sink | **FIXED** | `wsecret-ssh`: `agent_path()`/`resolve_agent_path` now read **both** env vars and ignore both, so every connection is `\\.\pipe\openssh-ssh-agent` (`crates/wsecret-ssh/src/agent.rs:74,92,101`); `PipeTransport::connect_default` always runs the `ssh-agent` service check (`agent.rs:161`); the only override is `PipeTransport::connect_checked` / `Agent::connect_checked`, reached solely from a per-invocation `--agent <pipe>` (`agent.rs:171,234`). CLI: `Connector` carries the endpoint (`crates/wsecret-cli/src/transport.rs:93,106`), `App::connect_agent_at` (`crates/wsecret-cli/src/lib.rs:321`), `ssh load` parses `--agent`/`--agent=` and **names the risk in the usage table** (the `load` line now ends "(… --agent <pipe> sends them there)", `crates/wsecret-cli/src/ssh.rs:60-65`) and again on stderr on every use (`crates/wsecret-cli/src/ssh.rs:418-432`). Helper: `PipeAgent` uses `Agent::connect_default` only (`crates/wsecret-session/src/push.rs:74-80`). `docs/DEVIATIONS.md` **D16 rewritten** ("an environment variable is not consent"). | `wsecret-ssh`: `agent::tests::r4_01_the_env_override_is_gone_and_only_an_explicit_endpoint_is_honoured`, `default_path_is_the_windows_pipe_and_no_environment_variable_moves_it`, `sec_r1_h02_ssh_auth_sock_is_ignored`; CLI: `tests::r4_01_ssh_load_takes_the_endpoint_only_from_an_explicit_agent_flag` |
| **2** | **R4-02 (MEDIUM)** — arm `saw_lock` only on a WTS-verified lock | **FIXED** | New pure `machine::arms_lock_latch(event, locked_now)` — `Lock` **and** `locked_now == Some(true)`, nothing else (`crates/wsecret-session/src/machine.rs:188`). The window procedure asks `session_is_locked()` (`WTSQuerySessionInformationW`/`WTSSessionInfoEx`) for **both** directions and sets `saw_lock = arms_lock_latch(..)` instead of `true` (`crates/wsecret-session/src/sys.rs:1147,1159`). Eviction is still unconditional. | `machine::tests::r4_02_the_lock_latch_needs_a_wts_verified_lock` (forged LOCK→UNLOCK while unlocked refused; verified lock→unlock still re-pushes; `None` fails closed; logoff/disconnect/idle clear the latch) |
| **3** | **R4-04 (MEDIUM)** — bound the interactive `opslimit` (**by time**, per the orchestrator) | **FIXED** | New `format::KDF_NANOS_PER_ITERATION = 152` (measured), `format::DEFAULT_KDF_BUDGET = 60 s`, `estimated_kdf_time`, `kdf_budget_opslimit`, `check_kdf_budget` (`crates/wsecret-core/src/format.rs:117,127,155`), `Header::check_budget` (`format.rs:313`), `Store::check_kdf_budget` (`crates/wsecret-core/src/store.rs:246`), typed `Error::OpslimitTooSlow` (`crates/wsecret-core/src/error.rs:70`). CLI applies it before the prompt (`crates/wsecret-cli/src/vault.rs:78`, `App::check_opslimit` at `crates/wsecret-cli/src/lib.rs:246`) and on `init` (`crates/wsecret-cli/src/commands.rs:219`); the app applies it before deriving (`crates/wsecret-app/src/vault.rs:82`). The helper keeps its 2^24 numeric default (unchanged). **New deviation D19.** | `core::format::tests::r4_04_the_kdf_cost_estimate_is_linear_and_saturating`, `r4_04_a_hostile_opslimit_is_refused_and_a_slow_but_legal_one_passes`; `store::tests::r4_04_the_store_refuses_a_kdf_budget_overrun_before_deriving`; CLI `tests::r4_04_a_hostile_opslimit_is_refused_and_max_opslimit_zero_is_not_deny_all`; app `vault::tests::r4_04_a_hostile_opslimit_is_refused_before_deriving` |
| **4** | **R4-03 (MEDIUM)** — reject device paths as store locations | **FIXED** | `store::validate_path` refuses `CON`/`PRN`/`AUX`/`NUL`/`CONIN$`/`CONOUT$`/`CLOCK$`/`COM1-9`/`LPT1-9` (any directory, **any extension**, case-insensitive) and the `\\.\` namespace (`crates/wsecret-core/src/store.rs:83-134`), called from `default_path_from` (`store.rs:60`), `Store::open_with` (`store.rs:193`) and `Store::create` (`store.rs:150`); typed `Error::DevicePath` (`crates/wsecret-core/src/error.rs:80`). All three binaries inherit it (they all resolve the path through core). **New deviation D20.** | `store::tests::r4_03_device_paths_are_refused_before_the_open`; CLI `tests::r4_03_a_device_store_path_is_refused_instantly`; app `vault::tests::r4_03_a_device_store_path_is_refused` |
| **5** | **R4-06 (MEDIUM)** — wipe the CLI passphrase path | **FIXED** (CLI; app residual documented) | `validate_line` edits the caller's `Zeroizing` buffer in place instead of returning `line.to_vec()` (`crates/wsecret-cli/src/term.rs:102`); `read_line_from_stdin` and `Term::read_stdin` read through a new **unbuffered** `sys::with_raw_stdin` (`crates/wsecret-cli/src/term.rs:240,305`, `crates/wsecret-cli/src/sys.rs:102`), because `std::io::Stdin` prefetches 8 KiB into a buffer nobody can wipe — that was the copy still readable 5 ms before exit; `Console::read_line` keeps the UTF-16 buffer in a `Zeroizing` allocation and decodes straight to UTF-8, no `String` (`crates/wsecret-cli/src/sys.rs:262-300`), which needed `impl Zeroize for Vec<u16>` over a volatile wipe (`crates/wsecret-core/src/zeroize.rs:36`, `crates/wsecret-core/src/sys.rs:393`). App: the arg-`String`s are wiped after parsing (`crates/wsecret-app/src/main.rs:47-56`), the smoke passphrase is handed over one-shot instead of living in `ShellInput` (`crates/wsecret-app/src/ui/shell.rs:92-130,738,1035`), and `ui::run` takes `Options` by value so its `Zeroizing` buffer is dropped before the window opens. The WinUI PasswordBox copy and the OS argv block remain (residual, §6). | `core::zeroize::tests::memzero_actually_zeroes` (now also UTF-16), CLI `term::tests::a_normal_line_is_returned_without_its_ending` / `..._input_too_long` / `control_bytes_below_space_are_invalid` (**rewritten** for the new in-place signature), plus the external scan `tools/poc-r4/r4_passphrase_scan.py` |
| **6** | **R4-05 (MEDIUM)** — make silent store tampering loud | **FIXED** | `format::opslimit_warning` now warns for **any** `opslimit != 10000`: a loud `warning:` below the default (naming how much cheaper offline guessing becomes and saying "treat it as tampered"), the existing `warning:` above 2^24, a quieter `note:` in between (`crates/wsecret-core/src/format.rs:184`). Printed by the CLI before the prompt (`crates/wsecret-cli/src/vault.rs:82`), by `init` (`crates/wsecret-cli/src/commands.rs:219`), by the helper into its log (`crates/wsecret-session/src/helper.rs:413`), and by the app in the status line and the smoke output (`crates/wsecret-app/src/vault.rs:53`, `crates/wsecret-app/src/ui/shell.rs:402`). **New `README.md`** carries §5's plain-language list, including "suddenly empty store = alarm". | `core::format::tests::r2_1_r4_05_any_non_default_opslimit_is_announced` (**rewritten** — R2-1 pinned "silent at/below 2^24", R4-05 requires the below-default direction to be loud), `store::tests::r4_04_...` (asserts the accessor), CLI `tests::r4_05_a_patched_opslimit_is_named_on_stderr`, app `vault::tests::r4_05_a_non_default_opslimit_is_visible_to_the_ui`; CLI `tests::r2_1_init_accepts_an_upstream_opslimit_above_the_warn_threshold` **updated** (the threshold value now gets a `note:`) |
| **7a** | **R4-09** — refuse `DELETED:`-prefixed *created* names | **FIXED** | `commands::check_creatable_name` (`crates/wsecret-cli/src/commands.rs:157`) applied to the create/renew direction (`:387`) and to `ssh gen`/`ssh import` (`crates/wsecret-cli/src/ssh.rs:316,347`); `update KEY DELETED:KEY` — upstream's delete idiom — still works. | `tests::r4_09_a_deleted_prefix_name_cannot_be_created` |
| **7b** | **R4-14** — `--uninstall-autostart` ownership | **FIXED** | `uninstall_autostart(options, log)` now goes through `autostart::uninstall_if_ours` (exact command line) and `autostart::is_ours` (same executable, store path may have moved) (`crates/wsecret-session/src/main.rs:244`); a foreign value is left in place with a loud warning and exit 1 (`main.rs:263-272`); `is_ours` added (`crates/wsecret-session/src/autostart.rs:107`). Install already refused to overwrite a foreign value (R3-8) and still does. | `autostart::tests::r4_14_ours_is_decided_by_the_executable_not_the_value_name`, plus the existing `r3_8_a_foreign_run_value_is_neither_overwritten_nor_deleted` |
| **7c** | **R4-15** — DLL planting | **FIXED** | `/DEPENDENTLOADFLAG:0x800` (`LOAD_LIBRARY_SEARCH_SYSTEM32`) for every binary via the new workspace `.cargo/config.toml:13`; verified in the PE of all three release binaries (`DependentLoadFlags` in the load config directory = `0x800`). No `crt-static`. | `crates/wsecret-session/tests/dll_planting.rs::r4_15_a_planted_crypt32_dll_is_not_loaded` (copies `wsecret-session.exe` to a temp dir, plants bogus `crypt32.dll`, `WTSAPI32.dll`, `VCRUNTIME140.dll`, requires the process to start and answer) + `r4_15_a_planted_unrelated_dll_is_irrelevant` |
| **7d** | **R4-16** — `--max-opslimit 0` consistency | **FIXED** | `--max-opslimit 0` / `WSECRET_MAX_OPSLIMIT=0` now means "no numeric ceiling" in the CLI too (the helper already documented `0` that way), with the KDF time budget staying in force (`crates/wsecret-cli/src/lib.rs:183,205`). `init`'s error wording for a too-large value is unchanged (it already named `--max-opslimit`). | CLI `tests::r4_04_a_hostile_opslimit_is_refused_and_max_opslimit_zero_is_not_deny_all` (the `r4-16-zero` part) |
| **7e** | **R4-07** (optional) — duplicate-name warning | **DONE** | `list` compares the scanned names and warns on stderr when one appears more than once (`crates/wsecret-cli/src/commands.rs:258-273`); stdout is untouched (upstream parity). Replay/truncation stay silent — that is parity-forced and now stated in `README.md`. | `tests::r4_07_a_duplicated_block_is_called_out` |

### Also changed (not in the work order, cheap and adjacent)

* `docs/RUNBOOK.md` §7 items 7 and 10 and `docs/SSH-ON-WINDOWS.md` §6/§8 no longer claim that
  `WSECRET_SSH_AUTH_SOCK` can redirect the agent; §7.10 now says the "lock seen" latch is
  WTS-verified.
* `docs/DEVIATIONS.md`: **D16 rewritten**, D13's behaviour table corrected, **D19** (KDF time
  budget) and **D20** (device paths) added.
* New `README.md`: the ten plain-language statements from `SECURITY-R4-MERGED.md` §5, plus the
  rotation advice for a leaked store and the "never pass a real passphrase to `--smoke`" rule.
* `tools/poc-r4/README.md` gained a column with the observed post-fix result per script.

---

## 2. Test counts

| profile | before (HEAD `2e3188e`) | after | delta |
|---|---|---|---|
| `cargo test --workspace` (debug) | 442 | **460** | +18 |
| `cargo test --workspace --release` | 442 | **460** | +18 |

The "before" figure is derived, not re-measured (there is no sandbox copy of HEAD and I ran
no `git` commands): 460 minus the 18 tests added in this round, with the three rewritten tests
replacing existing ones one-for-one. Both profiles run 19 test binaries and every one is green.

The 18 new tests are all named `r4_*`: 2 in `core::format`, 2 in `core::store`, 1 in
`wsecret-ssh::agent`, 6 in the CLI unit tests, 1 in `session::machine`, 1 in
`session::autostart`, 2 in `session/tests/dll_planting.rs`, 3 in `app::vault`. Three existing
tests were **rewritten** where the required behaviour changed (`format::tests::r2_1_*` →
`r2_1_r4_05_any_non_default_opslimit_is_announced`, CLI `tests::r2_1_init_accepts_an_upstream_
opslimit_above_the_warn_threshold`, the three `term::tests` that call `validate_line`); none was
deleted.

---

## 3. The PoC scripts, re-run after the fix

Run from `%TEMP%\wsec-fix-r4\` against `target/release`, with `SECRET_NO_CONSOLE=1`, explicit stdin
and `timeout`, on throwaway stores and the `wsecfix-r4-key1` probe key (removed again afterwards;
`ssh-add -l` is back to the user's single ECDSA key).

| script | attempt | observed result |
|---|---|---|
| `r4_fakeagent.py` | `WSECRET_SSH_AUTH_SOCK=\\.\pipe\r4fix-stealer2` + `wsecret ssh load` | **attack fails**: the pipe log stays at `ready on …` — zero connections; the key went to the real agent (`wsecfix-r4-key1: loaded …`, rc 0) |
| `r4_fakeagent.py` | same env var + `wsecret-session --once --passphrase` | **attack fails**: zero connections to the fake pipe; the helper loaded the key into the real agent (`loaded 1 key`) and evicted it again |
| `r4_fakeagent.py` | `wsecret ssh load --agent \\.\pipe\r4fix-stealer2` (the documented consent path) | **by design it connects**: `-- connection 1`, `SAVED 139-byte ADD_IDENTITY`; an explicit per-invocation flag is consent, and `--help` says so |
| `verify_capture.py` | re-parse a captured `ADD_IDENTITY` | **nothing to capture**: no `capture.bin` is produced by the env-var path at all; the script exits with `FileNotFoundError` |
| `a02.py` | forged `WTS_SESSION_LOCK` → `WTS_SESSION_UNLOCK` while really unlocked | **`A-02 RESULT: attack FAILED (key not back)`** — the forged LOCK evicted (safe direction), the forged UNLOCK was refused ("ignored a session notification that does not match this session's real state") |
| `b02.py` | patch `opslimit` 10000→100 (correct passphrase) | **loud, not silent**: `warning: this store's opslimit is 100, below the default 10000 … treat the store as tampered with …` on stderr (exit 0, empty list, as upstream) |
| `b02.py` | patch `opslimit` 10000→2^64−1 (the hang) | **typed refusal in ~0.2 s** (`Fatal: … would take about 18446744073 s, above the 60 s budget …`, exit 1) instead of the 8 s timeout |
| `b02.py` | `opslimit 99` | still refused by the floor (`Fatal: opslimit must be at least 100`) |
| `b03.py` | duplicate a block | **called out**: `warning: 1 key name(s) appear more than once … the file may have been tampered with (a replayed or duplicated block)` on stderr; stdout unchanged |
| `b03.py` | replay a deleted block / truncate the tail | still silent — **accepted residual** (R4-07 LOW, parity-forced), now stated in `README.md` |
| `launch.py` + `r4_passphrase_scan.py` | memory-scan `wsecret pass KEY SUB…` for the passphrase (the file the reducer's `launch.py` only launchers) | **attack fails**: needle absent from the final pass and from the whole ~0.6 s post-unlock phase (before the fix: present in 24/25 samples, last hit 5 ms before exit) |
| (same scanner) | `wsecret-app --smoke` | our own buffers are wiped, but the needle is still present in every sample: the WinUI PasswordBox copy and the OS argv block (R4-12) remain — **documented residual**, §6 |

---

## 4. Acceptance outputs

```
cargo test --workspace                      460 passed, 0 failed   (19 test binaries, debug)
cargo test --workspace --release            460 passed, 0 failed
cargo clippy --workspace --all-targets -- -D warnings    clean
cargo fmt --all -- --check                  clean
bash scripts/smoke.sh                       RESULT: PASS   (init, set, show, list, pass, version,
                                            ssh gen/load/status/unload)
wsecret-app --smoke --store <throwaway>     rc 0   (SMOKE unlock_ms=153 entries=1,
                                            list_query=ok, entries=1, corrupt=0)
```

Behavioural acceptance for the orchestrator's three R4-04 cases, measured with the release binaries:

| case | CLI | app |
|---|---|---|
| `opslimit = 2^64−1` | `Fatal: … above the 60 s budget …`, **exit 1 in 199 ms** | `SMOKE list_query=failed reason=refusing to unlock …`, **refusal at 197 ms**, rc 1 (the remaining ~2 s is the app's fixed smoke hold before it closes) |
| `opslimit = 50 000 000` (upstream-legal) | **opens**, 7 711 ms, with `warning: this store's opslimit is 50000000, above 16777216; every unlock will take a long time …` | same policy (time budget) |
| `--max-opslimit 0` | **not deny-all**: opens (rc 0), the time budget stays in force | n/a (no such flag in the app) |

DLL differential (R4-15), done twice on purpose: the shipped `wsecret-session.exe` copied next to a
bogus `crypt32.dll` starts and answers (`disabled`, rc 0); the *same source* rebuilt with
`-C link-arg=/DEPENDENTLOADFLAG:0x0` dies in the loader (exit 127). The regression test runs the
first case for `crypt32.dll`, `WTSAPI32.dll` and `VCRUNTIME140.dll`.

---

## 5. Decisions that departed from the merged doc (and why)

1. **R4-04 is bounded by time, not by a `2^24` ceiling** (orchestrator's decision, this document's
   §Item 3). A `2^24` ceiling in the CLI would re-break REVIEW-R2 R2-1: upstream's `argz_ull` has no
   `.max`, so `secret init opslimit 50000000` is a legitimate store that must open here, and 50 000 000
   > 2^24. The measured 152 ns/iteration turns the header value into a wall-clock estimate, a 60 s
   budget refuses `2^64−1` in microseconds, and 50 000 000 (7.6 s) still opens. The unattended helper
   keeps its own numeric ceiling because nobody is watching it. Recorded as **D19**.
2. **The env override is gone from every path, not just the human one** (orchestrator: "remove it
   from *every path that pushes key material*; read-only commands may keep it if you are certain no
   key material travels"). I removed it from the read-only paths too: one rule for "where is the
   agent" is easier to prove, and a status page that showed a different endpoint than `load` used
   would be a trap. The Pageant case is served by `--agent <pipe>`, which the help describes as
   sending private keys there. Recorded in the **rewritten D16**.
3. **`--max-opslimit 0` means "no numeric ceiling" in both binaries** (R4-16 chose "align", the
   helper's documented `0` was the sane side to align to), *except* that the CLI's time budget stays
   in force — so `0` is not a way to hand the process a `2^64−1` header. The alternative ("reject
   `0` in the helper") would have changed a documented helper knob for no safety gain.
4. **`update KEY DELETED:KEY` is still allowed** (R4-09). It is upstream's documented delete idiom,
   `Store::remove` uses it internally, `b03.py` and the existing tests rely on it. The finding was
   about *creating* an entry under a tombstone name, and that is what is refused now.
5. **R4-15 was applied as a link flag, not `crt-static`.** `/DEPENDENTLOADFLAG:0x800` covers
   `VCRUNTIME140.dll` too (it is a static import like `CRYPT32`), keeps the binary small and does not
   change the C runtime's ABI. A `SetDefaultDllDirectories` call in `main` cannot work — static
   imports are resolved before `main`.

---

## 6. Accepted residuals and deferrals (with reasons)

| id | residual | why it stays | where it is stated |
|---|---|---|---|
| **R4-06 (app)** | the smoke passphrase is still readable in `wsecret-app` (WinUI PasswordBox copy + the OS argv block). Measured after the fix: present in every sample. | The toolkit owns the PasswordBox buffer and the OS owns the argv block; `--passphrase` is already refused without `--smoke`, and the default smoke passphrase is a throwaway. Our own copies (argv `String`s, `ShellInput`, `Options`, the component's field) are now wiped or dropped early. | `README.md` "Things never to do", this table, R4-12 |
| **R4-06 (app, PasswordBox share)** | cannot separate the PasswordBox copy from the argv copy without UI injection (B's caveat) | not reachable from the smoke path | `README.md` §4 |
| **R4-07 (replay/truncation)** | replaying an old block resurrects a deleted entry; a truncated tail is silently ignored | upstream parity is contractual (V1 §2); a fix needs a format change (per-block sequence numbers), which is out of scope | `README.md` "Tampering, in plain words" |
| **R4-08 / R4-10 / R4-11 / R4-13 / R4-17 / R4-18** | not touched (the merged doc marked them must-fix **N**) | they are the irreducible in-flight key window, a hostile-agent protocol limit, a lying-agent limit, a symlink hygiene item, and by-design/performance notes | `docs/SECURITY-R4-MERGED.md` §1; `README.md` for the user-visible ones |
| **R4-12** | `--smoke --passphrase X` is visible in the process list | smoke-only, refused otherwise; the README now says "never do this with a real passphrase" | `README.md` |
| cross-account pipe access (C) | untested live (needs elevation / a second account) | unchanged from the merged doc | `docs/SECURITY-R4-MERGED.md` §6 |
| doc nit | `docs/DEVIATIONS.md` has no **D18** section although code and comments reference it (`--non-interactive`) | pre-existing gap, not in the work order; the behaviour is pinned by `r2_4_*` tests and D17's table | noted here |

---

## 7. What a reviewer should spot-check

* `crates/wsecret-ssh/src/agent.rs` — the doc comment at the top plus `resolve_agent_path` are the
  whole of R4-01 inside the library; the only way to a non-default endpoint is `connect_checked`.
* `crates/wsecret-cli/src/sys.rs:90-125` — the one new `unsafe` block (`with_raw_stdin`, with its
  `SAFETY` comment). This is the piece that made the CLI passphrase scan go from "present 5 ms before
  exit" to "absent".
* `crates/wsecret-session/src/sys.rs:1130-1175` — the message handler: `locked_now` is now asked for
  the lock direction too, and `saw_lock` is a *verified* latch.
* `.cargo/config.toml` + `crates/wsecret-session/tests/dll_planting.rs` — the R4-15 fix is one line,
  the test is the differential.
* `README.md` — if it reads like a warning label rather than marketing, it is right: §5 of the merged
  doc was explicit about that.
