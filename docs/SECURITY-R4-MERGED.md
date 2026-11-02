# SECURITY-R4-MERGED — reducer's verdict on round 4

**Reducer:** the round-4 reducer (model: **I cannot tell** — this harness exposes only
`PI_CODING_AGENT=true`; I am not claiming a name). Repo HEAD `1a3dd36`. Inputs:
`docs/ATTACK-A.md`, `docs/ATTACK-B.md`, `docs/ATTACK-C.md` (the C report was produced by
the retry agent and is complete), judged against `docs/ATTACK-BRIEF.md`, `PROJECT.md` §1/§3,
`docs/SECURITY-R1.md`, `docs/SECURITY-R3.md`, `docs/V1-ACCEPTANCE.md` §3.

**Reducer method:** I re-ran the load-bearing PoCs myself in `%TEMP%\wsec-reduce-r4\`
(own drivers: `r4_fakeagent.py`, `launch.py`, `a02.py`, `b02.py`, `b03.py`,
`verify_capture.py`), reusing the attackers' throwaway stores and harnesses where safe.
All rules respected: `SECRET_NO_CONSOLE=1`, explicit stdin, `timeout` everywhere, no real
store/`~/.ssh` touch, probe keys only under `wsecattack-*`, whole-tree kills on hangs.
**Final machine state verified by me:** no `wsecret*` processes, `ssh-add -l` = exactly the
user's `momo-@Morgan-RTXSpark` key, `HKCU\…\Run` = baseline (OneDrive, Teams), my captured
key-material artifacts deleted.

---

## Verdict: **FIX-FIRST**

**Rule applied (V1-ACCEPTANCE §3):** S1 (no open CRITICAL/HIGH) is violated by one
**confirmed-by-reducer HIGH** (R4-01, the `WSECRET_SSH_AUTH_SOCK` key sink), and S4
(`opslimit` bounded before use) is violated on the interactive CLI path (R4-04). S3 (no
hang on untrusted paths) is violated by R4-03. SHIP is therefore not available; BLOCKED is
not warranted — everything must-fix has a small, parity-safe fix (§5). When R4-01…R4-05
land and the MEDIUMs not fixed are accepted in writing (§6), the gates are satisfiable.

**Re-run scoreboard:** 13 PoCs re-executed → **12 CONFIRMED, 1 NOT REPRODUCED**
(B-07 timing, 0/8 — see the table). 4 further findings accepted on the attacker's recorded
evidence after code/log inspection. **2 severity downgrades, 1 partial reframe** (stated
below). No attacker overclaim survived contact except B-07's framing.

---

## 1. Merged findings table

| id | severity (final) | claim broken | attacker(s) | confirmed by reducer | must-fix before v1 | smallest correct fix |
|---|---|---|---|---|---|---|
| **R4-01** `WSECRET_SSH_AUTH_SOCK` is an unauthenticated private-key sink (was A-01) | **HIGH** | 3 (and 2) | A | **Y** — full re-run: fake pipe captured the 141-byte `ADD_IDENTITY`; bytes == `ssh export` output; valid ed25519 signature derived from the capture. Negative control: plain `SSH_AUTH_SOCK` redirect is ignored (R1 H-02 fix holds). Code-verified: env override skips the service-running guard (`agent.rs:105-110`) and the helper honours it via `connect_default` | **Y** | (a) The helper never reads the env override (always default pipe + service check). (b) CLI: non-default endpoints require an explicit per-invocation `--agent` flag; the env var is honoured at most for read-only commands, or dropped from release builds. Document that env vars cannot express consent on Windows |
| **R4-02** forged `LOCK`→`UNLOCK` window-message pair re-pushes keys with no gesture (was A-02; R3-H-01 residue) | **MEDIUM** | 5 | A (predicted by R3) | **Y** — full re-run against my own helper: lone forged UNLOCK rejected, forged LOCK evicted, forged UNLOCK after forged LOCK re-pushed `wsecattack-a-key1` while the session was really unlocked (`machine.rs:165` accepts when `locked_now==Some(false) && saw_lock`; the forged LOCK arms `saw_lock`) | **Y** | Arm `saw_lock` only when `WTSQuerySessionInformation(WTSSessionInfoEx)` confirms the session **really was locked** at LOCK-processing time (eviction itself may proceed unconditionally — safe direction). One state-machine guard; no format/UX change |
| **R4-03** `SECRET_STORE=CON` (or `--store CON`) hangs all three binaries forever, no diagnostic (was A-03) | **MEDIUM** | — (availability; wedges eviction watchdog) | A | **Y** — `wsecret list` on `CON` killed at 10 s; `NUL` correctly errors. One env var wedges CLI, app and the logon helper | **Y** (S3 gate) | Reject device paths (`CON`, `NUL`, `COM*`, `LPT*`, `\\.\*`) at store-path resolution with a typed error — same class as the existing UNC handling |
| **R4-04** hostile header `opslimit = 2^64−1` hangs the interactive CLI forever (was A-04 + B-02's hang half) | **MEDIUM** | — (availability) | A, B | **Y** — patched header, `wsecret list` killed at 8 s mid-KDF; helper refuses instantly (ceiling works there); `opslimit=99` cleanly refused (floor holds) | **Y** (S4 gate) | Give the interactive CLI the helper's policy ceiling (default 2^24) as a hard error, keep `--max-opslimit`/`WSECRET_MAX_OPSLIMIT` as the explicit override. Parity-safe: upstream stores are far below 2^24 |
| **R4-05** silent store tampering via header/opslimit: correct passphrase + patched header → empty vault, **exit 0, no warning**; `init 100` silent; plant-a-weak-store narrative (was B-02 + B-01) | **MEDIUM** (downgraded from B's HIGH — reasoning below) | 4 (weakened silently ≠ weakened crypto) | B | **Y** — re-ran: control list showed the entry; patched `10000→100` list printed nothing, exit 0, no warning; `init 100` writes `opslimit=100` silently; crack re-run below | **Y** (warning only) | stderr warning on open/`init` whenever header `opslimit ≠ 10000` (and a loud one below the default); README "suddenly empty store = alarm" note. No format change; confidentiality untouched |
| **R4-06** passphrase survives zeroization: CLI `pass` readable at process exit (494 ms); app readable at 10.3–11.6 s in 5+1 regions, ASCII+UTF-16 (was B-06 + B-05) | **MEDIUM** | 2 | B | **Y** — re-ran both with B's harness: CLI hit at 1.6 ms, still present in the final pass at 465 ms; app still present at 11.55 s (last pass). Canary never hit. Caveat kept: app's `--passphrase` argv inflates the copy count; PasswordBox share not separable | **Y** (CLI side; S5 gate) / accept-residual (app toolkit copies) | CLI: read the passphrase into the `Zeroizing` buffer directly and wipe the intermediate `String`/stack copies on the prompt path. App: drop argv `--passphrase` handling beyond smoke, wipe what the toolkit allows, document the rest |
| **R4-07** block-level replay/duplication/truncation is silent, exit 0: deleted entry resurrected with its old secret; entry listed twice; tail loss silent (was B-03 + B-04) | **LOW** (downgraded — upstream parity is contractual, V1 §2) | 4 | B | **Y** — re-ran: duplicate block → `alpha` twice; deleted `alpha` resurrected with `ALPHA-secret` after block replay; truncation silently dropped `gamma` | N | Optional cheap hardening: warn on duplicate entry names during scan. Must: README plain-language note (§6) |
| **R4-08** ed25519 private blob catchable in memory during `ssh export` (was B-07) | **LOW** (downgraded + reframed) | 2 | B | **N** — my 0/8 races caught nothing; **code inspection shows the R1 M-01/M-02 fixes are in place** (`Zeroizing` frame, request body, base64 body, CLI PEM, volatile `SshKey::drop`). B's single 1/6 hit at 4.38 ms is the irreducible in-flight window, not an unwiped copy | N | None beyond existing fixes; keep the "key exists while used" residual in the README |
| **R4-09** `set DELETED:<name>` accepted, then silently destroyed by the next `set` (was A-05) | **LOW** | — (data loss) | A | **Y** — re-ran: `DELETED:treasure` stored `gold`, second `set` reused the slot, `show` → `Secret not found` | N (trivial; do it) | Refuse user-supplied names starting `DELETED:` in the CLI/UI (behaviour-only change; format parity untouched) |
| **R4-10** eviction trusts the agent's identity list — a lying agent makes the helper drop tracking while keys stay (was A-06) | **LOW** | 5 (at the hostile-agent boundary) | A | **N** — accepted on A's `phase4b.log` R6 evidence; reasoning: a lying agent is a hostile agent that already owns the keys; a *restarted* agent loses them, so "nothing to evict" is then correct. Marginal impact | N | None (protocol limit); note in RUNBOOK |
| **R4-11** `sign()` returns a same-algorithm foreign signature verbatim (was A-07; R1 L-08 demonstrated) | **LOW** | 3 (protocol limit) | A | **Y** — re-ran with my fake agent + A's builder: 64×`0x42` signature returned rc=0 | N | Callers must verify signatures against the public key (protocol has no binding); doc note. Optional: verify in `wsecret-ssh` before returning |
| **R4-12** `wsecret-app --smoke --passphrase X` exposes X in argv to any same-user process (was A-08) | **LOW** | 2 | A | **Y** — re-ran: `Win32_Process.CommandLine` showed the passphrase; refused without `--smoke` (exit 2) | N | Documented smoke-only residual; keep the refusal, add the README line |
| **R4-13** store path follows symlinks on write (was A-09; R1 L-05 live) | **LOW** | — | A | **Y** — `set` through a symlink grew the target 512→1024 B and landed the entry | N | Hygiene: open with reparse-point detection (`FILE_FLAG_OPEN_REPARSE_POINT` + attribute check) or document |
| **R4-14** `--uninstall-autostart` deletes a foreign value under our name (was C-5a; R3-L-03 through the CLI path) | **LOW** | — | C | **Y** — planted `wsecret-session` value pointing elsewhere; `wsecret-session --uninstall-autostart` removed it; baseline restored | N (trivial; do it) | CLI should call the existing, unit-tested `uninstall_if_ours()` instead of `autostart::uninstall()` |
| **R4-15** DLL planting: rogue `VCRUNTIME140.dll`/`CRYPT32.dll`/`WTSAPI32.dll` next to the exe is loaded (no manifest, not KnownDlls) (was C-5b) | **LOW** | — (same-user code exec; no new capability — the same writer can replace the exe itself) | C | **Y** — planted dbghelp-as-VCRUNTIME140 → `0xC0000139`; without it → exit 0 | N | Link with `/DEPENDENTLOADFLAG:0x800` (static imports resolve from System32 only); note: `SetDefaultDllDirectories` in `main` cannot fix static imports |
| **R4-16** `--max-opslimit 0` = deny-all in the CLI but "no ceiling" in the helper (was B-08) | **LOW** | — | B | **Y** — CLI side re-run (refuses every store); helper side code-verified (`main.rs:166-181`, `0 → None`) | N | Align: reject `0` in the helper or make CLI `0` mean "no ceiling"; fix the `init` error message wording |
| **R4-17** post-compromise store = total loss: TOTP codes reproducible offline, exported SSH key signs (was B-10) | **INFO** (by design; the store is the vault) | — | B | **Y** (B demonstrated; mechanism verified during my A-01 work — exported keys are live identities) | N | README: rotation guidance when a store leaks |
| **R4-18** perf note: 1 GiB store scans in 16.4 s at 7 MiB; app on 10k entries 175 MiB (was A-10) | **INFO** | — | A | accepted (not security) | N | — |

### Disagreements ruled on

1. **B-02/B-01 severity (B said HIGH ×2; I rule MEDIUM/merged-LOW-warning).** Neither breaks
   claim 1: the header edit cannot weaken existing ciphertext (proved by B, re-run by me —
   the correct passphrase decrypts *nothing* after the edit), so confidentiality stands.
   The realistic adversary is a file-writer (sync/backup/malware) and the damage is
   recoverable DoS plus a conditional plant-trap. That is a tamper-*evidence* gap, worth a
   warning and a README alarm, not a HIGH.
2. **B-07 framing (B implied R1 M-02 still open).** The intermediate base64 `String` *was*
   the R1 finding; the code now wraps it, the frame, the request body and the CLI PEM in
   `Zeroizing`, and `SshKey::drop` wipes volatilely (verified at `key.rs:211,356-361`,
   `agent.rs:168-172,280-281`, `ssh.rs:504`). What remains is the ~1 ms in-flight window
   while the key is being exported — irreducible for any tool that exports keys. LOW.
3. **A-06 (A: LOW) vs the brief's claim 5.** I keep LOW but mark must-fix **N**: at the
   hostile-agent boundary the agent is already custodian of the keys; the failure mode
   requires the agent to lie, which is outside any defence wsecret has.
4. **Pipe DACL (C) vs DPAPI residue (R3) vs A-01.** These are *not* the same hole and none
   explains the others away. C's pipe-DACL result is about the **machine-wide agent** (any
   authenticated account can *use* keys already loaded — platform property, documented,
   unfixable by us). A-01 is about **wsecret handing over the private key bytes** to a
   pipe of the attacker's choosing because it trusts an env var — that one is ours, and it
   is the only one of the three that leaks key *material* (the agent itself never exports
   keys). R3's DPAPI residue lets same-user malware *unlock the store* but still requires
   it to reimplement the push; A-01+A-02 chain into a two-command theft. Fix priority
   follows that order.

---

## 2. Cracking economics (attacker B's numbers, re-run by the reducer)

Measured on this machine (ARM64, 18 cores) and **independently reproduced by me** with B's
bench/crack tool against stores written by the shipped CLI:

* KDF cost at the default `opslimit = 10000`: **1.52–1.62 ms/guess → ~620–660
  guesses/s/core**, exactly linear (152–178 ns/Gimli iteration, no memory hardness).
* End-to-end crack, passphrase `correct horse battery staple`, 331 776 four-word
  candidates: **B: 31.2 s at 8 685 guesses/s; reducer: 28.3 s at 8 867 guesses/s.**
  Same store at `opslimit 100`: **B: 0.63 s; reducer: 0.47 s (~560 000 guesses/s, ~89×)**.
* Verification of a guess is free (secretbox MAC = 5.7 µs, 1/270th of the KDF).
* GPU extrapolation (B's stated assumption: one RTX-class GPU ≈ 2×10⁵ guesses/s at the
  default — unmeasured, all GPU numbers scale linearly with it): 4-word diceware ≈
  **1 060 GPU-days ≈ 10.6 days on 100 GPUs**; 10 random lowercase ≈ 41 GPU-days on
  100 GPUs; 8 random printable ≈ 1 764; 12 random alnum ≈ 9×10⁸; 6-word diceware ≈
  6×10¹⁰; top-10⁷ human passwords ≈ **0.5 s**.

**One-sentence passphrase verdict:** at the shipped default this store protects about
**six random diceware words / twelve random alphanumerics and up** — four words and any
human-memorable password should be considered cracked the moment the file leaks.

---

## 3. What we could not break (the evidence the design works)

* **Store confidentiality (claim 1):** across A's ~250 hostile-store runs, B's
  splice/foreign-block tests and my re-runs, no artifact decrypted anything it should not;
  a block from another store with the *same passphrase* is rejected (per-store master);
  contexts `MASTER`/`SECRET`/`PASSWD` and `msg_id` genuinely separate domains; 10 000/10 000
  distinct secretbox IVs; no plaintext names or secrets in the file (B grep-verified a
  10 MB store).
* **The KDF cannot be downgraded in place** — header edits destroy access instead of
  weakening ciphertext (B proved, I re-ran).
* **`MIN_OPSLIMIT = 100` floor enforced before derivation** (0/1/99 refused, typed error —
  re-run by me); the helper's 2^24 ceiling refuses hostile headers instantly and
  `WSECRET_MAX_OPSLIMIT=0` does not disable it (A).
* **DPAPI tier (claims 2/3):** cross-store blob swap, truncation, bit-flips, splices,
  hardlink/symlink indirection — all clean typed refusals; DACL owner-only at creation and
  *restored* by a fresh enrol after `Everyone:F` (verified by R3, A and C — three
  independent confirmations).
* **Agent protocol robustness:** wrong reply types, truncated frames, declared 0 and
  0xFFFFFFFF lengths (refused before allocation), 5 s silence deadline, 4096/4097 identity
  cap — every case a typed error, no hang, no over-allocation (A; sign algorithm confusion
  rejected — my re-run of the inverse case confirms the boundary is exactly
  algorithm-matching).
* **`SSH_AUTH_SOCK` redirect is refused** — R1 H-02's fix holds (re-run by me as A-01's
  negative control).
* **Races and crashes:** 20 concurrent `set`s, 10 SIGKILLs mid-write, app-vs-writer
  contention — store consistent every time; zero panics in ~250 hostile-input runs (A).
* **The R3-M-01 startup wedge is closed:** the resident helper refuses to prompt at
  startup and stayed responsive under A's hammering (A's R7).
* **Memory hygiene that held (B, claim 2):** the 476-byte scan buffer is wiped when the
  scan ends (present 45.8 ms, gone by 139 ms); the reveal secret was gone by 2.4 s after
  the window closed (narrows R3-M-03 for the smoke/reveal path); the resident helper at
  rest holds **no** key material (structural dump, B §7.5).
* **Screen & clipboard (C):** reveal window is black to `PrintWindow`/screen-DC captures;
  all three clipboard exclusion formats are really written and the 30 s clear runs.
* **`pass` entropy (B):** the mapping is exactly uniform (6.5546 bits/char), mean length
  23.08, shortest-seen 13 chars = 85 bits, 0 collisions in 10 000 — the `<25` quirk costs
  ~1.4 bits and nothing else. The derived passwords are not the weak link.

---

## 4. Must-fix work order (ordered by risk; for the fixer)

1. **R4-01 (HIGH) — close the env-var key sink.**
   `crates/wsecret-ssh/src/agent.rs`: the helper's push path must always use the default
   pipe + service check (ignore `WSECRET_SSH_AUTH_SOCK`); the CLI accepts a non-default
   endpoint only via an explicit per-invocation `--agent <pipe>` flag (env honoured at
   most for read-only commands). Update `docs/DEVIATIONS.md` D16's justification ("the
   user's own choice" — env vars are not consent).
   **Acceptance test:** with `WSECRET_SSH_AUTH_SOCK` pointing at a capturing pipe, the
   helper (resident + `--once`) and `wsecret ssh load` must both deliver keys to the
   *real* agent or fail; the fake pipe sees zero connections; `wsecret ssh load --agent
   \\.\pipe\x` still works for the Pageant case. Pins: replay of my A-01 re-run.
2. **R4-02 (MEDIUM) — arm `saw_lock` only on a WTS-confirmed lock.**
   `crates/wsecret-session` machine/helper: when processing `WTS_SESSION_LOCK`, query
   `WTSSessionInfoEx`; set `saw_lock` only if the session really is locked (eviction may
   proceed regardless). Reject unlock re-push unless that latch was set by a verified lock.
   **Acceptance test:** my `a02.py` sequence — forged LOCK+UNLOCK while unlocked must not
   re-push; a *real* lock/unlock cycle still pushes (manual runbook step).
3. **R4-04 (MEDIUM) — bound the interactive CLI's opslimit (S4).**
   CLI default ceiling 2^24 with a hard error (helper semantics), `--max-opslimit` /
   `WSECRET_MAX_OPSLIMIT` as the explicit override.
   **Acceptance test:** header `2^64−1` → typed refusal in <1 s, exit 1, in CLI and app;
   `2^24` store still opens; `--max-opslimit 0` semantics made consistent (R4-16).
4. **R4-03 (MEDIUM) — reject device paths as store locations (S3).**
   Typed error for `CON`, `NUL`, `COM1-9`, `LPT1-9`, `\\.\*` at path resolution in all
   three binaries.
   **Acceptance test:** `SECRET_STORE=CON wsecret list` exits 1 with a message in <1 s;
   regression: normal paths and UNC behave as today.
5. **R4-06 (MEDIUM) — wipe the CLI passphrase path (S5).**
   Read the passphrase into the `Zeroizing` buffer without intermediate plain `String`/
   stack copies (term/console prompt path); app: remove argv-`--passphrase` beyond smoke
   and wipe what the toolkit permits.
   **Acceptance test:** B's `launch.py` needle search on `wsecret pass` and
   `wsecret-app --smoke` — passphrase needle absent after the prompt buffer's drop (the
   argv copy during smoke remains a documented exception).
6. **R4-05 (MEDIUM) — make silent store tampering loud.**
   stderr warning on open/`init` when header `opslimit ≠ 10000` (loud below default);
   README "suddenly empty store = alarm" note (§6.5).
   **Acceptance test:** my `b02.py` — patched store prints a warning naming the opslimit;
   `init 100` warns; golden derivation value and upstream transcript parity unaffected
   (warning goes to stderr only).
7. **Trivial batch (do while in there, not gates):** R4-09 refuse `DELETED:`-prefixed
   names; R4-14 route `--uninstall-autostart` through `uninstall_if_ours()`; R4-15
   `/DEPENDENTLOADFLAG:0x800`; R4-16 align `--max-opslimit 0`; optional R4-07
   duplicate-name warning; R4-13 reparse-point check.
   **Acceptance tests:** one integration test each, mirroring my PoCs.

After 1–6 land: S1 (no HIGH), S3, S4, S5 satisfiable; remaining MEDIUMs either fixed above
or accepted in writing per §6 → verdict can move to SHIP.

---

## 5. What the README and UI must say (plain language, no euphemisms)

1. **Any program running as you can use every SSH key wsecret has loaded, silently, with
   no prompt.** So can any other logged-in account on this machine — the Windows agent
   pipe grants all authenticated users access, and the agent keeps no per-app or per-user
   separation. Locking the screen removes the keys; that is the only gate.
2. **The agent itself holds your private keys in plaintext** in a SYSTEM process, and
   Windows may write them to the pagefile, hibernation file or crash dumps. "Never written
   to disk by wsecret" does not mean "never on disk".
3. **Your passphrase is the entire vault.** At the shipped KDF there is no memory
   hardness and a guess costs ~1.5 ms: four random words fall in about ten days on a
   rented 100-GPU rig, and common human passwords fall in under a second. Use six random
   diceware words or twelve random alphanumerics, or better. Anyone who steals the store
   file gets unlimited offline tries, and a cracked store hands over everything,
   including live 2FA codes and usable SSH identities.
4. **While wsecret is unlocked, the passphrase and the store key exist in process memory,
   readable by any program running as you** — measured, not hypothetical. Closing the app
   does not scrub what Windows already paged out.
5. **If your vault suddenly opens empty or behaves oddly, treat it as an alarm, not a
   bug.** Anyone who can write the store file (sync clients, backups, malware) can change
   its cost parameter or hide entries without any error message. Restore from a backup and
   do not store new secrets until you have.
6. **The store has no tamper-evidence.** A deleted entry can be silently brought back by
   anyone holding an old copy of the file and write access. Deleting a secret does not
   revoke it — rotate it at the service.
7. **The tray helper obeys window messages any program running as you can send**: it can
   be made to evict your keys or quit. (After work-order #2, it can no longer be made to
   *load* keys on demand.)
8. **Enrolling DPAPI means any program running as you can unwrap the store key** without
   the passphrase. That tier trades protection for convenience; the passphrase tier is
   stronger against malware and weaker against lock-time eviction delays.
9. **If the helper is killed, the keys stay in the agent** until something evicts them.
10. **Never pass a real passphrase via `--smoke --passphrase`** — it is visible in the
    process list to every program running as you.

---

## 6. What I could not verify (and why)

* **B-07 timing (ed25519 blob during `ssh export`):** 0/8 in my re-runs vs B's 1/6. The
  process lives ~10 ms and the key exists ~1 ms of it; my harness landed late. Code
  inspection shows the R1 fixes in place, so the finding stands only as the irreducible
  in-flight window (LOW).
* **A-06 (lying-agent eviction):** accepted on A's `phase4b.log` R6 evidence; not re-run
  (needs the slow-fake-agent + forged-lock choreography; LOW at the hostile-agent
  boundary either way).
* **PasswordBox vs argv split of the app's passphrase copies (B-05 caveat):** needs UI
  injection to type into the box; out of reach of the smoke path.
* **TOTP-seed residency in the app** (B: not observed) and **`show`'s sub-ms secret
  window** (B: 0/5): not re-attempted; mechanism proven elsewhere.
* **The helper's push window memory content:** the user's resident helper held the
  single-instance mutex for part of the round; I did not touch it (B same).
* **Cross-account pipe access (C item 1, account-B rows):** creating a second local
  account needs elevation; this session is a standard user. The conclusion (any
  authenticated account can list/sign) follows from the measured pipe DACL
  (`AU:0x12019b`) + the measured cross-process result, but no live cross-account test was
  run by anyone.
* **Whether Windows honours the clipboard exclusion formats:** the formats are verifiably
  written (C, measured on the live clipboard; code at `crates/wsecret-app/src/sys.rs:298-300`);
  honouring them is OS-side behaviour, not testable here.
* **Attack C's PASS rows 1–4:** accepted as positive verifications (thorough, consistent
  with R3 and code inspection); I re-ran only its two FAIL items.
