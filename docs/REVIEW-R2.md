# REVIEW-R2 — adversarial verification of the round-1 fix pass + first review of `wsecret-cli`

Reviewer role: ROUND-2 CORRECTNESS (no code changed). Repo at HEAD `63bb0e5`.
Scope: (A) verify every round-1 fix claimed in `docs/REVIEW-R1-RESOLUTION.md` by driving the real
binaries, (B) first-ever review of `crates/wsecret-cli/src/*.rs` (10 files, ~3 600 lines), and
(C) `git diff 25621b1..HEAD -- crates/wsecret-core crates/wsecret-ssh` (+ `hydrogen-sys`) for
regressions. References: `upstream/secret.c` (828 lines) and `upstream/argz/argz.c` (294 lines),
read in full; the upstream binary rebuilt in WSL2 (aarch64) and driven side-by-side.

---

## (a) Verdict

**FIX-FIRST**

The round-1 fixes are real: the rename is genuinely in-place, the base32 tail now matches
`s_totp32` line by line, the fixture is genuinely C-produced (I rebuilt the upstream binary and it
reads the committed file: `pass me5@domain.com` → `Is\WH'/n{VD0#%Uo}7Y`, `show gmail` → `hunter2`),
the scan really allocates nothing per entry, and the reverse interop direction
("Rust writes → C reads") now works live too. But the H-01 bound overreaches: `MAX_OPSLIMIT = 2^24`
**rejects legitimate upstream stores** (upstream `init` has no upper bound — verified
`init opslimit 50000000` succeeds and wsecret then refuses the file), and `docs/DEVIATIONS.md` D13
justifies the bound with a factually false claim. That is one new MAJOR plus four MINOR, three of
them observable parity breaks the acceptance criteria care about (`show` output bytes, exit codes).

Finding counts: **0 BLOCKER · 1 MAJOR · 4 MINOR · 5 NIT**.

---

## (b) Findings

### MAJOR

**R2-1 — `MAX_OPSLIMIT = 2^24` refuses legitimate upstream stores; D13's necessity text is false.**
`crates/wsecret-core/src/format.rs:86` (`MAX_OPSLIMIT`), `:154-163` (the bound in `Header::parse`
and its comment "rejecting it breaks no legitimate store, because every store was created with
`opslimit >= MIN_OPSLIMIT`" — non-sequitur: the sentence justifies the floor, not the ceiling),
`crates/wsecret-core/src/store.rs:98-99` (same bound on `create`), `docs/DEVIATIONS.md` D13
("no legitimate store or `init` value is refused").

Upstream reality (rebuilt from `upstream/secret.c` + `upstream/argz/argz.c` and executed):

* `secret init opslimit 50` → `Option opslimit must be a number greater than or equal to 100`,
  exit 255 — so the floor of 100 (`argz_ull opslimit.min = 100`) is exactly right and no legitimate
  store can carry less (the KDF-downgrade-to-0/1 fix is sound).
* `secret init opslimit 50000000` → **exit 0**, store created with `opslimit = 50 000 000`
  (`argz_ull` has `.min = 100` and **no `.max`** — `secret.c:391-393`). Any `u64 ≥ 100` is legal.
* wsecret on that same file: `Fatal: the store's opslimit is above this build's limit of 16777216;
  refusing to derive a key`, exit 1.

So a store the upstream binary happily creates and reads cannot be opened by wsecret at all —
a §1 contract violation ("must open in the upstream Linux binary and vice versa") and a violation of
V1-ACCEPTANCE S4 as written ("while still accepting upstream stores"). 2^24 is ~2.8 s of KDF here;
a user who wants a 10 s unlock (~6·10⁷) is locked out of their own store. The refusal is a
*defensible* DoS guard (2^64−1 must never be derived), but the drift is real and D13 says the
opposite of the truth.

Also note the residual D13 overclaims the other direction: because the parity floor is 100, an
attacker who swaps the store can still set `opslimit = 100` (100× cheaper than the default 10 000);
the fix blocks the 0/1 downgrade, not every downgrade. That part is parity-forced and fine — but the
sentence "a hostile header must not be able to … downgrade its only defence" should say so.

Minimal fix: keep the typed errors and the floor; make the ceiling honest — either raise
`MAX_OPSLIMIT` to cover upstream's whole legal range in bounded time (e.g. 2^32 ≈ 12 min, still far
below the hang) or keep 2^24 and rewrite D13 + the `format.rs:154-156` comment to state that
upstream stores with `opslimit > 2^24` are refused by design (accepted, user-visible deviation),
deleting the false "no legitimate store or `init` value is refused" claim.

### MINOR

**R2-2 — `show` prints the raw secret where upstream prints nothing (TOTP key, unprintable length).**
`crates/wsecret-cli/src/commands.rs:269-276` (`None => app.out(secret)`).
`totp::code_for_key` returns `Ok(None)` for two very different cases: "name is not a TOTP key"
(upstream prints the secret — correct) and "name selects TOTP but the secret length is one upstream
refuses" (upstream prints **nothing**, just the tty newline — `s_totp`'s `if (!len || len > 64)
return;`, `secret.c:543-546`). The CLI cannot distinguish them and falls back to printing the
secret. Verified live with both binaries on the same store: key `mytotp` (raw 65-byte secret):

```
C:      $ secret show mytotp        -> (no output; tty newline only), exit 0
wsecret:$ wsecret show mytotp       -> RRRRRR…R (all 65 bytes), exit 0
```

Same divergence for a `totp32` name whose secret base32-decodes to 0 bytes (e.g. `"="`).
Parity break on `show` output bytes (F1) and an unexpected disclosure (user asked for a code, got
the raw stored secret). Not pinned by any test, so nothing noticed.
Minimal fix: in `show_impl`, branch on `totp::kind_for_name(wanted)`; when the name selects TOTP and
`code_for_key` returns `None`, print nothing (keep the tty newline) — only fall back to
`app.out(secret)` when `kind_for_name` is `None`.

**R2-3 — the `help` exit-code protocol is wrong in two places (and pinned wrong by a test).**
`crates/wsecret-cli/src/lib.rs:193` (`Ok(code) if code < 0 => 255`), `crates/wsecret-cli/src/commands.rs`
`do_impl` usage branch (missing `s_do`'s non-tty completion path), `crates/wsecret-cli/tests/cli.rs:396`
(`assert_eq!(help.status.code(), Some(255), "help is not a success")` — pins the divergence).

Upstream measured (`/secret-c` rebuilt in WSL, piped stdout):

| command | C exit | wsecret exit | |
|---|---|---|---|
| `help`, `version help` (table `help`, `argz` returns −2) | **254** (`exit(-2)`) | 255 | ✗ |
| `renew help`, `update help` (usage branch + `s_print_keys(NULL,0)` → `s_exit(0)` in `s_open_secret`) | **0** | 255 | ✗ |
| `set help`, `new help` | 255 | 255 | ✓ |
| `show help` (piped) | 0 | 0 | ✓ |
| unknown command | 255 | 255 | ✓ |

F1 requires "same exit codes, same `help` protocol". The `argz` port itself is faithful (even
`"  %-14s  %s\n"`); only the exit mapping (`-2` collapsed into 255) and `do_impl`'s missing
"piped help on `renew`/`update` lists keys via the no-prompt path" diverge. The test asserting 255
is the same class as the old `base32_size_limit` — it pins the wrong behaviour.
Minimal fix: map `Ok(-2) => 254` in `App::run`; in `do_impl`'s usage branch add
`else if argc == 2 && !op.create { Vault::open(app, false, false)?; }` (the pattern `show_impl`
already has, including its comment); change `cli.rs:396` to expect 254.

**R2-4 — `SECRET_NO_CONSOLE=1` can echo a passphrase at the terminal.**
`crates/wsecret-cli/src/term.rs:239-242` (`prompt`: the `no_console` arm calls `stdin_prompt`
directly). `stdin_prompt` writes the prompt to stderr and reads stdin with **echo still on**; the
warning `reading input from stdin (it will be echoed)` is printed only on the console-*failure*
fallback (`warn_fallback`, term.rs:151-157), never on the `SECRET_NO_CONSOLE` path. So
`SECRET_NO_CONSOLE=1 wsecret show k` typed interactively (stdin = console) silently prints the
passphrase into the terminal scrollback — exactly what the warning text exists to prevent.
Automation with piped stdin is unaffected (nothing echoes there).
Minimal fix: in the `no_console` arm call `self.warn_fallback("SECRET_NO_CONSOLE is set")` when
`io::stdin().is_terminal()` (or unconditionally, like the other fallback), before reading.

**R2-5 — fatal strings drift from upstream's wording beyond what §3.7 requires.**
`crates/wsecret-core/src/error.rs:74-107`, `crates/wsecret-cli/src/error.rs:94-135`.
§3.7 mandates dropping key names (done and documented: `Secret foo not found` → `secret not found` —
fine), but F1 asks for the same output bytes and several strings are reworded for no §3.7 reason:
`TOTP secret too big` (upstream `TOTP too big`, `secret.c:608`), `secret already exists`
(upstream `Secret %s exists!` minus the name = `Secret exists!`), `passphrases don't match`
(upstream `Passphrases don't match!`), `empty keys are not allowed` (upstream `Empty …`), `special
characters are not allowed in keys` (upstream keeps its typo `Special characaters …`), `keys are
limited to 255 bytes` (upstream `Keys are …`), `unknown store version N` (upstream
`Unkown version N`), and the store-not-found error drops the path upstream prints
(`Secret store %s doesn't exist`) which costs actionability. `Input too long!`/`Invalid input!`
*are* kept verbatim, so the intent exists — it is just not applied consistently, and none of this is
in `docs/DEVIATIONS.md`.
Minimal fix: emit upstream's strings verbatim minus the key-name interpolation; if the rewording is
wanted anyway, record it as a DEVIATIONS entry (it will show up in the F1 side-by-side transcript).

### NIT

**R2-6 — prompt line-boundary divergences.** `crates/wsecret-cli/src/term.rs:95-117`
(`validate_line`), `:211-232` (`read_line_from_stdin`), `:233-272` (`Console::read_line`).
Upstream's `s_input` reads at most `max` bytes, so a 128-char passphrase is `Input too long!`;
the stdin fallback keeps reading to the newline and *accepts* 128 bytes. On the console path a
127-char line returns 127 + CRLF = 129 units from `ReadConsoleW(max=128)`, whose first read ends in
`\r` → `TooLong`, where upstream accepts 127. Only the extreme 127/128-byte boundary moves.
Fix: treat "line length ≥ max" as `TooLong` in the stdin fallback and give the console buffer
`max + 2` units (then check the stripped line length against `max - 1`).

**R2-7 — D10's consequence sentence contradicts the actual (and tested) behaviour.**
`docs/DEVIATIONS.md` D10: "any second wsecret (writer *or* reader) fails immediately". Two
concurrent readers in fact both succeed (verified live; `sec_r1_l04_a_reader_blocks_writers_but_not_other_readers`
asserts the same). Fix: "a second writer, or any reader while a *writer* holds the store, fails …".

**R2-8 — `parse_ull` edges vs `strtoull`.** `crates/wsecret-cli/src/argz.rs:90-146`.
`trim_start()` trims Unicode whitespace where C's locale trims ASCII only (NBSP-prefixed values
parse here, are "not a valid number" upstream), and `0x_1` classifies as `NotANumber` where
`strtoull` stops after `0` → `badly suffixed`. Both exit 255; only the message differs.

**R2-9 — `ssh x help` ignores the help token.** `crates/wsecret-cli/src/ssh.rs:222-233`
(`cmd_ssh` only checks `argv[1] == "help"`, then `argz_main` reports `Option x is unknown`).
Upstream's `argz_help` scans every token (`agent x help` prints the usage). New surface, so parity
is not at stake, but the crate claims the argz protocol is reproduced "byte for byte".
Fix: run `help_requested(argv)` first, exactly like the other handlers.

**R2-10 — undocumented surface drift.** `init 12000` bare-numeric form
(`crates/wsecret-cli/src/commands.rs:158-170`) and the `SECRET_NO_CONSOLE`/`SECRET_FORCE_TTY`
environment variables (`crates/wsecret-cli/src/term.rs:46-51`) are additions over upstream,
documented only in code — PROJECT.md §1 wants drift in `docs/DEVIATIONS.md`.

---

## (c) Round-1 findings → verified fixed?

| ID | Sev | Verified? | Evidence (what I ran / read) |
|---|---|---|---|
| R1-1 | MAJOR | **YES** | `Store::replace_at` (`store.rs:262`) scans for the *old* name and `write_entry_at` writes at that offset — a true in-place rename; `Vault::update` (`vault.rs:152-168`) uses it. Driven with the real binary: `update gmail gmail2` with empty stdin kept the 17-byte secret byte-for-byte, kept the file at 1024 B, `list` shows only `gmail2` (no tombstone); a 305-byte secret (with embedded newline) survived `update longkey longkey2` at exactly 305 bytes; `update KEY` (no NEWKEY) + empty stdin left the store **sha256-identical**, exit 0. Matches `s_do` (`secret.c:379-383`) incl. the `argc == 3` copy rule. |
| R1-2 | MAJOR | **YES** | Line-by-line vs `s_totp32` (`secret.c:585-616`): loop check `out.len() >= 63` == `outlen == sizeof(out)-1` fatal; tail push unchecked up to 64 == `if (bits) out[outlen++]`; `hotp` refuses >64 == `s_totp`'s `len > 64`. Live: 101-char base32 key prints a 6-digit code in **both** binaries; 103 chars fatals in both. Doc corrected (`totp.rs:13-14`). |
| R1-3 | MAJOR | **YES** | Rebuilt in WSL2 (aarch64): `cc -Wall -O2 secret.c -o …/secret-c`. The **C binary** reads `crates/wsecret-core/tests/fixtures/upstream.secret` (sha256 `c708992a…bb2562c` before and after — read-only): `pass me5@domain.com` → `Is\WH'/n{VD0#%Uo}7Y` (matches README and the test pin), `show gmail` → `hunter2`, `list` → the 3 recorded names in file order. Reverse direction also verified live: a Rust-written store (`xchg.secret`) is read by the C binary (list/show/pass all correct). |
| R1-4 | MAJOR | **YES** | Counting-allocator wiring inspected: `#[global_allocator]` wrapper counts `alloc/alloc_zeroed/realloc` only while `ARMED`, one test in its own integration binary (no thread cross-talk); a per-entry `Vec` regression (old code: ≥3/entry) trips both `large_allocs <= small_allocs + 2` and `< 10` on 200 entries. `secretbox_decrypt_into` (`hydrogen-sys/src/lib.rs:145-180`) zeroes `out` via volatile `hydro_memzero` on MAC failure and on size mismatch — yes, it wipes on MAC failure. |
| R1-5 | MINOR | **YES** | `scan_report`/`list_with_report` count undecodable blocks (`store.rs:204,308,450`); CLI prints the warning on stderr only (`commands.rs:217`); tests `r1_5_*` present in core and CLI (the CLI test hand-crafts an authentic-but-undecodable block). |
| R1-6 | MINOR | **YES** | D10 recorded; live: a share-0 holder → `show` *and* `set` both fail with `Fatal: the secret store is open in another wsecret process; wait for it to finish and retry`, exit 1 (`error.rs:118`). |
| R1-7 | MINOR | **YES** | D12 recorded; `append_offset` (`store.rs:330-336`) re-grids on the last whole block; `undecryptable_and_partial_blocks_are_skipped` pins it. |
| R1-8 | MINOR | **YES** (code) | PEM `body`/container/section are `Zeroizing` (`wsecret-ssh/src/key.rs:182-211`), `decode_armor` body `:415`; round-trip tests green. |
| R1-9 | MINOR | **YES** | `SshKey::validate` (`key.rs:123-144`, ktype/32/64/embedded-public) called from `add_identity_with` (`agent.rs:278`); tests pin accept/reject. |
| R1-10 | MINOR | **YES** | `totp.rs:11-14` now states the 63+1/64 rule. |
| R1-11 | MINOR | **YES** | Crate docs (`wsecret-core/src/lib.rs:58-77`) + live: `update KEY`+EOF → 0/no write; `update KEY NEWKEY`+EOF → secret copied (length preserved); confirm prompt fired on the first `set` of an empty store (3 input lines, exact upstream text) and on `set` against a wrong-passphrase store. |
| N1/N3/N4 | NIT | **YES** | `secretbox_decrypt` delegates to the wiping form; zero-length secrets documented+tested; `n4_the_first_of_two_tombstones_is_reused` present. |
| N2/N5/L-07/L-09 | NIT/LOW | n/a | WONTFIX per resolution — nothing to verify, reasons acceptable. |
| H-01 | HIGH | **PARTIAL** | Floor `[100, …]` is exactly upstream's (`argz_ull min=100`, verified refused at 50) and kills the 0/1 downgrade and the 2^64−1 hang (typed errors, `< 500 ms` test). **Ceiling fails**: see R2-1 — legitimate upstream stores above 2^24 are refused, and D13's justification is false. |
| H-02 | HIGH | **YES** (code+tests) | `SSH_AUTH_SOCK` ignored, `WSECRET_SSH_AUTH_SOCK` override, SCM `RUNNING` gate (`agent.rs:63-105`, `sys/windows.rs:332+`); `sec_r1_h02_*` tests present and green (incl. the real-SCM probe). Not re-driven against a deliberately stopped `ssh-agent` service (see §f). |
| M-01/M-02 | MED | **YES** (code+tests) | Add-path request/frame are `Zeroizing`; `SshKey::drop` and all PEM/keygen buffers use the volatile wiper; wire-bytes test unchanged. |
| M-03 | MED | **YES** | Live `icacls` on a store the real binary created: `OWNER RIGHTS:(F) / NT AUTHORITY\SYSTEM:(F) / BUILTIN\Administrators:(F)` — matches D14's SDDL `D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)`. |
| L-01/L-02/L-03/L-04/L-06/L-08 | LOW | **YES** (code+tests) | Wipe-on-failure (`decrypt_into`), preallocated base32 buffer, HMAC-key wipes, `FILE_SHARE_READ`-only reader opens (and live: a reader-held file blocks `set` but not a second `show`), redacted fakes, `sign` algorithm check. |
| L-05 | LOW | n/a | Deferred by design to the session wave. |
| D10 | — | **YES** | Two parallel `show` both succeed (r1=0, r2=0) — **no regression for concurrent readers**; writer-held → reader *and* writer fail actionably; reader-held → writer fails, reader succeeds; the session helper opens read-only and drops the handle before waiting (`wsecret-session/src/helper.rs:304-308`), so `show` works while it runs. Doc wording nit: R2-7. |
| D11 | — | **YES** | Live: `update r2key imported` (target exists) → `Fatal: secret already exists`, exit 1, store sha256 unchanged. Upstream's duplicate-name behaviour deliberately not copied; documented. |
| D12 | — | **YES** | See R1-7. |
| D13 | — | **PARTIAL** | See R2-1 — the deviation is real but its "no legitimate store is refused" claim is false and must be corrected (or the bound raised). |
| D14 | — | **YES** | `icacls` output above. |
| D15 | — | **YES** | Warning on stderr, stdout byte-identical (tests + code). |
| D16 | — | **YES** (code+tests) | Endpoint pinned, service gate, explicit override; consistent with H-02. |

**Round-1 fixes I could NOT independently verify:** H-02's SCM gate against a *stopped*
`ssh-agent` service (verified by code + its unit tests only — deliberately not stopping a machine
service on this box); the M-01/M-02/L-02/L-03 zeroisation at the memory level (code + unit tests
show the volatile wipes are called; I did not do heap forensics); L-05 (deferred by design).

---

## (d) PART B — `crates/wsecret-cli` (first review)

Verified good by driving the real binary and reading every file:

* **Dispatch vs argz** — no-args prints the table, exit 0; unknown command `Option x is unknown`,
  255; group exclusivity (`Option x is not compatible with y`) implemented; `argz_print_help`
  `"  %-14s  %s\n"` byte-exact; `strtoull` semantics largely faithful (NIT R2-8); `init help` prints
  the nested `opslimit` line then the table (matches `argz_print` + −2 flow). Exit-code cluster: R2-3.
* **Prompt text** — `Passphrase: `, `Secret: `, `No secrets stored with this passphrase.\nPlease,
  retype it to confirm: ` byte-exact (`vault.rs:33-40`, pinned by tests and seen live).
* **`show`/`dump` tty semantics** — trailing `\n` only when stdout is a terminal (matches
  `isatty(1)`); `dump` never applies TOTP ✓; completion path `show help` piped exits 0 with no
  output exactly like upstream without an agent ✓ (verified both binaries). One divergence: R2-2.
* **`list NEEDLE` folding** — ASCII-only case-insensitive substring (D5), live-verified (`TOTP`
  matched `totp32/…`); empty needle matches all; `DELETED:` names listed, as upstream does.
* **`ssh import --shred`** — warning text on stderr, exact-case `yes` confirmation *before* the
  passphrase (fail-fast, nothing written on refusal — verified with `no`), zero-overwrite +
  `sync_all` + delete (verified the file is gone and `list` shows the imported key), SSD caveat
  warned. No argv secrets anywhere in the CLI (no command takes secret material as an argument),
  no logging/Debug of secrets (`Debug` is redaction-only).
* **Passphrase handling** — console path: `CONIN$` opened with `dwShareMode = 0` (upstream's tty
  `F_WRLCK` analogue), `ENABLE_ECHO_INPUT` cleared under a `Drop` guard, Ctrl-C swallowed while a
  prompt is up so echo is always restored. Echo leak on the `SECRET_NO_CONSOLE` path: R2-4.
* **Error parity** — exit codes 0/1/255 match except R2-3; message drift: R2-5.
* Panic hygiene: no `unwrap`/`expect`/`panic!` on user paths (clippy `-D warnings` clean; the only
  `unwrap`s are in `#[cfg(test)]`).

## (e) PART C — regressions (`git diff 25621b1..HEAD`)

* **Format unchanged.** Golden derivation still pinned; the C fixture decrypts; a Rust-written store
  opens in the C binary (live). No offset/context/msg_id touched.
* **No test weakened.** Exactly one assertion was removed (`assert_eq!(name, "SSH_AUTH_SOCK")` in
  the agent-path test) and it was replaced by `sec_r1_h02_ssh_auth_sock_is_ignored` — the old test
  asserted the *vulnerable* behaviour H-02 removed. `base32_size_limit` was corrected into
  `r1_2_base32_tail_byte_reaches_the_upstream_limit_of_64` (now asserts 101/102 succeed **and**
  103 fails) — stronger, not weaker. No `#[ignore]` added; counts rose everywhere.
* **One documented behaviour made unreachable:** opening a store whose header `opslimit` is outside
  `[100, 2^24]` (previously parsed). Intended as the H-01 fix, but it also removes access to
  legitimate upstream stores — that is R2-1. `hydrogen-sys` was touched only as allowed (one
  additive `secretbox_decrypt_into` + the failure-path wipe + one test).
* New-ish test pinned the wrong value: `cli.rs:396` (`help` → 255) — covered by R2-3.

---

## (f) Commands run

```
cargo test --workspace                                   # 401 passed + 4 doc-tests, 0 failed
cargo test --workspace --release                         # green (same suites)
cargo clippy --workspace --all-targets -- -D warnings    # clean
cargo fmt --all --check                                  # clean
cargo build --release -p wsecret-cli

wsl -e bash -lc 'cd /mnt/c/Users/momo-/workspace/wsecret/upstream && cc -Wall -O2 secret.c \
    -o /mnt/c/Users/momo-/AppData/Local/Temp/secret-c'   # WSL2 Ubuntu, aarch64
# via script(1) pty against tests/fixtures/upstream.secret (sha256 before/after unchanged):
#   secret pass me5@domain.com -> Is\WH'/n{VD0#%Uo}7Y ; show gmail -> hunter2 ; list -> 3 names
#   init opslimit 50 -> refused (min 100) ; init opslimit 50000000 -> accepted
#   help=254, version help=254, show help=0, renew help=0, update help=0, set help=255,
#   new help=255, bogus=255
# same binary against a Rust-written store: list/show/pass all correct (reverse interop)
# same binary on 101/103-char base32 and raw-65B totp entries (parity of R2-2 / R1-2 cases)

# real wsecret.exe drives (SECRET_NO_CONSOLE=1, piped stdin):
#   init; 3-line first `set` (confirm flow); show/list; update KEY NEWKEY + EOF (size, sha256,
#   305-B secret preserved); update KEY + EOF (byte-identical); update onto existing (D11);
#   update KEY DELETED:KEY + first-slot reuse; two `show` in parallel (both exit 0);
#   PowerShell share-mode holder: writer-held -> reader+writer fail (actionable msg),
#   reader-held -> writer fails, reader OK; icacls DACL (owner/SYSTEM/BA);
#   ssh gen / export / import --shred (refusal + confirmation + file gone); list TOTP folding;
#   dump; new (25 chars); wrong passphrase; set existing; entry too big; bad/empty key name;
#   help exit codes

git diff 25621b1..HEAD -- crates/wsecret-core crates/wsecret-ssh crates/hydrogen-sys
```

**Model:** this session ran as the pi coding agent (OpenAI Codex — GPT-5.5 class). `PI_MODEL` is not
set in this environment, so the identifier is self-reported.

## (g) Priority order for the fixer

1. `R2-1` (MAJOR — interop contract + false deviation text)
2. `R2-2` (show bytes), `R2-3` (exit codes + wrong test pin), `R2-4` (echo leak)
3. `R2-5` (error strings) then the NITs.
