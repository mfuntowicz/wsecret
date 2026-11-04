# SECURITY-AUDIT-R5 — reducer's verdict on round 5

**Reducer:** security lead. Inputs: `docs/audit/SEC-R5-crypto-store.md` (CS, 9), `SEC-R5-win32.md`
(W, 13), `SEC-R5-session-agent.md` (SA, 9), `SEC-R5-import-parser.md` (IP, 8) — 39 raw findings.
Read against `PROJECT.md` §1/§2.1/§3, `DEVIATIONS.md` D3/D9/D13/D14/D16/D19/D24/D25/D28/D29,
`SECURITY-R1/R3/R4-MERGED`, `REVIEW-R2/R3/R4-*`, `README.md`, `SSH-ON-WINDOWS.md`.

**Reducer method:** I re-read the load-bearing code myself instead of trusting the four reports —
`cli/src/term.rs` `console_prompt`, `session/src/sys.rs` `panel_proc`/`toggle_panel`/`run_window`
ordering, `session/src/main.rs:431`, `pux.rs` `push`/`unique_name`, `commands.rs` import loop,
`ops/src/clipboard.rs` `set_text`, `ops/src/lib.rs`, `core/src/{name,store,zeroize}.rs`,
`libhydrogen/impl/secretbox.h` encrypt/decrypt. Every claim I could not re-derive is labelled.
No code changed, no git command, no dependency added.

**Verdict: FIX-FIRST.** **0 Critical · 2 High · 10 Medium · 20 Low · 4 Info** (36 merged from 39).
No route to plaintext without the passphrase was found by anyone; the two HIGHs are *functional and
data loss* (one of them two rounds old and never fixed), not confidentiality. Process note: the
session auditor's chain contained a `git status` (output discarded) — a breach of the no-git rule,
no state change; nothing else in round 5 touched git.

---

## 1. Ranked findings

| id | sev | one line | file:line | lens | conf | status |
|---|---|---|---|---|---|---|
| **W-1** | **HIGH** | CLI console prompt never strips CRLF → every interactive console unlock derives the wrong key | `wsecret-cli/src/term.rs:171-200` | win32 | high | **known**, REVIEW-R3 cross-crate note, never fixed |
| **IP-1** | **HIGH** | import plan is not validated against the store's rules → `--apply` dies after writing some entries, dry run over-reports | `wsecret-import/src/pux.rs:520,581,472` | import | high (probed) | new |
| SA-1 = **W-2** | MEDIUM | flyout copies a secret on a bare posted `WM_LBUTTONUP`/`VK_RETURN` — no visibility/foreground test | `session/src/sys.rs:1967-2001`, `helper.rs:676-689` | session+win32 | high (**TESTED**) | **fixed** (R5-fix, D32) |
| SA-2 | MEDIUM | resident helper can never unlock in the passphrase tier (`set_interactive(false)` before `attach`) and the error names a path that also fails | `session/src/main.rs:431`, `helper.rs:651-663` | session | high (**TESTED**) | **fixed** (R5-fix, D35) |
| SA-3 | MEDIUM | unlock path never asks whether the session is locked; WTS notifications registered *after* the startup push | `session/src/sys.rs:2109,2135`, `helper.rs:651-663` | session | high | **fixed** (R5-fix, D32) |
| CS-1 | MEDIUM | `DELETED:` is a live name in core; app and `import` are unguarded → a stored secret is silently destroyed by the next write | `core/src/name.rs:26`, `store.rs:326-336`, `app/src/vault.rs:432`, `commands.rs:541` | store | high | **known**, R4-09 fixed only `set`/`new`; **import half FIXED in D33**, core/app half open |
| W-4 | MEDIUM | clipboard `set_text` opens the clipboard *after* `GlobalAlloc` → the secret-bearing GMEM block leaks on every failed copy | `wsecret-ops/src/clipboard.rs:237-287` | win32 | high | new; **FIXED** (D33, tests `w4_*`) |
| W-5 | MEDIUM | helper's `Console::read_line` leaves 2–3 unwiped passphrase copies in the key-holding process | `session/src/sys.rs:1039-1075`, `2894-2920` | win32 | high | **fixed** (R5-fix, D32) |
| W-6 = SA-4 | MEDIUM | session never runs the shared teardown clipboard clear, and ignores `SetTimer` failure (no 30 s clear ever) | `session/src/helper.rs:746-751`, `sys.rs:1571-1581` | win32+session | high | **fixed** (R5-fix, D32) |
| W-3 | MEDIUM | `panel_proc` handles no `WM_DESTROY`; one posted `WM_CLOSE` leaves `panel_hwnd` dangling → flyout dead for the process | `session/src/sys.rs:1929-1995`, `1836-1912` | win32 | high | **fixed** (R5-fix, D32) |
| IP-2 = IP-3 | MEDIUM | the declared size limits do not bound memory: 522 KB `.1pux` → 1 030 MiB peak; stored members copy `compressed` bytes past the limit | `pux.rs:227,233`, `zip.rs:237,255-264` | import | high (probed) | new; **FIXED** (D33, tests `ip2_*`/`ip3_*`) |
| IP-4 | MEDIUM | import plaintext lives in plain `String`s and the `serde_json` tree, freed unwiped — only `Planned.secret` is `Zeroizing` | `pux.rs:330-343,233,667` | import | high | known class (R1 M-01/M-02), new site; D28 claim half-true; **FIXED where possible** (D33), JSON-tree residual now stated in D28 |
| CS-2 | LOW | no `sync_all` on any store write → a crash can lose the old *and* the new secret (torn block skipped, exit 0) | `core/src/store.rs:442-462,150-176` | store | high (reasoned) | **fixed** on the write path (R5-fix, D35); the in-place overwrite stays non-atomic (format) |
| CS-3 | LOW | TOTP seed still survives in `sha1`/`compress` stack words after the R1 L-03 fix | `core/src/totp.rs:177-244` | store | high (bytes) | **fixed** (R5-fix, D35) |
| CS-4 | LOW | `Zeroizing` wipes `len`, not `capacity`; a `Zeroizing<String>` already holds a secret at `helper.rs:419` | `core/src/zeroize.rs:30-53` | store | high (API) | **fixed** by wiping the capacity; the reallocation residue is documented (R5-fix, D35) |
| CS-5 | LOW | name validation lets `0x7F`, UTF-8 C1 and non-UTF-8 through; `list` prints them raw | `core/src/name.rs:26-38`, `commands.rs:251` | store | medium | new |
| CS-6 | LOW | `Store::unlock` has no budget parameter — the D19 guard is opt-in and the crate docs teach the unguarded call | `core/src/store.rs:266`, `format.rs:127`, `lib.rs:9-15` | store | high | **known/accepted** (D19); doc-only |
| CS-7 | LOW | four tests assert less than their names claim (`String` wipe checked via `is_empty()`, vacuous KDF timing, TOTP only `len()==6`) | `core/src/zeroize.rs:128-152`, `store.rs:728-751,1650`, `tests/upstream_fixture.rs:120` | store | high | **FIXED** (D37) |
| W-7 | LOW | `wsecret-ops` is the only crate without `#![deny(unsafe_code)]` (23 blocks, no `sys` module) | `wsecret-ops/src/lib.rs:20` | win32 | high | **FIXED** (D37) — policy only, downgraded per §4 |
| W-8 | LOW | verified clear is verify-then-reopen: the "still ours" invariant has an open/close gap | `ops/src/clipboard.rs:92-107,333-345` | win32 | high | new |
| W-9 | LOW | app tray: `SetForegroundWindow` on a message-only window, no `WM_NULL`, `HICON`s never destroyed | `app/src/tray.rs:446-483,272-286` | win32 | high (code) | new |
| W-10 | LOW | DPAPI probe: `plain.pb_data` not null-checked before `from_raw_parts`; probe buffer never wiped | `app/src/sys.rs:247-320` | win32 | high (code) | new |
| W-11 | LOW | `read_text` never `GlobalUnlock`s the clipboard block | `ops/src/clipboard.rs:291-330` | win32 | medium | new |
| W-12 | LOW | `WDA_EXCLUDEFROMCAPTURE` on the main window applied once in a 10 s poll, never re-verified | `app/src/ui/shell.rs:1343-1352` | win32 | medium | residue of R3-M-02; needs proof |
| SA-5 | LOW | `count(&key)==0` is used as the wrong-passphrase test → enrolling an empty store fails; absent in the DPAPI tier (R4-05 alarm lost there) | `session/src/unlock.rs:474-477,230-243` | session | high (a: TESTED) | new |
| SA-6 | LOW | failed `WTSRegisterSessionNotification` is silent → no lock/logoff eviction, only the idle timer | `session/src/sys.rs:2135-2136` | session | high | **fixed** (R5-fix, D35); the idle `SetTimer` too |
| SA-7 | LOW | DPAPI blob carries no app entropy/description → a generic same-user DPAPI scraper lifts the store key | `session/src/sys.rs:556-590` | session | high | new (D3 residual) |
| SA-8 | LOW | `own_session_id().unwrap_or(0)` lets a forged `lParam=0` pass the session check when the query fails | `session/src/sys.rs:1246` | session | high | new |
| IP-5 | LOW | integer-overflow **panics** on hostile ZIP64 fields — debug builds only; release wraps to a clean error | `wsecret-import/src/zip.rs:196,244,251,339` | import | high (probed) | **FIXED** (D37, three of four sites; the fourth was already saturating) |
| IP-6 | LOW | central vs local header disagreement accepted silently; duplicate members first-wins | `zip.rs:229,246-256` | import | high (fact) | new |
| IP-7 | LOW | `unique_name` returns an already-used name after 10 000 same-title collisions | `pux.rs:581-599` | import | high | **FIXED** (D37) |
| IP-8 | LOW | the 2 GiB cap is a TOCTOU `metadata()` check before a whole-file read; a non-regular path blocks forever | `cli/src/commands.rs:564-583` | import | high (code) | new |
| CS-8 | INFO | `hydrogen-sys` docs claim a `tests/signatures.rs` that does not exist; its `assert_eq!(rc,0)` dodges the panic lints | `hydrogen-sys/src/lib.rs:9,119,208` | store | high | **FIXED** (D37, the test half; `assert_eq!(rc, 0)` kept) |
| CS-9 | INFO | the 60 s KDF budget rests on one machine-specific 152 ns/iteration constant | `core/src/format.rs:117,127` | store | high | **known/accepted** (D19) |
| SA-9 | INFO | the flyout re-opens, re-scans and re-unlocks the whole store on every status change and every copy | `session/src/helper.rs:409-427` | session | high | **fixed** for the status path (R5-fix, D35); a copy still unlocks per D24 |
| W-13 | INFO | 32-bit `GetWindowLongPtrW` stubs ignore arguments and return 0; `toggle()` silently no-ops | `app/src/tray.rs:544-551` | win32 | high | new |

**R5-fix** = the six findings this work order assigned (`SA-1 = W-2`, `SA-3`, `W-3`, `W-5`,
`W-6 = SA-4`): fixed in `crates/wsecret-session` with the tests named in `DEVIATIONS.md` D32.
All other rows are unchanged by this session.

---

## 2. The two HIGHs

### W-1 — the CLI console prompt hashes the CRLF (functional loss, 2 rounds old)
`ReadConsoleW` with `ENABLE_LINE_INPUT` returns the line **including** `\r\n`; `console_prompt`
(`cli/src/term.rs:171-200`) even reads `max + 2` units *for* that CRLF and then hands the buffer
straight back, never calling `validate_line` — while `stdin_prompt` (`term.rs:201-215`) does, and so
does the session's twin (`session/src/unlock.rs:303-323`, whose comment describes this exact bug).
**Scenario:** the owner runs `wsecret init` / `wsecret list` at a real console (RUNBOOK §2.2, the
`Run`-key case): the KDF runs on `b"<pass>\r\n"`, the store decrypts nothing, and the correct
passphrase is reported as wrong. A store created interactively cannot be opened from a pipe;
`set k` stores `secret\r\n` (breaks TOTP base32 and `ssh load`); bytes upstream rejects are accepted.
`LineError::TooLong`/`Invalid` are unreachable on this path. It was never caught because every
scripted run uses `SECRET_NO_CONSOLE=1`. No confidentiality loss — D29's class.
**Fix:** in `console_prompt`, `let line = console.read_line(max.saturating_add(2)).map_err(line_error)?;`
… `Ok(validate_line(line, max).map_err(line_error)?)`, reusing the mapping `stdin_prompt` already
has. One function, no format/KDF/agent change.
**Verify:** unit test that injects a console reader returning `b"pw\r\n"` and asserts the buffer the
KDF sees is exactly `b"pw"`; a second case with a 127-byte passphrase + CRLF that must be accepted
(`max = 127`) and a 128-byte one that must be `InputTooLong`; a third asserting `b"a\x01b\r\n"` is
`InvalidInput`. Pin: `validate_line(b"pw\r\n", 255) == b"pw"`.

### IP-1 — the import plan is never validated against the store's own rules
`push` (`pux.rs:510-556`) sizes the value from the **pre-deduplication** base name
(`room = ENTRY_MSG - (base.len() + 1)`, `:520`) and calls `unique_name` afterwards, which may add
`-2`…`-9999`; no name is checked against `KEY_MAX` at all (`unique_name` returns an unused base
verbatim, however long). `commands.rs:541` then inserts entry-by-entry with `?`.
**Scenario (probed on the real binary):** a 288-byte `.1pux` — two items, same vault+title, 470-byte
note — sizes the second notes entry against the 19-byte base, renames it `Personal/Bank/notes-2`
(21 B) and needs 476 B: `Fatal: Entry too big!` **after 3 of 4 entries were written**, no
`Imported N of M` line, no rollback, and the dry run had advertised 4. A 292-byte variant (200-char
title + 60-char field name) gives a 284-byte name → `Fatal: Keys are limited to 255 bytes` after
1 of 2. A hostile export therefore buys a half-imported store and a rerun that dies on the same
entry; a merely unlucky legitimate export does the same. D28's "everything that does not fit is
skipped and reported" and "an error must never cost data" both fail.
**Fix (three edits):** (a) `pux.rs::push`: `let name = unique_name(base, used);` **first**, then
`let room = ENTRY_MSG.saturating_sub(name.len() + 1);` and truncate/skip against that; (b) clamp
every base to `KEY_MAX` before `unique_name` (and make `unique_name` clamp the unsuffixed base too),
reporting a skip when even that does not fit; (c) add `Plan::validate()` in `wsecret-import` that
runs `wsecret_core::Entry::new` over every planned entry and call it in `commands.rs` **before**
`Vault::open(…, true, …)`, so `--apply` is all-or-nothing and the summary always prints.
**Verify:** (1) `pux.rs` test — two items sharing vault+title with a 470-byte note: the plan
validates and the second notes entry is either truncated to the *suffixed* name's room or skipped
with a reason; (2) 200-byte title + 60-byte field → no planned name exceeds 255; (3) CLI test —
`import --apply` on the 288-byte fixture exits 1 with one typed message and `wsecret list` output is
byte-identical before and after (block count unchanged).

---

## 3. Merges (same root cause, one finding)

* **SA-1 = W-2** — `panel_proc` acting on unauthenticated posted input. SA-1 adds executed evidence
  (`clip_before=[SENTINEL]`, `clip_after=[hunter2]`, flyout hidden), so the merged entry carries
  SA-1's confidence and W-2's fix wording.
* **W-6 = SA-4** — the session never calls `clipboard::clear_pending()` on teardown; W-6 adds the
  ignored `SetTimer` return, which is the same missing 30 s clear.
* **IP-2 = IP-3** — one claim ("the declared limit bounds memory") broken in two places; one fixer,
  one session.
* **CS-1 vs IP-1 are *not* merged** (namespace vs sizing) but are one work item: both are "a front
  end skipping the store's create-time rules" and both want the same `Plan::validate`-style gate.

## 4. Disagreements ruled on

1. **W-2 (MEDIUM, "medium impact") vs SA-1 (MEDIUM, tested full exfiltration).** One finding,
   **MEDIUM**. Reason: today the flyout can only unlock in the DPAPI tier (SA-2 blocks the
   passphrase tier), and in that tier any same-user process can unwrap the DPAPI blob itself
   (D3/SA-7) — so this amplifies an accepted residual rather than creating a new capability. It
   becomes HIGH the instant SA-2 is fixed alone, which is why SA-1 and SA-2 must land together.
2. **R4-02 "fixed" vs SA-3.** Not a contradiction and not a regression: R4-02 closed the *forged
   message* path (WTS-verified lock latch). SA-3 is the *real* lock path at startup — registration
   after `attach()`, no `session_is_locked()` check before unlocking. Nobody should mark SA-3
   "already fixed by R4-02".
3. **CS-6 (LOW) vs D19 (deliberate).** I rule it not a behavioural defect: the parser stays
   ceiling-free and the time budget is policy by decision. The residue is that the crate docs and
   example teach the unguarded `Store::unlock`. **LOW, doc-only** — do not change the KDF path.
4. **W-7 (auditor: MEDIUM, policy) → I rate LOW.** No defect was found in those 23 blocks (the same
   report verified every declaration); the fence protects the *next* change. Cheap, so it stays in
   the trivial batch and must not be dropped.
5. **IP-4 (auditor: MEDIUM) → I keep MEDIUM** for a reason the auditor did not give: import is the
   only path where *every* secret of an export sits in one process at once, and D28 claims plaintext
   hygiene. Consistent with R4-06 being MEDIUM.
6. **CS-2 (auditor: LOW, "reasoned").** Keep LOW: a power-loss ordering failure needs privileged
   tooling to prove, and the loss mode (silent entry disappearance) is already the documented
   upstream behaviour for torn blocks (D12/README).
7. **CS-5 (auditor: LOW, medium confidence).** Keep LOW: `0x0A`/`0x1B` cannot get through the
   `<= ' '` rule, so no forged output line — only display-level spoofing.

---

## 5. Needs proof (do not "fix" before the experiment)

| # | claim | experiment that settles it |
|---|---|---|
| 1 | message-only windows are enumerable cross-process — decides whether the flyout can be *opened* remotely (SA-1) and whether R3-L-04's `tray_window_exists()` check does anything | 20-line Rust probe: `FindWindowExW(HWND_MESSAGE, …)` + `EnumWindows` for `wsecret-session-tray` from a second process; report what a 64-bit probe sees |
| 2 | SA-3 facet 1: keys get pushed while the workstation is locked | on a test box: `LockWorkStation()`, start the helper, count `ssh-add -l` identities from an unlocked-in-time session |
| 3 | CS-1 end-to-end: a `.1pux` vault named `DELETED:` reaches `Store::insert` | hand-build the archive, `import --apply`, then `set` once and `list` — the survivor must be gone |
| 4 | IP-1 on a *real* export (is it only hostile files?) | find two items sharing vault+title with a >454-byte note in `1PasswordExport-…20261103.1pux`; plan it and diff dry-run count vs `--apply` |
| 5 | CS-4 reachability: does `Zeroizing<String>` at `helper.rs:419` ever grow past `len`? | heap needle search after one helper unlock, before and after the string's drop |
| 6 | W-12: is the WinUI `HWND` ever re-created? | log `GetWindowDisplayAffinity` across a DPI/theme change and a minimize/restore |
| 7 | CS-5a: does Windows VT/ConPTY interpret a UTF-8-encoded C1 CSI printed by `list`? | write `C2 9B 3 1 m` to `CONOUT$` and photograph the console attributes; and IP-8: `import \\?\UNC\…\stalled.1pux` plus a file grown past 2 GiB mid-read |
| 8 | cross-account use of a pushed key (`AU:0x12019b` pipe DACL) — carried from R4, still unmeasured | second local account, `ssh-add -l` while the owner's helper has a key loaded |

---

## 6. Do not change (deliberate, parity or D-decision)

* **Store format and crypto:** 512-byte blocks, `msg_id = 0`, contexts `MASTER`/`SECRET`/`PASSWD`,
  `u64 LE` opslimit at 33..41, key+NUL+secret+filler in 474 bytes, the golden derivation value.
* **R1 L-07 is a false alarm — do not "fix" it.** `hydro_secretbox_encrypt` draws a fresh 20-byte
  `iv` and mixes it into the SIV (`impl/secretbox.h:186-196`, `:54-95`), so identical plaintexts
  never give identical blocks. The random filler stays (it hides the secret length). Also stale:
  **R1 L-01** (`mem_zero(m, mlen)` on MAC failure, `secretbox.h:228-236`), **R1 M-03** (explicit
  owner-only SDDL + read-back test), **R1 L-02** (preallocated, capacity-pinned base32 buffer).
* **`DELETED:` slot reuse and the silent skip of undecryptable blocks** — upstream behaviour.
  CS-1's fix belongs on the *create* path (`insert_new`), never in `decode`/`walk`: a foreign store
  with `DELETED:`-named entries must still list and show.
* **Name rule "no byte ≤ `' '`"** — do not tighten `validate` itself (upstream accepts any byte
  ≥ 0x21; a store written elsewhere must stay readable). CS-5 is a create-path check plus output
  escaping.
* **`pass` printable mapping** (incl. the <25-char quirk) — changing it changes users' passwords.
* **D13/D19:** no `opslimit` ceiling in the parser, floor stays 100, the interactive bound stays
  *time*-based (60 s / `--max-opslimit`). Adding the helper's 2^24 ceiling to the CLI re-breaks
  REVIEW-R2 R2-1. `--max-opslimit 0` means "no numeric ceiling" — do not "align" it back.
* **D24/D25:** raw Win32 in the session, no UI toolkit in a key-holding process, flyout lists names
  only, the store key is never held across calls (so SA-9's fix must refresh-on-show, *not* cache a
  key), 30 s verified clear that empties only *our* text (W-8's fix keeps the fingerprint check; it
  must not become a blanket `EmptyClipboard`), the three Win+V/cloud exclusion formats.
* **D14 DPAPI blob:** `CREATE_NEW` + owner-only DACL + move-into-place, `Sealed` binding to
  `master`+`opslimit`, volatile wipe before `LocalFree`.
* **`inflate.rs`** — 200 000 random streams, every truncation and bit flip: zero panics. Do not
  "harden" it; the container layer (`zip.rs`) is where IP-5 lives. **`hydrogen-sys` declarations**
  are verified correct: add the missing `tests/signatures.rs`, change no prototype without review.
* **The dual prompt path** (`CONIN$` + `SECRET_NO_CONSOLE`) — W-1's fix must not remove the stdin
  path; CS-6's fix must not make `unlock` refuse without a budget parameter.

---

## 7. Fix order for the next session (risk per fix)

| # | fix | why here | touches store format? | KDF? | agent wire? | risk |
|---|---|---|---|---|---|---|
| 1 | **W-1** `validate_line` in `console_prompt` | HIGH, ~5 lines, unblocks every interactive console user | no | no (bytes only) | no | very low — the stdin path is the reference; test both |
| 2 | **SA-3** register WTS before `attach()`, refuse the startup unlock when `session_is_locked() != Some(false)`, re-check after the push and evict | voids the product's core claim for ~15 lines | no | no | no | medium — `None` must mean *locked*; eviction must stay unconditional |
| 3 | **SA-1 = W-2** gate `panel_proc` on `IsWindowVisible` + `GetForegroundWindow` + `WindowFromPoint` hit-test, ignore `WM_KEYDOWN` unless focused, clear names on hide | tested exfiltration primitive; must land *with* SA-2 | no | no | no | medium — can break click-to-copy; manual click test + replay of the driver |
| 4 | **SA-2** move `set_interactive(false)` after `attach()` (one-shot flag), drop the tray advice from the message | makes the passphrase tier usable and stops the lie; only safe *after* #3 | no | no | no | low-medium — must keep the R3-M-01 rule (no prompt inside the message loop after startup) |
| 5 | **IP-1** name-first room + `KEY_MAX` clamp + `Plan::validate()` before opening the store | HIGH, self-contained in `wsecret-import`/`commands.rs` | no | no | no | low — dry-run counts change for colliding names; regenerate the import fixtures |
| 6 | **CS-1** `Store::insert_new` rejects `is_deleted()` names; route `app`/`import` through it | silent data loss; two front ends still unguarded | **API only** (no format byte) | no | no | medium — keep `decode`/`list` permissive for foreign stores |
| 7 | **W-4 + W-6 = SA-4 + W-5 + W-11 + W-8** clipboard/zeroization batch in `wsecret-ops` and the session's `Console` | secret copies on the heap and on the clipboard; mirror the CLI's `read_line` | no | no | no | low |
| 8 | **IP-2 = IP-3** cap `export.data` (64–128 MiB) + streaming `serde_json` + `compressed > limit` check | OOM from a mailable file | no | no | no | medium — a legitimate 198 KB export must still import |
| 9 | **SA-5, SA-6, SA-7, SA-8, W-3, IP-4, IP-7** | correctness/hygiene, each small | no | no | no | low; SA-7 bumps `SEALED_VERSION` → re-enrol |
| 10 | trivial batch: **W-7** `deny(unsafe_code)` in `wsecret-ops`, **CS-7** real assertions, **IP-5** `checked_*`, **CS-3** `memzero` in `sha1`, **CS-8** signature test, **W-9/W-10/W-12/W-13** | cheap, no behaviour change | no | no | no | very low |

Nothing in this list touches the store format, the KDF parameters, the golden value or the SSH agent
wire format. `docs/audit/SEC-R5-*.md` remain the evidence files; this document is the work order.

---

## 8. Fix status (round 5 fix session)

One session fixed four ids below, a later one six more (§8.1, `DEVIATIONS.md` **D35**).
Everything else in §1 stands as written. The per-fix detail (what was done, what was
tested, what is left) is `DEVIATIONS.md` **D33** for the first batch and **D35** for
the second; this table is the audit's own ledger.

| id | status | evidence |
|---|---|---|
| **W-4** | **FIXED** | `crates/wsecret-ops/src/clipboard.rs`: `set_text` opens the clipboard **before** `GlobalAlloc` and releases the block on every path that does not hand it to the system (allocation failure, `GlobalLock` failure, refused `SetClipboardData`); the exclusion-format blocks are accounted the same way. The order is now a testable seam (`platform::set_text_with`) with live-block accounting, so *"a failed open allocates nothing"* and *"a refused hand-off frees its block"* are asserted, plus *"a block the system owns is not freed"*. |
| **IP-2 = IP-3** | **FIXED** (ceiling, not streaming) | `pux::MAX_EXPORT_DATA` = 64 MiB and `pux::MAX_EXPORT_ATTRIBUTES` = 64 KiB replace the container's 512 MiB default for `export.data`; `zip::read_with_limit` now checks **both** the declared uncompressed size **and** the compressed size against the limit before taking the slice or copying anything, and `zip::MAX_MEMBERS` (16 384) caps the records a directory may hold (`Error::TooManyMembers`). `Error::TooLarge` carries the limit it hit, so a refusal names the number and the member that exceeded it. Tests: `ip2_a_member_that_claims_a_megabyte_in_ten_bytes_is_refused`, `ip3_a_stored_member_cannot_copy_past_the_limit`, `ip2_the_member_count_is_capped`, `ip2_a_half_gigabyte_of_declared_json_is_refused_with_the_tiny_file` (a ~130-byte file declaring the old 512 MiB ceiling), `ip2_an_oversized_compressed_member_is_refused_too`. |
| **IP-4** | **FIXED where it can be, residual stated** | `zip::read_with_limit`/`read` return `Zeroizing<Vec<u8>>`, so the decoded `export.data` is wiped; every value the mapping derives (`password`, `username`, `notes`, `urls`, `fields`, `totp`, plus `scalar`, `percent_decode`, `raw_base32`, `totp_secret`) is a `Zeroizing<String>`. **Not** wiped and now said so in `D28`: the `serde_json::Value` tree — `serde_json` has no wipe hook and frees its strings as they are — and, per CS-4, the unused capacity of a `Zeroizing` buffer. Test: `ip4_every_derived_value_is_zeroizing` (a type-level pin: a plain `String` no longer type-checks at those points). |
| **CS-1** | **FIXED in the importer only** | `pux::push` refuses a planned name that starts with `DELETED:` (`wsecret_core::format::DELETED_PREFIX`) and reports it as skipped with the reason; the store format is untouched, and the guard is on the *first eight bytes only*, exactly like `Entry::is_deleted`. Tests: `cs1_a_planned_name_in_the_tombstone_namespace_is_skipped`, `cs1_a_title_containing_the_prefix_is_still_a_normal_name`, and the end-to-end `cli.rs::cs1_an_import_never_creates_a_tombstone_name` (import, then one `set`, then `list`: the imported entry survives). **Open:** `wsecret-core`/`wsecret-app` are still unguarded (`§7` fix 6, `Store::insert_new`); a `.1pux` is no longer a route, a `wsecret-app` write still is. |

Not fixed in this session, deliberately: everything else in §1, including the two
HIGHs, `IP-5`/`IP-7`/`IP-8` and the session/crypto batches, which belong to the other
work items. `IP-2`'s *streaming* suggestion was **not** taken: the ceiling bounds the
amplification (the residual is now ~2–3× the ceiling while the JSON tree lives), and a
streaming parser over a hostile stream is a new parser in the one place where a bug is
a secret leak. That is recorded as a residual in D33 rather than silently dropped.

### 8.1 Store core + logon helper (round 5 fix session, `DEVIATIONS.md` **D35**)

Six ids landed together: `CS-2`, `CS-3`, `CS-4` in `crates/wsecret-core`,
`SA-2`, `SA-6`, `SA-9` in `crates/wsecret-session`. No store format byte, KDF
parameter, golden value, agent wire format or clipboard policy changed, and no
`wsecret-app`/`-cli`/`-import`/`-ops` source was edited.

| id | status | evidence |
|---|---|---|
| **CS-2** | **FIXED** (write path), **residual is a format statement** | `Store` owns a private `Syncer`; the header (`Store::create`) and every block (`write_entry_at`: `insert`/`replace`/`replace_at`/`remove`) are followed by `sync_all` **while the block lock is held** and **before** the call returns `Ok`. A failed barrier is the new `wsecret_core::Error::SyncFailed(io::Error)` ("the write reached the store but could not be flushed to disk, so a power loss may still lose it"), and `create` deletes the file when the header write or its flush fails, so a failed `init` no longer leaves a 0-byte store. The seam is `Store::create_with_syncer` + the private `Syncer`/`SyncPoint` pair. Tests: `cs2_the_header_and_every_block_are_flushed`, `cs2_a_failed_flush_is_reported_and_the_entry_is_still_there`, `cs2_a_store_whose_header_cannot_be_flushed_is_not_left_behind`. **Not fixable without a format change:** `replace`/`remove` overwrite in place, so a crash mid-write still destroys the old entry; a flush cannot make an overwrite atomic, and §6 forbids a new layout/journal. Recorded in D35. |
| **CS-3** | **FIXED** | `hmac_sha1`'s two padded keys, `sha1`'s `u32` state and padded `tail` block, `compress`'s 80-word schedule, the inner hash and the digest are all `Zeroizing` (a new `Zeroize for [u32; N]` → `sys::memzero_u32`, the volatile loop, `unsafe` only where `sys` already is), so the wipe happens on every return path instead of at one hand-written place. Tests: `totp::tests::cs3_the_seed_lives_only_in_zeroizing_working_buffers` (structure pin plus the RFC 4226/6238 and FIPS values), `zeroize::tests::cs3_the_working_words_of_sha1_are_wiped`. The **golden TOTP tests were not edited** and still pass byte for byte. |
| **CS-4** | **FIXED by wiping, residual documented** | `Vec<u8>`/`Vec<u16>` now wipe `capacity()` bytes — the unused tail through `Vec::spare_capacity_mut` (safe, no `unsafe` in `zeroize.rs`) and then the initialised prefix — and `String` delegates to its byte buffer. The one thing the type cannot reach (a buffer freed by an *earlier reallocation* of a growing `Vec`) is now stated in `zeroize.rs`'s module docs with the rule that fixes it (preallocate; `base32_decode`, the entry encoder and the console reader already do), and the doc example no longer teaches growth. Test: `cs4_the_wipe_covers_the_unused_capacity` (fails on the old `len`-only impl: it asserts the wipe covers `capacity()`). |
| **SA-2** | **FIXED** (startup prompt only) | `main.rs` no longer calls `set_interactive(false)`; `TrayApp::attach` does it **after** `startup_unlock()`, so the passphrase tier can ask on the console/stdin at the one moment that runs before the message loop, and every later unlock still refuses (R3-M-01 kept exactly). `Error::PromptBlocked` now says the truth — one prompt is possible during the startup unlock; restart with `--passphrase` from Windows Terminal or `--enrol-dpapi` — and the old "use the tray's Unlock item" advice (the same blocked path) is gone; `Error::InputClosed` lost its false "a logon helper cannot prompt" claim. Tests: `helper::tests::r5_sa2_the_startup_unlock_may_prompt_and_later_ones_may_not`, `error::tests::r5_sa2_the_blocked_prompt_names_a_path_that_works`. Residual: at a real Explorer logon there is no console, so the tier still needs `--enrol-dpapi`; `docs/RUNBOOK.md`'s trigger row for a workstation unlock still promises "one prompt with the passphrase tier". |
| **SA-6** | **FIXED** (diagnostic, non-fatal) | `sys::startup_warnings(registered, idle_timer)` is the pure rule the `run_window` startup now pipes through `WindowEvents::on_warning`: one line per failure, each naming its consequence (no lock/logoff eviction, or no idle eviction) and each saying the helper keeps running — a permissions/OS quirk is still not "no logon helper at all". Test: `sys::tests::r5_sa6_a_failed_registration_and_timer_are_reported` (0, 1 and 2 lines, the consequence wording, and no secret/path in either). |
| **SA-9** | **FIXED** | A status change refreshes the flyout only when it is created **and visible** (`sys::status_refreshes_panel`, test `r5_sa9_only_a_visible_flyout_is_refreshed_by_a_status_change`); `TrayApp` caches the list per helper generation (`Helper::panel_epoch`, bumped on a real lock/unlock transition and on a key reload), and drops it on the new `WindowEvents::on_panel_shown`/`on_panel_hidden` (a show must see what the CLI wrote; no name survives a hide). Test: `helper::tests::r5_sa9_the_flyout_list_is_cached_per_generation` counts store unlocks (1 per deliberate open, 0 per status refresh). **Not weakened:** the copy gate is untouched and every copy still does its own scoped unlock — D24 forbids holding the store key, so a *secret* is never cached; that residual is design, not a defect. |

### 8.2 The cheap tail of §7 item 10 (`DEVIATIONS.md` **D37**)

Five ids from §7 items 9-10 landed in one session with no behaviour change, no format
byte, no KDF parameter, no agent-wire change and no new dependency. Six did not, and the
reason for each is written down rather than implied: `W-9`/`W-10`/`W-12`/`W-13` live in
`crates/wsecret-app` and `SA-5`/`SA-8` in `crates/wsecret-session`, both owned by a
concurrent session, and `SA-7` bumps `SEALED_VERSION` (an owner-facing re-enrolment) so
it was out of scope by instruction.

| id | status | evidence |
|---|---|---|
| **W-7** | **FIXED** (policy) | `crates/wsecret-ops/src/lib.rs`: crate-root `#![deny(unsafe_code)]` plus one `#[cfg_attr(windows, allow(unsafe_code))]` on each of the two modules that declare Win32 by hand (`clipboard`, `tray_icon`) — the same shape `wsecret-app` uses for `tray`. The `allow` is Windows-only because both `#[cfg(not(windows))] mod platform` stubs contain no `unsafe`; the crate docs gained the `# Safety` section. Verified by a reverted probe: one `unsafe {}` in `store.rs` fails the build with *"usage of an `unsafe` block"* at the new attribute. No line inside the 23 blocks moved. |
| **CS-7** | **FIXED** (all four sites) | `zeroize.rs`: `String::zeroize` delegates to a private `wipe_string_bytes` that returns the wiped buffer, so `cs7_the_string_wipe_is_observed_not_assumed` can assert the *bytes* — the old `s.is_empty()` was true for any implementation (it is moved out) and stayed green with the wipe deleted (checked by mutation); the duplicated UTF-16 case is gone. `store.rs::sec_r1_h01_...`: each row names the exact variant *and* its limit (`OpslimitTooSmall(MIN_OPSLIMIT)` for `0`/`1`, `OpslimitTooBig(DEFAULT_MAX_OPSLIMIT)` for the ceiling), so the `opslimit = 0` row can no longer pass on the wrong error; the 500 ms bound stays with an honest comment. `store.rs::scanning_1000_entries_is_fast`: the `< 1 ms` round trip is now gated on `!cfg!(debug_assertions)` like its three neighbours. `tests/upstream_fixture.rs`: the C-written TOTP entry is pinned to `996554`, not to `len() == 6` — see the correction below. |
| **IP-5** | **FIXED** (three sites; the fourth was already saturating) | `crates/wsecret-import/src/zip.rs`: a private `end_of(at, len) -> Result<usize, Error>` (`checked_add` → `Error::BadDirectory("offset overflow")`) builds the ZIP64 EOCD window (`record_at + 56`), the local-header window (`start + 30`) and the member data start (`start + 30 + name_len + extra_len`); the module docs state the rule. Test `ip5_a_hostile_zip64_offset_is_an_error_not_a_panic` builds both hostile shapes by hand and asserts the typed refusal, plus a readable offset and a merely wrong offset through the same fixtures; restoring `+` makes it panic with *"attempt to add with overflow"* (checked by mutation). |
| **IP-7** | **FIXED** | `pux.rs::unique_name` returns `Option<String>` and is bounded by the **pool** (`used.len() + 2`) instead of `2..10_000`, so among `base-2` … `base-(n+1)` one name is provably free and the loop cannot spin; `None` (unreachable for a finite plan) makes `push` report a skip instead of writing a duplicate name. Suffixing, the `KEY_MAX` head clamp and the UTF-8-boundary cut are unchanged, so every name that fit before is byte-identical. Test `ip7_a_name_is_never_reused_when_the_suffixes_run_out` pre-fills `base` + `-2` … `-9999` and asserts the next two names are `-10000`/`-10001` (the old code returned the bare base). |
| **CS-8** | **FIXED** (test half; residual stated) | New `crates/hydrogen-sys/tests/signatures.rs`: each of the seven declarations is coerced at compile time to the exact `unsafe extern "C" fn(..)` type its C prototype dictates (verified by mutating `msg_id: u64` → `u32`, which stops the build), the vendored `hydrogen.h` is matched prototype-by-prototype after whitespace normalisation (verified by renaming a parameter in the header), and the ABI facts are exercised against the real library: `bool` is 1 byte and `hydro_equal` returns exactly 0/1, `hydro_secretbox_decrypt` returns exactly `-1` on a MAC failure and on a short ciphertext, `hydro_pwhash_deterministic` accepts the `memlimit = 0`/`threads = 1` parameters this crate passes, and both `void` functions write their buffers. The extern items became `pub` behind a `#[doc(hidden)] pub mod ffi` documented as "not an API"; no prototype changed. **Open:** `assert_eq!(rc, 0, ...)` in the wrappers is still an `assert!`-based panic (unreachable: `impl/secretbox.h`, `impl/pwhash.h`), because turning it into `Result` is an API change in the crate `PROJECT.md` forbids editing without review. |
| **W-9**, **W-10**, **W-12**, **W-13** | **NOT DONE** — owner conflict | All four are in `crates/wsecret-app` (`tray.rs`, `sys.rs`, `ui/shell.rs`), which another session owns. `W-10`'s missing `plain.pb_data` null check is the one with a real invariant behind it and should go first; `W-12` still needs the §5 item 6 experiment before it is "fixed". |
| **SA-5**, **SA-8** | **NOT DONE** — owner conflict | Both are in `crates/wsecret-session` (`unlock.rs`, `sys.rs`), same reason. `SA-5` needs a decision (compare `block_count()` in *both* tiers and surface it in the flyout), not a mechanical edit. |
| **SA-7** | **NOT DONE** — out of scope by instruction | Adding DPAPI entropy/description bumps `SEALED_VERSION` and forces every existing installation to re-enrol (`--enrol-dpapi`); that is an owner-facing migration, not a cheap tail item. |

**Audit correction (CS-7).** `SEC-R5-crypto-store.md` asks for the fixture's TOTP code to be
pinned to `287082`. That is RFC 6238's t = 59 value for the RFC's own ASCII seed
`12345678901234567890`; the entry named `totp32/github` decodes to `Hello!` + `de ad be ef`
(asserted three lines above in the same test), whose code at t = 59 s is **996554**.
Pinning `287082` would have failed the suite against a correct implementation. `totp.rs`
keeps `287082` where it belongs (`totp_at(RFC_SECRET, 59, 6)`) and that test was not
touched. `996554` was re-derived independently (RFC 6238 dynamic truncation of
`HMAC-SHA1(key, 0x0000000000000001)`) before it was written into the test.

**Audit correction (IP-5).** The fourth site named in the finding (`count.max(1) * 2 + 1`)
was already `saturating_mul`/`saturating_add` from the IP-2 work, so only three sites
needed `checked_*`.

### 8.3 The rest of the cheap tail closed (`DEVIATIONS.md` **D38**)

The final-verifier session took the six §8.2 rows that were merely *unowned* and closed five of them;
the sixth (`SA-7`) is out of scope by instruction. No behaviour outside these five sites changed, and
the three gates are green (`617 passed`, clippy `-D warnings`, fmt).

| id | status | evidence |
|---|---|---|
| **W-9** | **FIXED** | `app/src/tray.rs`: the right-click popup is owned by the **main window** (a message-only window can never be the foreground window, so `TrackPopupMenu` never dismissed on a click-away) and `WM_NULL` is posted after it; the tray `HICON` is destroyed on `WM_DESTROY` and the caption `HICON` is created once per process instead of per call. Test: `tray::tests::the_menu_is_owned_by_the_real_window_and_only_falls_back_to_the_tray`. |
| **W-10** | **FIXED** | `app/src/sys.rs`: `dpapi_roundtrip_ok`'s plaintext is null-checked before `from_raw_parts`, wiped before `LocalFree`, and the UTF-8 probe copy on the stack is wiped too. The null branch is a guard (it needs a broken DPAPI to reach), the wipe is the change that runs on every smoke start. |
| **W-12** | **FIXED** (re-verify, not re-apply-once) | `ui/shell.rs::recheck_capture` re-runs `sys::exclude_from_capture` (apply + read back) **before every unlock**, so a re-created WinUI `HWND` cannot be vouched for by the start-up answer; a failure refuses the unlock. Test: `ui::shell::tests::r5_w12_the_capture_exclusion_is_reverified_before_a_later_unlock`. **Open:** the §5 item 6 experiment (is the `HWND` ever re-created?) still needs a theme/DPI change mid-run; the fix is correct either way. |
| **W-13** | **FIXED** | `app/src/tray.rs`: the 32-bit `Set/GetWindowLongPtrW` stubs returned 0 regardless of their arguments, so `GWLP_USERDATA` read back as 0 and `toggle()` silently no-opped on a 32-bit build; they now call the real `SetWindowLongW`/`GetWindowLongW` exports (what the SDK macro does). No test can run on this 64-bit host — the stub was dead code here, so it is deleted rather than tested, and the 32-bit arm was type-checked separately. |
| **SA-5** | **FIXED** (both tiers agree on `block_count`) | `session/src/unlock.rs::key_opens_the_store` is one rule for both tiers: a store with entry blocks must yield a decryptable block, a header-only store cannot confirm any key, so it is accepted. The passphrase tier maps failure to `WrongPassphrase` (an empty store is no longer "wrong passphrase", so `--enrol-dpapi` on a fresh store works), and the DPAPI tier now runs the same check and reports `SealedBlob("it does not open any entry in this store; run --enrol-dpapi again")` — the R4-05 alarm it was missing. Tests: `sa5_an_empty_store_is_not_a_wrong_passphrase`, `sa5_the_dpapi_tier_refuses_a_sealed_key_that_opens_nothing`. |
| **SA-8** | **FIXED** | `session/src/machine.rs::accept_session_notification` takes `own_session: Option<u32>`; `sys::window_proc` no longer maps a failed `ProcessIdToSessionId` to `0` (which a forged `lParam = 0` matched). An unconfirmable notification is refused for an unlock and still accepted for an eviction (a real lock must never be dropped). Test: `machine::tests::sa8_an_unknown_own_session_never_confirms_an_unlock`. |
| **SA-7** | **NOT DONE** — out of scope by instruction | DPAPI entropy/description bumps `SEALED_VERSION` and forces a re-enrolment; an owner-facing migration, unchanged from §8.2. |
