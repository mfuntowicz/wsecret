# SEC-R5 — cryptography + store-format audit of `wsecret-core`

**Scope:** `crates/wsecret-core` (`format`, `entry`, `key`, `name`, `totp`, `store`, `zeroize`,
`error`, `sys`) and its use of `crates/hydrogen-sys`. No code changed, no git command, no new
dependency, no fuzz campaign; only the tests' own `%TEMP%` fixtures. **Method:** read every line of
those modules plus the vendored C they call (`impl/{core,secretbox,pwhash}.h`), diffed store/TOTP
semantics against `upstream/secret.c`, ran `cargo test -p wsecret-core` (108 unit + 4 integration + 2
doc, green) and `cargo test -p hydrogen-sys` (6, green). Attacker model: hostile **store file**
(crafted header, huge `opslimit`, garbage/duplicated/truncated blocks, absurd sizes), hostile **import**
file, same-user memory reader.

**Counts: 0 Critical · 0 High · 1 Medium · 6 Low · 2 Info (9).** No route to plaintext, no block
forgery, no downgrade below upstream's `opslimit` floor; residuals are the documented parity-forced ones.

---

## CS-1 — `DELETED:` is a live name in core, so a stored secret can be silently destroyed — **MEDIUM**
`name.rs:26` (`validate` accepts any byte > `' '`), `store.rs:326-336` (`insert` reuses `scan.deleted`),
`store.rs:477-479` (any `DELETED:`-prefixed entry is a free slot), `entry.rs:67,143,76`.

**Wrong:** core never reserves the tombstone namespace. `Entry::new(b"DELETED:x", …)` is legal (a test
builds one) and the next `Store::insert` overwrites that slot whatever its own name. The R4-09 fix
landed in one front end only, and only for `set`/`new` (`wsecret-cli/src/commands.rs:163-171`).
**Exploit:** the app writes via `wsecret-app/src/vault.rs:432-455` (`validate_new_name` →
`name::validate_str` → `Store::insert`) and `import` via `commands.rs:541` — both unguarded.
`wsecret-import`'s `sanitize` (`pux.rs:609`) keeps `:`, so a hostile `.1pux` whose vault is named
`DELETED:` yields such names; two such items overwrite each other and *any* later write silently kills
the survivor (listed, then gone, exit 0). **Fix:** make it a format rule — `Store::insert_new` rejects
`is_deleted()` names, tombstones only via a private `write_tombstone`, decode stays permissive.
**Confidence:** high (read end to end; no test covers it).

## CS-2 — no durability barrier: a crash can destroy the old *and* the new secret — **LOW**
`store.rs:442-462` (`write_entry_at` = `write_all` then return), `store.rs:150-176` (`create` writes the
header with no `sync_all` and no cleanup on failure).

**Wrong:** nothing calls `sync_all`/`FlushFileBuffers` on the store — the tree's other two calls
(`wsecret-cli/src/ssh.rs:400` for a PEM, `wsecret-session/src/sys.rs:724` for the DPAPI blob) both
fsync — and `replace*` overwrites a block in place.
**Failure:** power loss during `renew`/`update` can persist neither version; the torn block fails the
MAC and is skipped by design (`store.rs:502-540`), so the entry vanishes with exit 0. A crash between
`CREATE_NEW` and the header write leaves a 0-byte file that `init` calls "already exists" and `open`
calls "truncated". **Fix:** `sync_all()` after each block and the header; delete the file on a failed
header write. **Confidence:** high (read + `grep`); the crash is reasoned, not executed.

## CS-3 — the TOTP seed still survives on the stack after the R1 L-03 fix — **LOW**
`totp.rs:177-201` (`hmac_sha1` wipes only `inner_key`/`outer_key`), `totp.rs:204-233` (`sha1`'s `state`,
`tail`), `totp.rs:236-244` (`compress`'s `w[0..16]`).

**Wrong:** `sha1(&inner)` copies the padded key verbatim into `compress`'s `w[0..16]` (and key-derived
words into `state`/`tail`); none is wiped, so `totp.rs:198-199` removes one copy and leaves two.
**Failure:** a same-user memory reader in the µs window — or later, since nothing overwrites that stack
region — recovers the 2FA seed the helper is rendering a code for (not a store-key path).
**Fix:** `memzero` `w`, `tail`, `state`, `digest` at the end of `sha1`/`compress`.
**Confidence:** high for the bytes (read); medium for compiler stack lifetime.

## CS-4 — `Zeroizing` wipes `len`, not `capacity`: the trait is the hazard, not its users — **LOW**
`zeroize.rs:30-34` (`Vec<u8>`), `:36-44` (`Vec<u16>`), `:46-53` (`String`).

**Wrong:** each impl wipes `len` bytes only, so (a) a `Zeroizing<Vec<u8>>` grown by `push` frees previous
unwiped buffers per reallocation, (b) any shrink (`truncate`) leaves the tail. Core is clean today (all
buffers exact-capacity or tail-wiped before `truncate`; `base32_decode`'s capacity is asserted) but the
type invites R1 L-02 again — `Zeroizing<String>` already holds a *secret* at
`wsecret-session/src/helper.rs:419`. **Fix:** wipe `capacity()` bytes (`spare_capacity_mut`).
**Confidence:** high (API contract); session reachability unproven.

## CS-5 — name validation lets `0x7F`, UTF-8 C1 controls and non-UTF-8 names through — **LOW**
`name.rs:26-38` (only `b <= b' '` refused), `wsecret-cli/src/commands.rs:251-253` (names printed raw),
`wsecret-app/src/vault.rs:154` + `wsecret-ops/src/store.rs:46` (`from_utf8_lossy`).

**Wrong:** upstream's rule permits `DEL` (0x7F), UTF-8-encoded C1 (`U+0080..U+009F`, e.g. `C2 9B`) and
arbitrary invalid UTF-8 in a key name; `list` emits them verbatim, everything else folds them lossily.
**Failure:** (a) a hostile `.1pux`/foreign store can put an 8-bit CSI or `DEL` into a name printed to a
non-Windows terminal (dev/WSL builds) — terminal injection; (b) two byte-distinct names can display
identically after folding. `0x0A`/`0x1B` cannot get through (both `<= ' '`), so no forged output line —
hence LOW. **Fix:** reject `0x7F` + C1 and require UTF-8 on the *create* path only; escape names in
`list`/UI. **Confidence:** medium.

## CS-6 — the KDF guard is opt-in; `Store::unlock` itself is unbounded — **LOW (latent H-01)**
`store.rs:266-268` (`unlock` derives with `header.opslimit()` unconditionally), `format.rs:127-171`
(budget is policy only), crate docs `lib.rs:9-15` (the documented usage is the *unguarded* call).

**Wrong:** D13 keeps the parser ceiling-free, so only each caller's `check_kdf_budget`/`open_with_limit`
stands between a `2^64-1` header and a permanent wedge. All three in-tree binaries call it
(`wsecret-cli/src/lib.rs:267-278`, `wsecret-app/src/vault.rs:78-85`,
`wsecret-session/src/helper.rs:413`), so nothing is live — but the safe path is not the default path and
the crate example teaches the unsafe one. **Failure:** any new front end/example following the docs
re-opens R1 H-01 exactly. **Fix:** `unlock(&self, pass, budget: Option<Duration>) -> Result<StoreKey>`
defaulting to `DEFAULT_KDF_BUDGET`, so a caller can only lower the bound explicitly. **Confidence:** high.

## CS-7 — four tests do not assert what their names/comments claim — **LOW**
`zeroize.rs:128-152`: for `String` it asserts only `s.is_empty()` (true for *any* impl because of
`mem::take`), so the wipe is never observed; the UTF-16 case is duplicated verbatim (138-146); nothing
covers `capacity > len`. `store.rs:728-751`: asserts `elapsed < 500 ms`, but `open_with_limit` never
derives, so the timing half is vacuous, and `OpslimitTooBig(_) | OpslimitTooSmall(_)` lets the
`opslimit = 0` row pass on the wrong variant. `tests/upstream_fixture.rs:120`: for the C-written TOTP
entry (time pinned to 59 ⇒ code `287082`) it asserts only `format_code(code).len() == 6`, so a TOTP
returning 0 would pass. `store.rs:1650`: the `< 1 ms` assert is unconditional although the comment above
says "only release is held to it". **Fix:** assert the wiped bytes; `==` on the exact variant; pin
`287082`; gate on `!cfg!(debug_assertions)`. **Confidence:** high (read + tests run).

## CS-8 — `hydrogen-sys` documents a prototype check that does not exist; its panics dodge the lint — **INFO**
`crates/hydrogen-sys/src/lib.rs:9` claims the `extern` decls are "checked in `tests/signatures.rs`";
that crate has no `tests/` directory. The decls are correct as written (against
`hydrogen.h:44,54,99,103,276,306,310`; `bool hydro_equal` is safe because `impl/core.h:124-137` returns
exactly 0/1), but the promised assurance is absent in the crate PROJECT.md forbids editing without
review. `assert_eq!(rc, 0, …)` at `lib.rs:119,208` is an `assert!`-based panic, invisible to the
workspace `clippy::panic`/`unwrap_used` denies (both unreachable today: `impl/secretbox.h:149-172`,
`impl/pwhash.h:73-92`). **Fix:** add the signature test; return `Option`/`Result`. **Confidence:** high.

## CS-9 — the KDF time budget is calibrated to one machine — **INFO**
`format.rs:117` (`KDF_NANOS_PER_ITERATION = 152`) feeds `DEFAULT_KDF_BUDGET = 60 s` (`format.rs:127`),
i.e. ~394 M iterations from one measured constant (D19). On a 3× slower host (old x86, AV sandbox) a
header just under the budget wedges the CLI ~3 minutes, and `Error::OpslimitTooSlow` prints the
extrapolation as fact. It is a hostility bound, not a security property. **Fix:** calibrate once per
process or word the message as an estimate and lower the default. **Confidence:** high (read).

---

## What is solid (do not re-flag)

* **Parity/format:** contexts `MASTER`/`SECRET`/`PASSWD`, `msg_id = 0`, `u64 LE` opslimit, offsets
  0/1/33/41 and the golden KDF value are exact and pinned by `key.rs::store_key_golden_value` **and** by a
  real C-written fixture (`tests/fixtures/upstream.secret`; 3 tests in `tests/upstream_fixture.rs`).
* **Nonces:** `hydro_secretbox_encrypt` draws a fresh 20-byte IV per call and mixes it into the SIV
  (random `iv` at `impl/secretbox.h:187-193`, mixed into the SIV at `:54-95`), so identical plaintexts
  never give identical blocks — **R1 L-07 is a false alarm**. The random filler is still worth keeping:
  it hides the secret length inside the block.
* **474-byte codec bounds are exact:** 472 B secret accepted / 473 B rejected at keylen 1, `slen =
  0xFFFF` rejected, 255-byte key cap both sides, unterminated key rejected, filler never inspected
  (parity), `pos == 476` max, and every byte before the filler is rewritten per write, so a shrinking
  update leaves no stale secret (`entry.rs:76-101`).
* **No reachable panic:** `awk` sweep for `unwrap()/expect(/panic!` over `wsecret-core/src` finds only the
  test-only `testutil.rs`; `EntryRef::decode` is fully checked; `walk`'s bound is
  `for<'a> FnMut(…, Option<EntryRef<'a>>)`, so no borrowed plaintext can outlive the wiped buffer.
* **Constant time:** `hydrogen_sys::equal` for key lookup (`store.rs:482`), `DELETED:` prefix
  (`entry.rs:67,143`), passphrase confirmation (`key.rs:75-85`); MAC compare is `hydro_mem_ct_cmp_u32`
  and the Gimli state is zeroed on failure (`impl/secretbox.h:228-236`).
* **Zeroization that is right:** `StoreKey`, `Entry`, `header.to_block()`, `Entry::encode`, the `pwhash`
  output, both scan buffers, `base32_decode` (preallocated + capacity test),
  `password::generate`/`normalize_to_vec` (tail wiped before `truncate`), `String::zeroize`. Every `Debug`
  redacts. **Errors leak nothing:** no variant carries a key name, secret, ciphertext or length; the only
  attacker-supplied strings are the store *path* (`DevicePath`, §3.7) and the `opslimit`.
* **File discipline:** writes exclusive (`dwShareMode = 0`, `sys.rs:355-366`), readers share only
  `FILE_SHARE_READ` (`sys.rs:380-388`, so no swap/rename mid-scan), `LockFileEx(EXCLUSIVE|
  FAIL_IMMEDIATELY)` covers exactly the 512-byte block with a drop-guard that unlocks on error paths
  (`sys.rs:407-467`), `OVERLAPPED` layout is correct on 64-bit, `append_offset` **cannot overflow** (max
  `2^64-512`, so no "wrap to offset 0" theory), and the DACL is a protected owner/SYSTEM/Admin descriptor
  with a test that reads it back (`sys.rs:590-620`).
* **`opslimit`:** the `< 100` floor in both `Header::parse` and `Store::create` kills the `0`/`1`
  downgrade; the CLI/app budget and the helper's `2^24` ceiling are applied *before* derivation, and
  `--max-opslimit 0` correctly keeps the time budget in force (`wsecret-cli/src/lib.rs:267-278`).
* **No per-entry allocation** is pinned by `tests/no_per_entry_allocation.rs` (allocation counter, 1 vs
  200 entries, `scan_report`, worst-case lookup).
* **TOTP:** SHA-1/HMAC match RFC 2202/4226/6238 KATs; base32 is byte-for-byte upstream (`s_b32` fatal
  outside `A-Z`/`2-7`, `=`/`\n`/NUL terminate, 63 loop bytes + tail = 64, `> 64` prints nothing);
  truncation `(be32 & 0x7fffffff) % 10^6` and `time/30` are upstream's.

## Needs proof (not verified here)

1. End-to-end import PoC for **CS-1** (a `.1pux` with a vault named `DELETED:` reaching `Store::insert`).
2. Whether the CLI console passphrase buffer (`Vec<u16>`) can grow by `push` (capacity > len), which
   would leave prefixes in freed heap and contradict R4-06's "wiped" claim — `wsecret-cli` scope.
3. Reachability of **CS-4** via `wsecret-session/src/helper.rs:419` (`Zeroizing<String>` secret).
4. Whether Windows VT/ConPTY interprets the UTF-8-encoded C1 CSI written by `list` (**CS-5a**).
5. **CS-2** by execution (power-loss ordering) — needs privileged/invasive tooling. `wsecret-ops`/
   `wsecret-session` handling of what core returns (`Entry::secret()` copies) is outside this scope.

## False alarms in the existing documents

* **R1 L-07** ("`msg_id = 0` makes secretbox SIVs deterministic; identical plaintexts yield identical
  blocks, mitigated by random filler") — **wrong**: the SIV is a function of
  `(key, ctx, msg_id, iv, message)` and `hydro_secretbox_encrypt` supplies a fresh random `iv`
  (`impl/secretbox.h:187-196`, `:54-95`).
* **R1 L-01** ("unverified plaintext left in freed heap on MAC failure") — **fixed and stale**:
  `impl/secretbox.h:228-236` zeroes `m` itself, and `secretbox_decrypt_into` zeroes `out` on every error
  path (`hydrogen-sys/src/lib.rs:157-165`); no `m.clear()` remains.
* **R1 M-03** ("store created with an inherited ACL, `sys.rs:89`") — **stale**: `create_new` passes the
  explicit SDDL (`sys.rs:102-121,355-366`) and the DACL test reads it back.
* **R1 L-02** is fixed *and* pinned; **R1 L-03** is only half fixed (see **CS-3**).
* **`hydrogen-sys/src/lib.rs:9`** claims a `tests/signatures.rs` that does not exist (see **CS-8**).
