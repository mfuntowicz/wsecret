# REVIEW-R1 — correctness + parity review of `wsecret-core` and `wsecret-ssh`

Reviewer role: CORRECTNESS + PARITY (no code changed, no git used).
Scope: `crates/wsecret-core/src/*.rs`, `crates/wsecret-ssh/src/*.rs` (+ `src/sys/*`) at HEAD 25621b1.
Reference: `upstream/secret.c` (all 828 lines) and `upstream/argz/argz.c` (all 294 lines), read in full.
Note: a parallel agent added `crates/wsecret-cli` to the workspace *during* this review; it is out of
scope here, but it is the consumer of the API gap in R1-1, which is why that finding is ranked high.
`crates/hydrogen-sys` is frozen; noted only where its API shapes core behaviour (R1-4, N1).

---

## (a) Verdict

**FIX-FIRST**

The format and crypto parity work is genuinely strong — I cross-checked every offset, the
`2 + 474` arithmetic, endianness, contexts and msg_id against `secret.c` and found no format bug,
and all suites pass clean. But there is one API gap that makes a documented parity command
(`update KEY [NEWKEY]`) impossible to implement (`R1-1`), one line-by-line TOTP divergence
(`R1-2`), and no test that would catch an interop-breaking constant (`R1-3`). None corrupts data
today; all three will silently produce wrong behaviour once the CLI hard-codes around them.

Finding counts: **0 BLOCKER · 4 MAJOR · 7 MINOR · 5 NIT**.

---

## (b) Findings

### BLOCKER

None.

### MAJOR

**R1-1 — `Store::replace` cannot rename; `update KEY NEWKEY` parity is unreachable from the API.**
`crates/wsecret-core/src/store.rs:222-228`
```rust
pub fn replace(&mut self, key: &StoreKey, entry: &Entry) -> Result<()> {
    ...
    let (offset, _) = self
        .scan(key, Some(entry.key()))?          // <-- looks up the NEW name
        .found
        .ok_or(Error::SecretNotFound)?;
```
Upstream `s_do` (update, op = 0) looks the entry up by `argv[1]` (OLD key), seeks back to *that
block* (`secret.c:351-356`), and `s_set_secret(fd, argv[argc-1], …)` overwrites it with the entry
under `argv[argc-1]` (NEW key) — an in-place rename with no tombstone (`secret.c:299-305`,
`s_do` at `secret.c:379-382`). With the current API a caller must emulate this as
`remove(old)` + `insert(new)`, which differs observably: `remove` leaves a `DELETED:OLD` tombstone
that `list` prints (upstream prints only `NEWKEY`), and `insert` reuses the **first** `DELETED:`
slot in the file, which may not be the old entry's slot. It also cannot express upstream's quirk
that `update KEY NEWKEY` succeeds even when `NEWKEY` already exists (creating a duplicate) —
`insert` would return `SecretExists`. PROJECT.md §5 lists `update KEY [NEWKEY]` as **P**.
Why it matters: the CLI crate is being written against this API right now and will bake in the
wrong semantics.
Minimal fix: add `Store::replace_at(&mut self, key: &StoreKey, old_name: &[u8], entry: &Entry)`
that scans for `old_name` and writes `entry` at that offset (keeping `replace` as the same-name
case), plus one test asserting rename-in-place keeps the file size and leaves no tombstone.

**R1-2 — TOTP base32: our output cap is 63 bytes, upstream's is 64; 101–102-char base32 secrets diverge.**
`crates/wsecret-core/src/totp.rs:31,121-131` vs `secret.c:617-646` (`s_totp32`).
Upstream:
```c
if (outlen == sizeof(out) - 1) s_fatal("TOTP too big");   /* loop check: fatal at 63 */
...
if (bits) out[outlen++] = (buf << (8 - bits)) & 0xFF;     /* tail: NO check, writes out[63] */
s_totp(out, outlen);                                      /* s_totp accepts len == 64 */
```
so a base32 input of 101 or 102 valid chars (63 loop bytes + 1 tail byte → 64-byte key) produces a
printed code upstream. Ours:
```rust
if bits > 0 {
    if out.len() >= BASE32_OUT_MAX {          // 63 → error
        return Err(Error::TotpTooBig);
    }
```
returns `Err(TotpTooBig)` — and `base32_size_limit` (totp.rs:426-432) pins exactly this divergence
(101 `A`s → error). The loop-boundary behaviour is identical; only the tail differs.
Why it matters: a Linux-written store with a long `totp32` secret shows a code upstream and a
`Fatal`-style error here — a silent parity break driven by an untrusted store file. Trigger is
narrow (only 101–102-char inputs), but it is exactly the "off-by-one against secret.c" class.
Minimal fix: allow the tail byte (`BASE32_OUT_MAX = 64`, or drop the tail check to mirror
`out[64]` capacity and `s_totp`'s `len > 64` refusal), and fix the module doc (see R1-10).

**R1-3 — No C-produced fixture: a wrong ctx/msg_id would pass every test.**
`crates/wsecret-core/src/store.rs:463` (`write_fixture`) and `:924` (`hand_built_upstream_fixture_parses`).
The "upstream fixture" is encrypted by the same Rust code path it then reads
(`Entry::encode` + `hydrogen_sys::secretbox_encrypt` with `CTX_SECRET`/`SECRETBOX_MSG_ID` taken
from the same constants under test). If `CTX_SECRET` were `*b"SECRETS\0"`, or `SECRETBOX_MSG_ID`
were 1, every test stays green — including the golden-value test, which pins only the **pwhash**
path (`ctx "MASTER"`), not the secretbox path. `docs/WINDOWS-MAPPING.md` §8 explicitly requires
"C(Linux, WSL) writes a store → Rust opens it"; `find` shows zero committed fixtures.
Why it matters: the §1 contract is "a `wsecret` store must open in the upstream Linux binary and
vice versa" — nothing currently proves either direction against real upstream bytes.
Minimal fix: generate once with the upstream binary (WSL) a store containing ≥2 known entries
(master, opslimit, passphrase, key, secret all fixed), commit it as `crates/wsecret-core/tests/fixtures/upstream.secret`
with the expected plaintexts, and add a test that opens it read-only. One-directional, as
WINDOWS-MAPPING §0.4 already explains (ciphertext is not reproducible).

**R1-4 — Contract §4 "No `Vec` churn per entry when scanning" is violated: 3 heap allocations per scanned entry.**
`crates/wsecret-core/src/store.rs:415-425` (`decrypt_block`), `crates/wsecret-core/src/entry.rs:100-131` (`decode`).
The 512-byte ciphertext buffer *is* reused (good), but per entry we allocate:
1. the 476-byte plaintext `Vec` from `hydrogen_sys::secretbox_decrypt` (its API has no
   "decrypt into" form — noted in the code comment),
2. `Zeroizing::new(key.to_vec())`,
3. `Zeroizing::new(secret.to_vec())`,
plus a `memzero` per entry and a `clone()` of the found entry in `scan`. PROJECT.md §4: "No `Vec`
churn per entry when scanning; reuse one 512-byte buffer"; the core agent's own brief said "no
per-entry Vec". Measured cost is fine (10.4 ms/1000 entries), so this is a letter-of-contract and
hygiene finding (heap churn keeps plaintext copies alive longer than needed), not a perf bug.
Minimal fix: decode into a borrowed view (`EntryRef<'_>` borrowing the decrypted block) for
`walk`/`list`, materialising `Entry` only for `find`; optionally add `secretbox_decrypt_into`
to `hydrogen-sys` (frozen crate → needs its review gate).

### MINOR

**R1-5 — Decryptable-but-malformed entries are silently skipped, conflated with undecryptable ones.**
`crates/wsecret-core/src/store.rs:422` — `let entry = Entry::decode(&plain).ok();`.
`Entry::decode` rejects stored keys that fail `name::validate` and out-of-range `slen`; upstream's
`list` instead **fatals** on such names (`s_print_keys` → `s_keylen` → `s_fatal`,
`secret.c:232-240`) and `show` would return the entry (trusting `slen`, which over-reads — an
upstream bug we rightly don't copy). So on a hostile store: upstream `list` exits 1, we print a
shorter list with no indication anything was hidden. PROJECT.md only sanctions *silent skip for
undecryptable* entries; a successfully decrypted entry is user data. Why it matters: silent data
hiding is the "corrupt entry vs I/O failure" confusion the review brief warns about, in the
corrupt-vs-undecryptable flavour. Minimal fix: count decode failures in `walk` and expose
`Store::scan_report()` (e.g. `corrupt: usize`) so the CLI can say "N entries unreadable"; keep
skipping them (matches "no whole-file integrity").

**R1-6 — Concurrent writers fail with `StoreLocked` instead of serialising like upstream, and the deviation is not in `docs/DEVIATIONS.md`.**
`crates/wsecret-core/src/sys.rs` (`open_rw` = `CreateFileW(.., dwShareMode = 0, ..)`).
Upstream serialises *per 512-byte entry* (`fcntl F_SETLK`), so two concurrent `set`s on distinct
keys both persist; here the second process cannot even open the file while the first holds it.
PROJECT.md §3.8 mandates "no sharing for writes", so the implementation is contract-compliant — but
PROJECT.md §1 requires drift to be recorded in `docs/DEVIATIONS.md` (D1–D9 do not mention it), and
`docs/WINDOWS-MAPPING.md` §8 still promises "two concurrent `set` on distinct keys both persist".
Also a concurrent *reader* (`list`) fails to open during a write, stronger than the §2.4 text.
Minimal fix: add a D10 to DEVIATIONS.md and correct the §8 matrix row ("second writer gets a
clear 'store is busy' error"); ensure the CLI renders `Error::StoreLocked` actionably.

**R1-7 — Torn-trailing-block recovery diverges from upstream (deliberate improvement, undocumented).**
`crates/wsecret-core/src/store.rs:274-279` (`append_offset`) writes at the end of the last *whole*
block, overwriting a torn tail; upstream appends at EOF after a short read (`s_get_secret`'s scan
loop leaves the fd past the torn bytes), which desynchronises the 512-byte grid. Ours is the
better behaviour, but it is observable drift and the module doc claims parity. Minimal fix: one
paragraph in DEVIATIONS.md ("crash-recovery: wsecret repairs the block grid, upstream desyncs").

**R1-8 — Private-key bytes sit in un-wiped `String`s in `wsecret-ssh`.**
`crates/wsecret-ssh/src/key.rs:178` (`let body = b64_encode(&container);` — base64 of the private
key, dropped without wiping; only `container`/`private_section` are wiped) and `key.rs:379-385`
(`decode_armor`'s base64 `body: String` is dropped un-wiped). The `pem` return value is documented
as caller-owned, fine; these two are internals we control. Minimal fix: `body.as_mut_vec().fill(0)`
style wipe before drop (or build in `Zeroizing<String>`-equivalent); low sensitivity (it is an
encoded copy of bytes that also live in `private_blob`), but §3.2 says secret buffers are zeroized.

**R1-9 — `SshKey`'s public fields let a caller push an inconsistent pub/priv pair into the agent.**
`crates/wsecret-ssh/src/agent.rs:226-231` — `add_identity_with` checks only
`key.public_key()` (ktype match). `SshKey` is intentionally fields-public (`key.rs:56-64`), but
nothing checks `private_blob[32..] == public_key`, which `parse_container` and `generate_ed25519`
both maintain. The agent will accept the key and every signature with it will be invalid — a
confusing failure two layers away. Minimal fix: a `SshKey::validate(&self) -> Result<()>`
(embedding + ktype checks, reuse `parse_container`'s assertions) called at the top of
`add_identity_with`.

**R1-10 — TOTP module doc is factually wrong about upstream's limit.**
`crates/wsecret-core/src/totp.rs:14`: "a base32 secret may decode to at most 63 bytes" — upstream's
effective limit is 64 (`s_totp(out, 64)` passes its `len > 64` check). Fix together with R1-2.

**R1-11 — Two upstream behaviours the CLI must reproduce are not packaged in core (risk while wsecret-cli is being written).**
(1) `update KEY` + empty stdin is a no-op `exit(0)`; `update KEY NEWKEY` + empty stdin copies the
old secret (length from `slen`) under `NEWKEY` (`secret.c:379-383`: `if (!len && old && argc == 3)`).
Note upstream reads the old length from `s.entry.slen` **unchecked** (`memcpy(secret, old, len)`
overflows `secret[512]` on a corrupt store — do not copy that; clamp to the decoded secret).
(2) The "No secrets stored with this passphrase… retype it to confirm" flow
(`secret.c:325-337`) fires exactly when zero entries decrypt; it is expressible via
`store.count(&key) == 0` + `key::confirm`, but no API bundles it. Minimal fix: document both in
`wsecret-core` crate docs (or add `Store::any_decryptable()` + a `confirm_if_empty` helper) and
flag them to the CLI agent.

### NIT

**N1** — `crates/hydrogen-sys/src/lib.rs:142`: on decrypt failure `m.clear()` drops the `Vec`
without wiping. The residue is keystream garbage under a wrong key, not secret material, and the
crate is frozen — note only.

**N2** — `crates/wsecret-core/src/totp.rs` `unix_now` returns 0 before 1970; upstream casts
`time(NULL)` to `u64` (garbage-but-printing). Irrelevant in practice.

**N3** — `Entry::new(b"k", b"")` permits zero-length secrets; the upstream CLI can never create
one (`s_do` exits 0 on empty input) but does round-trip them. Harmless; document as accepted.

**N4** — First-slot reuse with *multiple* `DELETED:` tombstones is only tested with one tombstone
(`remove_marks_deleted_and_the_slot_is_reused`, store.rs). Add a two-tombstone ordering test to
pin "first" (`out.deleted.is_none()` at store.rs:313).

**N5** — `crates/wsecret-ssh/src/sys/windows.rs` `Pipe::read` polls `PeekNamedPipe` in a 1 ms
sleep loop; under a slow agent this burns negligible CPU but each `read` call re-peeks — fine as
is, just noting the chosen design over overlapped I/O is documented, not accidental.

---

## (c) What is genuinely good

* **Format parity is exact.** I re-derived every byte from `secret.c`: header `version@0`,
  `master@[1..33]`, `opslimit u64 LE@[33..41]`, zero tail (`format.rs:120-135` +
  `header_offsets_are_exact`); entry plaintext `slen u16 LE@[0..2]`, key, NUL, secret, random
  filler to 476 with the `sizeof(s.entry.msg) == 474` arithmetic (`entry.rs:71-92`) — including
  the check `key.len() + secret.len() + 1 <= 474` matching `len + slen + 1 > sizeof(s.entry.msg)`.
  Contexts `MASTER\0\0/SECRET\0\0/PASSWD\0\0`, `msg_id = 0`, `pwhash(32, pass, ctx, master,
  opslimit, memlimit 0, threads 1)` — all match, and the C-derived golden
  `8bf57b3e…022af96` is pinned in both `hydrogen-sys` and `wsecret-core`.
* **Behavioural quirks preserved on purpose:** the `DELETED:` *8-byte prefix* compare (so a user
  key `DELETED:foo` is reusable-slot material, `entry.rs:60-66` + `deleted_prefix_is_recognised`);
  `s_keylen`'s signed-char subtlety (bytes `0x80..0xff` accepted, `name.rs` tests it explicitly);
  the `b < 188` / `'!' + b%94` / stop-at-25 mapping with regression pins for the <25-char `pass`
  quirk (`password.rs`); `totp32`-before-`totp` substring selection incl. case sensitivity
  (`totp.rs::kind_for_name`); base32 terminators `NUL/=/\n` and tail-bit zero padding.
* **Untrusted-input handling in core is sound:** `slen` via `checked_add` bounded by the 474-byte
  area (no overflow, no OOB, no panic — `entry.rs:112-118`), missing NUL rejected, wrong-size
  blocks rejected, and the ssh `proto` parser is exemplary: bounds-checked `Reader`, count
  sanity-limits with *pre-allocation* capacity checks (`decode_identities`), truncation-fuzz test
  (`every_truncation_is_a_typed_error`), 1 MiB frame cap before allocating.
* **Secret hygiene:** `Debug` redacted on `Entry`, `StoreKey`, `Header`, `Zeroizing`, `SshKey`;
  errors carry no key names (test `messages_never_mention_key_material`); `hydro_equal` used for
  key/`DELETED:` comparisons; found-entry plaintext wiped after scan (`decrypt_block` memzeros);
  `Drop` wipes `SshKey::private_blob`.
* **File discipline:** byte-range `LockFileEx` guard covering exactly the written block, released
  on every path (`sys.rs` `RangeLock`), `create_new` for `init`, `read_block` retries partial reads
  and `Interrupted`, torn tails never desynchronise the grid.
* **Test quality where it counts:** RFC 2202/4226/6238 vectors for SHA-1/HMAC/HOTP/TOTP (real
  external pins, not self-referential); `add_identity_wire_bytes_for_a_fixed_key` prints
  byte-exact wire output a reviewer can diff against `PROTOCOL.agent`; wrong-passphrase-skips,
  corrupt-block-skips, duplicate-insert, slot-reuse and size-boundary tests are all present and
  assert the right things. The live-agent test ran here and cleaned up after itself.

---

## (d) Commands and measured output

All run on this machine (Windows 11, cargo 1.99.1). A parallel agent was building `wsecret-cli`
in the same target dir ("Blocking waiting for file lock" appeared once); results below are from
runs where the whole workspace compiled clean.

```
$ cargo test --workspace
hydrogen-sys        5 passed, 0 failed
wsecret-cli*       64 + 10 passed, 0 failed   (* in-progress parallel crate, out of scope)
wsecret-core       89 passed, 0 failed        (+ 2 doc-tests passed)
wsecret-ssh        69 passed, 0 failed        (+ 1 live-agent test passed, + 2 doc-tests passed)
total: 0 failures

$ cargo test -p wsecret-core --release
test store::tests::scanning_1000_entries_is_fast ... ok
test result: ok. 89 passed; 0 failed  (+ 2 doc-tests ok)

$ cargo test -p wsecret-core --release scanning_1000 -- --nocapture
1000 entries: open+unlock+scan 8.5989ms, scan 10.4372ms, worst-case lookup 7.8128ms,
entry round trip 23.6µs (profile=release)      → all < 50 ms / 1 ms targets (PROJECT §4)

$ cargo test -p wsecret-ssh --release
69 + 1 (live_add_sign_verify_remove ... ok) + 2 doc — 0 failed

$ cargo clippy --workspace --all-targets -- -D warnings
Finished `dev` profile … (no warnings, no errors)

$ cargo fmt --all --check
(no output; exit 0)

$ cargo tree --workspace
hydrogen-sys → cc (build-only)
wsecret-core → hydrogen-sys
wsecret-ssh  → ed25519-dalek 2.2.0 (feature `keygen`, per DEVIATIONS D7)
               ├ curve25519-dalek 4.1.3 (subtle, zeroize)
               ├ ed25519 2.2.3 / signature / sha2
               └ subtle 2.6.1, zeroize 1.9.1
no `windows`/`windows-core` crate anywhere (PROJECT §2.1 respected)
```

Library paths are panic-free (verified by grep outside `#[cfg(test)]`/doctest regions; only
`testutil.rs`, which is `cfg(test)`-gated, and doctest examples contain `unwrap`).

---

## Priority order for the fixer

1. `R1-1` (API gap — the CLI is being built against it now)
2. `R1-2` + `R1-10` (TOTP edge parity + wrong doc)
3. `R1-3` (commit a C-produced fixture; cheap, closes the interop blind spot)
4. `R1-4` (contract §4)
5. `R1-5`, `R1-6`, `R1-7` (document + surface corrupt entries), then the rest.
