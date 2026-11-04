# SEC-R5 — hostile-input audit of the `.1pux` import path

**Scope.** `crates/wsecret-import/{src/inflate.rs, src/zip.rs, src/pux.rs}` and the `import`
command (`crates/wsecret-cli/src/commands.rs`, `src/error.rs`), read against `PROJECT.md`
§2/§3.5/§6/§9, `DEVIATIONS.md` D27/D28/D29, `SECURITY-R1.md`. Audit only: **no code changed**, no
dependency added, no `git`, no real `.1pux` opened (only the synthetic fixtures in
`fixtures.rs`/`inflate_fixtures.rs` and archives hand-built in Python).

**Method.** Review as an attacker, then probes from throwaway crates outside the repo
(`C:\tmp\iprobe`, `C:\tmp\iprobe2`) and a throwaway store (`C:\tmp\impcli`, every command under
`timeout`, `SECRET_NO_CONSOLE=1`). Shipped suites green: `cargo test -p wsecret-import` **19
passed**, `cargo test -p wsecret-cli --test cli` **23 passed**.

**Result: 0 CRITICAL · 1 HIGH · 3 MEDIUM · 4 LOW.** The DEFLATE decoder held: 200 000 random
streams, every truncation, every single-bit corruption → **zero panics**. Every crash found is in
the ZIP container layer, and only in debug builds.

| ID | Sev | file:line | one line |
|----|-----|-----------|----------|
| IP-1 | **HIGH** | `pux.rs:520,581,472` | the plan can hold entries the store refuses → import dies mid-way after writing some, dry run over-reports |
| IP-2 | MEDIUM | `pux.rs:227,233` | 522 KB `.1pux` → 1 030 MiB peak RSS, 2.1 s: the 512 MiB cap is one member's budget and `serde_json` doubles it |
| IP-3 | MEDIUM | `zip.rs:237,255-264` | a *stored* member bypasses the caller's limit: `raw.to_vec()` copies `compressed` bytes before the size check |
| IP-4 | MEDIUM | `pux.rs:330-343,233` | plaintext lives in plain `String`s and the `serde_json` tree, freed unwiped — only `Planned.secret` is `Zeroizing` |
| IP-5 | LOW | `zip.rs:196,244,251,339` | integer-overflow **panics** on hostile ZIP64 fields in debug builds; release wraps and returns a clean error |
| IP-6 | LOW | `zip.rs:229,246-256` | central vs local header disagreement (name, CRC, sizes) is accepted silently; duplicate names resolve first-wins |
| IP-7 | LOW | `pux.rs:581-599` | after 10 000 same-title collisions `unique_name` returns the *used* base → duplicate plan names, silently dropped/overwritten |
| IP-8 | LOW | `commands.rs:564-583` | the 2 GiB cap is a TOCTOU `metadata()` check before a whole-file `read`; a non-regular path blocks forever |

---

## IP-1 — HIGH — the plan is never validated against the store's own rules

`push` (`pux.rs:510-556`) sizes the value from the *pre-deduplication* name
(`room = ENTRY_MSG.saturating_sub(base.len() + 1)`, `:520`); `unique_name` (`:581`) runs afterwards
and may add `-2`…`-9999` (≤ 5 B). So `name.len() + 1 + secret.len() <= 474` is not what the plan
enforces — and no name is checked against `KEY_MAX` (255) at all.

* **Trigger A** (288-byte `.1pux`): two items, vault `Personal`, title `Bank`, a `password` login
  field, `notesPlain` = 470 × `N`. The second notes entry is named `Personal/Bank/notes-2` (21 B)
  but its secret was cut to the **454**-B room of the *un-deduplicated* 19-byte name → needs **476** B.
* **Trigger B** (292-byte `.1pux`): vault 40 chars, title 200 chars, a section field titled with 60
  chars → `base` = 223 B, so the field name is **284 B > 255**.

**Probed** (`import … --apply`, real binary, throwaway store): `Fatal: Entry too big!` after **3 of
4** entries were written, `Fatal: Keys are limited to 255 bytes` after 1 of 2 — the dry run had
advertised 4 (resp. 2), the `Imported N of M` summary is never printed (the `?` at
`commands.rs:541` returns first), and what was inserted stays (no rollback).

**Impact.** A hostile *or merely unlucky legitimate* export (two items with one title, notes long
enough to be truncated) aborts part-way: half-imported store, no hint of how far it got, and
`--apply` dies on the same entry again. D28's "everything that does not fit is skipped and reported"
and "an error must never cost data" both fail: these entries are neither skipped nor written.
**Fix.** Unit on the final name — `let name = unique_name(base, used);` first, then
`room = ENTRY_MSG - (name.len() + 1)`; clamp field bases to `KEY_MAX - 6` (skip + report when even
that is too small); and add a `Plan::validate()` running `Entry::new` over every planned entry
before the first write, so `--apply` is all-or-nothing. **Confidence:** high (both triggers
reproduced, `Entry::new` re-run on each planned entry). **Verification:** probed.

## IP-2 — MEDIUM — amplification: 522 KB → 1 030 MiB, 2.1 s

`plan` reads `export.data` with `inflate::MAX_OUTPUT` = 512 MiB (`pux.rs:227`) and hands that buffer
to `serde_json::from_slice` (`:233`), which allocates the payload *again* while the 512 MiB `Vec` is
alive. The cap is per member, not per import, and `Plan.skipped`/`warnings` are unbounded too.
**Probed:** a hand-built 522 055-byte `.1pux` whose `export.data` declares exactly 536 870 912 bytes
(== the limit, so `member.uncompressed > limit` at `zip.rs:237` does not fire) → peak working set
**1 030 MiB**, **2.09 s**, JSON parsed. Reachable on the *safe* path: plain `import FILE` (dry run)
parses the archive before deciding anything. **Impact:** OOM / paging storm / freeze from a file
small enough to mail; amplification ≈ 2 000×. **Fix.** A real ceiling for `export.data` (a real 1PUX
`export.data` measured 198 KB; 64–128 MiB is generous) plus a streaming `serde_json::Deserializer`
over the deflate output instead of holding two copies; cap `Skipped`/`warnings` counts.
**Confidence:** high. **Verification:** probed (`K32GetProcessMemoryInfo` peak-RSS).

## IP-3 — MEDIUM — stored members ignore the decode limit

`read_with_limit` gates only the *declared* uncompressed size (`zip.rs:237`); for method 0 it then
does `raw.to_vec()` (`:264`) over `member.compressed` bytes — never compared to `limit` — and only
eight lines later compares lengths. **Probed:** one stored member, `compressed` = 64 MiB, declared
`uncompressed` = 16, `read_with_limit(…, 64*1024)` → a **64 MiB copy is made**, then rejected
(`declared 16 bytes, decoded 67108864`). With the CLI's 2 GiB file cap that is ~2 GiB of extra copy
on top of the 2 GiB export buffer `read_export` already holds. **Fix.**
`if member.compressed > limit as u64 { TooLarge }` before the slice (both methods); better, require
`compressed <= uncompressed` for stored members. **Confidence:** high. **Verification:** probed.

## IP-4 — MEDIUM — value copies outside the zeroizing boundary

`Planned.secret` is `Zeroizing` and the CLI wraps the file in `Zeroizing` (`commands.rs:583`), but in
between every value is copied into ordinary heap `String`s freed un-wiped:
`password`/`username`/`notes`/`totp`/`urls`/`fields` (`pux.rs:330-343`), the `serde_json::Value`
tree holding every string of `export.data` (`:233`), and `percent_decode`'s buffer (`:667`).
`PROJECT.md` §3.2 and D28's "Plaintext hygiene" are only half true — same class as SECURITY-R1
M-01/M-02. **Hostile input:** none needed; every import leaves password/notes bytes in the heap for
a same-user stealer to dump after the command exits. **Fix.** Extract into
`Zeroizing<String>`/`Zeroizing<Vec<u8>>` and deserialize into a purpose-built struct with zeroizing
secret fields, so no un-wiped `Value` tree exists; if the tree stays, state the residual in D28.
**Confidence:** high on the code fact, medium on exploitability. **Verification:** read.

## IP-5 — LOW — overflow panics on hostile ZIP64 fields (debug builds)

Raw arithmetic on attacker-controlled values: `count.max(1) * 2 + 1` (`zip.rs:196`),
`start..start + 30` (`:244`), `start + 30 + name_len + extra_len` (`:251`),
`record_at..record_at + 56` (`:339`) — inconsistent with the `saturating_add` used elsewhere.
**Probed (debug):** ZIP64 EOCD entry count = `u64::MAX` → `attempt to multiply with overflow`
(`zip.rs:196`); ZIP64 local offset = `u64::MAX` → `attempt to add with overflow` (`zip.rs:244`).
Release/`dist` wraps to the correct benign result — verified (`local header outside the file`,
`no entries`). `inflate.rs`'s module doc promises "never panics, never indexes out of bounds"; the
container layer does not keep that promise in a debug build (`cargo run`, `cargo test`, a future
fuzz harness), and `dist` is `panic = "abort"`.
**Fix.** `checked_add`/`saturating_mul` at those four sites. **Confidence:** high.
**Verification:** probed (panic sites printed).

## IP-6 — LOW — local header not cross-checked; duplicate members are first-wins

`read_with_limit` takes name/method/CRC/sizes from the central directory but `name_len`/`extra_len`
from the local header (`zip.rs:246-251`), never compares the two names, and ignores the local
CRC/sizes; two central records with one name resolve to the first (`:229`). **Hostile input:** a
member named `export.data` centrally whose local header names something else, or a second
`export.data` later in the directory. Nothing is exploitable — the CRC and the declared length are
the attacker's own too, so they only guard corruption — but one file can carry two bodies and
readers disagree (Explorer/1Password generally take the last), which is bad to hand a user told
"this is the same file". **Fix.** Reject central/local name mismatch and duplicate member names (a
real `.1pux` has none). **Confidence:** high on the fact, low on consequence. **Verification:**
read + probed (declared 16 B decoding to 64 MiB is caught by `SizeMismatch`; the name check does not
exist).

## IP-7 — LOW — `unique_name` gives up and re-uses a name

`pux.rs:585` loops `2u32..10_000`, then `return base.to_string()` — already in `used`. **Hostile
input:** 10 000 items titled `x` in one vault (~0.8 MB of JSON): the 10 000th reuses `V/x`. Without
`--overwrite` it is silently counted "already present" (`commands.rs:533-536`) though it is a
*different* item; with `--overwrite` it silently replaces another item's value. **Fix.** Keep
numbering past 10 000 or stop and report. **Confidence:** high (unconditional path).
**Verification:** read.

## IP-8 — LOW — the 2 GiB cap is advisory; the read can block forever

`read_export` (`commands.rs:564`) checks `metadata().len() > 2 GiB` and then `std::fs::read`s the
path: the file can grow in between (sync client, reparse point), so the cap bounds nothing, and a
non-regular path (`\\.\pipe\…`, `CON`, a stalled UNC path) has no timeout and no `is_file()` check.
**Fix.** `File::open` once, `take(MAX + 1)` into a `Zeroizing<Vec<u8>>`, refuse on overflow, reject
non-regular files. **Confidence:** high on the code, medium on reachability (user-chosen path).
**Verification:** read.

---

## What is solid (do not "fix" these)

* **The DEFLATE decoder.** 200 000 random streams: 3 840 decoded, 196 160 refused, **0 panics**,
  plus the shipped every-truncation and single-bit-corruption tests. Over-subscribed codes, missing
  end-of-block, `n = 0`, a distance before the start, a symbol past the tables, `NLEN` mismatch: all
  explicit `Err`. The bit reader clamps at `n <= 13` (no `1u64 << 64`), refills to ≤ 64 bits, a short
  read is `Truncated`. No recursion (a `loop` consuming ≥ 3 bits per turn, so a 1-byte input cannot
  spin) and the overlapping copy reads through `out.get()`.
* **CRC-32 + declared length on every decoded member** before the bytes reach `pux`; encrypted,
  unknown-method and multi-disk archives are refused, not guessed.
* **`files/` is never touched** — no member ever reaches disk, so ZIP-slip (absolute names, `..\`,
  ADS, symlink members) is absent by construction.
* **Deep JSON nesting** is refused by `serde_json`'s recursion limit (probed at 127/128/200/5000 →
  `recursion limit exceeded`, no stack overflow; the resulting `Value` drop depth is bounded).
* **No value is printed or `Debug`-formatted**: `Planned`/`Plan` redact, `describe()` and the dry run
  list names only, `Error` carries names/lengths/counts; the suite pins this.
* **Name sanitisation covers exactly what the store forbids** (`is_control() || ' ' | '\t'` ≡ byte
  ≤ `' '`; a multi-byte UTF-8 char can never contain one), cuts respect char boundaries.
  `#![deny(unsafe_code)]`; no `unwrap`/`expect`/`panic!` outside `#[cfg(test)]`.

## Needs proof (not verified here)

1. **Does a real export hit IP-1?** Needs two items sharing vault+title *and* a >454-byte note;
   D28's measured file is not available to me. Plausible, unmeasured.
2. **`Value` drop cost** at exactly the recursion limit — the parser was measured, the drop of a
   127-deep tree was not separately instrumented.
3. **IP-8 with a real growing/blocking path** — needs a >2 GiB write or a stalled UNC path.
4. **32-bit targets:** `usize::try_from(u64)` fails cleanly there, but the `start + 30` sites would
   overflow at much lower values; not built for `i686`.
5. `Bits::take(n)` has no debug assertion for `n <= 24` — no caller exceeds 13, a latent hazard only.
6. `Plan.skipped`/`warnings` growth on a JSON full of unimportable items — reasoned (~5–10× the
   input), not measured.
