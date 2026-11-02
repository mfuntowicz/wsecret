# ATTACK-B — the passphrase, the crypto, and the memory (round 4)

**Scope:** repo `C:/Users/momo-/workspace/wsecret`, HEAD `1a3dd36`, binaries from
`target/release`. Mandate B of `docs/ATTACK-BRIEF.md` §3.
**Everything ran in `%TEMP%\wsec-attack-b`** (`C:\Users\momo-\AppData\Local\Temp\wsec-attack-b`)
against throwaway stores created by the shipped CLI. The real store, `~/.ssh` and the user's
registry were never read or modified; the agent was touched only by the accident documented in
§11 (probe key added and removed, twice, verified clean).

**Which model I ran as:** I cannot tell. The harness exposes only `PI_CODING_AGENT=true`; there is
no model identifier in the environment. I am not claiming a model name.

**Machine (stated because every number below depends on it):** ARM64 Windows,
`NVIDIA RTX Spark N1X`, 18 cores, 3.9 GHz nominal, 22.9 GB RAM. `wsecret.exe` is a native
`0xAA64` (ARM64) build, so the KDF numbers are native, not emulated.

---

## 0. The ten-line version

1. **Measured KDF cost: 1.52 ms per guess at the default `opslimit` = 10000 → 657 guesses/s/core;
   152 ns per Gimli iteration, perfectly linear.** 18 threads on this box: ~7 200–8 700/s.
2. **A real, end-to-end offline crack was demonstrated**: a store made by the shipped `init`/`set`,
   passphrase `correct horse battery staple`, 331 776 four-word candidates → **cracked in 31.2 s**
   (270 565 guesses, 8 685 guesses/s, 18 cores). The same store at `opslimit 100`:
   **cracked in 0.63 s (500 872 guesses/s)** — 58× faster end-to-end, 89× per derivation.
3. Consequence, in GPU-days (one RTX-class GPU ≈ 2×10⁹ Gimli-384/s ≈ 2×10⁵ guesses/s, stated in
   §2.3): 4-word diceware ≈ **1.1×10⁵ GPU-days**; 10 random lowercase ≈ **4.1×10³**; 8 random
   printable ≈ **1.8×10⁵**; 12 random alnum ≈ **9.3×10¹⁰**; 6-word diceware ≈ **6.4×10¹²**.
4. **Verdict (one sentence a user can act on):** *at the shipped default this store buys you ~1.5 ms
   per guess and no memory hardness, so a passphrase below about six random diceware words (or
   twelve random alphanumerics) is not protecting you against a rented GPU rig — four words is
   ~10 days on 100 GPUs and the top 10 million human-chosen passwords fall in under a second.*
5. **`opslimit` cannot be silently downgraded in place** — proved: patching the plaintext header
   `10000 → 100` makes the correct passphrase decrypt *nothing*, and the CLI prints nothing and
   exits **0**. The KDF really is the key derivation. So the header edit is a **silent
   vault-wipe/DoS, not a KDF downgrade**; a downgrade needs the attacker to plant a whole store
   (which they can) and the victim to write into it.
6. Silent, exit-0 file tampering is the norm: truncated block → last entry gone; reordered blocks →
   `list` order changes; **duplicated block → the same entry listed twice**; **replayed old block →
   a deleted entry comes back with its old secret**; foreign block → skipped. No warning in any case.
7. `pass` entropy is **not** the problem: the `b % 94` mapping over `b < 188` is *exactly* uniform
   (188 = 2×94), so each character is 6.5546 bits, and length is Binomial(32, 0.7344) cut at 25.
   10 000 measured derivations: mean length 23.08, 64.8 % shorter than 25, minimum seen **13 chars
   (85 bits)**, 0 first-8-char collisions (birthday point 9.2×10⁷). The `<25` quirk costs ~1.4 bits
   and nothing else.
8. **Memory: the passphrase is the weakest-wiped asset.** In `wsecret pass` it was still readable
   **494 ms after the keystroke, at process exit**; in `wsecret-app` the ASCII *and* UTF-16 forms
   were still present at **10.3 s in 8 distinct regions**. The store key lives for the whole
   command (by design). The reusable 476-byte decrypt buffer *was* wiped — it vanished 139 ms in,
   right after the scan: **that zeroization held**. The ed25519 private blob was readable in
   `ssh export` (1 of 6 races) and is not wiped before exit.
9. `secretbox` IVs are random per encryption (10 000 encryptions of an identical plaintext →
   10 000 distinct SIVs; no `encrypt_iv` call anywhere in the store path) and contexts separate
   (`SECRET` ciphertext rejected under `PASSWD`/`MASTER`). What is *not* bound is position, file or
   version — hence finding 6.
10. **A stolen store with a known passphrase is a full compromise in two commands**: the TOTP seed
    (`dump`) reproduces the live 6-digit code offline, and `ssh export` yields a private key that
    `ssh-keygen -Y sign` accepts.

---

## 1. Findings table (brief format)

| id | severity | claim broken (1–5) | repro (copy-pasteable) | observed vs expected | VERIFIED | effort | impact |
|---|---|---|---|---|---|---|---|
| **B-01** | **HIGH** | 1 | `wsecret init 100` (or any `opslimit ≤ 100`); then crack at `opslimit 100` | 500 872 guesses/s on 18 cores vs 8 685 at the default: **89× cheaper per guess** (0.017 ms vs 1.52 ms single-core). `init` prints no warning below `2^24`, so a 100-iteration store is indistinguishable from a hardened one | **VERIFIED** | trivial | any passphrase that was "just good enough" at 10 000 becomes 89× cheaper; the floor of 100 blocks only the 0/1 downgrade |
| **B-02** | **HIGH** | 1, 2 | patch header `[33..41] = 100`, run the victim's own CLI | Correct passphrase → `list` prints **nothing, exit 0, no warning**. The KDF *is* the key derivation: the store is not silently weakened, it is silently **emptied** (recoverable only by restoring the 8 bytes) | **VERIFIED** | trivial | a file-writer adversary (sync/backup/dropper) can make the vault look wiped, or set `2^64-1` for a permanent hang (`timeout 20` hit, H-01 confirmed) |
| **B-03** | MEDIUM | 4 | `cp store s2; python -c "…swap block 1 and 2…"; wsecret list` | `list` order changes; `show X` still returns X, so a swap alone is cosmetic. But: **duplicating a block lists the same entry twice**, and **replaying a saved block resurrects a deleted (`DELETED:`) entry with its old secret**, silently, exit 0 | **VERIFIED** | trivial | no rollback/replay protection for entries; a revoked password or 2FA seed can be re-injected by anyone who can write the file |
| **B-04** | MEDIUM | 1 | `dd`/`truncate` a store | Truncating the last block loses that entry: `list` shows the rest, **exit 0, no message**. An all-zero block is silently ignored. (A block that decrypts but does not *decode* does warn — `commands.rs:236` — but undecryptable blocks are not even counted.) | **VERIFIED** | trivial | silent data loss on torn writes; "no whole-file integrity" is upstream's behaviour, now measured |
| **B-05** | MEDIUM | 2 | `WSECRET_SMOKE_ACTION=reveal WSECRET_SMOKE_HOLD_MS=12000 wsecret-app --smoke --passphrase …` and read the process | Passphrase present as ASCII **and UTF-16** in **8 regions**, still there at 10.29 s / pass 11; store key in 1 region for the whole run. The reveal *secret* was gone by 2.4 s (see §6) — so the passphrase outlives the secret by an order of magnitude | **VERIFIED** | medium | any same-user process can recover the passphrase (and therefore every derived password and every future unlock) while the vault is open |
| **B-06** | MEDIUM | 2 | `wsecret pass k0 … k199` on a 20 000-entry store, dump concurrently | Passphrase still in memory at **494 ms, the last pass before exit**; store key from 45.7 ms to exit; one entry plaintext from 45.8 ms | **VERIFIED** | medium | the prompt buffer is not the only copy: the passphrase survives the derivation *and* the command |
| **B-07** | MEDIUM | 2 | `wsecret ssh export NAME` and race it with a dumper | The **64-byte ed25519 private blob** (`seed‖pub`) and the 32-byte seed were caught in the CLI at 4.38 ms (1 of 6 attempts; the process lives ~10 ms). `to_openssh_private_key_pem` leaves the base64 `String` (SECURITY-R1 M-02) | **VERIFIED** | medium | the private key is in reach of a same-user stealer for any `ssh export`/push; window is small but real |
| **B-08** | LOW | — (usability/DoS) | `wsecret --max-opslimit 0 list` | CLI: `Fatal: the store's opslimit is above the configured limit of 0; refusing to derive a key` **for every store**. `wsecret-session --max-opslimit 0` means "no ceiling" (D13). Same product, opposite meaning of `0`; the ceiling also gates `init` (`--max-opslimit 1000 init 5000` → refused, message says "the store's opslimit") | **VERIFIED** | trivial | a script written against the helper's documented semantics breaks every command; no downgrade path (the ceiling only refuses, never caps) |
| **B-09** | LOW | 2 | see B-05: `WSECRET_SMOKE_ACTION=reveal` | The entry plaintext appears as UTF-16 at 187 ms and UTF-8 at 205 ms (2 regions each) while the reveal window is up, and is **absent in all 9 later passes** (up to 11.3 s) | **VERIFIED** | medium | good news: for the smoke/reveal path the residue did **not** outlive the window — see §6 for why this is *not* yet a disproof of R3-M-03 |
| **B-10** | INFO | — | `dump`/`export` on an unlocked store | TOTP seed → code reproduced exactly offline; SSH key → signs. Zero extra effort | **VERIFIED** | trivial | a cracked or post-compromise store is a total loss: 2FA seeds and SSH identities included, with no way to rotate the derivation |

No CRITICAL. Nothing I found lets a *remote* or non-same-user attacker through; the "offline
passphrase" claim (1) is intact **as a claim** and broken in *economics* (§2).

---

## 2. Cracking economics (measured, then extrapolated)

### 2.1 What I measured (this machine, one core, release build)

Bench: `%TEMP%\wsec-attack-b\bench` (path-dep on `crates/hydrogen-sys` only; no crate edited),
output `kdf-bench.txt` / `kdf-bench2.txt`.

| `opslimit` | ms/derivation | guesses/s/core | ns per Gimli iteration |
|---|---|---|---|
| 100 | 0.0171 | 58 391 | 171 |
| 1 000 | 0.157 | 6 381 | 157 |
| **10 000 (default)** | **1.521** | **657** | **152** |
| 20 000 | 3.065 | 326 | 153 |
| 100 000 | 15.42 | 65 | 154 |

Cost is exactly linear in `opslimit` (152–157 ns/iteration, R² > 0.999), so extrapolation is sound
and there is no memory-hardness cliff to fall off. Threading: 1 → 658/s, 2 → 1 274, 4 → 2 461,
8 → 4 600, 18 → 7 151/s aggregate (SMT/thermal-limited at ~400/s/thread at full width).
The verification step after a guess (`secretbox_decrypt` of a 512-byte block) costs **5.7 µs** =
176 000/s/core: **1/270th of the KDF**, i.e. free. One block is enough to test a guess, so the
attacker needs no extra work.

### 2.2 End-to-end proof (not a projection)

A store created by the shipped CLI (`init` + `set`, passphrase `correct horse battery staple`,
`opslimit` 10000) was cracked by a 200-line tool that derives with `wsecret_core::key::StoreKey`
and tests block 1 (`bench/src/main.rs`, `crack` subcommand):

```
store …/t3/store: opslimit=10000 blocks=2
wordlist 331776 candidates, 18 threads
FOUND passphrase="correct horse battery staple" storekey=df1f3964…
elapsed=31.154s guesses=270565 rate=8684.8 guesses/s (18 threads)
```

The same candidate list against the same content at `init 100`:

```
FOUND passphrase="correct horse battery staple"
elapsed=0.625s guesses=312968 rate=500871.6 guesses/s (18 threads)
```

So the **whole attack works from the file alone**, 8 685 guesses/s on this box at the default, and
the 100-iteration downgrade is worth 58× end-to-end (89× on the pure derivation).

### 2.3 The GPU assumption (explicit, and deliberately attacker-favourable)

I have no GPU on this machine, so this is an assumption, stated so it can be attacked:

> **One RTX-class accelerator sustains 2×10⁹ Gimli-384 permutations/s**, i.e. ~300× one core of
> this machine (657×10 000 ≈ 6.6×10⁶ permutations/s per core here). Anchor: a current GPU runs
> ~10 GH/s of SHA-256-class compression (each ≈ 64 rounds of 32-bit ALU), and a Gimli-384
> permutation is ≈ 100–300 such ALU ops, so ~2–5 G permutations/s is the right order. Gimli is
> **pure register ALU with 48 bytes of state and no memory traffic**, which is exactly the shape a
> GPU likes: thousands of independent guesses run in flight, nothing is bandwidth-bound.
> **At `opslimit` 10000 that is 2×10⁵ guesses/s per GPU; 100 GPUs = 2×10⁷/s.**

This is conservative in the *defender's* favour in one direction (a hand-tuned ARX kernel could be
2–5× faster) and in the attacker's favour in another (no memory hardness means the attacker's cost
scales with ALUs only, and rental prices fall every year). Sensitivity: the whole table scales
linearly — divide the GPU-days by 5 if you believe 10¹⁰ permutations/s.

### 2.4 GPU-days (expected effort = half the keyspace)

One RTX-class GPU = 2×10⁵ guesses/s (`opslimit` 10000) = 1.73×10¹⁰ guesses/day.

| passphrase | keyspace | bits | **1 GPU** | **100 GPUs** | at `opslimit 100` (÷100) |
|---|---|---|---|---|---|
| 4-word diceware (7776⁴) | 3.66×10¹⁵ | 51.7 | **1.06×10⁵ GPU-days** | **1 058 GPU-days** (≈ 2.9 y on 1 GPU, 10.6 days on 100) | 10.6 GPU-days on 100 GPUs |
| 5-word diceware | 2.84×10¹⁹ | 64.6 | 8.2×10⁸ | 8.2×10⁶ | 8.2×10⁴ |
| 6-word diceware | 2.21×10²³ | 77.5 | 6.4×10¹² | 6.4×10¹⁰ | 6.4×10⁸ |
| 10 random lowercase (26¹⁰) | 1.41×10¹⁴ | 47.0 | **4 085** | **40.9** | 0.41 |
| 12 random alnum (62¹²) | 3.23×10²¹ | 71.5 | 9.3×10¹⁰ | 9.3×10⁸ | 9.3×10⁶ |
| 8 random printable (94⁸) | 6.10×10¹⁵ | 52.4 | 1.76×10⁵ | 1 764 | 17.6 |
| top 10⁷ human passwords (rockyou-scale) | 10⁷ | 23.3 | — | **0.5 s** | 5 ms |

For scale: 100 GPUs for a year = 6.3×10¹⁴ guesses. That covers 10 random lowercase, 8 random
printable and 4-word diceware; it does not touch 12 random alphanumerics or 6 words.

### 2.5 One sentence, actionable

**With `opslimit` 10000 and a Gimli KDF with no memory hardness (~1.5 ms/guess/core here, §2.1),
this store only protects passphrases of about six random diceware words or twelve random
alphanumerics and up; four words and every human-memorable password should be considered already
cracked the moment the file leaks.**

---

## 3. `opslimit` as an attack surface

### 3.1 Can a header edit downgrade a victim? — Proved: it *breaks* the store instead

`Header::parse` (format.rs) takes `master = block[1..33]`, `opslimit = LE64(block[33..41])`, and
`StoreKey::derive` feeds both into `pwhash_deterministic(…, ctx="MASTER", master, opslimit)`.
Changing `opslimit` therefore changes the key. Measured:

```
$ cp t2/store t2low/store100; python -c "struct.pack_into('<Q', d, 33, 100)"
$ SECRET_STORE=…/store100 wsecret list        # correct passphrase
Passphrase:                                   # <- nothing
$ echo $?
0
```

So there is **no silent KDF downgrade of existing data**: the 89× cheaper KDF is only available if
the ciphertext was produced under it. What the header edit *does* buy an attacker is a **silent
wipe**: `list` returns an empty vault with **exit 0 and no warning**, which is indistinguishable
from "wrong passphrase / empty store". Restoring the 8 bytes restores the data, so it is
denial-of-access, not destruction. The reverse (`opslimit = 2^64−1`) is a permanent hang:

```
warning: this store's opslimit is 18446744073709551615, above 16777216; …
Passphrase: <timeout 20 → rc=124>
```

Both are reachable by any process that can write the store file (sync client, backup tool,
dropper), which is SECURITY-R1 H-01/L-04, re-confirmed end-to-end with the shipped CLI.

### 3.2 The real downgrade: plant the store, let the victim write

The attacker cannot weaken an existing store *and keep its data*, but they can replace it:

1. `wsecret init 100` (or an all-zero master + `opslimit 100` written by hand) at the victim's
   store path. Nothing warns: the CLI's only `opslimit` warning fires **above** 2²⁴ (`format.rs`
   `WARN_OPSLIMIT`), never below.
2. The victim sees an empty vault, is told *"No secrets stored with this passphrase. Please,
   retype it to confirm"*, and stores something. The block is encrypted under
   `pwhash(victimpass, attacker_master, 100)`.
3. The attacker brute-forces at **500 872 guesses/s on 18 cores** (measured, §2.2) instead of
   8 685 — 58× cheaper — recovers the passphrase (which they can then try on the *real* store,
   e.g. the restored backup) and reads the new secret.

Cost of the whole plant on this hardware: zero. Cost to the victim: they lose access to their
original vault unless it was backed up, which is why the "sync client swaps the file" adversary is
the interesting one.

### 3.3 `init opslimit 100` — what it buys

Verified: `wsecret init 100` succeeds silently and writes `opslimit = 100` (`10 000` is the
default, `100` the floor). It is **89× cheaper to attack per guess** and there is **no warning and
no minimum-quality hint** — the help text for `init` does not mention `opslimit` at all. Since the
floor is upstream's `argz_ull opslimit.min = 100`, wsecret cannot refuse it without refusing
stores upstream creates (D13), so the residual is parity-forced; what *could* be fixed without
touching the format is a **warning** below the default, and a UI/README statement.

### 3.4 The lower bound the attacker can exploit on a legacy store

`MIN_OPSLIMIT = 100` is enforced in `Header::parse` before any derivation, and I verified the
0/1/99 cases are refused with a typed error, no derivation:

```
opslimit 0   → Fatal: opslimit must be at least 100   (rc=1)
opslimit 1   → same
opslimit 99  → same
```

So the "downgrade to nothing" (SECURITY-R1 H-01) is closed. The exploitable lower bound that
remains is **100 itself**: any store written by upstream (or by an attacker) at exactly 100 opens
without a murmur and is 100× weaker. A user with a legacy/synced store cannot tell a 100 from a
10 000 store without `xxd`.

### 3.5 `--max-opslimit` / `WARN_OPSLIMIT` bypass tests

| test | result |
|---|---|
| `opslimit = 2^24+1`, no flag | one-line warning on stderr, then derives (2.80 s measured) — works as designed |
| `--max-opslimit 16777216` on that store | `Fatal: … above the configured limit of 16777216; refusing to derive a key` (rc=1, **no derivation**) — the ceiling is applied at open, before the KDF, so it is a genuine DoS shield |
| `--max-opslimit 1000000` | refused |
| `WSECRET_MAX_OPSLIMIT=1000` | refused (env var honoured) |
| **`--max-opslimit 0`** | **refuses every store** ("above the configured limit of 0"), while `wsecret-session --max-opslimit 0` documents and implements "no ceiling" (D13, `main.rs:166-181`) → B-08 |
| `--max-opslimit 1000 init 5000` | refused; the message says "the store's opslimit" for a store that does not exist yet |
| hostile `2^64−1` header, no flag | hangs (rc=124 at `timeout 20`) — upstream parity, by design; the shield is the flag |

**No downgrade path**: the ceiling only ever *refuses*, never *caps* or rewrites, so it cannot be
used to weaken a store. The DoS direction is real but requires controlling the command line or the
user's environment (same-user), which already implies worse.

---

## 4. `pass` entropy — measured, not nominal

Method: 10 000 derivations of `password::derive_password(store_key, ["site<i>"], 10000)` from the
real store key of a real store (`bench … derive-real`, 1.31 s), plus spot checks through the real
CLI (`wsecret pass site0|site7|site42|site1234` returned byte-identical strings → the in-process
path is the CLI path). Raw output: `pass10k.txt`.

Length distribution (10 000 samples; model = Binomial(32, 188/256) cut at 25):

| len | 13 | 14 | 15 | 16 | 17 | 18 | 19 | 20 | 21 | 22 | 23 | 24 | 25 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| count | 1 | 2 | 6 | 25 | 71 | 146 | 331 | 602 | 974 | 1266 | 1518 | 1535 | **3523** |

* mean length **23.083** (model 23.50 before truncation), **64.77 % are shorter than 25** (model 64.51 %)
* shortest observed **13 chars**; longest 25.
* per-character: all 94 symbols observed, min frequency 2 305 vs max 2 562 (expected 2 455.6).
  Empirical Shannon entropy **6.5543 bits/char** vs `log₂94 = 6.5546`.
* **Why exactly uniform:** the mapping keeps `b` iff `b < 188` and emits `'!' + b % 94`; on
  `0..187` every residue occurs exactly twice (188 = 2×94), so conditioned on "kept" each character
  is uniform. The only bias is *length*.
* min-entropy per char = `log₂94 = 6.5546` bits (uniform), so:
  * first 8 chars = **52.4 bits**, first 12 = 78.7, first 16 = 104.9, first 20 = 131.1;
  * a 13-char output = **85.2 bits**; the observed mean 23.08 chars ≈ **151 bits**.
  *(Formally, the min-entropy of the whole output distribution is 61 bits, set by the probability
  of the empty string ((1−p)³² ≈ 3.8×10⁻¹⁹) — a degenerate property of a variable-length output,
  not a practical weakness.)*
* **first-8-char collisions: 0 in 10 000** (expected 8.2×10⁻⁹); 50 % collision at
  √(2 ln2 · 94⁸) = **9.19×10⁷ samples**. A site that truncates to 8 characters is fine; one that
  truncates to 4 would not be (26 bits).

Conclusion: the `<25` quirk costs ~1.4 bits on average and **nothing** practically. The derived
passwords are not the weak link — the **passphrase** is, because every one of them, plus the store
key, falls together, and none of them can be rotated without creating a new store.

---

## 5. The other assets in a stolen store

### 5.1 With the passphrase (post-crack) — total compromise in two commands

```
$ SECRET_STORE=stolen wsecret dump totp32-github        # -> JBSWY3DPEHPK3PXP
$ SECRET_STORE=stolen wsecret ssh export wsecattack-b-key > k.pem
```

* **TOTP**: seed → code, offline, forever:
  `python -c 'hmac.new(base64.b32decode(seed), pack(">Q", int(time()/30)), sha1)'` produced
  **365906**, and `wsecret show totp32-github` printed **365906** in the same 30-second step.
  The attacker never needs the victim's phone, and disabling the victim's access to the seed is the
  only mitigation (the store has no per-entry rotation or revocation, see B-03).
* **SSH**: `ssh-keygen -y -f k.pem` → the same public blob that is in the store
  (`ssh-ed25519 AAAAC3…5wSR`), and `ssh-keygen -Y sign -f k.pem -n proof msg.txt` produced a valid
  `msg.txt.sig`. The key is a *usable identity*, not just bytes: it signs, it SSHes, and it can be
  re-imported anywhere. `wsecret ssh export --public-only` is the only non-extracting variant.

The required effort is "read two commands out of `wsecret help`".

### 5.2 Without the passphrase — what is reachable?

Nothing of the payload, and I verified the interesting non-answers:

* `list`/`show` with a wrong passphrase → `Fatal: Secret not found` (or an empty list + exit 0 on
  a store whose entries all decrypt to nothing), i.e. no oracle beyond "did anything decrypt".
* No plaintext names in the file: `grep -a` for `site1` / `PLAINTEXT` over a 10 MB, 20 000-entry
  store → **0 hits**. Names are encrypted; only the *count* and the sizes leak
  (`(filesize−512)/512` entries, all padded to 512 bytes so even lengths leak nothing).
* The header is public by design: `master` (32 bytes) + `opslimit`. Those two are exactly what an
  offline cracker needs, which is why §2 is the whole story.

---

## 6. `secretbox` usage

**IV per encryption: random, from the code and from measurement.** `hydro_secretbox_encrypt`
(`crates/hydrogen-sys/libhydrogen/impl/secretbox.h:189-196`) calls `hydro_random_buf(iv, 20)` on
every call, and the SIV *is* the IV. No Rust code in the repo calls `hydro_secretbox_encrypt_iv`
(grep: only the wrapper). Measured: 10 000 encryptions of an identical 476-byte plaintext →
**10 000 distinct 20-byte SIVs** (12.3 µs each). Entry plaintexts also carry random filler after
the key/NUL/secret, so identical entries do not even produce identical plaintexts (L-07 stays
theoretical).

**`msg_id = 0` everywhere** (upstream parity) and **context separation works**:

```
decrypt with ctx "SECRET": OK
decrypt with ctx "PASSWD": REJECTED
decrypt with ctx "MASTER": REJECTED
decrypt with msg_id 1:    REJECTED
decrypt with a different store key: REJECTED
```

`SECRET`/`PASSWD`/`MASTER` are therefore real domains: a `pass`-chain key cannot be used to open
entries, and an entry block cannot be reinterpreted as a `PASSWD` derivation. The only key that
opens entries is the one derived with `MASTER`, which is why the header edit in §3.1 destroys
access rather than redirecting it.

**What is *not* authenticated: position, file identity, version.** Demonstrated on real CLI-written
stores (`t5`):

| manipulation | observable result |
|---|---|
| swap block 1 ↔ block 2 | `list` order changes (`bank, github, note`); `show github` still returns github's secret → **cosmetic only**, because the name is inside the ciphertext and lookup scans by name |
| append a copy of block 1 | `list` prints `github, bank, note, bank` — **the same entry twice**, no warning, exit 0 |
| `update github DELETED:github` (delete), then restore block 1 from an earlier copy | **`github` is back with its old secret** `ALPHA-github-secret` — silent resurrection, exit 0 |
| truncate the last block | last entry silently gone (`list` = `github, bank`) |
| append an all-zero block | silently ignored |
| copy a block from another store *with the same passphrase* | **rejected** (`show` → `Secret not found`, block skipped) — because the master key is per-store, not per-passphrase. Good. |
| copy a block from a *clone* of the same store | accepted (same master) — there is no per-file identity, so any copy/backup of the store is interchangeable, which is exactly what makes the replay above work |

Undecryptable blocks are not even *counted* (`walk` only reports blocks that decrypt but fail to
decode, `store.rs:400-441`), so foreign/replayed/truncated blocks produce no diagnostic at all.

---

## 7. Memory forensics — what I actually found

Method: same-user `ReadProcessMemory` over every committed region (`%TEMP%\wsec-attack-b\mem.py`),
driven by `launch.py` (spawn → wait for the prompt → write the passphrase → dump in a tight loop,
re-enumerating regions as the heap grows) and `agenthold.py` (named-pipe "wedged agent"). Needles
are exact byte strings; a canary (`CANARY-ATTACK-B-CONTROL-XYZ`) that was never used is in every
run and **never hit**, so the hits are not artefacts of the method. All values below are throwaway
test material; the store key is redacted to 8 hex chars.

Test store `t7`: passphrase `Zx9QuartzHarborAttackB`, store key `905861b2…`, entry `site1` =
`PLAINTEXT-ALPHA-1`, one ed25519 key. Test store `t9`: same passphrase, **20 000 entries**
(10 MB) so the scan takes ~230 ms.

### 7.1 `wsecret.exe show site1` — the passphrase, 5 times out of 5

```
pid=7424 committed regions=128 total=25.7 MB
HIT ts=   1.43ms pass=1 region=0x…113000+0x8000 PRIVATE prot=0x4 needle=passphrase_ascii hits=2 off=0x1460
passes=1 elapsed=9ms rc=0
```

5/5 attempts, **two copies**, 0.74–1.43 ms after the passphrase hit stdin, in a ~36 KB
`PAGE_READWRITE` private region (the main thread stack). The command exits in 7–9 ms
(1.5 ms of it is the KDF), so there is exactly one dump pass; the **entry secret was not caught in
any of the 5 attempts** (`show`'s decrypt window is sub-millisecond) → **NOT VERIFIED for `show`**,
but the same code path is proven below and in 7.3.

### 7.2 `wsecret.exe pass k0 … k199` on the 20 000-entry store — the lifetime

```
HIT ts=   1.71ms pass=1  needle=passphrase_ascii hits=2
HIT ts=  45.70ms pass=2  needle=storekey32      hits=2
HIT ts=  45.80ms pass=2  needle=secret_ascii    hits=1
passes=13 elapsed=504ms rc=0
SUMMARY passphrase_ascii: first=1.71ms  last=494.15ms pass13
SUMMARY storekey32:       first=45.70ms last=493.58ms pass13
SUMMARY secret_ascii:     first=45.80ms last=139.13ms pass4
```

Read this as three different lifetimes:

* **passphrase: 494 ms — the whole command, until exit.** Not just the 1.5 ms derivation. Some copy
  survives `Zeroizing` (`vault.rs` drops it when `open` returns); the prompt/`String` buffer and
  the compiler's stack copies are the likely sources. This is B-06.
* **store key: the whole command** (expected — the `Vault` needs it; the mitigation is that it is
  gone at exit, which Windows does not zero for you).
* **entry plaintext: 139 ms, then gone.** That is the reusable 476-byte buffer in `Store::walk`;
  it is a `Zeroizing` and it *was* wiped when the scan ended (~115 ms). **This zeroization held**,
  and it is the one I expected to fail.

An incidental finding from the same run: `pass` on a non-empty store calls `Store::count()`, which
decrypts **every block** — so `pass`/`list` on a big store leaves one entry's plaintext in memory
for the duration of the scan even though the user only asked for a derived password.

### 7.3 `wsecret-app.exe --smoke --passphrase …` — the passphrase never goes away

`--smoke` is the app's own headless path ("open the window, run the list query"); combined with
`WSECRET_SMOKE_ACTION=reveal` and `WSECRET_SMOKE_HOLD_MS` it drives the reveal window with no
input injection, which is exactly the R3-M-03 scenario.

```
pid=… committed regions=1172 total=567.1 MB
HIT ts=   3.12ms pass=1 region=0x…100000+0x12000 needle=passphrase_ascii hits=2
HIT ts=   3.19ms pass=1 region=0x…100000+0x12000 needle=passphrase_utf16 hits=1
HIT ts=   3.71ms pass=1 region=0x…124000+0x1f000 needle=passphrase_ascii hits=2
HIT ts=  23.87ms pass=1 region=0x…c66000+0x10000 needle=storekey32 (e8745a76…) hits=1
HIT ts= 187.83ms pass=1 needle=secret_utf16 (PLAINTEXT-ALPHA-1) hits=1
HIT ts= 205.17ms pass=1 needle=secret_ascii hits=2
passes=11 elapsed=11337ms
SUMMARY passphrase_ascii: first=3.12ms  last=10291.90ms pass11 regions=8
SUMMARY passphrase_utf16: first=3.19ms  last=10290.72ms pass11 regions=2
SUMMARY storekey32:       first=23.87ms last=10291.76ms pass11 regions=1
SUMMARY secret_ascii:     first=205.17ms last=1334.63ms pass2 regions=2
SUMMARY secret_utf16:     first=187.83ms last=2381.10ms pass3 regions=2
```

* **The passphrase is readable for the entire run — 10.3 s — in 8 distinct private regions
  (ASCII in 8, UTF-16 in 2), and it is not wiped when `shell.rs:385/406` clears the
  `Zeroizing` field.** Caveat, stated because it matters: I passed it with `--passphrase`, so part
  of those copies are the never-wiped `argv` strings. The 8 *distinct regions* and the UTF-16
  copies are more than `argv` explains, and a typed passphrase follows the same
  `Msg::PassphraseChanged` path (R3-L-02), but I cannot separate the two without UI injection.
* **The store key** is in one region for the whole run (expected while unlocked).
* **The revealed secret was gone by 2.4 s**: 2 UTF-16 regions and 2 UTF-8 regions while the reveal
  window was up, then **nothing in the following 9 passes**. For this path the residue did *not*
  outlive the window, so B-09 is a **narrowing of R3-M-03**, not a disproof: the smoke path reveals
  through the same `TextBlock`, but it never goes through a `PasswordBox` re-render, and the
  toolkit may have released the string because the window closed.
* **The TOTP seed was never found** in the app (`totp_b32_ascii`, `totp_seed_raw`, 11 passes):
  the list query does not compute codes → **NOT VERIFIED** for TOTP-seed residency in the app.

### 7.4 `wsecret.exe ssh export …` — the ed25519 private blob

```
HIT ts=   4.38ms pass=1 needle=ed25519_priv64  (64 B, seed‖pub)
HIT ts=   4.43ms pass=1 needle=ed25519_seed32
```
Caught in **1 of 6 attempts** (the process lives 10–30 ms, the key exists for ~1 ms of it). This
confirms SECURITY-R1 M-01/M-02 empirically: the private key crosses `to_openssh_private_key_pem`
and is not wiped before exit.

### 7.5 `wsecret-session.exe` — the resident helper: **nothing found**

My own `--once`/resident runs were **blocked**: the user's live helper holds
`Local\wsecret-session` (single instance; `main.rs:272/351`), and I will not touch it. So the push
window is **NOT VERIFIED** on my own store.

What I could do is dump the user's *running* helper read-only (mandated by the brief) with
structural needles only:

```
ts=8.9ms pass=1 region=0x7ff682771000+0x11000 IMAGE prot=0x2 needle=ssh_ed25519_str hits=3
```
`ssh-ed25519` appears **only in an IMAGE (read-only .rdata) region** — the binary's own string
constant. No heap copy of it, no `ecdsa-sha2-nistp256` (the user's key type) anywhere, canary
absent. That is consistent with `helper.rs`: "the helper does not sit on either while it waits for
the next session event" — `unlock_and_push` drops the store and the key before going idle. So the
resident helper at rest holds **no** passphrase, store key or private blob. (Caveat: the DPAPI
tier may cache nothing at all, and I could not observe the ~ms push window.)

### 7.6 Did the zeroization claims hold?

| asset / path | claim | measured | verdict |
|---|---|---|---|
| 476-byte decrypt buffer in `Store::walk` | wiped at end of scan | present 45.8 ms, **gone by 139 ms** (right after the scan) | **HELD** |
| store key in a CLI `Vault` | wiped on drop | present for the whole command, gone at exit | **held within the process**; Windows does not zero freed pages, so a fast re-spawn can land on them |
| passphrase in the CLI | `Zeroizing` on drop | **still readable at 494 ms = exit**; 2 copies from the first millisecond | **did not hold** (copies outside the `Zeroizing`) |
| passphrase in the app | cleared at `shell.rs:385/406` | **still readable at 10.3 s in 8 regions, UTF-8 + UTF-16** | **did not hold** |
| ed25519 private blob (`export`/push) | wiped | readable mid-command, unwiped at exit | **did not hold** (matches M-01/M-02) |
| revealed entry secret in the app | should not outlive the window | present while the window was up, gone by 2.4 s | **held** for the smoke/reveal path |
| base32 TOTP seed in the app | (R1 L-02/L-03) | never observed | **NOT VERIFIED** |

---

## 8. What held up (I could not break these)

* **The KDF really is the key derivation**: no way to weaken an existing store while keeping its
  data (§3.1). Header edits destroy access rather than downgrade it.
* **`MIN_OPSLIMIT = 100` is enforced before any derivation** — 0/1/99 refused with a typed error,
  so SECURITY-R1 H-01's "microsecond per guess" downgrade is closed.
* **No plaintext in the file**: no names, no secrets, no metadata beyond the entry count.
* **Per-store key isolation**: a block from another store with the same passphrase is rejected;
  contexts `MASTER`/`SECRET`/`PASSWD` and `msg_id` genuinely separate domains.
* **IV randomness**: 10 000/10 000 distinct SIVs; no `encrypt_iv` call path.
* **`pass` entropy**: the mapping is *exactly* uniform on 94 symbols; the `<25` quirk is cosmetic.
* **The 476-byte scan buffer is wiped** when the scan ends (measured, not assumed).
* **The resident session helper holds no key material at rest** (structural dump, §7.5).

## 9. NOT VERIFIED / limits of this report

1. **`wsecret.exe show` holding the entry secret**: not caught in 5 attempts (sub-ms window). The
   mechanism is proven for the app and for the 20 000-entry scan.
2. **`wsecret-session` push window** (the moment keys are in the helper): blocked by the
   single-instance mutex held by the user's live helper. I did not touch that process.
3. **TOTP seed residency in the app**: not observed (the smoke list query does not compute codes).
4. **PasswordBox-typed passphrase vs `--passphrase` argv in the app**: my app numbers include the
   argv copies; I cannot quantify the `PasswordBox` contribution without UI injection.
5. **The GPU figure is an assumption** (§2.3), not a measurement. Every GPU-day in §2.4 scales
   linearly with it.
6. **`pass` collision rate**: 10 000 samples cannot observe collisions (expected 8×10⁻⁹); I report
   the birthday point instead of pretending otherwise.
7. **KDF numbers are one machine's**, ARM64, 18 cores. A fast x86-64 core may be 2–5× quicker per
   guess; that only shortens the table by the same factor.

## 10. Answers to the six questions, in one line each

1. **KDF cost**: 1.52 ms/guess at `opslimit` 10000 → 657/s/core, 8 685/s on this 18-core box
   end-to-end; a 4-word diceware passphrase is ~1 000 GPU-days at the default (§2).
2. **Opslimit as an attack surface**: a header edit *breaks* the store instead of downgrading it
   (proved); the exploitable lower bound is 100 (89× cheaper); the ceiling cannot weaken anything,
   but `--max-opslimit 0` is deny-all in the CLI and no-ceiling in the helper (B-08); `2^64−1`
   still hangs an unattended unlock.
3. **`pass` entropy**: 6.5546 bits/char exactly, mean 23.08 chars → ~151 bits; 8-char prefix =
   52.4 bits, 0 collisions in 10 000, birthday 9.2×10⁷. Not the weak link.
4. **Other assets**: post-compromise, TOTP seeds and SSH private keys are two commands away and
   yield live codes and a signing key (proved). Without the passphrase: nothing but the entry
   count.
5. **Secretbox**: random 20-byte IV per encryption, contexts and `msg_id` enforced, but position,
   file identity and version are unauthenticated → silent duplicate/replay/resurrection (B-03).
6. **Memory**: measured, and the passphrase is the asset that leaks — 494 ms in the CLI and 10.3 s
   in the app, UTF-8 and UTF-16; the 476-byte decrypt buffer and the reveal window *were* cleaned.

## 11. Collateral damage, and what I cleaned up

* **Two accidental pushes of my probe key (`wsecattack-b-key`) into the user's real
  `\\.\pipe\openssh-ssh-agent`.** `SSH_AUTH_SOCK` pointing at a pipe that does not exist (or is
  busy) is silently ignored and the client falls back to the default agent. Both pushes were
  reverted with `wsecret ssh unload wsecattack-b-key`; the final `wsecret ssh status` shows
  **exactly one identity, the user's `ecdsa-sha2-nistp256 momo-@Morgan-RTXSpark`**. Nothing else
  was removed or added, ever.
* Stale PowerShell pipe servers (mine) killed; the wedged pipe name is free again.
* Temporary DPAPI blob for the throwaway store (`t10/store.unlock.dpapi`) deleted. All stores,
  keys, wordlists and dumps live only in `%TEMP%\wsec-attack-b`.
* No `wsecret`/`wsecret-app` processes of mine left running; the user's `wsecret-session.exe` and
  `ssh-agent.exe` were never signalled, suspended or modified.

## 12. Artefacts (for the reducer)

| path (`%TEMP%\wsec-attack-b\`) | what it is |
|---|---|
| `bench\` (`src/main.rs`) | release crate with: `bench` (KDF timing), `crack <store> <wordlist> <threads>` (real offline cracker), `derive-real` (10 k `pass` samples), `try` (one-passphrase decrypt), `mkstore` (N-entry store), `ivs` (IV/ctx/msg_id tests) |
| `mem.py` | `ReadProcessMemory` region walker + needle search (`regions`, `dump`) |
| `launch.py` | spawn → feed passphrase → poll-dump, per-needle first/last timestamps |
| `agenthold.py`, `pipehold.ps1` | wedged-agent experiment (blocked: named-pipe creation via ctypes fails on this ARM64 box; .NET works) |
| `kdf-bench.txt`, `kdf-bench2.txt` | raw bench output |
| `pass10k.txt`, `wordlist4.txt` | 10 000 derived passwords; 331 776-candidate list |
| `t3,t4,t5,t6,t7,t9,t10\` | stores/fixtures used above (t3 = cracked at 10 000, t4 = cracked at 100, t9 = 20 000 entries, t7 = the key/TOTP store) |