# SECURITY-R1 — adversarial audit of `wsecret-core` + `wsecret-ssh`

**Scope:** git HEAD `25621b1`; `crates/wsecret-core/src/*.rs`,
`crates/wsecret-ssh/src/*.rs` (plus `crates/hydrogen-sys` where the audit trail
required it). Reference: `upstream/secret.c`. No code was changed; hostile-input
probes ran from a throwaway crate outside the repo
(`%TEMP%\wsec-audit-r1`, path-dependencies on the two crates).

**Method:** code review as an attacker, plus executed probes: 200 000-case
random fuzzing of `Entry::decode`, `proto::decode_response`; every-truncation +
100 000 mutations of a valid `openssh-key-v1` PEM; a store file extended with
200 hostile blocks (random garbage and *validly encrypted* hostile plaintexts);
crafted headers with `opslimit` = 0 / 1 / 2 000 000 / 2^64−1. Workspace tests
(168 at HEAD) and clippy `-D warnings` were green before the audit.

---

## 1. Threat model

### Assets

| Asset | Where it lives | Crown-jewel? |
|---|---|---|
| Store key (32 B) | derived per unlock, in `StoreKey` | yes — decrypts every entry |
| Passphrase | user → `pwhash` | yes — offline-bruteforce target |
| Entry plaintext (passwords, notes) | 476-B blocks, `Entry` | yes |
| SSH private keys (ed25519 64 B) | `SshKey::private_blob`, agent wire frames | yes |
| TOTP seeds | entry secrets → `base32_decode`/`hmac_sha1` | yes |
| Master key | **plaintext in the file by design** — not secret | no |

### Adversaries

* **(a) Same-user process / stealer** — reads files the user can read, sets user
  env vars, opens the agent pipe, scrapes this user's process memory.
* **(b) Store-file writer** — can write or swap `~/.secret` (sync client,
  backup tool, another app) but cannot read process memory.
* **(c) Malicious / compromised SSH agent** — answers arbitrarily on the pipe.
* **(d) Off-box store holder** — got a copy of the store file (backup, sync,
  stolen disk) and attacks it offline.
* **(e) Crafted-input supplier** — hands wsecret a hostile store file or
  hostile `openssh-key-v1` container (e.g. "import this key").
* **(f) Local admin** — out of scope except that the design must not add
  exposure beyond what admin already has.

### Trust boundaries

1. Store file ↔ parser (`format.rs`, `entry.rs`, `store.rs`) — adversaries b/d/e.
2. Passphrase ↔ KDF (`key.rs`) — adversaries b/d (offline) and e (DoS).
3. Process memory ↔ OS / other processes — adversary a.
4. Named pipe ↔ agent (`agent.rs`, `proto.rs`) — adversary c; also a (pipe
   squatting / env redirect).
5. Key container ↔ parser (`key.rs`, `b64.rs`) — adversary e.
6. `crates.io` + vendored C ↔ build — supply chain.

---

## 2. Findings

Counts: **0 CRITICAL · 2 HIGH · 3 MEDIUM · 9 LOW** (14 total).
Each is marked **TESTED** (executed a probe) or **REASONED** (from code/protocol
analysis).

| ID | Severity | Area | Finding | Evidence | Status |
|---|---|---|---|---|---|
| H-01 | HIGH | crypto / parsing | Attacker-controlled `opslimit` from the store header is used unbounded: `2^64−1` hangs unlock forever; `0`/`1` is accepted silently → KDF downgrade enabling ~300 000 passphrase tries/s after a store swap | `store.rs:167-168`, `key.rs:50-58`, min only at `store.rs:92-93`, `pwhash.h:52` | **TESTED** |
| H-02 | HIGH | ssh agent | Agent endpoint is unauthenticated: `$SSH_AUTH_SOCK` is honoured blindly and the default pipe name can be squatted by any process when the service is down — a same-user stealer redirects `ADD_IDENTITY` (the private key itself) to its own pipe server | `agent.rs:47-70`, `windows.rs:80-96` | **REASONED** |
| M-01 | MEDIUM | secret lifetime | The SSH private key crosses the add path in plain `Vec`s that are never zeroized: the `encode_add_identity` payload and again the framed copy; both freed unwiped after the exchange | `proto.rs:492-522`, `agent.rs:127-137`, `agent.rs:226-243` | **REASONED** |
| M-02 | MEDIUM | secret lifetime | `SshKey` hygiene is best-effort to the point of being unreliable: `Drop` uses elidable `fill(0)`; `to_openssh_private_key_pem` wipes the container but not the base64 `body` String; `generate_ed25519` leaves the 64-B private key in a stack array; `decode_armor`'s body String unwiped | `key.rs:326-333`, `key.rs:178-181`, `key.rs:293-305`, `key.rs:447-486` | **REASONED** |
| M-03 | MEDIUM | file/OS | Store file is created with inherited ACL (NULL security descriptor); upstream uses `0600`. Safe in `%USERPROFILE%`, unsafe if `SECRET_STORE` points at a shared/synced directory | `sys.rs:89`, `sys.rs:169-171`; `secret.c:406` | **REASONED** |
| L-01 | LOW | secret lifetime | On MAC failure `secretbox_decrypt` does `m.clear()` (len=0, no wipe) — but libhydrogen writes the *unverified* plaintext into `m` before the MAC check, so a torn block of a real entry leaves plaintext in freed heap | `hydrogen-sys/src/lib.rs:142`, `impl/secretbox.h:224-229` | **REASONED** |
| L-02 | LOW | secret lifetime | `base32_decode` grows a `Zeroizing<Vec>` one push at a time; each reallocation frees the previous buffer unwiped, leaving decoded TOTP-seed prefixes in the heap. Latent hazard of `Zeroizing<Vec<u8>>` generally | `totp.rs:102-131` | **REASONED** |
| L-03 | LOW | secret lifetime | `hmac_sha1` copies the TOTP seed into `inner_key`/`outer_key` stack arrays that are never wiped | `totp.rs:159-167` | **REASONED** |
| L-04 | LOW | file/OS | Read-only open shares `READ\|WRITE\|DELETE`: another process can swap/replace the store mid-scan (integrity is safe — undecryptable blocks are skipped — but it chains into H-01 on the next open) | `sys.rs:181-188` | **REASONED** |
| L-05 | LOW | file/OS | No reparse-point/symlink check on the store path; a swapped symlink makes the exclusive writer corrupt a different file (same-user confused deputy only) | `sys.rs:150-171` (`wide`/`call_create`) | **REASONED** |
| L-06 | LOW | logging | `FakeAgent`/`ScriptedTransport` are public types whose derived `Debug` prints recorded requests; a recorded `ADD_IDENTITY` payload contains the private key. Test-oriented, but one `{:?}` in a caller's log dumps key material | `agent.rs:271-281`, `agent.rs:435-441` | **REASONED** |
| L-07 | LOW | crypto | `msg_id` fixed at 0 (upstream parity) makes secretbox SIVs deterministic: identical entry plaintexts yield identical blocks (mitigated by random filler). Inherited, documented | `format.rs:80-81` | **REASONED** |
| L-08 | LOW | ssh agent | `sign()` returns whatever blob the agent sends; the signature algorithm is never pinned to the requested key type, and there is no response/request binding (protocol has none) | `agent.rs:262-270` | **REASONED** |
| L-09 | LOW | ssh agent | `WriteFile` to the pipe is not deadline-bounded; a wedged agent can park the caller's thread. Documented in the module docs, kept here for completeness | `agent.rs:24-30`, `windows.rs:60-63` | **REASONED** |

### H-01 — attacker-controlled `opslimit`: hang + KDF downgrade (TESTED)

`Store::unlock` derives with `header.opslimit()` straight from block 0 of the
file; nothing bounds it on open (the `MIN_OPSLIMIT = 100` check exists only in
`Store::create`, `store.rs:92-93`). libhydrogen runs
`for (i = 0; i < opslimit; i++) gimli(...)` (`impl/pwhash.h:52`).

Measured on this machine (release build):

* `opslimit = 0, 1, 2` → derive succeeds in ~3 µs, **no error**;
* `opslimit = 2 000 000` → 335 ms (linear: ~0.17 µs/iteration);
* `opslimit = 2^64−1` → still running after 3 s (thread detached; would run
  ~10^11 years). A crafted store file **hangs every unlock attempt**.

Attack narratives:

* **DoS (adversary b/e):** swap `~/.secret` with a file whose header says
  `opslimit = 2^64−1`. The next unlock never returns; the app/session helper is
  dead until the file is restored.
* **KDF downgrade (adversary b):** swap the store with one whose header has a
  known master key and `opslimit = 1`. The victim's passphrase derives
  instantly; the store looks empty ("wrong passphrase?" — upstream shows no
  error by design). As soon as the victim *stores* anything, the attacker reads
  the new block and brute-forces the passphrase at ~3 µs/try (~300 000/s/core),
  recovering the passphrase **and** the newly stored secret — and the same
  passphrase likely protects the real store.

Upstream (`secret.c:210-213`) has the identical property, so this is parity —
but it is fixable on open without breaking any legitimate store: reject
`opslimit < 100` and `opslimit > MAX` (e.g. 2^24 ≈ 3 s on this machine) in
`Header::parse` or `unlock`, exactly as `hydro_pwhash_verify` does with its
`opslimit_max` argument.

### H-02 — unauthenticated agent endpoint: key push redirected (REASONED)

`default_agent_path()` trusts `$SSH_AUTH_SOCK` with no validation
(`agent.rs:62-70`); failing that it dials the well-known name
`\\.\pipe\openssh-ssh-agent`. Neither path authenticates the server. Two
practical attacks for adversary (a):

1. `setx SSH_AUTH_SOCK \\.\pipe\stealer` (user-writable, persistent). The next
   logon helper connects to the attacker's pipe and replays
   `SSH2_AGENTC_ADD_IDENTITY` — **the 64-byte private key is the payload** —
   straight into it.
2. If the `ssh-agent` service is stopped/disabled, any process may create that
   pipe name (pipe names are global and unreserved); wsecret connects to
   whoever answers.

Fix direction: default to the MS pipe only (ignore `SSH_AUTH_SOCK` unless
explicitly configured); before pushing, verify the `ssh-agent` service is
running and/or the pipe was created by the service (e.g. `GetNamedPipeServerProcessId`
→ process image check); document the residual.

### M-01 — private-key copies left in heap on the add path (REASONED)

`add_identity_with` builds the request with `proto::encode_add_identity`
(plain `Vec<u8>` containing `private_blob`), then `exchange_stream` copies the
whole payload into a second plain `Vec` (`agent.rs:128` → `proto.rs:130-139`).
Both are dropped unwiped when the call returns. So every key push leaves ≥2
heap copies of the private key in the wsecret process until the allocator
reuses them — undermining the planned `VirtualLock`/eviction story for the
session helper. Fix: reuse `wsecret_core::Zeroizing` (or a local equivalent —
the crate deliberately avoids the dependency, so a small `WipeOnDrop` newtype
works) for request/frame buffers on the add path.

### M-02 — `SshKey` zeroization is elidable and incomplete (REASONED)

* `Drop for SshKey` (`key.rs:331`) and the wipes in
  `to_openssh_private_key_pem` (`key.rs:180-181`) use plain
  `slice::fill(0)` — dead stores the optimizer may remove before
  deallocation; the codebase's own `zeroize` module uses volatile
  `hydro_memzero` precisely for this reason.
* `to_openssh_private_key_pem` wipes `private_section` and `container` but not
  `body` (`key.rs:178`) — a base64 encoding of the private key.
* `generate_ed25519` copies the private key into stack array
  `private_blob` (`key.rs:293-303`) which is never wiped; `seed.fill(0)` is
  again elidable.
* `decode_armor`'s `body` String (base64 of the key) is never wiped.

Fix: wrap these in volatile zeroization (`hydrogen_sys::memzero` or a
Zeroizing type) and wipe `body`.

### What held up (negative results)

* **Parsing robustness (TESTED):** `Entry::decode` — 200 000 random 476-B
  inputs, zero panics; boundary behaviour exact (secret of 472 B accepted,
  473 B rejected; `slen = 0xFFFF` rejected; keylen 255 accepted).
  `proto::decode_response` — 200 000 random inputs plus hostile counts
  (`u32::MAX` identities, giant string lengths) — typed errors only.
  `SshKey::from_openssh_private_key` — every truncation of a valid PEM,
  50 000 bit flips, 50 000 random inputs, `nkeys = u32::MAX`, `u32::MAX`
  declared strings — typed errors only. A 200-block hostile store (random
  garbage + validly-encrypted hostile plaintext) scans without panic; a wrong
  passphrase still yields an empty list.
* **Allocation bounds (TESTED):** frame length rejected *before* allocation at
  1 MiB; identity count capped at 4096 with a `count*8 ≤ remaining` pre-check;
  container parser allocates only what the input already contains.
* **Constant-time discipline (REASONED):** `hydrogen_sys::equal` for key-name
  compare (`store.rs`), `DELETED:` prefix (`entry.rs:66-69`) and passphrase
  verification (`key.rs`); the MAC compare is constant-time inside libhydrogen
  (`secretbox.h:229`). No `==` on key material in library paths.
* **Redaction (TESTED via crate tests + review):** `Debug` redacts on `Entry`,
  `StoreKey`, `Header`, `Zeroizing`, `SshKey`; no error variant carries key
  names, ciphertext or secret lengths.
* **File locking (TESTED):** writer open with `dwShareMode = 0` — my own probe
  was refused (Win32 error 32) when appending to an open store; `LockFileEx`
  covers exactly the 512-B block and errors propagate (no silent unlocked
  write); the guard unlocks on all paths; torn trailing blocks are tolerated
  and never desynchronise the block grid.
* **Vendored crypto (TESTED):** `diff -rq` — `crates/hydrogen-sys/libhydrogen`
  is byte-identical to `upstream/libhydrogen` (only `.git` extra), matching the
  pinned `6c58976`.
* **Supply chain (TESTED):** `cargo tree --workspace` at HEAD: runtime deps are
  `ed25519-dalek 2.2.0` (with `curve25519-dalek 4.1.3`, `sha2`, `subtle`,
  `zeroize` — the `zeroize` feature is active, so `SigningKey` wipes itself);
  build-only `cc 1.11` (+`find-msvc-tools`, `shlex`). All licences are
  MIT/Apache/BSD — compatible with the ISC workspace. No `windows` crate, per
  the §2.1 rule. `windows-reactor` is not in the graph yet (app wave); the
  `=0.100.0` exact pin in `docs/UI-STACK.md` must be enforced when
  `crates/wsecret-app` lands.

---

## 3. What an attacker can and cannot do today (plain language)

* **Same-user malware (a)** can: silently *use* any SSH key we pushed (the
  Windows agent has no per-use consent — platform behaviour); redirect our next
  key push to its own pipe and *steal* the key (H-02); read the store file and
  attack the passphrase offline (feasible for weak passphrases — see §4); swap
  the store to hang unlock or enable a KDF downgrade (H-01); find private-key
  remnants in our freed heap (M-01/M-02). It cannot: decrypt entries without
  the passphrase, or export private keys *from* the agent (the protocol has no
  export).
* **Store-file writer (b)** can: hang every unlock (H-01, one byte change);
  stage the KDF-downgrade passphrase theft (H-01); delete or corrupt entries
  (damage is silent — undecryptable blocks are skipped by design). It cannot:
  read any entry, recover the passphrase from the file alone, or crash the
  parser (TESTED).
* **Malicious agent (c)** can: see every private key we push (by design — it
  is the custodian); hang our writes (L-09); return junk signatures (L-08).
  It cannot: crash the client, or make it allocate beyond 1 MiB / 4096 entries
  (TESTED).
* **Off-box store holder (d)** can: run an unlimited offline passphrase attack
  — the KDF is not memory-hard (libhydrogen ignores `memlimit`) and default
  `opslimit = 10 000` costs ~1.7 ms per try on this machine, so weak
  passphrases fall; with the passphrase, *everything* in the store falls.
  Cannot: bypass the passphrase cryptographically.
* **Crafted-input supplier (e)** can: trigger the H-01 hang via a crafted
  header; feed hostile containers that are rejected cleanly. Cannot (found):
  panic, corrupt memory, or cause over-allocation in either parser.
* **Local admin (f)** owns the machine regardless (process memory, binaries,
  hiberfil); wsecret adds no meaningful new exposure here.

---

## 4. Residual risks the UI and README must state

1. **No per-use consent.** Once a key is in the Windows agent, *any* process of
   that user — including malware — can authenticate with it silently. Eviction
   on lock/logoff/idle shrinks the window; it is not a gate. Users who need a
   gate need the future "own agent" option (SSH-ON-WINDOWS.md §6).
2. **The agent is machine-wide.** It runs as `LocalSystem`, its pipe grants
   read/write to *all authenticated users*, and keys survive logoff until
   eviction. On shared machines another account can list and use pushed keys.
3. **Plaintext exists elsewhere.** The agent process holds the private key in
   cleartext; pagefile/hibernation/crash dumps may contain secrets despite
   `VirtualLock`/WER mitigations. "Never written to disk by wsecret" ≠ "never
   exists in plaintext anywhere".
4. **The passphrase is the whole vault.** The store file is safe to share only
   as long as the passphrase is strong: the KDF is CPU-only (~1.7 ms/try at the
   default). Say this next to the passphrase prompt, and warn against storing
   the file in synced folders/backups that are less protected than the
   passphrase.
5. **A store that "suddenly looks empty" is an alarm, not a bug.** After a
   swap/tamper, unlock shows zero entries with no error (upstream behaviour;
   H-01 makes it weaponisable). Until H-01 is fixed, the UI should warn when a
   previously non-empty store opens empty — and the user must not keep storing
   new secrets into it.
6. **Environment variables steer secrets.** `SECRET_STORE` and `SSH_AUTH_SOCK`
   decide where keys go (H-02); the UI should surface the effective paths.

---

## 5. Fix priority

1. **H-01** — bound `opslimit` on open (`100 ≤ opslimit ≤ 2^24`): one check in
   `Header::parse`/`unlock`; kills both the hang and the downgrade. Parity-safe.
2. **H-02** — authenticate/pin the agent endpoint before pushing keys; stop
   honouring `SSH_AUTH_SOCK` by default.
3. **M-01 + M-02** — route SSH-key buffers (request, frame, PEM body, keygen
   stack arrays) through volatile zeroization; make `SshKey::drop` use
   `hydro_memzero`-equivalent.
4. **M-03** — explicit user-only DACL at store creation.
5. L-items as hygiene (L-01 needs the `hydrogen-sys` review gate to touch).

---

## Appendix — probe harness

`%TEMP%\wsec-audit-r1` (outside the repo, deleted after use): a bin crate with
path-dependencies on `wsecret-core`, `wsecret-ssh`, `hydrogen-sys`. Probes:
opslimit timing/hang, 200 000-case fuzzers for `Entry::decode` and
`decode_response`, full-truncation + 100 000-mutation sweep of a valid PEM,
hostile store blocks (garbage + valid-MAC hostile plaintext), and the
exclusive-open check (which *failed the probe's own append* with Win32 error 32 —
confirming the writer lock). Key outputs:

```
opslimit=0: derive took 332.3µs (accepted, no error)
opslimit=1: derive took 3.4µs (accepted, no error)
opslimit=2_000_000: unlock took 346.6ms (linear scaling)
opslimit=u64::MAX: still running after 3 s -> CONFIRMED unbounded KDF hang
fuzz Entry::decode random: ok=38 err=199962 (no panic)
fuzz store blocks: listed 35 entries incl. hostile ones in 1.4ms (no panic)
fuzz proto: giant frame -> rejected before allocation
fuzz openssh container: truncation+flip+random done; nkeys=u32::MAX -> err
```
