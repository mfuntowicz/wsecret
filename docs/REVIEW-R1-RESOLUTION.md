# REVIEW-R1 + SECURITY-R1 — resolution (round 1)

Fixer report. Inputs: `docs/REVIEW-R1.md` (0 BLOCKER · 4 MAJOR · 7 MINOR · 5 NIT) and
`docs/SECURITY-R1.md` (0 CRITICAL · 2 HIGH · 3 MEDIUM · 9 LOW). Every BLOCKER/MAJOR and every
HIGH/CRITICAL is fixed; MEDIUM/LOW are fixed where cheap and otherwise justified below — nothing is
silently ignored.

Rules honoured: the store format, the crypto parameters, the parity behaviours and the CLI surface
are unchanged. Where a finding could only be fixed by drifting from `angt/secret`, the drift is
recorded in `docs/DEVIATIONS.md` (D10–D16) with its necessity. `crates/hydrogen-sys` was touched
**only** for R1-4/L-01/N1, which are findings about that binding (one additive function plus a
wipe on the failure path); nothing else in it changed. No git command was run.

## 1. Status table

### 1.1 REVIEW-R1

| ID | Sev | Status | What changed (file:line) | Test that pins it |
|---|---|---|---|---|
| R1-1 | MAJOR | **FIXED** | `Store::replace_at(key, old_name, entry)` added — scans for the *old* name and writes the new entry in that block (`crates/wsecret-core/src/store.rs:262`); `replace` is now its same-name case (`:247`). CLI `Vault::update` uses it instead of `remove`+`insert` (`crates/wsecret-cli/src/vault.rs:152`), so a rename leaves no `DELETED:` tombstone and never consumes an older tombstone slot. | `store::tests::r1_1_rename_in_place_keeps_the_size_and_leaves_no_tombstone`; `lib::tests::r1_1_update_renames_in_place_without_a_tombstone` |
| R1-2 | MAJOR | **FIXED** | TOTP base32 tail is no longer capped at 63: `BASE32_OUT_MAX = 63` still bounds the byte loop (upstream's `outlen == sizeof(out)-1` fatal) but the tail byte may reach `BASE32_TOTAL_MAX = 64`, which `s_totp` accepts (`crates/wsecret-core/src/totp.rs:32,44,146`). 101–102-char base32 secrets now produce a code like upstream; 103 is still `TotpTooBig`. | `totp::tests::r1_2_base32_tail_byte_reaches_the_upstream_limit_of_64` (the old `base32_size_limit` asserted the wrong thing and was corrected, not deleted) |
| R1-3 | MAJOR | **FIXED** | Committed a **C-produced** store: `crates/wsecret-core/tests/fixtures/upstream.secret` (2048 B) built by `upstream/secret.c` compiled and run under WSL2 Ubuntu (`cc -Wall -O2 secret.c`), plus `tests/fixtures/README.md` recording provenance, master key, opslimit, passphrase, entries, the C `pass` output and the file's sha256. New integration test opens it read-only and re-derives everything (`crates/wsecret-core/tests/upstream_fixture.rs`). A wrong `ctx "SECRET"`, `msg_id`, endianness or offset now fails. | `r1_3_c_written_store_opens_and_decrypts`, `r1_3_c_written_store_reproduces_the_derived_behaviours` (pins `pass me5@domain.com` → `Is\WH'/n{VD0#%Uo}7Y` from the C binary), `r1_3_a_rust_written_store_has_the_c_layout` |
| R1-4 | MAJOR | **FIXED** | Scanning allocates **nothing** per entry: `hydrogen_sys::secretbox_decrypt_into` decrypts into a reused buffer (`crates/hydrogen-sys/src/lib.rs:145`), `EntryRef<'a>` decodes by borrowing the plaintext instead of copying key+secret (`crates/wsecret-core/src/entry.rs:126`), and `Store::walk` reuses one 512-B and one 476-B buffer, materialising an `Entry` only for a hit (`store.rs:398`). Measured: **0 allocations** for a 200-entry `count()`/`scan_report()` (was ≥ 600). | `tests/no_per_entry_allocation.rs::r1_4_scanning_allocates_nothing_per_entry` (counting global allocator), `entry::tests::entry_ref_borrows_and_matches_the_owning_decode` |
| R1-5 | MINOR | **FIXED** | `Store::scan_report` / `list_with_report` count blocks that decrypted but did not decode (`store.rs:204,308,450`); `list` still skips them (no whole-file integrity) but the CLI prints `warning: N of M entries could not be read and are missing from this list` on **stderr**, leaving stdout byte-identical (`crates/wsecret-cli/src/commands.rs:217`, deviation D15). | `store::tests::r1_5_corrupt_entries_are_counted_not_silently_hidden`; `lib::tests::r1_5_list_warns_about_unreadable_entries` |
| R1-6 | MINOR | **FIXED** | Recorded as deviation **D10** (`docs/DEVIATIONS.md`), corrected `docs/WINDOWS-MAPPING.md` §8 (the "two concurrent `set`s both persist" row was false), and the CLI now renders the failure actionably: `Fatal: the secret store is open in another wsecret process; wait for it to finish and retry` (`crates/wsecret-cli/src/error.rs:118`). | `error::tests::r1_6_a_locked_store_says_what_to_do`; the §8 row is documentation |
| R1-7 | MINOR | **FIXED** | Recorded as deviation **D12**: wsecret appends after the last *whole* block and overwrites a torn tail; upstream desynchronises the grid. Behaviour unchanged (it was already the better one) — the drift is now written down. | `store::tests::undecryptable_and_partial_blocks_are_skipped` (existing; pins the grid repair) |
| R1-8 | MINOR | **FIXED** | The base64 `body` of the PEM is built in a `Zeroizing<String>` and the container/private-section are `Zeroizing<Vec<u8>>` (`crates/wsecret-ssh/src/key.rs:182,200,211`); `decode_armor`'s body is `Zeroizing<String>` (`:415`). | `key::tests::sec_r1_m02_pem_body_still_round_trips` (+ existing round-trip/armor tests) |
| R1-9 | MINOR | **FIXED** | `SshKey::validate()` checks ktype, 32-B public key, 64-B private blob and the embedded-public-key relation (`crates/wsecret-ssh/src/key.rs:123`); `Agent::add_identity_with` calls it before anything reaches the pipe (`agent.rs:281`). | `key::tests::r1_9_validate_accepts_a_consistent_key_and_rejects_the_rest`; `agent::tests::r1_9_add_identity_rejects_an_inconsistent_key` |
| R1-10 | MINOR | **FIXED** | TOTP module doc corrected: the effective limit is 64 bytes (63 loop + unchecked tail), matching `s_totp`'s `len > 64` refusal (`crates/wsecret-core/src/totp.rs:13-14,32-44`). | `totp::tests::r1_2_base32_tail_byte_reaches_the_upstream_limit_of_64` |
| R1-11 | MINOR | **FIXED** | Both behaviours documented on the crate root, including the "do not copy upstream's unchecked `memcpy` of `slen`" warning: `update KEY` + empty input is a no-op exit 0, `update KEY NEWKEY` + empty input copies the old secret, and the confirm prompt fires when `scan_report().entries == 0` (`crates/wsecret-core/src/lib.rs:58-77`). The CLI already implements both; `vault.rs` now points at `replace_at`. | CLI: `update_with_empty_input_keeps_the_old_secret`, `update_without_a_new_name_and_no_input_writes_nothing`, `a_wrong_confirmation_passphrase_is_fatal` |
| N1 | NIT | **FIXED** | `secretbox_decrypt` no longer `clear()`s on failure: it delegates to `secretbox_decrypt_into`, which zeroes the buffer with `hydro_memzero` (libhydrogen writes the *unverified* plaintext before the MAC check) (`crates/hydrogen-sys/src/lib.rs:125-135`). | `hydrogen_sys::tests::decrypt_into_a_reused_buffer_matches_the_allocating_form` |
| N2 | NIT | **WONTFIX** | `unix_now()` returns 0 before 1970 where C casts `time(NULL)` to `u64`. Only reachable on a clock set before 1970; upstream's output in that state is garbage, ours is the RFC 4226 code for counter 0. Changing it would mean deliberately printing nonsense. | — |
| N3 | NIT | **FIXED** (documented) | `Entry::new` accepts a zero-length secret on purpose; documented at `crates/wsecret-core/src/entry.rs:41-44` (upstream round-trips such an entry, so rejecting it would make a foreign store unreadable). | `entry::tests::round_trip_binary_secret_and_empty_secret` |
| N4 | NIT | **FIXED** | Two-tombstone ordering pinned. | `store::tests::n4_the_first_of_two_tombstones_is_reused` |
| N5 | NIT | **WONTFIX** | `PeekNamedPipe` + 1 ms poll instead of overlapped I/O. Documented design choice (see L-09); switching to overlapped I/O would add ~100 lines of `unsafe` for no user-visible gain, and the poll costs nothing at agent latencies. | — |

### 1.2 SECURITY-R1

| ID | Sev | Status | What changed (file:line) | Test that pins it |
|---|---|---|---|---|
| H-01 | HIGH | **FIXED** | `opslimit` is bounded to `[100, 2^24]`: `format::MAX_OPSLIMIT` (`crates/wsecret-core/src/format.rs:86`), enforced in `Header::parse` **before any derivation** (`:156-163`) and in `Store::create` (`store.rs:98-101`). `2^64-1` is now a typed `OpslimitTooBig` in microseconds instead of a permanent hang; `0`/`1` (the KDF downgrade) is `OpslimitTooSmall`. Deviation **D13**. | `format::tests::sec_r1_h01_rejects_a_hostile_opslimit`; `store::tests::sec_r1_h01_open_rejects_a_hostile_opslimit_instead_of_hanging` (asserts < 500 ms and typed errors); `store::tests::sec_r1_h01_create_rejects_an_opslimit_above_the_limit`; CLI `lib::tests::sec_r1_h01_init_refuses_an_opslimit_above_the_limit` |
| H-02 | HIGH | **FIXED** | Two layers. (1) `SSH_AUTH_SOCK` is no longer read: the endpoint is `\\.\pipe\openssh-ssh-agent` unless `WSECRET_SSH_AUTH_SOCK` asks otherwise (`crates/wsecret-ssh/src/agent.rs:63,79,91`). (2) The default endpoint is only used when the `ssh-agent` service is `RUNNING`, so a stopped service cannot leave the pipe name to a squatter (`agent.rs:105` + `crates/wsecret-ssh/src/sys/windows.rs:332`, SCM query with `SC_MANAGER_CONNECT`/`SERVICE_QUERY_STATUS`). Deviation **D16**. | `agent::tests::sec_r1_h02_ssh_auth_sock_is_ignored`, `sec_r1_h02_the_default_endpoint_requires_the_agent_service`, `sec_r1_h02_the_live_service_check_is_typed_and_fast` (real SCM, non-blocking) |
| M-01 | MEDIUM | **FIXED** | The two plain `Vec`s that carried the private key on the add path are now `Zeroizing`: the `ADD_IDENTITY` request body (`crates/wsecret-ssh/src/agent.rs:281`) and the framed copy in `exchange_stream` (`:171-172`). `wsecret-ssh` now depends on `wsecret-core` for `Zeroizing` only, so the wipe stays `hydro_memzero` and `PROJECT.md` §3.5 (no new `unsafe`) holds. | `agent::tests::add_identity_wire_bytes_are_exactly_the_protocol_form` (unchanged wire bytes) + `key::tests::sec_r1_m02_the_wipe_really_zeroes_the_buffer` for the wipe mechanism |
| M-02 | MEDIUM | **FIXED** | Every private-key buffer uses the volatile wiper: `SshKey::drop` and `hydrogen_wipe` (`crates/wsecret-ssh/src/key.rs:360,463`), the decoded armor copy (`:110`), `to_openssh_private_key_pem`'s container/section/body (`:182,200,211`), `generate_ed25519`'s seed and private blob (`:318,325`), `decode_armor`'s body (`:415`). | `key::tests::sec_r1_m02_the_wipe_really_zeroes_the_buffer`, `sec_r1_m02_pem_body_still_round_trips`, existing `pem_roundtrip_preserves_everything` |
| M-03 | MEDIUM | **FIXED** | `init` creates the store with a protected DACL `D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)` — owner, `SYSTEM`, `Administrators`, nobody else, no inherited ACEs (`crates/wsecret-core/src/sys.rs:102,247`); the descriptor is passed to `CreateFileW` so the file never exists with a wider ACL. Deviation **D14**. Verified on this machine with `icacls` (see §3). | `sys::tests::sec_r1_m03_the_store_is_created_with_an_owner_only_dacl` (reads the DACL back through `GetFileSecurityW` and asserts `D:P`, `OW`, `SY`, and the absence of `WD`/`BU`/`AU`) |
| L-01 | LOW | **FIXED** | Same fix as N1: the unverified plaintext is wiped on MAC failure instead of being `clear()`ed. | `hydrogen_sys::tests::decrypt_into_a_reused_buffer_matches_the_allocating_form` |
| L-02 | LOW | **FIXED** | `base32_decode` allocates its output once at the maximum size, so a growing `Zeroizing<Vec<u8>>` can never free a half-decoded seed prefix un-wiped (`crates/wsecret-core/src/totp.rs:120`). | `totp::tests::sec_r1_l02_the_output_buffer_is_preallocated` |
| L-03 | LOW | **FIXED** | The padded HMAC key copies are wiped with `hydro_memzero` before returning (`crates/wsecret-core/src/totp.rs:198-199`, after the digest is taken). | `totp::tests::hmac_sha1_matches_rfc2202` (behaviour unchanged); the wipe itself is a code-level guarantee, not observable |
| L-04 | LOW | **FIXED** | Read-only opens share `FILE_SHARE_READ` only, so nothing can write, delete or rename the store while it is being scanned (`crates/wsecret-core/src/sys.rs:380`). | `sys::tests::sec_r1_l04_a_reader_blocks_writers_but_not_other_readers` |
| L-05 | LOW | **DEFERRED** | Reparse-point check on the store path. Needs `GetFinalPathNameByHandleW` compared against the requested path (opening the reparse point itself would be wrong). The exposure is a same-user confused deputy that can already read and write the store directly; it is not on any key-material path. Deferred to the session-helper wave, which is the first component that runs with a different working directory than the user's shell. | — |
| L-06 | LOW | **FIXED** | `FakeAgent` and `ScriptedTransport` have manual `Debug` impls that print counts and `<redacted>`, never recorded requests (`crates/wsecret-ssh/src/agent.rs:390,579`). | `agent::tests::sec_r1_l06_the_fakes_debug_never_prints_a_request_payload` |
| L-07 | LOW | **WONTFIX** | `msg_id = 0` makes SIVs deterministic for identical plaintexts. Changing it would change the store format and break interop (`PROJECT.md` §1.1); upstream's random filler already makes identical blocks unlikely. Documented at `crates/wsecret-core/src/format.rs:88-89`. | — |
| L-08 | LOW | **FIXED** | `Agent::sign` checks the algorithm named in the reply against the key type (RSA `rsa-sha2-*` tolerated) and refuses a mismatch with `KeyIntegrity` (`crates/wsecret-ssh/src/agent.rs:351`). | `agent::tests::sec_r1_l08_sign_rejects_a_signature_for_another_algorithm` |
| L-09 | LOW | **WONTFIX** | `WriteFile` on the pipe is not deadline-bounded; bounding it needs overlapped I/O + `CancelIoEx`. Already documented in the module docs and on `AgentTransport` (`crates/wsecret-ssh/src/agent.rs:31-37`), and a request is ≤ 1 MiB to a service that drains immediately. Recorded, not hidden. | — |

## 2. Deviations added (all in `docs/DEVIATIONS.md`)

| # | What | Necessity (one line) |
|---|---|---|
| D10 | Store opened with `dwShareMode = 0` (no per-block `fcntl` serialisation); readers share read only | a torn read of the only copy is worse than a clear "busy, retry"; §3.8 mandates it |
| D11 | `update KEY NEWKEY` refuses a rename onto an existing name | upstream silently duplicates the name and loses the old entry; "an error must never cost data" |
| D12 | A torn trailing block is repaired instead of desynchronising the grid | one crash would otherwise corrupt every later write |
| D13 | `opslimit` bounded to `[100, 2^24]` on create and open | an attacker-writable header must not hang or downgrade the KDF (H-01) |
| D14 | `init` creates the store with an owner-only DACL | `0600` has no Windows equivalent; a synced folder would otherwise publish the store |
| D15 | `list` warns on stderr about unreadable entries | silently hiding user data is what a tampered store relies on; stdout unchanged |
| D16 | `SSH_AUTH_SOCK` ignored; explicit `WSECRET_SSH_AUTH_SOCK` + `ssh-agent` service check | no way to authenticate the pipe, so one hard-coded name owned by a running service (H-02) |

No new crates.io dependency was added. `wsecret-ssh` gained a path dependency on `wsecret-core`
(workspace crate) for `Zeroizing`, and `wsecret-cli` gained `hydrogen-sys` as a **dev**-dependency so
a test can craft an authentic-but-undecodable block.

## 3. Acceptance

```
$ cargo test --workspace
hydrogen-sys        6 passed
wsecret-cli lib    70 passed
wsecret-cli bin     0 passed
wsecret-cli tests  11 passed
wsecret-core lib  100 passed
wsecret-core tests  1 + 3 passed   (no_per_entry_allocation, upstream_fixture)
wsecret-ssh  lib   78 passed
wsecret-ssh  tests  1 passed        (live agent, real pipe)
doc-tests           0 + 0 + 2 + 2 passed
total 274 passed, 0 failed

$ cargo test --workspace --release
same suites: 274 passed, 0 failed

$ cargo clippy --workspace --all-targets -- -D warnings
Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.94s      (no warnings)

$ cargo fmt --all --check
(no output, exit 0)
```

Before/after test count: **245 → 274** (+29), 0 removed, 1 corrected
(`totp::tests::base32_size_limit` asserted the R1-2 divergence; it now asserts upstream's 63-byte
loop limit and the 64-byte total is pinned separately). No test was deleted to make anything pass.

### Smoke run (`target/release/wsecret.exe`, temp store, `SECRET_NO_CONSOLE=1`)

```
$ wsecret init                                    exit=0  store 512 B
$ printf 'PASS\nPASS\nhunter2' | wsecret set gmail
Passphrase: No secrets stored with this passphrase.
Please, retype it to confirm:                     exit=0  store 1024 B
$ printf 'PASS\n' | wsecret show gmail
Passphrase: hunter2                               exit=0
$ printf 'PASS\n' | wsecret list
Passphrase: gmail                                 exit=0
$ printf 'PASS\n' | wsecret pass gmail
Passphrase: ]%-9?MGmhEvx.uwl?/@~                  exit=0
$ printf 'PASS\n' | wsecret ssh gen work
Passphrase: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKDUXeHk/x0ugsLeS/2QjG03fV14xmQdKmUAqJCE6D01 work
                                                  exit=0  store 1536 B
$ printf 'PASS\n' | wsecret ssh load
Passphrase: work: loaded ssh-ed25519 AAAAC3… work  exit=0
$ printf 'PASS\n' | wsecret ssh status
Passphrase: [other] ecdsa-sha2-nistp256 AAAAE2VjZHNh… momo-@Morgan-RTXSpark
[wsecret:work] ssh-ed25519 AAAAC3… work           exit=0
$ printf 'PASS\n' | wsecret ssh unload work
Passphrase: work: unloaded                        exit=0
$ printf 'PASS\n' | wsecret ssh status            # only the pre-existing key remains
Passphrase: [other] ecdsa-sha2-nistp256 AAAAE2VjZHNh… momo-@Morgan-RTXSpark
                                                  exit=0
```

(`pass` output varies between stores because `init` picks a random master key; it is deterministic for
a given store file, which is what `r1_3_c_written_store_reproduces_the_derived_behaviours` pins against
the C binary. The pre-existing agent key was never touched: `[other]` before and after, and it is the
only key left.)

The DACL of the store the real binary created (`icacls`):

```
C:\Users\momo-\AppData\Local\Temp\tmp.ZJju5Me5wV\.secret OWNER RIGHTS:(F)
                                                         NT AUTHORITY\SYSTEM:(F)
                                                         BUILTIN\Administrators:(F)
```

### Non-Windows build (rule: "keep non-Windows compiling")

The workspace was type-checked for a non-Windows target (no Linux C toolchain exists on this
machine, so `cc` was pointed at WSL's gcc through a small path-translating wrapper; `cargo check`
never links):

```
$ cargo check --workspace --target x86_64-unknown-linux-gnu
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 4.58s
```

It compiles. The only diagnostics are 8 **pre-existing** `dead_code` warnings inside
`crates/wsecret-cli/src/sys.rs` (the CLI's Windows-only console constants and the `ConsoleError::Busy`
variant, unused on the stub path); none comes from this round's changes and none is an error. The
new stubs return typed errors: `wsecret_ssh::sys::require_agent_service` →
`Error::UnsupportedPlatform(...)`.

## 4. Deliberate deferrals / wontfix, with reasons

* **L-05 (reparse-point check)** — deferred to the session-helper wave: it needs
  `GetFinalPathNameByHandleW` and the exposure is a same-user confused deputy that can already touch
  the store directly. Not on a key-material path.
* **N2 (`unix_now` before 1970)**, **N5 (`PeekNamedPipe` polling)**, **L-07 (`msg_id = 0`)**,
  **L-09 (unbounded `WriteFile`)** — wontfix, reasons in the table. L-07 is parity (format); N2/N5/L-09
  would trade real complexity or interop for no observable improvement, and all four were already
  documented in-code.

## 5. What a reviewer should look at first

1. `crates/wsecret-core/src/sys.rs:243-330` — the new SDDL/DACL path and the `GetFileSecurityW`
   read-back are the only new `unsafe` in the fix; each block has a `// SAFETY:` note.
2. `crates/wsecret-ssh/src/sys/windows.rs:332-410` — the SCM query for H-02 (handles closed on
   every path).
3. `crates/hydrogen-sys/src/lib.rs:125-180` — the only change in the frozen crate: one additive
   `secretbox_decrypt_into` plus a wipe on the failure path (R1-4/L-01/N1 asked for exactly this).
4. `crates/wsecret-core/tests/fixtures/upstream.secret` — C-written bytes; regenerate only by
   re-running the commands in the README next to it.
