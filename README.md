# wsecret

`wsecret` is a Windows implementation of [`angt/secret`](https://github.com/angt/secret), written in Rust with a small wrapper around the pinned upstream **libhydrogen C** implementation.

It stores encrypted names and values in one portable `.secret` file and supports multiple passphrases, deterministic secrets, TOTP, and Windows OpenSSH. Unlike upstream, wsecret does not provide a full-vault `agent` command: each invocation that needs vault access unlocks for itself.

**Current status:** the library and CLI run on Windows 11 x64. ARM64 has cross-build evidence only; native ARM64 execution is unverified. See [Proof status](#proof-status).

## Requirements

- Windows 11 x64 for the tested path.
- Rust **1.100.0** (pinned by `rust-toolchain.toml`).
- MSVC and a Windows SDK with x64/ARM64 libraries.
- Optional for upstream-oracle tests: WSL with a Linux distribution and Python 3.
- Optional for independent SSH signature verification: OpenSSL 3.x with `pkeyutl`.

## Build

From the repository root:

```powershell
cargo build --workspace --release --locked
```

The executable is:

```text
target\release\wsecret.exe
```

For a smaller test build, use `cargo build --workspace --locked`.

## Quick start

These PowerShell examples use a store in the current directory so they do not touch your normal `~/.secret` file:

```powershell
$env:SECRET_STORE = "$PWD\demo.secret"

# Create the store. The default KDF cost is 100000 iterations.
.\target\release\wsecret.exe init

# Generate and print a new secret, then save it as "example".
.\target\release\wsecret.exe new example

# Read it back.
.\target\release\wsecret.exe show example

# List names protected by that passphrase.
.\target\release\wsecret.exe list
```

The first use of a new passphrase asks for confirmation. Names and values belonging to other passphrases remain encrypted and are preserved during mutations.

To create a store with a different KDF cost:

```powershell
.\target\release\wsecret.exe init opslimit 250000
```

`opslimit` is stored in the unauthenticated header. The minimum is `10000`, the creation default is `100000`, and wsecret's normal maximum is `1000000`. Above that maximum, wsecret refuses the store before deriving a key. For a **known, trusted** legacy store, use `wsecret --allow-expensive-kdf list` (or another command). The override removes the upper bound for that invocation; do not use it to inspect an unknown store.

## Commands

| Command | Purpose |
|---|---|
| `wsecret init [opslimit N]` | Create a new store. Fails if it already exists. |
| `wsecret list [NEEDLE]` | List names visible to the entered passphrase, optionally filtered by a case-insensitive substring. |
| `wsecret show KEY` | Print a value. Names containing `totp` produce a six-digit code. |
| `wsecret dump KEY` | Dump the stored bytes without TOTP transformation. |
| `wsecret new KEY` | Generate, print, and store a new random secret. Fails if `KEY` exists. |
| `wsecret set KEY` | Store a value read from the console or redirected stdin. For TOTP-named records, one trailing line ending is stripped from redirected input. Fails if `KEY` exists. |
| `wsecret renew KEY` | Replace an existing value with a newly generated secret. |
| `wsecret update KEY [NEWKEY]` | Replace a value, optionally renaming the record. |
| `wsecret pass KEY [SUBKEY ...]` | Derive and print a deterministic secret without storing it. |
| `wsecret ssh keygen KEY` | Generate and store a 64-byte Ed25519 record without writing a private key file; print only the public key. |
| `wsecret ssh agent KEY [CMD [ARG ...]]` | Load that record into the verified Microsoft `ssh-agent` service for the child's lifetime; do not pass a vault session. |
| `wsecret ssh seed new KEY` | Generate and store a 32-byte SSH seed record; print nothing, never overwrite. |
| `wsecret ssh seed {public\|private} KEY [ALGORITHM] [--name NAME] ... [-C COMMENT]` | Derive one SSH identity from the seed and print its OpenSSH public line; `private` writes the unencrypted OpenSSH private key only to a redirected disk file or pipe. |
| `wsecret ssh seed agent KEY [ALGORITHM] [--name NAME] ... [-- COMMAND [ARG ...]]` | Offer exactly that derived identity to the command and its descendants through wsecret's own per-invocation agent. |
| `wsecret version` | Print the upstream-compatible version (`0.21`). |

Exit codes are `0` for success or an intentional empty result, `1` for `Fatal: …`, `254` for parser help, and `255` for usage errors or completion.

### Store a value yourself

```powershell
# Prompts for the value on the console.
.\target\release\wsecret.exe set api-token

# Replace the value.
.\target\release\wsecret.exe update api-token

# Rename without changing the value: press Enter at the Secret prompt.
.\target\release\wsecret.exe update api-token old-api-token
```

There is no separate delete command. Rename a record to the `DELETED:` namespace to mark its slot for reuse:

```powershell
.\target\release\wsecret.exe update old-api-token DELETED:old-api-token
```

Press Enter at the value prompt to keep the old value during a rename.

### TOTP

A name containing `totp` treats the stored value as a TOTP seed:

```powershell
# Store a base32-encoded seed; totp32 performs base32 decoding.
.\target\release\wsecret.exe set example/totp32

# Print the current six-digit code.
.\target\release\wsecret.exe show example/totp32

# Read the original stored seed bytes instead of a code.
.\target\release\wsecret.exe dump example/totp32
```

### Deterministic secrets

`pass` derives output from the session key and every supplied component; it does not create a record:

```powershell
.\target\release\wsecret.exe pass me@example.com 2026
```

The same store, passphrase, and component sequence produces the same output on upstream and wsecret.

### SSH

wsecret supports two independent SSH custody models with different vault records and different agents. No `ssh seed` command uses the Microsoft `ssh-agent` service or a record created by `ssh keygen`, and `ssh keygen`/`ssh agent` never read a seed record.

#### Legacy Ed25519 record: `ssh keygen` and `ssh agent`

Generate an Ed25519 identity without exporting a plaintext private-key file:

```powershell
# Generate a key in memory and store its 64-byte Ed25519 record encrypted. Only the public key is printed.
.\target\release\wsecret.exe ssh keygen github

# Start PowerShell with that key available through the verified Microsoft ssh-agent service.
.\target\release\wsecret.exe ssh agent github powershell.exe -NoProfile
```

`ssh keygen` publishes the OpenSSH public-key line only after the vault write commits. If stdout then fails, the private key is already stored; do not rerun key generation or use `dump` to recover the public line (`dump` emits the private value).

`ssh agent` accepts only `\\.\pipe\openssh-ssh-agent`. Before writing to a connection, wsecret checks that the handle is a LocalSystem-owned pipe, checks its access rules, and matches the connected server PID to the running `ssh-agent` service. Third-party endpoints, including custom paths in `WSECRET_SSH_AGENT_PIPE`, are unsupported. If the endpoint cannot be verified, wsecret sends no key. This is the only command that loads a key into that service.

The child receives `SSH_AUTH_SOCK`, not the vault session key. This is the user's **shared** OpenSSH agent, not an agent isolated to the child or to one signing identity. The genuine service receives the reusable private key and controls its storage.

With no child command, `ssh agent` uses `$SHELL`, then `%ComSpec%`. To choose a program you installed yourself, pass a fully qualified local `.exe` path. Bare names are restricted to trusted Windows system directories; the current directory and `PATH` are not searched. Trust the child, its dependencies, and any shell startup scripts with access to the loaded SSH identity.

wsecret coordinates uses of the same public key and refuses to take ownership of a key already loaded. On normal completion it removes the identity it added. Other SSH clients do not participate in wsecret's lock: do not modify that identity externally during the command. If wsecret is killed or cleanup fails, inspect `ssh-add -l` and use `ssh-add -d path\to\matching-public-key.pub` for that key; do not clear unrelated identities.

#### Seed identities: `ssh seed`

`ssh seed` derives SSH identities from a 32-byte master seed kept in a vault record, and serves signing through wsecret's own per-invocation agent. It never touches the Microsoft `ssh-agent` service:

```powershell
# Generate and store a new 32-byte seed record. Nothing is printed.
.\target\release\wsecret.exe ssh seed new Work/Git/seed

# Print the OpenSSH public-key line for one derived identity.
.\target\release\wsecret.exe ssh seed public Work/Git/seed p384 --name work --name 2026

# Offer exactly that identity to ssh.exe and its descendants. Note ssh -a disables agent forwarding.
.\target\release\wsecret.exe ssh seed agent Work/Git/seed p384 --name work --name 2026 -- ssh.exe -a git@example.org

# Explicit private export: refuses to run unless output is redirected to a checked disk
# file or pipe. cmd redirection keeps the bytes; PowerShell '>' may transcode.
cmd /c ".\target\release\wsecret.exe ssh seed private Work/Git/seed p384 --name work --name 2026 > work.p384.key"
```

**Algorithms.** Compatibility is pinned to upstream `ssh-seed` **v0.1 only**. The optional `ALGORITHM` operand is one of exactly four selectors: `mldsa44-ed25519` (the default when omitted), `mldsa87-p384`, `p384`, and `rsa4096`; a seed's length never selects a profile and no other algorithm is retried. The first two are composite ML-DSA hybrids; `p384` is plain ECDSA P-384; `rsa4096` is a 4096-bit RSA key presented as `ssh-rsa` that signs only `rsa-sha2-256`/`rsa-sha2-512` — SHA-1 requests are refused. An unknown selector is rejected rather than treated as the default. The hybrids need SSH clients and servers that understand composite signatures; `p384` and RSA/SHA-2 are explicit alternatives, never automatic fallbacks. Register the public line for the profile and name sequence actually used. The bundled ML-DSA implementation is a non-FIPS AWS-LC build; no audit or FIPS validation is claimed for this combination.

**Names and comments.** `--name NAME` may be repeated. Names feed derivation in the given order as exact, case-sensitive bytes: `--name work --name 2026` derives a different identity than `--name 2026 --name work`, and changing a name's spelling or case changes the identity. Each name must be nonempty, contain no NUL byte, not begin with `-`, and not collide with a reserved selector. `-C COMMENT` (at most once, `public`/`private` only) is display-only, rejects CR/LF/NUL, and never feeds derivation. The vault record name is never derivation input.

**The seed record.** `ssh seed new KEY` fills the record with 32 fresh random bytes, prints nothing, and never overwrites an existing record. If the commit outcome is unclear, run `ssh seed public KEY` with the same operands to check before retrying. `public`, `private`, and `agent` read the record as **exactly 32 raw bytes** (including NUL/CR/LF): no TOTP or text normalization, no Base64, no suffix matching, and no truncation to 32 bytes. Any other length fails. The vault record name only locates the seed; it is not a derivation name and not a default comment. In this subtree `--keys-hex` decodes only the vault `KEY` operand, and global flags go before `ssh`.

**Enrollment and derived identities.** `ssh seed public` prints one OpenSSH public-key line to enroll on the server for the identity the command derived. Derivation is deterministic: the same seed, selector, and name sequence always yield the same identity. Adding a name or switching algorithm derives a **new** identity; it does not revoke or disable a public key already enrolled — remove that key from the server yourself when it must stop working. If the seed is compromised, every identity derived from it is exposed, for every name and algorithm.

**Private export.** `ssh seed private` is the only command that emits a private key, and only explicitly. It refuses to run when its standard output is a console or pseudoterminal; only a checked nonterminal disk file or pipe is accepted. The output handle is checked before the store is unlocked, and refusal or a pre-write failure emits zero key bytes. The key is **unencrypted** once written: whoever receives the file or pipe can retain it, and bytes already written to a broken output cannot be retracted. Nothing goes to the clipboard, to temp files, or to a child process by default.

**Agent.** `ssh seed agent` prepares exactly one identity and launches `-- COMMAND [ARG ...]`; with no child command it uses `$SHELL`, then `%ComSpec%`. Arguments after `--` are the child's own, preserved verbatim including flag-like and empty arguments; a dangling `--` is rejected. The trusted-executable rules above apply: bare program names resolve only in trusted Windows system directories (the current directory and `PATH` are not searched); pass a fully qualified local `.exe` path for anything else. Trust the child, its dependencies, and its startup scripts with the offered identity.

A minimal, hardened `wsecret.exe` launcher is the visible root while the agent runs. Its private handoff performs no store or passphrase work, starts the fully resolved application with the original argv (including argv[0]), waits for it, and returns its exit status. The requested command is a pinned ordinary descendant in the same non-breakaway, kill-on-close job and process-creation debug stream; it still receives only the duplicated standard handles and the filtered environment with `SSH_AUTH_SOCK`. The extra launcher is not a public command or a persistent relay.

**Normal-descendant DACL tradeoff.** The requested command and its initial thread use Windows default security descriptors, not the launcher's restrictive birth DACLs, so Win32 OpenSSH can perform its normal thread initialization. This deliberately gives the requested command ordinary Windows process/thread protection rather than the hardened root's protection; the launcher's own DACL is not relaxed. Pipe admission still requires the live connection-bound process pin and generation checks, and the job, handle allowlist, revocation, and cleanup rules are unchanged.

Signing admission remains limited to the pinned invocation tree: the minimal hardened launcher, the launched command, and its ordinary descendants. The launcher does not proxy signing for unrelated processes. Exiting the root ends the job: admission stops, pending I/O is cancelled, signing material is wiped, and remaining descendants and pipe handles are closed. There is no machine-wide agent, service, or daemon; nothing stays loaded after the command.

On workstation lock or sign-off, signing admission closes and the resident signing material is erased. It does not silently resume on unlock: the running command keeps refusing requests until the root exits, and signing again requires a relaunch after the next unlock.

This scope controls which processes may **open** a signing connection, not who ultimately benefits from a signature. An authorized process can request arbitrary signatures with the offered identity, delegate its connection, or relay requests to others; there is no protection against intentional forwarding, privileged debugging, or a compromised child. Use `ssh -a` or `ForwardAgent no` so the identity is not forwarded beyond the machine, and note that an explicit `IdentityAgent` in the SSH client configuration overrides `SSH_AUTH_SOCK`.

## Store location and byte handling

Store lookup order:

1. Nonempty `SECRET_STORE`.
2. `$HOME/.secret`.
3. `%USERPROFILE%\.secret`.

Examples:

```powershell
$env:SECRET_STORE = 'D:\Secrets\work.secret'
.\target\release\wsecret.exe list
```

Two optional modes handle arbitrary bytes:

| Option | Meaning |
|---|---|
| `--keys-hex` | Decode key, needle, and subkey operands as hexadecimal pairs. |
| `--pass-hex` | Read the passphrase at the prompt as hexadecimal pairs rather than text. |

Example: read the record named `test` using its hex-encoded name:

```powershell
.\target\release\wsecret.exe --keys-hex show 74657374
```

For binary values, use `dump` and a byte-preserving redirection mechanism. Avoid text-mode PowerShell pipelines for arbitrary binary data.

## Compatibility and security model

- The store uses upstream format version 0 and 512-byte blocks. Names and values are encrypted independently for each passphrase.
- The file is **not** tied to a Windows account or machine. DPAPI protects the unlocked session key **in memory**, not the portable store.
- The standalone executable restricts access to its process and threads as its first action in `main`, before crypto initialization, store access, or a passphrase prompt. It refuses to proceed if the protections cannot be applied and verified. No wsecret service or installer is required.
- Secret buffers are page-locked, zeroized, and excluded from WER dumps where supported. Idle session keys are `CryptProtectMemory` ciphertext; plaintext exists only during operation windows.
- Cooperating writers serialize through a canonical named mutex and per-record `LockFileEx`. Mutations preserve records belonging to other passphrases.
- Malformed and truncated inputs are rejected with bounded parsing; upstream-compatible read tolerance is retained where documented.

Important limits:

- Administrators, `SeDebugPrivilege`, kernel tools, and malicious code already inside the trusted zone are outside the same-user boundary.
- Startup hardening restricts **new** access requests. It cannot revoke handles granted before `main` (including a handle retained by the launcher), and does not guarantee protection from malware already running as your Windows user.
- A newly created unregistered thread can exist for one watchdog poll interval before detection.
- The format has no whole-store anti-rollback or authenticated header. These are inherited upstream limitations, not claims of stronger file integrity.
- Process-kill tests are not power-loss durability proof.

## Verify

Run the complete suite on Windows 11 x64:

```powershell
cargo test --workspace --locked -- --test-threads=1
```

Run only the process-protection acceptance harness:

```powershell
cargo test -p wsecret-cli --test p4 --locked
```

Build both release targets:

```powershell
cargo build --workspace --release --locked
rustup target add aarch64-pc-windows-msvc
cargo build --workspace --target aarch64-pc-windows-msvc --release --locked
```

The complete suite includes unit tests, pinned libhydrogen KATs, real CLI cross-checks, malformed-store cases, P4 process probes, concurrent writers, crash consistency, commit states, and overlapping-unlock residency. Some upstream-oracle checks require WSL; they fail loudly rather than silently skipping a missing prerequisite.

## Proof status

Evidence below was collected on **2026-11-17**, Windows 11 x64, unless stated otherwise.

| Area | Established evidence | Still pending / not claimed |
|---|---|---|
| Workspace | **430 tests passed** in the locked Windows 11 x64 workspace run on 2026-11-18, plus the standalone process/residency probes below | No claim beyond the executed host/configuration |
| Upstream compatibility | Real upstream-generated Linux store passes byte-exact `dump`/`list`/`show` checks; same-window upstream TOTP parity passes | Real macOS-origin and Windows→macOS round-trip evidence |
| Fixture provenance | `upstream-linux-origin.secret` was generated by the pinned upstream binary on Fedora 44/WSL2 | `linux-origin.secret` and `mac-origin.secret` are wsecret-generated stand-ins, not upstream-origin proof |
| x64 | Native debug tests and optimized release build pass | — |
| ARM64 | `aarch64-pc-windows-msvc` release build passes; PE machine field is `0xAA64` | Native Windows 11 ARM64 execution and tests |
| Process protection | P4a/b/d/e/f/g/h/i/j probes pass | P4c privileged controls require an elevated `SeDebugPrivilege` runner |
| SSH agent | All 9 native integration tests passed after removal of the full-vault agent, including signing through the real service without vault access, preloaded identities, and cooperating launches. | Ed25519 only. No isolation from external agent clients or guaranteed cleanup after a process kill. |
| `ssh seed` | v0.1 release fixtures and focused portable/core/CLI/native gates pass. Windows OpenSSH 10.4p1 P-384 and RSA/SHA-2 `ssh-add -T` pass. OpenSSH 10.6p1 P-384, RSA/SHA-2, and exact `ssh-mldsa44-ed25519` `ssh-add -T` plus public-key-only loopback logins pass through the documented test-only WSL relay; OpenSSL 4.0.3 independently verifies hybrid87 with its exact context. | No OpenSSH hybrid87 login is claimed. A real dedicated-console Ctrl+C test passes; real lock/logoff injection, an isolated service-absent Windows VM, and native ARM64 execution remain unverified. No audit or FIPS validation is claimed. |
| Concurrency/crash model | Writer-mutex DACL read back from the kernel; two-writer and access-error tests passed in both Debug and Release on Windows 11 x64 (2026-11-18). Commit-state, crash-consistency and overlapping-unlock checks cover the store. | No power-loss durability claim |
| Filesystems | NTFS rows executed on C:, D:, E:, F:, and G: | ReFS, FAT32, exFAT, and SMB rows have no evidence |
| Security review | Behavior-focused tests and an implementation-plan audit were performed | No formal cryptographic audit or proof of security |

Machine-readable fixture provenance and detailed evidence live in:

- `fixtures/stores/upstream-linux-origin.manifest.json`
- `fixtures/stores/manifest.json`
- `fixtures/e6-filesystem-matrix.json`
- `crates/libhydrogen-sys/PENDING.md`

## Rust library

`wsecret-core` exposes `Store`, `Session`, `Header`, `Limits`, `ScanOutcome`, and the shared error taxonomy. A host must initialize process protection before creating a session:

```rust
use wsecret_core::session::SecretBytes;
use wsecret_core::{NameError, ScanOutcome, Session, Store};

fn read_secret(path: &std::path::Path, pass: &mut [u8]) -> Result<SecretBytes, wsecret_core::Error> {
    wsecret_core::windows::security::init_process_protection()?;
    let (mut store, header) = Store::open(path)?;
    let mut session = Session::unlock(&header, pass)?;
    let result = match store.find(&session, b"example", false)? {
        ScanOutcome::Found { value, .. } => value,
        ScanOutcome::NotFound { .. } => return Err(wsecret_core::Error::Name(NameError::NotFound)),
    };
    session.lock();
    Ok(result)
}
```

Hosts creating threads must use `spawn_hardened_thread`, or harden and register each host thread before session use. Production session creation fails closed if initialization is skipped.

The future WinUI 3 C ABI is a design contract only; **no C ABI crate or GUI application is shipped**.

## Project layout

| Path | Contents |
|---|---|
| `crates/libhydrogen-sys/` | Pinned libhydrogen C, safe Rust wrapper, and upstream KATs |
| `crates/wsecret-core/` | Store format, sessions, cryptography dispatch, Windows security, and core tests |
| `crates/wsecret-cli/` | `wsecret.exe`, console and OpenSSH commands, and CLI acceptance tests |
| `fixtures/upstream/` | Minimal pinned upstream sources required by compatibility oracles |
| `fixtures/` | Store fixtures, manifests, oracle tools, and filesystem evidence |

## Pinned upstream revisions

- `angt/secret`: `e98103def4e062a6f9a8fa5e7693abe15f20817a`
- `libhydrogen`: `6c58976b3b9178441218c12bca2cc414d9efe30d`
- `argz`: `9aeb9e035c80236dfc86c2b3bd124044419d9531`

## Licenses

Preserve the applicable notices when redistributing source or binaries:

- Upstream `secret`: BSD-2-Clause — `fixtures/upstream/LICENSE`
- `argz`: `fixtures/upstream/LICENSE.argz`
- libhydrogen: ISC — `crates/libhydrogen-sys/vendor/LICENSE`
