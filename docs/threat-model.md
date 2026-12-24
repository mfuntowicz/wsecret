# WSecret Quick Access — threat model and data flow

Status: this document specifies the **design contract** implemented by the Quick Access
delivery (WinUI 3 app + Rust broker). It records what the design guarantees, what it does
not, and where evidence is still owed. See [Evidence status](#13-evidence-status) for the
executed x64 checks and the scenarios that remain unverified. Related documents:
[quick-access.md](quick-access.md) (feature and byte-mapping contract),
[build.md](build.md) (build/package/run).

## 1. Scope

In scope:

- The packaged C# WinUI 3 app (`WSecret.exe`, MSIX, unelevated) and the Rust broker
  (`wsecret-broker.exe`) it launches for one Quick Access session over one `.secret` store.
- The private launch-bound IPC channel between them, in-window passphrase entry (an
  accepted weakening, §7) alongside broker-owned secure input for secret values, Windows
  Hello PRF unlock, the UI-side favicon fetch and local logo cache driven by the stored
  `url` value, the Windows clipboard during sensitive copy, writes through the core
  writer-lock protocol, and the session lifecycle
  `Locked → Unlocking → Unlocked → Locking → Locked`.
- The portable store file as an untrusted, user-relocatable artifact (stolen-store and
  malicious-store threats).

Out of scope (explicitly):

- Kernel, hypervisor, administrator, `SeDebugPrivilege`, firmware, and DMA attackers.
- Malware already running inside the trusted zone (as the interactive user before
  hardening applies, or inside the broker/UI processes).
- The `wsecret` CLI, its OpenSSH agent path, and any SSH functionality. Quick Access does
  not use, spawn, or expose them.
- VBS enclaves. No enclave component exists; no enclave guarantee is claimed.
- Power-loss durability of the store, cloud sync, browser extensions, and screenshot
  capture by the user. Favicon *content* returned by a remote server is untrusted display
  data: only the path of the stored `url` value to the UI (F13) is modeled, not what a
  malicious favicon server returns or observes.

## 2. System components

| Component | Process / location | Privilege | Secret material held |
|---|---|---|---|
| Quick Access UI | `WSecret.exe` (C#/.NET 11/WinUI 3, MSIX full trust) | unelevated, interactive user | names and result metadata (session-scoped); the stored `url` value for favicon fetch; the passphrase transiently during in-window unlock (CLR string + UTF-8 buffer) — accepted weakenings (§7) |
| Broker | `wsecret-broker.exe` (Rust) | unelevated, interactive user | store handle, derived session keys, decrypted names/values, TOTP seeds and codes, passphrase scratch |
| Store | `.secret` file (portable, format v0) | user-readable file | all ciphertext; no plaintext |
| Hello binding record | `<store>.hello` sidecar next to the store (see §8) | exclusive-create hardened file path, reparse-rejecting reads | wrapped passphrase-equivalent (ciphertext) |
| Secure input control | native Win32 masked `EDIT` in the isolated `wsecret-broker.exe --native-prompt` helper | separate helper process, no vault/session | transient new secret value while typing (passphrase entry is in-window, §7) |
| Logo cache | UI-managed local cache of fetched favicons (only when the user-enabled favicon setting is on) | interactive user profile | favicon images derived from the stored `url` value |
| Windows Hello | `webauthn.dll` → Hello platform passkey (NGC/TPM) | OS | PRF key (device-bound, non-exportable) |
| Clipboard | Windows clipboard | shared system surface | one secret value for a bounded window |

Broker startup order (fixed, mirrors the CLI's proven order): process/thread admission
hardening and verification first, then crypto initialization, then the control handler,
then IPC. The broker fails closed if hardening cannot be applied and verified.

Native Windows libraries (DPAPI/WER, WebAuthn, OLE/clipboard, and the native prompt) are
initialized while locked, followed by explicit discovery registration. Registration uses
owned kernel handles and unique tokens, not numeric IDs alone: a trampoline can unregister
only its own token, exited objects are pruned positively, and a snapshot entry is rejected
only if it is still live. Watchdog retirement is joined before acquisition/discovery, so
lock/unlock and native/UI Automation initialization cannot legitimize a recycled or
still-exiting thread. Between serial broker requests,
`register_discovered_threads_for_session` also hardens native threads Windows creates
while a session is unlocked (for example OLE/clipboard workers). The watchdog poisons and
drains only when such a thread appears during a KDF or key-use operation; an idle thread
is registered instead of disconnecting the vault. Each session-scoped request has
one atomic admission (`begin_operation_batch`): all threads are validated before key use
starts, nested per-record key operations reuse that admission, and registration
is rejected until the request drains. Every plain key-use guard also closes with a
snapshot; nested operations inside a request batch reuse the batch's opening/closing
snapshots instead of paying per-record enumeration. A thread created during even a short
operation is caught at drain rather than excused by the next idle registration, and the
broker checks that result before responding. Acquisition/KDF guards close the same way:
publication failure poisons the process, and `Session::unlock` checks the acquisition
drain before returning success. It is never retroactively excused.

## 3. Assets

| ID | Asset | Sensitivity |
|---|---|---|
| A1 | Passphrase bytes (and the derived session key) | highest; typed once, broker copies erased on all paths — but transiently resident in the UI as a CLR string and UTF-8 buffer and on the pipe as mode-2 request bytes (accepted weakening, §7); while unlocked the broker also holds a passphrase-equivalent capability envelope in locked memory (§8 residency disclosure) |
| A2 | Partition unlock capability (derived session key) | highest; DPAPI `CryptProtectMemory(SAME_PROCESS)` ciphertext at rest in memory, `VirtualAlloc`+`VirtualLock` plaintext during operation windows only |
| A3 | Secret values and TOTP seeds | high; decrypted on demand into zeroizing buffers; never leave the broker — except the `url` value, readable by the UI via `GetUrl` (A10) |
| A4 | Record names / paths / breadcrumbs | sensitive metadata; session-only in the UI |
| A5 | TOTP codes | derived secret material; six ASCII digits, momentary |
| A6 | Hello PRF output / secretbox key | highest while live; zeroized after unwrap |
| A7 | Clipboard contents | high during the copy window |
| A8 | Store file | ciphertext; the v0 header is unauthenticated (see §12) |
| A9 | Item IDs / search text | sensitive metadata; session-scoped |
| A10 | Stored `url` value | medium; the only stored value that crosses to the UI (`GetUrl` for favicon fetch, cached locally) — accepted weakening (F13, §12) |

## 4. Data flow

```
            hotkey (RegisterHotKey) / tray
                        │
                        ▼
 ┌──────────────────────────────────────────────────────────────┐
 │ WSecret.exe  (C# WinUI 3, MSIX)                              │
 │  • metadata index (names, session-scoped IDs)                │
 │  • NO session key, NO seeds, NO values except url            │
 │  • passphrase transient at unlock (accepted, §7)             │
 └───────────────┬────────────────────────────▲─────────────────┘
                 │  two anonymous pipes       │
                 │  (versioned bounded frames)│
                 ▼                            │
 ┌──────────────────────────────────────────────────────────────┐
 │ wsecret-broker.exe  (Rust)                                   │
 │  • owns store handle, sessions, prompts, TOTP, writes        │
 │  • admission hardening + residency watchdog                  │
 └───┬──────────────┬──────────────────┬──────────────────┬─────┘
     ▼              ▼                  ▼                  ▼
 .secret store   broker-owned      webauthn.dll        Windows
 (portable,      masked native     → Hello PRF         clipboard
  format v0)     input (secret     (UV required;       (exclusions,
                 values only)      wraps capability)    bounded window)
```

| ID | Flow | Content | Boundary |
|---|---|---|---|
| F1 | Launch | pipe handle values on the broker command line (inert without the handles) | UI → broker spawn |
| F2 | Handshake | protocol version, feature flags, broker build identity | UI ↔ broker |
| F3 | Unlock (passphrase, mode 2) | passphrase typed into the in-window `PasswordBox` (CLR string + UTF-8 buffer in the UI, accepted weakening §7); the mode-2 `Unlock` request carries passphrase (and optional confirm) bytes over the private pipe; the broker zeroizes its copies; response `Ok` / `ConfirmationRequired` / `PassphraseMismatch` / `Cancelled` | user → UI → broker |
| F4 | Unlock (Hello) | fresh assertion request and PRF output on every accepted summon; stay broker ↔ `webauthn.dll` | broker ↔ OS |
| F5 | Search / enumerate | exact raw name bytes and opaque item IDs (session generation bound) | broker → UI (metadata) |
| F6 | Copy password | value bytes go to the clipboard only, never to the UI | broker → clipboard |
| F7 | Copy code | derived six digits to the clipboard; seed never leaves the broker | broker → clipboard |
| F8 | Create/update value | new value typed into broker-owned masked input; IPC carries path/metadata only — a stored `url` value is separately readable via `GetUrl` (F13) | user → broker |
| F9 | Lock | ordered invalidation; owned clipboard content cleared per the existing **Clear broker clipboard on lock** preference (auto-hide preserves the just-copied item until normal expiry) | both |
| F10 | Channel loss | pipe EOF → broker locks, drops sessions, exits | both |
| F11 | Hello enrollment | binding record written outside the store | broker → user state |
| F12 | Idle timer | five-minute lock armed by real user interaction only | internal |
| F13 | Logo fetch | when **Retrieve website favicons** is enabled and no local brand matches the group name, the stored `url` value (u16 length + bytes) for one name whose final component is exactly `url`, returned by `GetUrl` (0x0025); the UI fetches the favicon and caches it locally. Disabling the setting suppresses this read and network fetch for logo display | broker → UI (accepted value exposure) |

## 5. Trust boundaries and IPC identity

### 5.1 The private channel

- The channel is **two anonymous pipes created by the UI at launch**; the broker receives
  exactly the inheritable ends. Capability = possession of the pipe handles.
- There is **no named endpoint, no listener, no rendezvous secret, and no network
  surface**. Nothing exists to squat, discover, or connect to. A pipe name, a PID, or a
  same-user ACL alone is never treated as proof of identity (PID reuse and same-user DACL
  are documented insufficient).
- Broker launch uses the hardened birth-spawn path: only the duplicated std handles and
  the two pipe ends are listed in `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`; the broker verifies
  its birth descriptors before handling any request; the UI keeps only
  `SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION` on the broker.
- The broker binary is launched from its **trusted absolute installed path inside the
  package** (`Package.Current.InstalledLocation.Path\wsecret-broker.exe`) with package
  identity verified; reparse points and path substitution are rejected (final-path check
  on an opened handle, per core file policy). A missing or substituted binary is a visible
  failure; there is no fallback.

### 5.2 Peer authentication

- **Broker → UI:** the peer is by construction the single process that holds the other
  pipe ends — the parent that created the launch. No other party can join the channel.
- **UI → broker:** the UI created the broker process from the trusted path and holds its
  process handle; the handshake (`F2`) exchanges a version and build identity so a
  mismatched binary fails closed.
- Both processes apply the core's process DACL hardening (deny-ACE for the current user
  covering `PROCESS_DUP_HANDLE`/`WRITE_DAC` and thread equivalents, `OWNER_RIGHTS` limited
  to `SYNCHRONIZE|PROCESS_TERMINATE|PROCESS_QUERY_LIMITED_INFORMATION`, protected DACL),
  so a same-user peer cannot steal the pipe handles by handle duplication.

### 5.3 What an unrelated same-user process can and cannot do

| Action | Result |
|---|---|
| Connect to the running session's channel | **Cannot** — no named endpoint; handle theft blocked by the deny-ACE |
| Replay or inject frames | **Cannot** — no handle, no channel |
| Issue requests to the running broker | **Cannot** |
| Read the store file | Can, if the file's own ACL allows (same as the CLI's world); sees ciphertext only |
| Launch its own broker/CLI over the store | Can; still needs a passphrase; subject to writer-mutex conflicts on writes |
| Read broker/UI memory | **Cannot** through normal `OpenProcess` (deny-ACE); administrators/`SeDebugPrivilege` are out of scope |
| Observe the clipboard during a copy window | **Can** — clipboard is a shared surface (§9) |
| Log keystrokes at the OS input layer | Out of scope (keyboard filter drivers, assistive input) |

### 5.4 Wire protocol shape (contract)

Framing is explicit little-endian byte encoding, never native struct serialization: a
24-byte header (`magic "WSB1"`, `version u16 = 1`, `opcode u16`, `flags u32 = 0`,
`request_id u32`, `generation u32`, `payload_len u32`) followed by at most 65 536 payload
bytes. The first frame is a version handshake (`Hello`); there are no broker-initiated
push frames — exactly one response per request, matched by `request_id`. Requests carry
the session generation and opaque item IDs (store identity + session generation +
physical slot); stale IDs are rejected (`0x102 StaleGeneration`, `15 Conflict`, see
[quick-access.md](quick-access.md#broker-protocol)). Operation bodies — including the
Unlock mode-2 layout and `GetUrl` (0x0025) — are normative there too. Structural violations (bad
magic/flags/version, oversized or mis-sized frames) get one `1 InvalidArgument` response
and then the broker terminates the connection; semantic rejections answer a typed status
and the session continues. The byte-exact frame layout is normative in
`crates/wsecret-broker/src/protocol.rs`.

## 6. Threat analysis

| ID | Threat | Mitigation | Residual |
|---|---|---|---|
| T1 | Stolen store file | KDF (opslimit in file, min 10 000), per-partition encryption, names+values encrypted | v0 header unauthenticated; CPU-only KDF; weak passphrase = offline guessing (§12) |
| T2 | Malicious store contents | bounded parsing, structural validation per record, store-size and `ops_limit` ceilings checked **before** derivation/allocation (`OPS_LIMIT_MAX` 1 000 000, trusted per-open override to raise), refusal with actionable errors | upstream read tolerance retained for documented cases; DoS via valid-but-huge KDF cost below the ceiling costs CPU time |
| T3 | Unrelated same-user process | §5.3; capability channel; deny-ACE hardening | P4 parity gap: Windows has no exact `PR_SET_DUMPABLE(0)` equivalent; elevated attackers out of scope |
| T4 | Compromised UI | UI can only invoke its permitted commands; no generic decrypt endpoint; the only value-returning request is `GetUrl`, restricted to names whose final component is `url` | A compromised UI can enumerate names of the unlocked partition, trigger copies, issue writes, read `url` values, and capture the passphrase at the next in-window unlock — the permitted surface |
| T5 | Clipboard observers | §9: exclusions with no plaintext fallback, bounded window, generation-checked cleanup, clear on lock per preference (auto-hide preserves just-copied item until normal expiry) | Any local software reading the clipboard during the window sees the value; pre-existing history entries are not retroactively deletable |
| T6 | Input capture | secret values are typed into broker-owned masked input; the passphrase is typed into the in-window masked `PasswordBox` (accepted weakening: it transiently exists as a UI CLR string and UTF-8 buffer and crosses the pipe as mode-2 request bytes — the CLR string cannot be reliably zeroized, §7); caps (127-byte passphrase); broker zeroization on all paths | the UI process can expose the passphrase while the transient string is live (memory, swap, dumps); OS input stack, IME/TIP alternatives, on-screen/assistive keyboards are outside the boundary |
| T7 | Hello abuse / recovery | §8: fresh UV-required PRF release on every accepted summon after revoking the old session, hide locks, AEAD-wrapped capability, fail-disabled, explicit invalidation and passphrase fallback | PRF is deterministic and not challenge-bound; Hello PIN caching ticket semantics; PIN reset destroys enrolled keys; no claim of blocking automation in an already unlocked visible UI or verifying each copy |
| T8 | Lifecycle races | generation-checked publication; lock invalidates before clearing; late clipboard/search/Hello completions discarded (§10) | none known beyond crash during the ordering (broker exit closes everything) |
| T9 | Metadata leakage | names/session IDs are session-only; no plaintext index on disk; no recents/telemetry/dump payloads; redacted diagnostics; UIA nodes cleared on lock | the stored `url` value crosses to the UI for favicon fetch and favicons are cached locally (accepted weakening, F13); a CLR string cannot be reliably overwritten (names, `url`, and the passphrase during unlock); metadata exposure to the UI process is inherent to display |
| T10 | Concurrent writers | core writer mutex + per-block `LockFileEx` + 6b revalidation + `CommitOutcome` reconciliation; identity revalidated immediately before commit | cross-host writers on shared filesystems remain unsafe (documented CLI limitation) |
| T11 | Broker loss / restart | channel EOF → lock/drop/exit; UI shows locked state; item IDs die with the session generation | in-flight copy may already have published (window applies until timeout) |
| T12 | Store replacement | 6b identity binding (final path + file identity) → `Conflict`, session invalidated | attacker who can swap the file can also deny service |

## 7. Secure input ownership

Two input paths with different owners. The passphrase path is an **accepted weakening**,
recorded here plainly; the secret-value path is unchanged and stays broker-owned.

**Passphrase entry — in-window `PasswordBox` (accepted weakening):**

- **Ownership:** the passphrase is typed into a masked WinUI `PasswordBox` on the lock
  screen; a second confirm `PasswordBox` appears when the broker answers
  `11 ConfirmationRequired`, and **Enter** submits either (Windows Hello remains an
  alternative gesture, §8). There is no broker-owned prompt for passphrase entry and no
  Retry broker action.
- **Residency (accepted):** the passphrase transiently exists in the UI process as a
  managed **CLR string** and a **UTF-8 buffer**, and crosses to the broker as **mode-2
  `Unlock` request bytes** over the private pipe (F3;
  [quick-access.md](quick-access.md#broker-protocol)). **A CLR string cannot be reliably
  zeroized.** The UI clears the box and drops its references immediately after submission,
  never retains the passphrase for automatic retry, and keeps it out of view models,
  command lines, environment variables, temporary files, logs, crash-dump payloads it
  controls, and telemetry — but UI-process memory (swap, a dump of `WSecret.exe`) can
  capture it while the transient string is live.
- **Broker side:** the mode-2 request is bounded (`pass_len` 1..=127, `confirm_len`
  0..=127, `PASSPHRASE_MAX_BYTES` cap) and the broker zeroizes the passphrase and confirm
  buffers on every path — success, failure, mismatch, cancellation, and teardown.
  Oversized or malformed length fields are refused **before** derivation or allocation.
  Derived keys exist at rest only as `CryptProtectMemory(SAME_PROCESS)` ciphertext.

**Secret-value entry — broker-owned masked input (unchanged):**

- **Ownership:** secret-value entry uses a **native Win32 window in an isolated
  `--native-prompt` helper process**, not any WinUI element and not the process that holds
  vault sessions. The reusable topmost window has a masked `ES_PASSWORD` `EDIT`, prompt
  label, and OK/Cancel controls. The main broker launches the helper over private
  inherited anonymous pipes with bounded `WSP1` framing and a kill-on-close job; the
  helper owns only transient prompt bytes. Show/focus/hide, masked-character, and
  cross-thread UI Automation warm-ups happen before native-thread registration and before
  the first value prompt. No managed string is ever created from the input.
- **Buffer path:** native masked `EDIT` (OS-owned) → bounded `EM_GETLINE` UTF-16 scratch →
  UTF-8 decode/validation into a broker buffer → store value. The edit text and undo
  buffer are cleared immediately after every read; UTF-16 and result scratch are zeroized
  on every path, including cancellation and queued/dropped replies. Embedded NUL and other
  control bytes are rejected rather than truncated. The window is destroyed and its
  hardened thread joined at teardown.
- **Limits:** hex entry ≤ 254 characters; secret value ≤ 511 bytes (`SECRET_MAX_BYTES`).
  Oversized input is refused with an actionable error **before** derivation or allocation.
- **Never present in:** secret values and TOTP seeds are never present in C# strings, view
  models, UI↔broker IPC frames, command lines, environment variables, temporary files,
  logs, crash dumps (WER excluded), or telemetry. The only stored value the UI may read is
  the `url` value via `GetUrl` (F13, accepted), and the only secret the UI ever holds is
  the passphrase above.
- **Erasure:** value scratch zeroized on success, failure, cancellation, lock, hide, and
  shutdown; control content cleared at unlock end and at every lock; neither input path
  retains anything for automatic retry.
- **Residual limits:** the keyboard input path below the application (kernel input
  drivers, assistive technology, hardware key loggers) is outside the boundary for both
  paths; a compromised broker process owns all secrets by design; a compromised UI
  process captures the passphrase at the next unlock and every `url` value (T4).

## 8. Windows Hello PRF binding and recovery

- **Provider and operation:** the Windows Hello platform passkey reached through
  `webauthn.dll` (documented Win32 WebAuthn API). The key operation is a **PRF evaluation
  (CTAP2 `hmac-secret`)** with **user verification required** (PIN or biometric). This is
  a capability release, not a signature (`KeyCredentialManager` signing is rejected:
  sign-only), and not consent + DPAPI (`UserConsentVerifier` is rejected: a consent prompt
  must not gate an ordinary DPAPI blob). Ceremonies supply a real foreground parent HWND
  and cancellation GUID. A hardened watcher calls `WebAuthNCancelCurrentOperation` at the
  request deadline so a modal ceremony cannot survive a stuck desktop indefinitely.
  The broker processes one request at a time. While Windows displays its dialogs,
  enrollment remains session- and generation-bound but does not touch the retained
  passphrase. After the ceremony the broker hardens and registers new Windows workers
  before reading PRF bytes or accessing the passphrase. The guarded seal or unseal
  must pass a closing thread check before its result can be used or saved.
- **Enrollment:** opt-in only, after a successful passphrase unlock of the target
  partition. A discoverable/resident credential is created with RP ID **`"wsecret.local"`** and
  WebAuthn user handle `hydro_hash(store_master ‖ user_sid_hash)` under context
  `"WSHLOUSR"` — distinct per store, so a second store's enrollment never overwrites the
  first credential — and user verification is required on both calls. **The enrollment PRF
  probe is the capability check**: registration's `bPrfEnabled` is treated as untrusted, a
  credential whose PRF output cannot be probed is not enrolled.
- **Binding record:** a binary sidecar **separate from the portable store**, at
  `<store path>.hello` (default store: `%USERPROFILE%\.secret.hello`), written through the
  store's exclusive-create hardened path (non-inheritable handle) and read with
  reparse-point rejection. A same-directory temporary file is flushed and verified
  before replacing the binding; the final file is read back before reporting success.
  Version-1 layout (`WSHB`):

  | Offset | Size | Field |
  |---|---|---|
  | 0 | 4 | magic `"WSHB"` |
  | 4 | 1 | `version` = 1 |
  | 5 | 1 | `flags` = 0 |
  | 6 | 2 | `reserved` = 0 |
  | 8 | 32 | `store_master` — store header master field (store identity binding) |
  | 40 | 32 | `user_sid_hash` = `hydro_hash(current user SID)` ctx `"WSHLOSID"` (account binding) |
  | 72 | 2 | `cred_id_len` u16 LE (1..=1024) |
  | 74 | N | `cred_id` — WebAuthn credential ID (device binding) |
  | 74+N | 32 | `prf_salt` — PRF input (default WebAuthn-PRF hash mode; no raw-salt flag) |
  | 106+N | 24 | `nonce` |
  | 130+N | 2 | `sealed_len` u16 LE = 512 |
  | 132+N | 512 | `sealed` = `hydro_secretbox` (ctx `"WSHELLO1"`, key = 32-byte WebAuthn PRF output) over a 476-byte envelope |

  The sealed envelope is `u8 version = 1 ‖ u8 pass_len ‖ passphrase bytes ‖ zero
  padding` — a **broker-private capability envelope holding the master passphrase
  (passphrase-equivalent)**. The raw partition/session key is never persisted or exported
  anywhere. Binding scope: this Windows user (SID hash), this device (the
  device-bound platform credential), this store (`store_master`), and — through the
  sealed passphrase — this partition. The portable `.secret` file is untouched and stays
  host-independent.
- **Unlock:** every accepted summon requires a fresh assertion for the stored
  `credentialId` with required UV for the enrolled partition; the previous session is
  locked first, even if on-screen, and no item is auto-selected after success.
  Overlapping hotkeys are ignored while a prompt is open. Cancel, unavailable, not
  enrolled, timeout, or broker loss never restore unlocked state; manual passphrase
  recovery remains available. The assertion's authenticator-data **UV (0x04) and UP bits
  are verified before any PRF output is used** (CTAP `CredRandomWithUV` vs
  `CredRandomWithoutUV`); `prf_salt` is evaluated in default WebAuthn-PRF hash mode; the
  32-byte PRF output must open `sealed` (missing PRF output, wrong length, or MAC
  mismatch fails closed with the store untouched). The unwrapped passphrase-equivalent
  drives an ordinary broker unlock and is held only in locked memory; PRF/secretbox-key
  copies are zeroized.
- **Residency disclosure:** while a session is unlocked the broker additionally holds the
  passphrase-equivalent in locked memory (zeroizing `SecretBytes`) until Lock, hide,
  disconnect, or drop. This is an explicit, sanctioned design decision (broker `main.rs` /
  `hello.rs` module docs): no raw key material is persisted and no re-prompt is needed
  within one unlocked session — at the cost that broker-memory compromise while unlocked
  yields the passphrase-equivalent. Hide to tray (Esc, Close, or successful palette copy
  auto-hide) locks and clears results, so no unlocked session is retained across summons.
- **Invalidation and recovery:** PIN reset (destructive by default: Hello deletes the old
  key material), credential deletion (including deleting the passkey in Windows Settings —
  that destroys the wrap key, so unlock reports `0x107 HelloFailed` until re-enrollment),
  Windows profile change, TPM key change/lockout, store replacement (identity mismatch),
  sidecar file deletion or the explicit **HelloForget** command → binding invalid →
  **fall back to passphrase** and require explicit re-enrollment after a passphrase
  unlock. The store remains passphrase-unlockable forever; the passphrase is never
  retained to power an automatic retry. With no enrolled Hello, the shortcut leaves the
  standard locked screen with manual passphrase entry and no automatic fallback. If the
  cryptographic contract cannot be demonstrated for a configuration (absent hardware or
  policy, per-app passkey privacy denial on Windows 11 24H2+, unavailable platform
  authenticator), Hello stays unavailable and the UI says so **without exposing store
  metadata**.
- **Limits (documented, not hidden):** at-rest exposure of the sidecar is exactly
  `PRF(credential, prf_salt)` + required UV (biometric/PIN of the enrolled user) +
  device-bound credential + constant-time store/user binding checks (`hydro_equal`): a
  stolen sidecar alone reveals nothing. But sidecar **plus** a Hello compromise yields the
  passphrase-equivalent — which, unlike a session key, also unlocks that partition on any
  host that has the store; this is inherent to wrapping a passphrase and is the price of
  the no-key-export rule. PRF is deterministic and **not challenge-bound** — each gesture
  releases the same capability; the app rate-limits unlock attempts and never treats a PRF
  result as fresh authentication evidence. Each accepted summon performs a fresh
  UV-required PRF evaluation, but Microsoft documents Hello PIN caching as per-process
  tickets (first use prompts; later private-key operations may not re-prompt), so an OS
  re-prompt is not guaranteed within one broker life; the broker still requires the fresh
  PRF release and never reuses an old session. Hello keys are device-bound and do not
  roam.

## 9. Clipboard contract and limits

- The **broker** performs every sensitive copy, and only after an explicit user gesture.
  Secret bytes travel broker → clipboard; they never enter the UI process.
- **Mechanics:** `OpenClipboard` is retried at most 5 × 50 ms, then the copy fails with
  `ClipboardError`. Inside one clipboard hold: `EmptyClipboard` → publish the three
  registered exclusion formats first (**`ExcludeClipboardContentFromMonitorProcessing`**,
  **`CanIncludeInClipboardHistory`**, **`CanUploadToCloudClipboard`**, each with a
  serialized 4-byte DWORD 0 payload) → then `SetClipboardData` of `CF_UNICODETEXT` and of
  the registered raw format **`WSecret/Bytes`** (exact raw value bytes). If the exclusions
  cannot be installed, the copy **fails** — there is no plaintext fallback.
- **Text passwords** are published with exact content preserved (no newline, whitespace,
  or normalization changes). A value that is not valid UTF-8 text without an interior NUL
  is **refused with a typed error** (`0x109 ValueNotText`) and **nothing** is published —
  no raw-format-only success path; the UI explains and points at the CLI for binary
  values.
- **Timeouts:** 30 seconds for passwords and values (request override clamped 1..=30 s);
  for a code, the earlier of that timeout and the remaining code window. Owned content is
  cleared on lock and on channel loss wherever Windows allows, per the existing **Clear
  broker clipboard on lock** preference; auto-hide preserves the just-copied item until
  normal expiry.
- **Publication and cleanup are failure-atomic:** all exclusion/text/raw blocks are staged
  before opening the clipboard. UTF-16 is encoded directly into its publication allocation;
  no ordinary plaintext `Vec<u16>` is retained. A failed publication rolls back within the
  same hold, and locally owned secret blocks are zeroized before `GlobalFree`. If rollback
  itself fails, ownership is retained for retry.
- **Cleanup is ownership-checked:** the copier records the clipboard sequence number at
  publication; cleanup rechecks it under exclusive clipboard access and clears **only** an
  item still owned by this session — a newer item from another application is never
  erased. The clipboard hold is retained through clearing, and ownership survives
  contention/failed clearing for retry. A late cleanup after lock never publishes or
  resurrects anything (§10).
- **Expiry is event-driven:** the hardened expiry thread sleeps while unowned, wakes on
  publication/shutdown, and waits until the actual deadline. It does not poll every 250 ms
  in the hidden/locked steady state.
- **Limits (must be understood):** the system clipboard is readable by other local
  software during the copy window; exclusions are honored by Windows clipboard history
  and cloud sync, not by arbitrary third-party clipboard managers; content already copied
  before a failure is not retroactively erasable from third-party stores; screenshots,
  screen readers, and elevated observers are out of scope.

## 10. Session lifecycle and invalidation ordering

States: **Locked → Unlocking → Unlocked → Locking → Locked**.

| State | Legal operations | Everything else |
|---|---|---|
| Locked | unlock request (passphrase or Hello), quit | rejected; no IDs, no index, no owned clipboard except an auto-hide copy retained until normal expiry |
| Unlocking | cancel | one in-flight derivation/PRF; superseded results discarded |
| Unlocked | search, enumerate, copy, code, write, enroll Hello, lock | stale IDs rejected (`Conflict`) |
| Locking | none | in-flight work cancelled; publication refused |

- **Lock triggers:** explicit Lock command, any registered global shortcut summon (revokes
  the old session first, even if on-screen), hide to tray (Esc, Close, or successful
  palette copy auto-hide), workstation lock, suspend, sign-out, private channel loss (pipe
  EOF / broker death), and inactivity — default **five minutes**, armed only by **actual
  user interaction** (keystroke, click, gesture). Background timer ticks, search
  completion, and code refreshes never reset the timer; the code countdown timer runs only
  while the Codes view is visible and unlocked.
- **Ordering rule:** the session generation increments when an unlock attempt finishes
  (success **or** failure) and when a lock finishes; every publication (clipboard write,
  search batch, Hello completion, write commit) revalidates the generation at its commit
  point. A late completion carrying a stale generation is dropped — a locked session is
  never resurrected.
- On lock: cancel work, invalidate IDs, clear the index and results, clear UI automation
  nodes and transient UI state, clear owned clipboard content (generation-checked), close
  and zeroize the session key, drop broker-side plaintext buffers. Auto-hide preserves the
  just-copied clipboard item until normal expiry; a normal lock follows the existing
  **Clear broker clipboard on lock** preference. Every accepted summon starts from Locked
  and requires a fresh Hello PRF unlock for enrolled partitions; overlapping hotkeys are
  ignored during a prompt, and cancel, unavailable, not enrolled, timeout, or broker loss
  never restore unlocked state. Manual passphrase recovery remains available. After
  unlock no item is auto-selected until the user searches or selects. Opening a second
  instance or reopening from the tray activates the hidden app on the lock screen.

## 11. Writes, conflicts, crash consistency

- Mutations reuse the core protocol unchanged: canonical writer mutex
  (`Global\wsecret-store-…`), per-512-byte-block `LockFileEx`, 6b identity revalidation,
  exact block writes, `FlushFileBuffers`, and the `CommitOutcome` trichotomy
  (`NotCommitted` / `Unknown` / `Committed`) with warning bits
  (`WARN_POST_COMMIT_PANIC`, `WARN_POST_COMMIT_CANCELLED`, `WARN_ABANDONED_MUTEX`).
- Record identity is revalidated immediately before commit (compare-and-set on the target
  slot's exact name bytes); a mismatch aborts with `Conflict`. On an `Unknown` commit
  result the broker re-reads and reconciles before any retry.
- Only the target record is rewritten; other records and other passphrase partitions
  remain byte-preserved. Tombstone (`DELETED:`) reuse keeps upstream semantics and is not
  secure deletion.

## 12. Residual risks and non-claims

- Inherited v0 format limits: **unauthenticated header**, no whole-store integrity or
  anti-rollback protection, CPU-only KDF (constant zero salt), and a valid-but-expensive
  `ops_limit` bounded only by the configured ceiling.
- Windows has no exact equivalent of upstream's `PR_SET_DUMPABLE(0)`/`PT_DENY_ATTACH`;
  the process/thread DACL hardening is best-effort against ordinary same-user processes
  and is not a claim of parity with those primitives. Elevated attackers are out of scope.
- Tombstone rename is not secure deletion; deleted values may survive in the file's
  padding or in prior copies of the store.
- A CLR string cannot be reliably overwritten. Two exceptions to the old "no secrets in
  the UI" rule are therefore explicit, accepted weakenings, not incidental exposure: (1)
  the passphrase transiently exists in the UI as a CLR string and UTF-8 buffer during an
  in-window unlock and crosses the IPC as mode-2 request bytes (§7); (2) the stored `url`
  value crosses to the UI via `GetUrl` for favicon fetch and the fetched logo is cached
  locally (F13). An enabled favicon lookup can reveal the user's IP address and
  request timing to the site's HTTPS host, its `www` counterpart, or a permitted
  canonical host reached via an HTTPS redirect. The app uses no cookies or stored URL
  path, reads a bounded HTML prefix for same-origin icon links without running scripts,
  and never forwards redirect paths between hosts. The UI keeps the normalized hostname
  with the in-memory lookup result for the current unlocked index only. Reusing an icon
  for a same-name group without a URL makes no additional requests and writes no
  group-to-host mapping to disk. Everything else — session keys, all
  other values, seeds, and codes — stays in the broker; names and metadata are released
  at lock.
- No statement in this document constitutes a formal cryptographic audit, and file-format
  compatibility with upstream does not imply that upstream-inherited weaknesses are fixed.
- Hello enrollment wraps a **passphrase-equivalent** under the Hello PRF output in the
  `<store>.hello` sidecar (§8): sidecar plus a Hello compromise exposes the passphrase
  (portable across hosts), and every unlocked broker epoch holds that equivalent in locked
  memory until lock or hide. Both are explicit design decisions, not incidental exposure.
- No claim is made that this lifecycle blocks automation in an already unlocked visible UI
  or verifies each copy. It adds no new settings and no broker protocol changes; the
  existing **Clear broker clipboard on lock** preference governs normal lock, while
  auto-hide preserves the just-copied item until normal expiry.

## 13. Evidence status

Native x64 builds, automated tests, UI acceptance, clipboard behavior, Hello PRF
enrollment/unlock/recovery, MSIX installation, packaged passphrase/lock acceptance, and
performance samples were executed on 2026-11-20; see
`../evidence/quick-access-20261120.md` for commands, environment, results, and review
remediation. ARM64 execution, packaged UI Hello on an unlocked desktop,
warm-summon/keystroke/secure-copy timings, actual sign-in activation, and elevated
SeDebugPrivilege controls remain **unverified**. The mandatory fresh Hello unlock on every
summon, hide-locks behavior, in-window mode-2 passphrase entry, the `GetUrl`/logo path,
and the grouped projection postdate that evidence and are not yet covered by it.
Cross-cutting evidence already on file for the library and CLI (see the root `README.md`
proof-status table) predates Quick Access and does not extend to it.
