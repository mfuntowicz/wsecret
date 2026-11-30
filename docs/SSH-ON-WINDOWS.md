# SSH keys → Windows OpenSSH agent at session start

Scope change accepted: drop the POSIX-style `agent` command, target Windows 11, beautiful UI,
SSH keys pushed into the native Windows keystore at session start, no plaintext key ever written
to disk. Passwords + browser integration later.

Everything below marked ✅ was **executed on this machine** (Windows 11, build 28000 / 26H1,
`ssh-agent` service `Running`/`Auto`/`LocalSystem`) — see `spike/agent-probe.py`.

---

## 0. Answer

**Yes — feasible, and the plumbing is already proven.** None of the hard parts are speculative.
But the probe surfaced one platform limitation that changes the product shape, so read §2 before
designing the UX.

---

## 1. What I verified on this machine

The app must speak the SSH agent protocol (PROTOCOL.agent) over
`\\.\pipe\openssh-ssh-agent`. Probe sequence, one throwaway ed25519 key, existing agent keys
untouched:

| Step | Result |
|---|---|
| ✅ `SSH2_AGENTC_ADD_IDENTITY` (ed25519: ktype, pubkey, priv64, comment) | `SSH_AGENT_SUCCESS` |
| ✅ `SSH_AGENTC_REQUEST_IDENTITIES` | key listed (2 keys vs baseline 1) |
| ✅ `SSH_AGENTC_SIGN_REQUEST` | `SSH_AGENT_SIGN_RESPONSE`, 83-byte sig blob — the key is **live and usable by `ssh`** |
| ✅ `SSH2_AGENTC_REMOVE_IDENTITY` (our key only) | `SSH_AGENT_SUCCESS`, count back to baseline |
| ❌ `SSH2_AGENTC_ADD_ID_CONSTRAINED` (`SSH_AGENT_CONSTRAIN_LIFETIME`) | **`SSH_AGENT_FAILURE` — not supported** |

Environment facts:

* OpenSSH client present at `C:\Windows\System32\OpenSSH\` (ssh, ssh-add, ssh-agent, ssh-keygen…).
* `ssh-agent` service: `Running`, `Auto`, **`StartName = LocalSystem`** — one machine-wide agent,
  not per-user.
* Pipe DACL, read directly via `GetSecurityInfo` (`spike/pipe-acl.py`):

  ```
  O:SY  D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x12019b;;;AU)
  ```

  i.e. owner SYSTEM, DACL protected (no inheritance), full control for SYSTEM and Builtin
  Administrators, and **`0x12019b` for `Authenticated Users`** =
  `FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_EA | FILE_WRITE_EA | FILE_READ_ATTRIBUTES |
  FILE_WRITE_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE` — read **and** write data access for every
  authenticated account on the machine. See §2.1.
* Key parsing for the spike was done **in memory** from an `openssh-key-v1` container; the temp
  key file was zero-overwritten and unlinked afterwards. In the product, `ssh-keygen` is not used
  at all (see §5).

**So the core promise holds:** decrypt in memory → push over the pipe → key usable by `ssh`,
with no `~/.ssh/id_*` file and no `ssh-add`.

---

## 2. The one hard limitation, and why it changes the design

The Windows agent supports **no constraints**: no `LIFETIME` expiry, no `CONFIRM` per-use
prompt. Combined with a `LocalSystem`, machine-wide service, that means:

1. A pushed key lives until explicitly removed or the service restarts (reboot).
2. **Logging off does not evict it** — the service outlives the session.
3. **Any process running as that user can request signatures, silently, with no consent UI.**
   There is no per-use gate in the protocol.

Consequences for the architecture — this is the real design work:

> **We must own the key lifecycle, because the platform will not.**

### 2.1 Keys are not scoped to the user who added them (measured)

The DACL above grants `AU` (Authenticated Users) read+write data access to the agent pipe, and
`ADD_IDENTITY` carries no caller identity — the agent keeps one global key list. So on a machine
with more than one account, a key pushed by user A is listed and usable by user B; the ACL is the
only boundary and it says "everyone authenticated". (ACL and protocol are verified; I could not
create a second account here to demonstrate the cross-user signature.)

Combined with `StartName = LocalSystem`, keys also survive logoff, and live in a SYSTEM process.
Microsoft documents `ssh-agent` as a per-machine service, so this is platform behaviour, not a
misconfiguration we can fix from outside.

**Product consequence:** for single-user personal machines (the stated target), this is
acceptable and must simply be documented. For anything shared, the MS keystore is **not** an
acceptable custodian — that is precisely when option B (§6) stops being optional.

That means a small resident helper whose whole job is: unlock → push → watch the session →
evict. Eviction points: session lock, logoff, idle timeout, explicit "lock vault", and
suspend/resume. Two APIs make this reliable:

* session change: `WTSRegisterSessionNotification` → `WM_WTSSESSION_CHANGE`
  (`WTS_SESSION_LOCK` / `WTS_SESSION_UNLOCK` / `WTS_SESSION_LOGOFF`), `WTSQuerySessionInformation`;
* `SystemEvents.SessionSwitch` equivalent via a message-only window.

This is also a genuine security *feature*: keys are present only while the session is unlocked,
which is more than the stock Windows setup does.

Honest trade-off to state in the docs: pushing into the MS keystore hands your keys to every
process of that user. The POSIX design you dropped ("only subprocesses of a trusted shell") was
stricter. If that matters, the alternative is **option B** in §6 (our own agent + `IdentityAgent`
+ per-use Hello consent), which we should design for as a switch, not a rewrite.

---

## 3. "Never written to disk": what we can and cannot claim

| Claim | Reality |
|---|---|
| Our code never writes a plaintext SSH key | ✅ achievable — store is ciphertext, decrypt → pipe → zeroize, no temp files |
| No `~/.ssh/id_*` ever created | ✅ achievable — generate in-process, push, done |
| Plaintext not in the pagefile | ⚠️ best effort: `VirtualLock` on key buffers + `SetProcessWorkingSetSize` |
| Plaintext not in crash dumps | ⚠️ best effort: `WerRegisterExcludedMemoryBlock`; also disable local dumps for our exe |
| Plaintext not in `hiberfil.sys` | ❌ out of our control |
| Plaintext not in the agent's memory | ❌ **inherent** — the agent must hold the key; it is a plaintext copy in a SYSTEM process (the agent has no TPM/CNG-backed key support on Windows) |
| Imported legacy key really gone from disk | ⚠️ delete + overwrite; SSD wear-levelling/TRIM means "probably", not "guaranteed" |

Be precise in the UI copy: **"your keys are never stored on disk in cleartext by wsecret"** — not
"never exist on disk".

---

## 4. Unlock at session start — three options, pick per user

At logon the helper needs the store key. Options, in increasing security and friction:

| # | Mechanism | UX | Strength |
|---|---|---|---|
| 1 | **DPAPI** `CryptProtectData` wraps the store key (per-user, no prompt) | silent at logon, zero friction | protects the file at rest / when copied off-box or backed up. **No protection against malware running as the same user** — any process of that user can call DPAPI. Effectively "convenience tier" |
| 2 | **Windows Hello** via `KeyCredentialManager` (WinRT): TPM-bound key, `RequestSignAsync` a fixed challenge → HKDF → unwrap store key | one Hello prompt at logon / first use | strong: key material is TPM-bound, needs a gesture; works in unpackaged desktop apps (requires TPM 2.0 + Hello enrolled) |
| 3 | **Passphrase** (upstream behaviour, libhydrogen pwhash) | prompt at logon | strong and portable; keeps cross-OS store parity |

Recommendation: default **2**, offer **1** as an explicit "start silently" opt-in with a warning,
keep **3** for parity/portability. Hello enrollment and TPM state could not be inspected here
(needs elevation) — verify on the target device.

Because of §2, do **not** push eagerly and leave keys around: the natural flow is
**unlock → push → evict**. With option 1 that means keys reappear at every unlock without a
prompt, which is fine; with option 2, prompt on unlock only if the session was locked long enough
(configurable).

---

## 5. Key handling in Rust

Store exactly the bytes `ADD_IDENTITY` consumes, so the unlock path does **zero** key parsing:

```
store entry secret = "ssh-ed25519" | pubkey | privkey64 | comment   (agent wire form)
```

* Unlock = decrypt entry → replay into the pipe → zeroize. Parsing/validation happens only at
  import and generation time.
* Generation in-process (`ssh-key`, `ed25519-dalek`) — never shell out to `ssh-keygen`, which
  writes files by design.
* Import path: read existing key → push → optionally "shred the original" (explicit, scary dialog).
* Support in v1: **ed25519** (proven above) and **ecdsa**; RSA works through the same call but
  needs the full CRT tuple (n, e, d, iqmp, p, q) and slow keygen. `sk-*` (FIDO) keys cannot be
  added — they live in hardware; detect and explain.
* Not all users use the Windows OpenSSH agent: **PuTTY/Pageant** speaks a different protocol and
  Git-for-Windows setups sometimes ship their own agent. wsecret does **not** read
  `SSH_AUTH_SOCK` (deviation D16: it is user-writable, so honouring it would let a same-user
  stealer receive the next private key), and since round 4 it does not honour
  `WSECRET_SSH_AUTH_SOCK` either (R4-01: an environment variable is inherited by the helper and by
  every child, so it cannot express consent). A different agent must be requested **per
  invocation** with `wsecret ssh load --agent <pipe>`, and the default pipe is only used while the
  `ssh-agent` service is running. Original plan, kept for context: detect `SSH_AUTH_SOCK` (Win32-OpenSSH
  honours it) and target the MS pipe by default; Pageant support is a later, separate client.

For the Wsecret agent endpoint, `PipeTransport::connect_checked` additionally verifies the connected server PID before writing a request: the stock pipe must resolve to Microsoft's System32 `ssh-agent.exe`, and a `wsecret-agent-*` pipe must be served by a same-user `wsecret-agent.exe`. This is defense in depth, not publisher authentication; a same-user attacker who can replace or convincingly imitate the expected binary is outside that guarantee. Stock `ssh`/`ssh-add` do not make these checks. Because the owner pipe is multi-instance, a same-user impostor can still race stock OpenSSH clients and capture an `ADD_IDENTITY` seed in transit. L2 isolation begins only after provisioning reaches the genuine enclave; it does not make stock-OpenSSH provisioning confidential from same-user malware. Arbitrary explicitly named Pageant/forwarding endpoints remain caller-trusted.

---

## 6. Recommended architecture

```
crates/
  wsecret-core/      store + libhydrogen binding + entry codec      (portable, no UI)
  wsecret-ssh/       agent protocol client + OpenSSH wire format    (portable: pipe or unix socket)
  wsecret-session/   logon helper: unlock, push, watch, evict       (Win32, headless, ~300 KB)
  wsecret-app/       WinUI 3 UI                                     (optional, heavy)
```

Keep the helper and the UI as **separate binaries** — never pull a UI framework into the process
that holds the key.

Details that matter:

* **Logon trigger**: Task Scheduler, per-user, "run only when user is logged on", ~15 s delay;
  `HKCU\…\Run` is the simpler alternative. Wait for Explorer (`MESSAGE`/`EventWaitHandle` or just
  the delay) if the UI shows anything.
* **The agent client is portable** (named pipe on Windows, a Unix socket behind the same trait
  elsewhere) → the same
  crate gives you macOS/Linux support later for free.
* **Option B, designed as a switch**: run our own agent process and point Windows OpenSSH at it
  with `IdentityAgent` in `ssh.config` (`//./pipe/wsecret-agent`). Then *we* own the protocol and
  get per-use Hello consent, real lifetimes, and no plaintext copy in a SYSTEM process. It costs
  one config line and a resident process, and it is the only way to keep the original threat model.
* **WSL**: the Windows agent is not visible from WSL by default; bridging needs `npiperelay` +
  `socat` or `wsl-ssh-agent`. Worth a documented recipe given this machine runs Ubuntu.

---

## 7. UI (later, but decides the stack now)

* **WinUI 3 via `windows-reactor` 0.100** (the stack from that newsletter): native Fluent/Mica,
  but Windows App SDK runtime dependency + pre-1.0 API churn, and **no native tray API** — you'd
  interop with `Shell_NotifyIcon` anyway.
* **Pragmatic**: WinUI 3 for the app window, plain Win32 for the tray/notify icon and the
  headless helper.
* Not recommended for a secrets manager: Tauri/WebView2 — 40 MB+, an entire browser engine in the
  attack surface.
* "Beautiful" details worth designing in from day one: `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)`
  on anything showing a secret, no clipboard by default, reveal gated behind Hello, and never log
  secrets into the WinUI diagnostics pipeline.

---

## 8. Phasing

| Phase | Deliverable | Value |
|---|---|---|
| A | `wsecret-core` + `wsecret-ssh` + tiny CLI (`ssh load/status/unload`) | proves the whole risk; ~1 week |
| B | `wsecret-session`: DPAPI unlock, lock/logoff eviction, idle eviction | the actual product behaviour |
| C | Hello unlock (`KeyCredentialManager`) | the "beautiful, safe" default |
| D | WinUI 3 app: vault browser, key manager, reveal-gated details | the pretty part |
| E | Optional option B: own agent + `IdentityAgent` + per-use consent | restores the strict model |
| F | Passwords + browser integration | separate track |

---

## 9. Risks

| # | Risk | Impact | Mitigation |
|---|---|---|---|
| 1 | No `ADD_ID_CONSTRAINED` on Windows → no expiry/per-use prompt (verified) | High | We own lifecycle: evict on lock/logoff/idle; design option B as the strict mode |
| 2 | **Resolved, and worse than hoped**: pipe DACL grants `AU` (Authenticated Users) read+write; agent is `LocalSystem` and machine-wide; keys are not user-scoped and survive logoff | High | Single-user boxes: document it. Shared machines: option B (own agent) as the *only* acceptable mode |
| 3 | Silent signing by any same-user process | High | Inherent to the MS keystore; document it; offer option B |
| 4 | Plaintext in the agent's memory (SYSTEM process) | Medium | Inherent; option B |
| 5 | Hello/TPM availability, enrollment state | Medium | Detect and fall back to passphrase/DPAPI |
| 6 | WinUI 3 runtime dependency, pre-1.0 churn, logon-time rendering | Medium | Isolate UI; helper stays Win32 |
| 7 | Legacy key shredding on SSD | Medium | Phrase honestly; recommend rotation over shredding |
| 8 | WSL / Pageant / Git-Bash users hitting a different agent | Medium | Explicit `wsecret ssh load --agent <pipe>` only (D16, round 4); document bridges; Pageant later |

---

## 10. What I would do next

Extend the probe into a real `wsecret-ssh` smoke test: pipe ACL + multi-user behaviour, an RSA
key (`ADD_IDENTITY` with CRT), and an eviction test that locks the workstation and asserts the
key disappears. Those three checks close the remaining unknowns in §9 rows 1, 2 and 4 before any
UI work starts.
