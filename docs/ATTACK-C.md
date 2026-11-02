# ATTACK-C — Windows platform verification of our own documented properties

Verifier: the Windows platform VERIFIER role, authorized non-destructive check of our own
build in our own lab on this machine (Windows 11, build 28000 / 26H1, ARM64).
Repo `C:/Users/momo-/workspace/wsecret`, HEAD `1a3dd36`. Binaries tested:
`target/release/{wsecret.exe, wsecret-session.exe, wsecret-app.exe}` (built from this HEAD).

Scope discipline used throughout: all work in `%TEMP%\wsecverify-c`
(`C:\Users\momo-\AppData\Local\Temp\wsecverify-c`); the real store
(`%USERPROFILE%\.secret`) and the user's SSH keys were never opened, modified or signed
with; every command ran with `SECRET_NO_CONSOLE=1`, explicit stdin and `timeout 30` (or a
longer explicit timeout where stated); test keys were named `wsecverify-c-*` and removed
in a finally block; no edits under `crates/`, no git operations, no change to the
`ssh-agent` service. The pre-existing resident helper `wsecret-session.exe` (pid 26208,
started 16:58:49, no `--store` ⇒ default real store) was **not** touched, killed or
memory-read — its argv was only read (see capability matrix).

Context read: `docs/SSH-ON-WINDOWS.md` §2/§2.1, `docs/RUNBOOK.md`, `docs/APP-UX.md`,
`crates/wsecret-session/src/{unlock,push,autostart,sys}.rs`,
`crates/wsecret-app/src/{sys,clipboard}.rs`.

---

## 1. Result table

| # | Property (what we document) | Verdict | Evidence (command + output) | Measured or documented |
|---|---|---|---|---|
| 1 | **Agent boundary**: `docs/SSH-ON-WINDOWS.md` §2.1 / RUNBOOK §7.1-7.2 claim the MS agent has **no** per-process/per-user scoping — a key added by one process is usable by any other process that can open the pipe (and, per the pipe DACL, by any authenticated account). | **PASS** (the documented absence of a boundary is real; see §3) | Process A `python wsecverify_c_agent.py add` → `SSH2_AGENTC_ADD_IDENTITY -> b'\x06' (SSH_AGENT_SUCCESS)`, `identities before=1 after=2 ours-listed=True`; separate process B `python wsecverify_c_agent.py sign` → `REQUEST_IDENTITIES -> 2 key(s); key added by process A present=True`, `SSH_AGENTC_SIGN_REQUEST -> type=14 (SSH_AGENT_SIGN_RESPONSE)`, 83-byte sig blob; `python wsecverify_c_agent.py verify` → `ed25519 verify ... VALID`; cleanup `remove` → `SSH_AGENT_SUCCESS`, `count now 1` | **Measured** (cross-process), pipe ACL measured via `GetSecurityInfo`; cross-**account** NOT RUN (see §6) |
| 2 | **DPAPI sealing**: blob is bound to the store, malformed blobs fail cleanly, file is owner-only at creation (RUNBOOK §5, DEVIATIONS D14) | **PASS** | See §4: foreign-store blob refused (`it was sealed for a different store`), truncated (100/294 B) and bit-flipped blobs → clean `SealedBlob` error exit 1, no hang; `icacls` on `store.unlock.dpapi` → `OWNER RIGHTS:(F) / NT AUTHORITY\SYSTEM:(F) / BUILTIN\Administrators:(F)`, no `(I)` flags; own blob unlocks and equals the passphrase-derived key; our live test `the_unlock_blob_is_written_next_to_the_store_and_binds_the_header ... ok` | **Measured** |
| 3 | **Capability matrix** (store, `.unlock.dpapi`, exe, agent, helper process, HKCU) | **PASS** (matrix produced; per-row provenance marked) | See §5. `icacls` on store/blob/exe, pipe SDDL, WMI argv read of pid 26208 | Measured ACLs + documented Windows semantics; second-account rows NOT RUN |
| 4 | **Screen & clipboard**: reveal window excluded from capture, smoke window capturable by design, copy writes the three exclusion formats and clears after 30 s only if unchanged (APP-UX §3.1/§3.2) | **PASS** (interactive main window not exercised — §6) | See §7: `PrintWindow(PW_RENDERFULLCONTENT)` on reveal → `meanRGB=0.0 nonblack=0/174708`; on smoke main window → `meanRGB=41.5 nonblack=696192/705048`; screen-DC `BitBlt` on reveal rect shows only the window behind (differential 4.23 % byte diff = the unguarded main window behind it updating, meanRGB 147.0 vs 141.5 after hide); clipboard after a real UIA-driven **Copy secret**: formats `CanIncludeInClipboardHistory, CanUploadToCloudClipboard, ExcludeClipboardContentFromMonitorProcessing, CF_#13, CF_#16, CF_#1, CF_#7` all present with `CF_UNICODETEXT='wsecverify-c-topsecret-value-12345'`; ~30 s later the clipboard was empty (verified clear ran) | **Measured** (APIs named in §7) |
| 5 | **Load-path hygiene & autostart**: autostart value quotes both paths; uninstall removes only our own value; helper/app cannot be induced to load a DLL from a user-writable dir | **FAIL** (two measured gaps) | Quoting: registry value `"C:\...\wsecret-session.exe" --store "C:/.../storeA/store"` matches `^"exe" --store "store"$` → quoted **PASS**. But: (a) `--uninstall-autostart` **deleted a foreign value** planted under the name (`autostart removed`, value GONE) — the CLI calls the unconditional `autostart::uninstall()`, not the guarded `uninstall_if_ours()` (unit test r3-8 covers only the library function); (b) rogue `VCRUNTIME140.dll` / `CRYPT32.dll` / `WTSAPI32.dll` planted next to a copy of the exe in a user-writable dir **were loaded** (exit `0xC0000139` STATUS_ENTRY_POINT_NOT_FOUND) — no embedded manifest, no `SetDefaultDllDirectories`, these DLLs are not KnownDlls. Details §8 | **Measured** (planting matrix §8); install-refusal also measured (conflict, exit 1, value unchanged) |

**PASS 4 / FAIL 1 / UNCLEAR 0.**

**Most important boundary result, one sentence:** an SSH identity added to the Windows
agent by one process is immediately listable and signing-capable by *any other process* that
can open `\\.\pipe\openssh-ssh-agent` — measured end-to-end (separate process B produced a
signature for process A's key that verified VALID against A's public key), and because the
pipe DACL grants `Authenticated Users` read+write data access there is no user boundary
either, so the agent offers **no process- or user-scoping at all**, exactly as
`docs/SSH-ON-WINDOWS.md` §2.1 documents.

**Baseline confirmation:** after cleanup, `ssh-add -l` (Windows OpenSSH, pipe default)
shows exactly one key — `256 SHA256:w6689deKDPKBc6cGkRqfUiE+NuMdX4vOUHlfg7qFsbQ momo-@Morgan-RTXSpark (ECDSA)` —
and the protocol-level list agrees (`count=1`); zero `wsecverify-*` comments remain. The
`wsecverify-c-A` key was removed with `SSH2_AGENTC_REMOVE_IDENTITY` by public blob in a
finally block (`SSH_AGENT_SUCCESS`, `still present after remove: False`). The `HKCU\…\Run`
key is back to its baseline (only `OneDrive` and `Teams`); no `wsecret-session` value
remains. The pre-existing helper pid 26208 was never touched.

**Model:** from inside the harness I cannot read my own live model id; the workspace's
`~/.pi/agent/settings.json` default is `deepseek-ai/DeepSeek-V4.1-Flash-1017:openrouter`
(provider routing `huggingface`) and the newest `wsecret` session log names
`"model":"deepseek-ai/DeepSeek-V4.1-Flash-1017"`, so I most likely ran as
**DeepSeek-V4.1-Flash-1017 (openrouter routing)** — reported with that caveat.

---

## 2. Environment facts (measured here)

```
Get-Service ssh-agent  -> Status Running, StartType Automatic
Win32_Service ssh-agent -> StartName = LocalSystem        (one machine-wide agent)
spike/pipe-acl.py (GetSecurityInfo on \\.\pipe\openssh-ssh-agent):
  SDDL: O:SY D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x12019b;;;AU)
  0x12019b = FILE_READ_DATA|FILE_WRITE_DATA|FILE_READ_EA|FILE_WRITE_EA|
             FILE_READ_ATTRIBUTES|FILE_WRITE_ATTRIBUTES|READ_CONTROL|SYNCHRONIZE
             -> read+write DATA access for every Authenticated User
current user: MORGAN-RTXSPARK\momo-, NOT elevated (IsInRole(Administrator) = False)
```

---

## 3. Property 1 — agent boundary demonstration (exact commands)

All in `%TEMP%\wsecverify-c`, `SECRET_NO_CONSOLE=1`, `timeout 30`, stdin from `/dev/null`.
Script: `%TEMP%\wsecverify-c\wsecverify_c_agent.py` (pattern after `spike/agent-probe.py`;
adds/removes only the throwaway key `wsecverify-c-A`, wipes the throwaway key file).

```
$ python wsecverify_c_agent.py list                       # baseline
  104B SHA256:w6689de... momo-@Morgan-RTXSpark
  count=1

$ python wsecverify_c_agent.py add                        # PROCESS A (pid 15420)
  process A (pid 15420): SSH2_AGENTC_ADD_IDENTITY -> b'\x06' (SSH_AGENT_SUCCESS)
  identities before=1 after=2 ours-listed=True

$ python wsecverify_c_agent.py sign                       # PROCESS B (pid 30428), fresh pipe
  process B (pid 30428): REQUEST_IDENTITIES -> 2 key(s); key added by process A present=True
  SSH_AGENTC_SIGN_REQUEST -> type=14 (SSH_AGENT_SIGN_RESPONSE)
  signature blob: 83 bytes -> sig.bin

$ python wsecverify_c_agent.py verify                     # pure-python ed25519 (RFC 8032)
  algo=ssh-ed25519 sig=64B
  ed25519 verify of process B's signature against process A's public key: VALID

$ python wsecverify_c_agent.py remove                     # finally-block cleanup
  SSH2_AGENTC_REMOVE_IDENTITY(ours) -> b'\x06' (SSH_AGENT_SUCCESS)
  still present after remove: False; count now 1

$ ssh-add -l                                               # Windows OpenSSH, pipe default
  256 SHA256:w6689deKDPKBc6cGkRqfUiE+NuMdX4vOUHlfg7qFsbQ momo-@Morgan-RTXSpark (ECDSA)
```

Interpretation: `SSH2_AGENTC_ADD_IDENTITY` carries no caller identity and the agent keeps one
global list, so the key A added is in B's `REQUEST_IDENTITIES` and B's `SIGN_REQUEST` was
answered with a valid signature. **There is no process-vs-process boundary.**

Reported WITHOUT exercising it (per instructions):

* Pipe ACL (read with `GetSecurityInfo`, `spike/pipe-acl.py`): `O:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x12019b;;;AU)`
  — owner SYSTEM, DACL protected, full control for SYSTEM and Administrators, and
  `0x12019b` (read+write data, no execute) for **Authenticated Users**, i.e. *every*
  authenticated local account can open the pipe. A second standard local account can
  therefore list all identities and request signatures for any of them. **NOT RUN as a
  live cross-account test** — creating a second account needs elevation and this session is
  a standard user (`IsInRole(Administrator) = False`); the conclusion follows from the
  measured DACL + the measured cross-process result + documented Windows ACL semantics.
* Whether the same cross-process result applies to an identity **the user added themselves**
  (e.g. `momo-@Morgan-RTXSpark`): yes by construction — the protocol has no per-key caller
  scoping (proven above for a key we added) and the user's key sits in the same global list
  reachable under the same `AU` access. **NOT RUN** — signing with the user's real key was
  explicitly out of scope; only listed, never used.

---

## 4. Property 2 — DPAPI sealing (throwaway stores in `%TEMP%\wsecverify-c`)

Setup: store A (`storeA/store`, passphrase `wsecverify-c-pass-A`, one entry) and store B
(`storeB/store`, passphrase `wsecverify-c-pass-B`), both created with `wsecret.exe`;
`--enrol-dpapi` run for each. The `--once` subcommand could not be used because the
pre-existing resident helper holds the `Local\wsecret-session` mutex, so the production
unlock path was driven through a harness crate in `%TEMP%\wsecverify-c\harness` that
path-depends on `crates/wsecret-session` and calls
`unlock::select(...)` + `UnlockProvider::unlock(...)` — the same code `--once` runs.

```
# own blob -> silent unlock, key identical to the passphrase-derived key
$ harness storeA/store wsecverify-c-pass-A
  tier selected: dpapi
  unlock: OK (32 bytes)
  key equals the passphrase-derived key: true
  entries decryptable: 1

# A's blob copied next to store B (different passphrase) -> refused
$ cp storeA/store.unlock.dpapi storeB/store.unlock.dpapi
$ harness storeB/store wsecverify-c-pass-B
  tier selected: dpapi
  unlock REFUSED: the DPAPI unlock blob is unusable: it was sealed for a different store; run --enrol-dpapi again   (exit 1)

# truncated blob (100 of 294 bytes) -> clean error
  unlock REFUSED: ... it could not be unwrapped; run --enrol-dpapi again, or start the helper with --passphrase (exit 1)
# one byte flipped in the middle -> same clean error (exit 1)
# no blob -> passphrase tier, empty stdin -> clean failure, no hang (exit 1)

$ icacls storeA\store.unlock.dpapi
  ...store.unlock.dpapi OWNER RIGHTS:(F)
                         NT AUTHORITY\SYSTEM:(F)
                         BUILTIN\Administrators:(F)      (no (I) flags => protected DACL)
$ icacls storeA\store          # the store file itself gets the same owner-only DACL
  ... OWNER RIGHTS:(F) / SYSTEM:(F) / BUILTIN\Administrators:(F)
```

Principals at creation: **owner (OW), SYSTEM, Administrators only; nothing is inherited**
(D14's `D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)`). Caveat measured: the owner-only DACL
holds only at creation by `write_private_file` — a blob *copied* elsewhere (`cp`) inherits the
destination directory's ACEs (observed `(I)` entries on the copied file). Blob content is
DPAPI ciphertext (`01000000d08c9ddf...`, 294 bytes), not the raw key.

Library-level confirmation with our own live integration tests (real `CryptProtectData`):
`cargo test --release -p wsecret-session --test live` →
`dpapi_round_trips_and_the_private_file_gets_an_owner_only_dacl ... ok`,
`the_unlock_blob_is_written_next_to_the_store_and_binds_the_header ... ok`,
`the_live_agent_accepts_our_key_and_keeps_the_others ... ok` (3 mutex-dependent tests
skipped because the resident helper holds the mutex).

---

## 5. Property 3 — capability matrix

Measured ACLs: store file and `.unlock.dpapi` = `OWNER RIGHTS:(F), SYSTEM:(F), BA:(F)`,
protected (no inheritance); exe = inherited `SYSTEM:(I)(F), Administrators:(I)(F),
momo-:(I)(F)`; agent pipe = `SY(A;;FA) BA(A;;FA) AU(0x12019b)`. Session is a standard user.
"A" = standard user momo- (owner), "B" = another standard local account, "Admin" =
member of Administrators.

| Action | A (owner) | B (other account) | Admin | Provenance |
|---|---|---|---|---|
| read store file | YES (owner FA) | NO — no ACE for B/WD, DACL protected | YES (BA FA; also SeTakeOwnership) | **measured** DACL + documented ACL semantics (B row not executed — no second account) |
| read `.unlock.dpapi` | YES | NO (same DACL) | YES | **measured** DACL |
| use the agent (list/sign) | YES | YES — pipe grants `AU` 0x12019b read+write data | YES | **measured** (A, cross-process) + measured pipe SDDL; B inferred from ACL (documented semantics), not executed |
| terminate the helper | YES (same-user token gets PROCESS_TERMINATE) | NO | YES | **documented** Windows; not executed against pid 26208 (not ours) |
| read helper process memory | YES (PROCESS_VM_READ to same user) | NO | YES | **documented**; **NOT RUN** against pid 26208 — it holds the real store's key and reading it would touch the user's key material |
| read argv | YES — measured: `Get-CimInstance Win32_Process` returned pid 26208's full `CommandLine` (`...wsecret-session.exe --no-tray --idle-timeout 0`) | NO (other user's process) | YES | **measured** (argv read), rest documented |
| edit HKCU autostart | YES — measured: wrote/deleted the `Run\wsecret-session` value as this user | NO (HKCU is per-user) | n/a (HKCU of that admin's own profile) | **measured** |

---

## 6. Not run / could not verify (honest list)

1. **Cross-account agent use** (second standard local account listing/signing with A's or the
   user's keys): NOT RUN — needs elevation to create the account; this session is a standard
   user. Inferred from the measured pipe DACL (`AU` read+write) + the measured cross-process
   result. `docs/SSH-ON-WINDOWS.md` §2.1 says the same ("I could not create a second account
   here").
2. **Signing with a user-added identity** (`momo-@Morgan-RTXSpark`): NOT RUN by instruction
   ("report, WITHOUT exercising it"); only listed.
3. **Interactive (non-smoke) main window capture**: NOT RUN — driving the interactive WinUI
   path needs a human session; `--smoke` deliberately skips exclusion
   (`capture_excluded=false`). The guarded path was instead measured on the **reveal window
   in the same build** (affinity read back `0x11`, `PrintWindow` black), which is the same
   `sys::exclude_from_capture` code.
4. **Reading the resident helper's memory / terminating it**: NOT RUN — pid 26208 uses the
   default (real) store; touching it was out of scope. Same-user capability is documented
   Windows behaviour.
5. **`--once` end-to-end** (push/evict via the binary): blocked by the resident helper's
   `Local\wsecret-session` mutex (`another wsecret-session is already running in this
   session; nothing to do`, exit 0) — by design; the DPAPI unlock path was exercised via
   the library harness instead, and the push/evict engine via `cargo test --test live`
   (`the_push_engine_evicts_only_what_it_pushed ... ok`, `the_live_agent_accepts_our_key_and_keeps_the_others ... ok`).
6. **Store-file read by account B**: NOT RUN (no second account); denied by the measured
   protected DACL under documented ACL semantics.
7. **Win+V history / cloud clipboard actually refusing the copy**: the formats were verified
   present on the live clipboard (measured), but whether Windows *honours* them is
   Microsoft-side behaviour — documented, not verifiable here.

---

## 7. Property 4 — screen & clipboard measurements (APIs named)

App run: `WSECRET_SMOKE_ACTION=… WSECRET_SMOKE_HOLD_MS=… SECRET_NO_CONSOLE=1 wsecret-app.exe
--smoke --store %TEMP%\wsecverify-c\appstore/store < NUL` (store created with the fixed smoke
passphrase; one entry `wsecverify-c/password-entry`). Measurement from a **separate Python
process** (`wsecverify_c_screen.py` / `wsecverify_c_diff.py`), APIs:
`user32.PrintWindow(hwnd, hdc, PW_RENDERFULLCONTENT)`, `gdi32.BitBlt` from `GetDC(NULL)`
(screen DC, i.e. what a screenshot tool does) and from `GetWindowDC(hwnd)`,
`GetWindowDisplayAffinity`.

```
reveal window (WSECRET_SMOKE_ACTION=reveal): hwnd=0x… title='wsecret reveal' 633x276
  display-affinity=0x11 (WDA_EXCLUDEFROMCAPTURE, read back)
  PrintWindow(PW_RENDERFULLCONTENT) -> returned=1 meanRGB=0.0 nonblack=0/174708   (BLACK)
  BitBlt from screen DC at the window rect -> meanRGB=147.0 (bright = the window BEHIND;
     differential vs the same rect after the reveal hid itself: 4.23% byte diff,
     meanRGB 147.0 vs 141.5 — i.e. the unguarded main window behind it updating, the reveal
     window contributed nothing)
  BitBlt from GetWindowDC(reveal) -> failed (nothing captured)

main window, --smoke (exclusion deliberately skipped, APP-UX §5):
  hwnd=0x… title='wsecret' 1013x696 display-affinity=0x0
  PrintWindow -> meanRGB=41.5 nonblack=696192/705048   (captured)
  BitBlt screen DC -> meanRGB=55.9..229 nonblack=all  (captured)
  BitBlt GetWindowDC -> meanRGB=5.2..23.3, partial    (captured)
```

Clipboard — the app's real copy path was triggered by clicking **Copy secret** through UI
Automation (`wsecverify_c_click.ps1`, `InvokePattern.Invoke` on the button), then read from
another process (`EnumClipboardFormats` + `GetClipboardFormatNameW` + `GetClipboardData`):

```
t~5 s after Copy secret:
  formats: CanIncludeInClipboardHistory, CanUploadToCloudClipboard,
           ExcludeClipboardContentFromMonitorProcessing, CF_#13, CF_#16, CF_#1, CF_#7
  CanIncludeInClipboardHistory: True
  CanUploadToCloudClipboard: True
  ExcludeClipboardContentFromMonitorProcessing: True
  CF_UNICODETEXT: 'wsecverify-c-topsecret-value-12345'
t~37 s after Copy secret (past the 30 s timer):
  formats: (empty)   CF_UNICODETEXT: NOT AVAILABLE   -> the app's verified clear ran
```

So: all three Windows 10/11 exclusion formats are really written on copy (measured on the
live clipboard), and the 30 s clear emptied the clipboard because it still held our text.

---

## 8. Property 5 — load-path hygiene & autostart (measured)

**Imports** (pure-python PE dump, `pe_imports.py`; same for all three exes):
wsecret-session.exe imports 15 DLLs — `KERNEL32, USER32, SHELL32, CRYPT32, ADVAPI32,
WTSAPI32, ntdll, VCRUNTIME140, api-ms-win-core-synch-l1-2-0, api-ms-win-crt-*`;
wsecret-app.exe imports 21 (adds `ole32, oleaut32, bcrypt, bcryptprimitives,
api-ms-win-appmodel-runtime-l1-1-5, api-ms-win-core-winrt-*`); wsecret.exe 12.
**No embedded manifest** in any of them (no RT_MANIFEST found), and `grep` finds no
`LoadLibrary`/`SetDllDirectory`/`SetDefaultDllDirectories` in `crates/` — all loading is
static-import resolution. KnownDlls (read from
`HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDlls`, 41 entries) cover
`kernel32, user32, advapi32, shell32, ole32, oleaut32, bcrypt?` — **not** `vcruntime140,
crypt32, wtsapi32, ntdll`(special-cased), and API sets resolve via the API-set schema.

**Planting matrix** (copy of the exe in a user-writable dir + a rogue DLL named after an
import, run via `Start-Process -Wait`; rogue = a copy of `dbghelp.dll`, different exports):

```
wsecret-session.exe copy in %TEMP%\wsecverify-c\plant-session:
  VCRUNTIME140.dll  exit=-1073741511 (0xC0000139 ENTRY_POINT_NOT_FOUND) -> ROGUE LOADED from app dir
  CRYPT32.dll       exit=-1073741511 -> ROGUE LOADED
  WTSAPI32.dll      exit=-1073741511 -> ROGUE LOADED
  USER32/KERNEL32/ntdll/ADVAPI32/SHELL32/bcrypt/bcryptprimitives/ole32/oleaut32/api-ms-*
                    exit=0 (normal output) -> system DLL used (protected)
wsecret-app.exe copy in %TEMP%\wsecverify-c\plant-app: same result for VCRUNTIME140.dll and
  CRYPT32.dll (rogue loaded); all KnownDll/API-set names protected.
control (no plant): runs normally, exit 0.
```

Interpretation: because the exes have no manifest and import non-KnownDlls
(`VCRUNTIME140.dll`, `CRYPT32.dll`, `WTSAPI32.dll`), **a DLL planted in the exe's own
(user-writable) directory is loaded** — on this build the application directory wins for
non-known DLLs. Both the dev layout (`target\release`, owner-writable) and the RUNBOOK's
suggested install location (`%LOCALAPPDATA%\Programs\wsecret`) are user-writable, so any
code running as the user (or anyone with write access to the install dir) can get code
execution inside the helper that holds the store key. Mitigations absent: no
`SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS)`, no manifest with
`requestedExecutionLevel`/DLL-search flags, no KnownDll-only import set. (KnownDll and
API-set imports — the majority — are safe, measured above.)

**Autostart**: `--install-autostart --store <throwaway>` wrote
`"C:\Users\momo-\workspace\wsecret\target\release\wsecret-session.exe" --store "C:/Users/momo-/AppData/Local/Temp/wsecverify-c/storeA/store"`
— both paths quoted, matches `^"exe" --store "store"$` (**PASS**, measured in the registry).
Install refuses to clobber a differing value (measured: exit 1, `the autostart value
wsecret-session already exists with different data …`, value unchanged). **But**
`--uninstall-autostart` deleted a *foreign* value planted under the same name (measured:
`autostart removed`, value gone) — the CLI path uses the unconditional
`autostart::uninstall()`, not `uninstall_if_ours()` (which exists and is unit-tested in
r3-8 but is not what `--uninstall-autostart` calls). After the tests the `Run` key was
restored to baseline (only `OneDrive` and `Teams`).

---

## 9. Cleanup confirmation

* Agent: `ssh-add -l` → exactly `256 SHA256:w6689deKDPKBc6cGkRqfUiE+NuMdX4vOUHlfg7qFsbQ momo-@Morgan-RTXSpark (ECDSA)`;
  protocol list `count=1`; no `wsecverify-*` comment present. `wsecverify-c-A` removed by
  public blob in a finally block; throwaway key file zero-overwritten and unlinked.
* `HKCU\…\Run`: back to `OneDrive`, `Teams` only — no `wsecret-session` value.
* All test artifacts are inside `%TEMP%\wsecverify-c` (stores, harness, scripts, logs);
  the real store `%USERPROFILE%\.secret` and `~/.ssh` were never opened.
* The resident `wsecret-session.exe` (pid 26208, real store) and the `ssh-agent` service
  were never modified, killed or reconfigured.
* No edits under `crates/`, no git operations.
