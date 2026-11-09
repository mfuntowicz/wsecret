# Windows Hello API surface — wrapping the store key behind the Passport KSP

Research doc for the D3 "Hello tier" of the unlock chain (DEVIATIONS.md D3/D8/D9). No code changes;
everything below is what an implementation in `wsecret-session::sys` (hand-declared `extern "system"`,
no `windows` crate) would call. Verified on this Win11 host where marked *[measured]*.

## 1. Recommendation

**Use (a): RSA-2048 in the "Microsoft Passport Key Storage Provider" (the Hello KSP), wrap the
32-byte store key with `NCryptEncrypt`, unwrap with `NCryptDecrypt`.** RSA *is* supported by the
KSP (KeePassWinHello ships it; *[measured]* `certutil -csp "Microsoft Passport Key Storage Provider"`
shows RSA keys here). This is also the only option with a proven per-use gesture mechanism and it
keeps enrolment silent: `NCryptEncrypt` uses the public key (no prompt), only `NCryptDecrypt` (the
private-key op) triggers Hello. Padding: PKCS#1 v1.5 (`NCRYPT_PAD_PKCS1_FLAG`) is the proven
baseline (KeePassWinHello, ~369★, many machines); at enrolment probe `NCryptEncrypt(..., 0,
NCRYPT_PAD_OAEP_FLAG)` and use OAEP-SHA256 if the KSP accepts it, else fall back to PKCS#1 v1.5 —
record the choice in the blob (§4). RSA-2048 PKCS#1 v1.5 wrapping a random 32-byte key has no
attacker-controlled-plaintext oracle, so the padding downgrade is acceptable. **(b) ECDH P-256 →
HKDF → AES-256-GCM** is theoretically cleaner but ECDH in the Passport KSP is unverified
(*[measured]* `NCryptEnumAlgorithms(MS_NGC, SECRET_AGREEMENT)` returned 0 entries — though
enumeration is unreliable here, RSA also listed 0 for encryption while it works), it needs 6 more
bcrypt declarations and the private-op side also prompts. **(c) sign-derive is dead:**
`BCryptSignHash`/`NCryptSignHash` ECDSA P-256 signatures are randomized — *[measured]* 4 signs of
one hash gave 4 different signatures on this host — so a signature cannot re-derive the same wrap
key (KeePassXC's `SHA-256(RequestSignAsync(challenge))` scheme relies on undocumented signature
stability and shows lock-out regressions after Windows updates; do not copy it).

## 2. Call sequences

Key name: `<SID>//wsecret//<id>` where `<SID>` is the current token user's string SID and `<id>` =
first 32 hex chars of SHA-256(store header[1..33]) — binds the key to one store file. The Passport
KSP requires the SID qualification: native enrolment without it failed at `NCryptCreatePersistedKey`
with `0x80070539` (`ERROR_INVALID_SID`); KeePassWinHello uses the same `<SID>//<domain>/…` shape.
Per-user (never `NCRYPT_MACHINE_KEY_FLAG`). Add `L"HWND Handle"`
(`NCRYPT_WINDOW_HANDLE_PROPERTY`) and `L"Use Context"` (`NCRYPT_USE_CONTEXT_PROPERTY`, UTF-16 + NUL,
byte length incl. NUL) before any op that may prompt.

**A. Enrolment** (once, after a successful passphrase unlock; silent or one gesture):

1. `NCryptOpenStorageProvider(&prov, L"Microsoft Passport Key Storage Provider", 0)` — on failure
   (e.g. `0x800706d9` EPT_S_NOT_REGISTERED on Server SKUs) fall back to DPAPI/passphrase tiers.
2. `NCryptCreatePersistedKey(prov, &key, L"RSA", name, 0, NCRYPT_OVERWRITE_KEY_FLAG)`.
3. `NCryptSetProperty(key, L"Length", &(DWORD){2048}, 4, 0)` (`NCRYPT_LENGTH_PROPERTY`).
4. `NCryptSetProperty(key, L"Key Usage", &(DWORD){NCRYPT_ALLOW_DECRYPT_FLAG /*0x1*/}, 4, 0)`.
5. `NCryptSetProperty(key, L"NgcCacheType", &(DWORD){1}, 4, 0)` — **undocumented but the only
   thing that actually forces Hello auth per use** (auth-mandatory). On failure retry the legacy
   name `L"NgcCacheTypeProperty"`.
6. (documented belt) `NCryptSetProperty(key, L"UI Policy", &NCRYPT_UI_POLICY{ dwVersion=0,
   dwFlags=NCRYPT_UI_FORCE_HIGH_PROTECTION_FLAG /*0x2*/, pszCreationTitle, pszFriendlyName,
   pszDescription }, sizeof, 0)` before finalizing — read-only afterwards. Effect on the NGC KSP
   unverified; keep step 5 as the load-bearing one.
7. `NCryptFinalizeKey(key, 0)` — can block on a Hello gesture and time out (`WAIT_TIMEOUT
   0x80070102`, KWH issue #89); `NTE_PERM 0x80090010` seen at creation (issue #125).
8. `NCryptEncrypt(key, store_key, 32, NULL, NULL, 0, &cb, NCRYPT_PAD_PKCS1_FLAG /*or _OAEP_*/)` to
   size, then again into the buffer. Silent (public-key op).
9. Write the blob (§4); `NCryptFreeObject(key); NCryptFreeObject(prov)`.

**B. Unlock** (every store open while a blob exists):

1. Read blob; `NCryptOpenStorageProvider(&prov, …)`; `NCryptOpenKey(prov, &key, name, 0, 0)`.
   `NTE_NO_KEY 0x8009000D` / `NTE_BAD_KEYSET 0x80090016` → Hello key gone → delete blob, fall back
   to passphrase, offer re-enrolment (§5).
2. Anti-key-substitution check (SecurityTests attack): `NCryptGetProperty(key, L"Key Usage", …)`
   must NOT contain `NCRYPT_ALLOW_KEY_IMPORT_FLAG` (0x8), and
   `NCryptGetProperty(key, L"NgcCacheType", …)` must be 1 (else delete the key + blob and refuse).
3. `NCryptSetProperty(key, L"Use Context", …)`, `NCryptSetProperty(key, L"HWND Handle", …)`.
4. `NCryptSetProperty(key, L"PinCacheIsGestureRequired", &(DWORD){1}, 4, 0)` — **undocumented;
   defeats the gesture/PIN cache so every unwrap prompts.**
5. `NCryptDecrypt(key, blob, cb, NULL, buf, 32, &cb, pad)` — **blocks on the Hello UI**
   ("Windows Security" dialog, class `Credential Dialog Xaml Host`, hosted in *another* process).
   `NTE_USER_CANCELLED 0x80090036` / `ERROR_CANCELLED 0x800704C7` → abort cleanly; transient
   `0x8028xxxx` (TPM) and `WINBIO_*` errors → bounded retry with delay (KeePassWinHello pattern).
6. `NCryptFreeObject(key); NCryptFreeObject(prov)`; zeroize plaintext.

**C. Re-enrol / delete:** `NCryptOpenKey` + `NCryptDeleteKey(key, 0)` (can fail
`ERROR_INVALID_STATE 0x8007139F`, KWH #87 — treat missing/undeletable as gone), delete the blob,
re-run A at next passphrase unlock.

## 3. Hand-declared surface (`wsecret-session::sys`, `#![allow(unsafe_code)]` per D9)

| Function | DLL | Signature (`extern "system"`) | Notes |
|---|---|---|---|
| `NCryptOpenStorageProvider` | ncrypt.dll | `fn(*mut NCRYPT_PROV_HANDLE, PCWSTR, u32) -> SECURITY_STATUS` | `SECURITY_STATUS = i32` (LONG); handles are `*mut c_void` |
| `NCryptOpenKey` | ncrypt.dll | `fn(NCRYPT_PROV_HANDLE, *mut NCRYPT_KEY_HANDLE, PCWSTR, u32, u32) -> SECURITY_STATUS` | `dwLegacyKeySpec = 0`; pass `NCRYPT_SILENT_FLAG (0x40)` when no UI is wanted |
| `NCryptCreatePersistedKey` | ncrypt.dll | `fn(NCRYPT_PROV_HANDLE, *mut NCRYPT_KEY_HANDLE, PCWSTR, PCWSTR, u32, u32) -> SECURITY_STATUS` | alg `L"RSA"`; `NCRYPT_OVERWRITE_KEY_FLAG = 0x80` |
| `NCryptSetProperty` | ncrypt.dll | `fn(NCRYPT_HANDLE, PCWSTR, *const u8, u32, u32) -> SECURITY_STATUS` | props are name strings (see below); DWORD props pass 4 bytes |
| `NCryptGetProperty` | ncrypt.dll | `fn(NCRYPT_HANDLE, PCWSTR, *mut u8, u32, *mut u32, u32) -> SECURITY_STATUS` | `NTE_BUFFER_TOO_SMALL (0x80090028)` sizing pattern |
| `NCryptFinalizeKey` | ncrypt.dll | `fn(NCRYPT_KEY_HANDLE, u32) -> SECURITY_STATUS` | **can block on Hello UI** |
| `NCryptEncrypt` | ncrypt.dll | `fn(NCRYPT_KEY_HANDLE, *const u8, u32, *mut c_void, *mut u8, u32, *mut u32, u32) -> SECURITY_STATUS` | `pPaddingInfo = NULL` for PKCS#1; `*mut BCRYPT_OAEP_PADDING_INFO` for OAEP; silent |
| `NCryptDecrypt` | ncrypt.dll | `fn(NCRYPT_KEY_HANDLE, *const u8, u32, *mut c_void, *mut u8, u32, *mut u32, u32) -> SECURITY_STATUS` | **blocks on Hello UI** |
| `NCryptDeleteKey` | ncrypt.dll | `fn(NCRYPT_KEY_HANDLE, u32) -> SECURITY_STATUS` | frees the handle on success |
| `NCryptFreeObject` | ncrypt.dll | `fn(NCRYPT_HANDLE) -> SECURITY_STATUS` | **every** prov/key handle and provider-returned array (`NCryptEnumAlgorithms` list) goes through this — never `LocalFree`, never `CloseHandle` |
| `NgcGetDefaultDecryptionKeyName` *(optional)* | cryptngc.dll | `fn(PCWSTR sid, u32, u32, *mut PWSTR) -> SECURITY_STATUS` | undocumented; Hello-availability probe à la KeePassWinHello; string free rule unknown → prefer avoiding |

Constants (real values): `MS_NGC_KEY_STORAGE_PROVIDER = L"Microsoft Passport Key Storage Provider"`
(undocumented in `NCryptOpenStorageProvider`'s provider table — the documented table lists only
`MS_KEY_STORAGE_PROVIDER` / `MS_SMART_CARD_KEY_STORAGE_PROVIDER` / `MS_PLATFORM_CRYPTO_PROVIDER`;
the string is confirmed by `KeyStorageProviderNames.PassportKeyStorageProvider` and `certutil -csp`);
`NCRYPT_LENGTH_PROPERTY = L"Length"`, `NCRYPT_KEY_USAGE_PROPERTY = L"Key Usage"`,
`NCRYPT_UI_POLICY_PROPERTY = L"UI Policy"`, `NCRYPT_USE_CONTEXT_PROPERTY = L"Use Context"`,
`NCRYPT_WINDOW_HANDLE_PROPERTY = L"HWND Handle"`, `NgcCacheType` (legacy `NgcCacheTypeProperty`),
`PinCacheIsGestureRequired` — the last two undocumented (only visible in `cryptngc.dll`; Microsoft
Q&A thread asks for them, unanswered). Flags: `NCRYPT_ALLOW_DECRYPT_FLAG 0x1`,
`NCRYPT_ALLOW_SIGNING_FLAG 0x2`, `NCRYPT_ALLOW_KEY_AGREEMENT_FLAG 0x4`,
`NCRYPT_ALLOW_KEY_IMPORT_FLAG 0x8` (integrity check), `NCRYPT_UI_PROTECT_KEY_FLAG 0x1`,
`NCRYPT_UI_FORCE_HIGH_PROTECTION_FLAG 0x2`, `NCRYPT_PAD_PKCS1_FLAG 0x2`, `NCRYPT_PAD_OAEP_FLAG 0x4`,
`NCRYPT_SILENT_FLAG 0x40`, `NCRYPT_OVERWRITE_KEY_FLAG 0x80`, `NCRYPT_MACHINE_KEY_FLAG 0x20` (do not
use). Struct `NCRYPT_UI_POLICY { u32 dwVersion; u32 dwFlags; PCWSTR pszCreationTitle;
PCWSTR pszFriendlyName; PCWSTR pszDescription }`. Error constants to map:
`NTE_BAD_DATA 0x80090005`, `NTE_BAD_KEYSET 0x80090016`, `NTE_NO_KEY 0x8009000D`,
`NTE_PERM 0x80090010`, `NTE_SILENT_CONTEXT 0x80090022`, `NTE_INVALID_HANDLE 0x80090026`,
`NTE_BUFFER_TOO_SMALL 0x80090028`, `NTE_NOT_SUPPORTED 0x80090029`, `NTE_USER_CANCELLED 0x80090036`,
`ERROR_CANCELLED 0x800704C7`, `WAIT_TIMEOUT 0x80070102`, `ERROR_INVALID_STATE 0x8007139F`,
`WINBIO_E_INVALID_TICKET 0x80098044`, `WINBIO_E_DATA_PROTECTION_FAILURE 0x80098046`, TPM range
`0x80280000..`. `bcrypt.dll` (AES-GCM) is needed **only** for the ECDH variant: `BCryptOpenAlgorithmProvider`,
`BCryptGenerateSymmetricKey`, `BCryptEncrypt`/`BCryptDecrypt` with
`BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO`, `BCryptDestroyKey`, `BCryptCloseAlgorithmProvider`.

## 4. Blob on disk

`%LOCALAPPDATA%\wsecret\hello\<id>.wrap` (per-user ACL; **not** next to the store — the store file is
shareable by design, the wrap is not). `id` = 32 hex chars of SHA-256(store header[1..33]).

```
[0..4]   magic "WSHW"
[4]      version u8 = 1
[5]      padding u8: 0 = PKCS#1 v1.5, 1 = OAEP-SHA256
[6..8]   zero u16 LE
[8..40]  id (32 B, binds blob to one store file)
[40..44] cb u32 LE (256 for RSA-2048)
[44..]   NCryptEncrypt(store_key, 32) output
```

The wrapped plaintext is the **store key** (PROJECT.md §1.1), not the passphrase: unlock skips
`pwhash_deterministic` entirely; the passphrase path stays the portable fallback. If the header's
master key or opslimit ever changes, delete + re-enrol.

## 5. Failure / edge matrix

| Question | Answer |
|---|---|
| Prompt on every decrypt? | Every *unwrap* (store open), not per entry. Default NGC behaviour caches the gesture (cf. documented PIN caching: "Microsoft KSPs will cache this value so that the user is only prompted once per process"); force a prompt per unwrap with `PinCacheIsGestureRequired = 1` (§2.B.4). Biometric tickets are short-lived — a stale/non-foreground prompt fails `WINBIO_E_INVALID_TICKET` (KWH #159, root cause: prompt dialog losing foreground). |
| Locked session / background logon helper | The dialog is system-hosted ("Credential Dialog Xaml Host") in the interactive session; a windowless helper **can** prompt, and `wsecret-session` runs in the user's session at Explorer logon, so it works — but (a) the prompt can silently not appear at logon/startup (Bitwarden #978) — trigger it only after the desktop is ready; (b) set `HWND Handle` or the prompt lands at (0,0) on the wrong monitor (Bitwarden #641); (c) keep it foreground or face unlock breaks (KWH #159; KeePassXC resorts to `FindWindowA("Credential Dialog Xaml Host")` + `SetForegroundWindow`); (d) while the session is **locked** the secure desktop owns the input — defer unwrap until `WTSRegisterSessionNotification`/`WM_WTSSESSION_CHANGE` says unlocked (already in D24's session watch). A session-0 service cannot prompt for a user's Hello at all. |
| Hello not configured | No "fallback PIN" inside the KSP: the gesture is whatever Hello offers. If Hello was never set up / NGC service missing (Server SKUs: `NCryptOpenStorageProvider` fails `0x800706d9`) the tier is unavailable → keep DPAPI + passphrase (D3). Detect by the enrolment probe failing, not by policy registry reads. |
| Remote Desktop / Fast User Switching | Keys are per-user, per-machine, TPM-sealed (NGC container) — no roaming, no other account can unwrap. Hello sign-in over RDP exists (WHfB, Win11+, policy-dependent); inside an RDP session only the PIN gesture is plausible. FUS: only the active session can show the dialog; the switched-out session just blocks/fails — same "defer until active" rule. |
| Non-elevated process | Yes — per-user KSP, no elevation or capability needed (KeePass/Bitwarden run unelevated). |
| TPM cleared / PIN reset / profile rebuild / key deleted | The private key never leaves the NGC container; once it is gone the wrapped blob is **unrecoverable** — `NCryptOpenKey` returns `NTE_NO_KEY`/`NTE_BAD_KEYSET`, or decrypt fails with TPM errors. Treat any such state as "re-enrol": delete blob, fall back to passphrase, wrap again after the next passphrase unlock. Same after `NCryptDeleteKey` (the documented re-enrol path). |

## 6. Risks / open questions

* `NgcCacheType` and `PinCacheIsGestureRequired` are **undocumented** (strings only in
  `cryptngc.dll`; the Microsoft Q&A asking for them is unanswered). The documented
  `NCRYPT_UI_POLICY`/`NCRYPT_UI_FORCE_HIGH_PROTECTION_FLAG` route is not proven to force per-use
  gestures on the NGC KSP. Build the blob versioning so the gate can change; feature-detect by
  reading the properties back after creation (KWH does exactly this).
* OAEP support of the Passport KSP unverified (KWH ships PKCS#1 v1.5); ECDH support unverified.
  Both must be probed at enrolment, never assumed.
* Key substitution: anything running as the user can `NCryptCreatePersistedKey(NCRYPT_OVERWRITE_KEY_FLAG)`
  over our name with a weak key — demonstrated against KeePassWinHello (Angelelz/SecurityTests).
  The §2.B.2 readback (`Key Usage` must not allow import, `NgcCacheType` must be 1) is mandatory.
* Transient failure surface is wide (`0x8028xxxx`, `WINBIO_*`, `WAIT_TIMEOUT`, `0x8007139F`) —
  bounded retries plus "delete and re-enrol" is the only sane state machine; never retry a
  `NTE_USER_CANCELLED`.
* The prompt is phishable in principle (README of KWH warns users); keep `Use Context` text fixed
  and recognizable ("wsecret wants to unlock your secret store").
* `cryptngc.dll!NgcGetDefaultDecryptionKeyName` allocation/ownership of the returned string is
  undocumented — avoided in the design above.
* Open: whether "I forgot my PIN" *always* destroys app keys in the NGC container (observed as
  re-enrol territory in KWH issue traffic, not documented anywhere).

## 7. Sources

* Learn: `NCryptOpenStorageProvider` (provider table + "a service must not call this from
  StartService" note), `Key Storage Property Identifiers (Ncrypt.h)`, `NCRYPT_UI_POLICY`,
  `NCryptCreatePersistedKey`/`NCryptSetProperty`/`NCryptEncrypt`/`NCryptDecrypt`/`NCryptDeleteKey`
  pages — learn.microsoft.com/windows/win32/api/ncrypt + /seccng/.
* Prototypes/constants: mingw-w64 `ncrypt.h` mirror (raw.githubusercontent.com/mirror/mingw-w64),
  cross-checked against KeePassWinHello's P/Invoke block.
* Microsoft Q&A, "Undocumented usage of nCrypt API for Microsoft Passport Key Storage Provider"
  (learn.microsoft.com/answers/questions/2100684, 2024-10-09) — NgcCacheType, `Use Context`,
  `HWND Handle`, KeyCredentialManager-is-a-wrapper claim.
* KeePassWinHello (github.com/sirAndros/KeePassWinHello): `src/AuthProviders/WinHelloProvider.cs`
  (RSA-2048, PKCS#1, NgcCacheType, PinCacheIsGestureRequired, key naming, retry matrix), ReadMe,
  wiki "Windows-Hello-issues", issues #87/#89/#125/#159/#82/#69. Angelelz/SecurityTests
  (key-substitution attack).
* KeePassXC (github.com/keepassxreboot/keepassxc): `src/quickunlock/WindowsHello.cpp` (WinRT
  `KeyCredentialManager`, SHA-256(signature) → AES-256-GCM, `Credential Dialog Xaml Host` focus
  hack), issues #13595/#13637/#13171/#10369.
* Bitwarden desktop issues #978 (no prompt at logon), #641 (prompt at 0,0), #589, #1342.
* *[measured]* this host: `certutil -csp "Microsoft Passport Key Storage Provider" -user -key`
  (RSA, ECDSA_P256, ECDSA_P384 keys present; name pattern `SID/…`); `NCryptEnumAlgorithms` probe
  (0 entries for encryption/secret-agreement — unreliable for NGC); `BCryptSignHash` ECDSA_P256
  4× same hash → 4 distinct signatures (non-deterministic).
* Remote Desktop sign-in with Windows Hello for Business —
  learn.microsoft.com/windows/security/identity-protection/hello-for-business/rdp-sign-in.
