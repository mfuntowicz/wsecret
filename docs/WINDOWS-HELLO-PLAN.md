# WINDOWS-HELLO-PLAN — the single implementable plan

Reducer's synthesis of `WINDOWS-HELLO-API.md` (Win32 surface) and `WINDOWS-HELLO-DESIGN.md`
(threat model); load-bearing claims re-checked against the tree (file:line cited), disagreements
ruled inline, unprovable claims labelled **unverified**. Corrections: `--enrol-dpapi` lives in
`wsecret-session/src/main.rs:297`, **not** `wsecret-cli` (no wrapped-key code there; pointer at
`wsecret-cli/src/error.rs:173`); `store-key.dpapi` exists only in the stale probe note at
`app/src/ui/shell.rs:1635`; the real artefact is `<store>.unlock.dpapi` (`unlock.rs:186`,
`DPAPI_SUFFIX` asserted `unlock.rs:636`).

## 1. Verdict — go with conditions

* **What Hello buys over today's DPAPI tier — two real things:** it converts same-user malware's
  *silent* `CryptUnprotectData` unwrap into a per-use TPM private-key operation behind the Windows
  Security consent dialog (the wrap is ciphertext only the NGC key can open), and it makes the
  wrapped blob useless to disk thieves even with the Windows password — today's DPAPI blob falls to
  a cracked DPAPI master key (SA-7, `SECURITY-AUDIT-R5.md` §1).
* **What it does not buy:** nothing against an attacker with the Windows password (the Hello PIN
  resets with it); nothing while a `<store>.unlock.dpapi` blob coexists (weakest tier wins — the
  helper/flyout stays silently DPAPI-unlockable); nothing for the SSH-agent/clipboard silent paths;
  face auto-consents when the owner passes the camera. The passphrase stays the only real secret.
* **The one condition:** enrolment must be **refused** unless the created key provably demands the
  Hello gesture on every unwrap (`NgcCacheType == 1` and `PinCacheIsGestureRequired` set, read back
  after `NCryptFinalizeKey`). Without that gate the feature is consent theatre around a
  substitutable key (SecurityTests attack, `WINDOWS-HELLO-API.md` §6) and must not ship.

## 2. Recommended scheme (reconciled)

**Disagreements ruled.** *Provider:* the API report's NCrypt wrap wins over the design report's
`KeyCredentialManager` sign-derive — sign-derive needs deterministic signatures (ECDSA is
randomized, *[measured]* 4/4 differ; the design's own probe would refuse most Hello devices), while
NCrypt works on any credential and its gesture is proven in KeePassWinHello (~369★). *Logon
prompt:* the design report's "no" wins (D35/SA-2/R3-M-01 freeze prompt policy after startup; a
Hello consent *is* a prompt). *Blob location:* the design report's sidecar wins (the D14 owner-only
DACL in `sys::write_private_file`, `session/src/sys.rs:673`, already answers "the store folder may
be shared or synced").

Scheme: **RSA-2048 in the "Microsoft Passport Key Storage Provider"; wrap the 32-byte `StoreKey`
with `NCryptEncrypt` (silent), unwrap with `NCryptDecrypt` (Hello gesture).** Padding: probe
OAEP-SHA256 at enrolment, fall back to PKCS#1 v1.5 (proven; KSP OAEP support **unverified**), record
the choice in the blob. Key name `<SID>//wsecret//<id>`, `<SID>` = current token user's string SID,
`<id>` = 32 hex of SHA-256(store header[1..33]); per-user, never `NCRYPT_MACHINE_KEY_FLAG`. The SID
qualification is mandatory: the original unqualified name failed natively with `0x80070539`
(`ERROR_INVALID_SID`). ECDH→HKDF→AES-GCM rejected (ECDH **unverified**, 6 extra
bcrypt decls); sign-derive rejected (above). Hand-declared `extern "system"` over `ncrypt.dll` only —
no `windows` crate (PROJECT.md §2.1); the surface is `WINDOWS-HELLO-API.md` §3 (10 functions +
`NCRYPT_UI_POLICY` + constants).

**A. Enrolment** (once, after a successful passphrase unlock): `NCryptOpenStorageProvider(MS_NGC)`
— failure (e.g. `0x800706d9` on Server SKUs) means the tier is unavailable → keep DPAPI/passphrase →
`NCryptCreatePersistedKey(L"RSA", name, NCRYPT_OVERWRITE_KEY_FLAG)` → set `Length`=2048, `Key
Usage`=`NCRYPT_ALLOW_DECRYPT_FLAG`, `NgcCacheType`=1 (retry legacy `NgcCacheTypeProperty`), belt
`UI Policy`=`NCRYPT_UI_FORCE_HIGH_PROTECTION_FLAG` (efficacy **unverified**) → `NCryptFinalizeKey`
(may prompt / `WAIT_TIMEOUT`) → **gate readback**: `Key Usage` must lack
`NCRYPT_ALLOW_KEY_IMPORT_FLAG` and `NgcCacheType` must read 1, else `NCryptDeleteKey` + refuse
(enrolment probe; per §1's condition) → probe `NCryptEncrypt(..., NCRYPT_PAD_OAEP_FLAG)` for the
padding choice → `NCryptEncrypt(store_key, 32)` → write the blob via `write_private_file` (atomic
R3-7 replace).

**B. Unlock** (app lock screen, background thread): read blob → `NCryptOpenKey` (`NTE_NO_KEY` /
`NTE_BAD_KEYSET` = credential gone → delete blob, fall back, offer re-enrol) → the same gate
readback as A (refuse + delete on mismatch) → set `Use Context` ("wsecret wants
to unlock your secret store"), `HWND Handle`, `PinCacheIsGestureRequired`=1 → `NCryptDecrypt`
(blocks on the system "Windows Security" dialog; `NTE_USER_CANCELLED` aborts cleanly, never retried;
`0x8028xxxx`/`WINBIO_*` → bounded retry with delay) → `matches(header)` master/opslimit check
(`Sealed`-style, `unlock.rs:253`) → `key_opens_the_store` (`unlock.rs:288`, SA-5's one wrong-key
rule, already shared by both tiers) → `Zeroizing` `StoreKey`; wipe plaintext.

**C. Remove / re-enrol:** `NCryptDeleteKey` (treat missing / `ERROR_INVALID_STATE` as gone) + delete
the blob; re-run A at the next passphrase unlock.

## 3. The design in 10 lines

1. **Files:** `store-key.hello` delivered as **`<store>.unlock.hello`** beside the store — repo
   convention (verified `.unlock.dpapi`, `unlock.rs:636`); a literal `store-key.hello` name is
   owner decision 1. Format `magic "WSHELLO\0" || HELLO_VERSION=1 || master(32) || opslimit(u64 LE)
   || pad(u8) || cb(u32) || NCrypt ciphertext`; owner-only DACL, atomic replace (`sys.rs:673`).
2. **Enrolment:** `wsecret-session --enrol-hello` (same parser as `--enrol-dpapi`, `main.rs:152`)
   after a passphrase unlock; one gesture at `NCryptFinalizeKey`; prints `--enrol-dpapi`'s
   residual-risk line plus "delete the blob or run `--hello-remove` to go back to the passphrase".
3. **App unlock:** the lock screen gains "Unlock with Windows Hello" iff enrolled; the passphrase
   form is always on screen (never a dead end); every failure shows one reason plus "the passphrase
   still opens this vault"; the stale `store-key.dpapi` claim in `probe_silent_unlock`
   (`shell.rs:1627`) is corrected and gains a Hello line.
4. **CLI verbs:** none — `wsecret-cli` never touches wrapped keys (verified); status/removal are
   `wsecret-session --hello-status` / `--hello-remove`.
5. **Session helper at logon:** unchanged — `unlock::select` (`unlock.rs:530`) stays DPAPI-if-blob /
   passphrase (`--passphrase` wins); no Hello, no prompt after startup (D35/SA-2/R3-M-01); a
   policy-pin test asserts `select()` never returns Hello. No DPAPI blob ⇒ helper starts locked and
   says so (a clean state).
6. **Failure fallbacks:** Hello missing, key deleted, TPM reset, other PC, torn/garbage blob,
   wrong-store blob → one sentence naming the reason + the passphrase path + the re-enrol hint; all
   mapped to the SA-5-style texts; never a dead end.
7. **Locking:** Lock clears the in-memory key, evicts agent keys (`vault::evict_all`), stops the
   watches; blobs persist (Lock never deletes enrolment). Hello is per-unlock, no session cache; the
   flyout keeps its per-call scoped unlock (SA-9) and copy gate (SA-1/W-2) untouched — Hello-only
   enrolment leaves the flyout locked, stated in its footer.
8. **`SEALED_VERSION` — explicit: NO bump, existing users' DPAPI enrolment does NOT break.** It
   versions the *DPAPI blob's plaintext* (`unlock.rs:69,138`); Hello is a new sidecar with its own
   `HELLO_VERSION`; `<store>.unlock.dpapi` stays byte-identical, `--enrol-dpapi` is untouched,
   nobody re-enrols. SA-7 remains an open DPAPI residual (D38 left it by instruction — it forces
   re-enrolment) but is answered free in the new tier: TPM-gated ciphertext + master/opslimit
   binding + the SA-5 check.
9. **Key lifecycle:** the key name is bound to one store header; a master/opslimit change ⇒ delete
   + re-enrol (the `matches` rule, `unlock.rs:253`).
10. **Multi-store:** one NGC credential and one blob per store; `--hello-remove` on one store never
    touches another.

## 4. Ordered implementation steps

| # | step | effort | gate | owner-only | status |
|---|---|---|---|---|---|
| 1 | Owner answers decisions 1–5; freeze the blob format + `HELLO_VERSION` | S | — | decisions | **done** — the five decisions are fixed; the byte layout is frozen in `DEVIATIONS.md` D40 |
| 2 | `wsecret-ops::hello` (D25's shared crate; `#[cfg_attr(windows, allow(unsafe_code))]` per W-7): the 10 `ncrypt.dll` externs, blob codec, enrol/unlock/status/remove, gate readback + OAEP probe, `HelloProvider: UnlockProvider` (`unlock.rs:79`; `Prompter`'s docstring at `unlock.rs:300` already anticipates a Hello tier) + `FakeHelloKey` test seam | L | codec round-trip; refusals: gate unset, substituted key, store mismatch, torn blob; atomic replace; `cargo test --workspace`, clippy `-D warnings`, fmt | one real face/finger/PIN enrol + unlock | **done (D40)** — `crates/wsecret-ops/src/hello.rs` + 18 tests (software-KSP round trip, substitution, gate refusals, torn/foreign blob, wipe). No `HelloProvider: UnlockProvider`: owner decision 3 pins `unlock::select` unchanged, so a session-side Hello provider could never be selected — the app consumes `hello::unlock` directly (D40). Seam is `GateCheck::Injected` |
| 3 | App lock screen: Hello plate iff enrolled, `spawn_background` unlock (`shell.rs:1293` pattern), fallback copy, `probe_silent_unlock` note fixed | M | model tests (affordance/failure states); `--smoke` with a render-only stub | real Hello unlock; capture-exclusion eyeball | **done (D41)** — the plate renders iff `hello::status` says *usable* (three states: usable / not-usable / key-gone), `vault::hello_unlock` on `spawn_background` through the same `Msg::Unlocked` pipeline, per-cause failure voice on the inline error line, the stale note rewritten; `WSECRET_SMOKE_ACTION=hello` is the render-only stub, `WSECRET_SMOKE_HELLO=enrolled\|usable\|gone` forces the three states; 7 new tests (incl. the D29 `PasswordBox` binding scan). Owner-only rows below remain |
| 4 | `wsecret-session` verbs `--enrol-hello/--hello-status/--hello-remove`; every error text names the passphrase fallback | S | arg-parsing tests; scripted negative (no Hello ⇒ clean error, exit 1) | enrol on real hardware | **done (D40)** — flags beside `--enrol-dpapi` (`main.rs`); refusal leaves everything untouched and keeps the DPAPI sidecar; 3 scripted tests over the software KSP |
| 5 | Helper: no behaviour change; policy-pin test (`select()` never returns Hello); status wording names the tier | S | `cargo test -p wsecret-session` | — | **done (D40)** — 3 `step5_*` pins in `unlock.rs` (no Hello via `select`, silent tiers never prompt) |
| 6 | Docs/evidence: `DEVIATIONS.md` (D3 amendment or D39), `RUNBOOK.md` tier + trigger tables, `APP-UX.md` §7 note, screenshots | S | — | sign-off | **partial** — `DEVIATIONS.md` D40 + D41, `RUNBOOK.md` §5.1, `APP-UX.md` §1.1/§5.1/§7 and the three lock-screen shots (`docs/evidence-ui-after/hello-{usable,enrolled,gone}.png`) written; owner sign-off pending (steps 3/4 owner rows) |

Every step also passes the standing trio (PROJECT.md §4): `cargo test --workspace`, clippy
`-D warnings`, `fmt --check`. Structural behaviour is tested via `FakeHelloKey`; the TPM path cannot
be automated here (D38's "typing cannot be injected" class) — rows 2/3/4/6 carry the owner-only
proof. Total ≈ one agent-day (L + M + 3×S) plus owner verification.

## 5. Owner decisions

1. **Blob name/location** — `<store>.unlock.hello` beside the store (repo convention; reuses
   `write_private_file` + `matches`) vs literal `store-key.hello` in `%LOCALAPPDATA%\wsecret\`
   (out of a synced folder; new lookup code). *Recommend sidecar.*
2. **DPAPI coexistence** — `--enrol-hello` warns and offers deletion of `<store>.unlock.dpapi`
   (Hello only bites once the silent tier is gone; then the helper starts locked) vs keep both
   (no disruption; Hello buys nothing via the helper). *Recommend warn + offer delete.*
3. **Helper prompting at logon** — none (keeps D35/SA-2/R3-M-01) vs one Hello prompt at
   workstation unlock (helper drops DPAPI; D24 caching + prompt policy re-litigated). *Recommend no.*
4. **Enrolment surface** — `wsecret-session` flags beside `--enrol-dpapi` (same machinery) vs a
   `wsecret hello …` group (discoverable; argz/usage work). *Recommend flags.*
5. **Failure/gate policy** — refuse enrolment without a working per-use gate vs a labelled
   consent-only mode; plus auto-lock after N failed attempts and per-copy consent (APP-UX §7)
   now or later. *Recommend refuse; defer the extras.*

## 6. Risks (top 5)

1. **Undocumented gate props vanish in a Windows build** — `NgcCacheType`/
   `PinCacheIsGestureRequired` exist only in `cryptngc.dll` (Q&A unanswered); without them unwrap is
   silent and the key substitutable. *Mitigation:* readback at enrol **and** every unlock, fail
   closed to passphrase; `HELLO_VERSION` lets the gate change. *Residual:* an update can disable the
   tier (DoS) or skip prompts in a live session until the next unlock's readback catches it.
2. **Key substitution** (Angelelz/SecurityTests) — a same-user process recreates `<SID>//wsecret//<id>`
   with an importable weak key. *Mitigation:* the §2.A readback (`Key Usage` without
   `NCRYPT_ALLOW_KEY_IMPORT_FLAG`, `NgcCacheType==1`) + `matches` + `key_opens_the_store`.
   *Residual:* substitution still buys the attacker denial of service; confidentiality holds.
3. **Credential destruction** (TPM clear, profile rebuild; "forgot my PIN" semantics **unverified**)
   makes the blob unrecoverable. *Mitigation:* any `NTE_NO_KEY`/`NTE_BAD_KEYSET`/TPM state = delete
   blob, fall back to passphrase, offer re-enrol (§2.C). *Residual:* an owner without the passphrase
   is locked out — true of every tier today.
4. **Weakest tier wins** — a surviving `.unlock.dpapi` blob leaves the helper/flyout silently
   unwrappable, so the (a)/(b) gains vanish. *Mitigation:* decision 2 + the flyout's locked footer.
   *Residual:* with deletion the helper has no silent tier and starts locked at every logon.
5. **Prompt reliability + face auto-consent** — the prompt can silently not appear at logon
   (Bitwarden #978), land at (0,0) (#641), or fail `WINBIO_E_INVALID_TICKET` when not foreground
   (KWH #159); face auto-consents when the owner passes the camera. *Mitigation:* prompt only from
   user-initiated app actions, `HWND Handle` + foreground handling, fixed recognizable `Use Context`
   text (phishable-prompt caveat in the enrol copy), bounded retries. *Residual:* a remote-session
   attacker driving the UI can catch a face glance; never market the tier as biometric protection.

**Unverified register** (sourced but not provable here): KSP OAEP support; KSP ECDH support
(rejected anyway); `NCRYPT_UI_POLICY` efficacy on the NGC KSP; "forgot my PIN" destroying NGC keys;
WHfB-over-RDP; the *[measured]* `certutil`/signature results are host-measured, not reproducible.
