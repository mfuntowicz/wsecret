# WINDOWS-HELLO-DESIGN — Windows Hello as a passphrase alternative

Status: design proposal for the owner; no code exists yet. Parent deviation: `DEVIATIONS.md` D3
("Unlock tiers … in addition to passphrase"), which already names Hello (`KeyCredentialManager`,
TPM-bound) as a tier. Owner's ask: *"add Windows Hello to store the passphrase derived key and
avoid having to type the passphrase everytime."* This doc says what Hello buys, what it does not,
and exactly how to build it.

## 0. Where things stand (verified in code, not from memory)

* The derived `StoreKey` (32 B, `pwhash_deterministic` over the passphrase) is what every tier
  protects. The **passphrase is never stored** and must never be.
* The DPAPI tier exists: `wsecret-session --enrol-dpapi` (`session/src/main.rs:297`) seals
  `Sealed { version || master || opslimit || store key }` (`session/src/unlock.rs`, `SEALED_VERSION
  = 1`) into `<store>.unlock.dpapi` (owner-only DACL). Tier pick: `unlock::select` — DPAPI if the
  blob exists, else passphrase. `--passphrase` always wins.
* The **app has no silent tier at all**: its lock screen always requires the passphrase; the
  `probe_silent_unlock` note (`app/src/ui/shell.rs:1623`) is a *probe*, and its
  `%LOCALAPPDATA%\wsecret\store-key.dpapi` path matches nothing any writer produces (the real blob
  is `<store>.unlock.dpapi` — fix the note in this change).
* Naming note: the ask says `store-key.dpapi`; the repo's real convention is `<store>.unlock.dpapi`
  (`RUNBOOK.md` §2.2). This design follows the repo: **`<store>.unlock.hello`** (new
  `HELLO_SUFFIX` beside `DPAPI_SUFFIX`). If the owner prefers the literal `store-key.hello`, rename
  both sidecars in one change — not a security question.

## 1. Threat model: today vs a Hello-gated key

Hello wraps the *derived store key* in a TPM-resident, non-exportable credential
(`KeyCredentialManager`: per-use consent UI, signature only after face/finger/PIN). The store file
itself is unchanged. Per adversary class (labels from `SECURITY-R1.md` §3):

| adversary | today (DPAPI tier / app passphrase) | with a Hello-gated key | verdict |
|---|---|---|---|
| (a) same Windows user, malware | **silent** `CryptUnprotectData` on the blob → full store key, zero interaction (SA-7: no app entropy, a generic scraper works); SSH agent keys usable silently (R1 §4.1) | unwrap cryptographically requires a TPM signature + a Windows Security prompt each use; the blob alone is dead. Caveats: **face Hello auto-consents** when the enrolled user looks at the screen (remote session attacker waits for the owner to pass by), and agent keys / the 30 s clipboard stay silent paths | **real improvement** *iff* the wrap needs the signature (see §2.1); nothing else |
| (b) someone at your unlocked PC | helper is DPAPI-unlocked at logon → the tray flyout copies secrets to any *human* at the machine (the SA-1/W-2 copy gate stops posted messages, not a person); the app still wants the passphrase | app unlock needs face/finger/PIN (PIN guessing hits TPM anti-hammering); the flyout stays as weak as the tier the helper runs (see D3) | **real for the app**, none for the flyout while a DPAPI blob exists |
| (c) someone with your Windows password | log on → silent DPAPI unwrap. Without the DPAPI blob: **nothing** (the passphrase is a different secret) | log on → "forgot my PIN" resets Hello with the account password → consent → unwrap. Face does not match the attacker | **mostly theatre** — the Windows password still buys consent. The passphrase tier remains the only thing that beats (c) |
| (d) someone with the disk | store file alone: offline KDF attack on the passphrase (R1 §4.4, CPU-only KDF). Store + DPAPI blob + Windows password (or a cracked DPAPI master key): **store key directly, no brute force** | blob is TPM-bound and signature-gated: the offline attacker is pushed back to attacking the passphrase, i.e. to R1 §4.4's documented baseline | **real improvement** over DPAPI; it restores "the passphrase is the whole vault" |

**Verdict, plainly.** Hello is a real improvement in exactly two places: it converts (a) from
silent zero-click unwrap to per-use consent *provided the wrap cryptographically requires the TPM
signature* (§2.1), and it makes the wrapped blob useless to (d) even with the Windows password. It
is UX theatre (i) anywhere a `<store>.unlock.dpapi` blob still exists — the weakest tier wins, so
(a)/(b) just use the DPAPI door; (ii) against (c), because the Hello PIN is resettable with the
Windows password; (iii) with face recognition and the owner at the desk, where consent is
automatic. Do not market Hello as "biometric protection of the vault": it is a per-use consent
gate around one 32-byte key, and the passphrase stays the master path and the only real secret.

## 2. The design

### 2.1 What wraps what (the honest construction)

`KeyCredentialManager` keys **sign only** (no encrypt/ECDH via the public API). So the wrap is
sign-derived:

* Enrolment: create the credential `wsecret:<sha256(store path)[..16]>`; sign a stored 32-byte
  random challenge twice with `RequestSignAsync`. **If the two signatures differ (ECDSA), refuse
  enrolment** — a fresh signature can never re-derive the same wrap key, and a
  consent-screen-around-DPAPI "gate" is bypassable by any same-user process that reads the file:
  pure theatre, not shipped (unless the owner overrides, D5). RSASSA-PKCS1-v1_5 (the TPM
  deterministic case) passes the probe and is the supported mode.
* `KEK = hydro_hash(sig || challenge, ctx = "HELLOKEK")` — libhydrogen only (`PROJECT.md` §1.3,
  no AES-GCM crate: integrity is the same `secretbox` SIV+MAC used by entry blocks, ctx
  `"WHELLO1\0"`).
* Blob `<store>.unlock.hello` (owner-only DACL, atomic replace so a re-enrol never destroys the
  previous enrolment first — the R3-7 pattern in `session/src/sys.rs:680`):
  `magic "WSECHLO\0" || HELLO_VERSION=1 || master(32) || opslimit(u64 LE) || challenge(32) ||
  secretbox(KEK, store key 32 B)`.
* Unlock: sign the challenge (consent UI) → KEK → unseal → check `master/opslimit` against the
  store header (the `Sealed::matches` rule) → **`key_opens_the_store`** (SA-5's one wrong-key
  rule, `unlock.rs:288` — move it to `wsecret-ops::store` so all three tiers call one copy) →
  `StoreKey` in a `Zeroizing` buffer. The passphrase is never in this file, in any tier.

### 2.2 Enrolment flow (app or CLI)

Unlock with the passphrase once (existing path, `unlock_legacy_aware`, D30-clean prompt) → wrap the
store key as above → show the Hello consent once → persist → print the same residual-risk line
`--enrol-dpapi` prints, plus: *delete `<store>.unlock.hello` (or Lock + `--hello-remove`) to go back
to the passphrase.* Opt-in only (D1). Multi-store: one blob **and one credential per store path**;
`--hello-remove` on one store never touches another.

### 2.3 Surface

* **App lock screen**: when `hello::is_enrolled`, a secondary **"Unlock with Windows Hello"** plate
  above the passphrase field. The passphrase form is *always* on screen — no dead end. Click runs
  the unlock off the UI thread (same `spawn_background` pattern as `start_unlock`); any failure
  shows the reason **and** "the passphrase still opens this vault". The `probe_silent_unlock` note
  gains a Hello line and drops its stale `store-key.dpapi` path claim.
* **CLI/helper surface**: the wrapped-tier verb is `wsecret-session --enrol-dpapi`, not the CLI
  (the CLI never reads wrapped keys — `RUNBOOK.md` §4), and `wsecret-cli`'s shape is upstream
  commands + the `ssh` group. So **reuse the enrol verbs**: `wsecret-session --enrol-hello`,
  `--hello-status`, `--hello-remove` beside `--enrol-dpapi` (same flag parser, same private-file
  writer). Alternative if the owner wants discoverability: `wsecret hello enrol|status|remove`
  nested like `ssh` (argz + usage-line additions, same `wsecret-ops` code) — owner's call (D1).

### 2.4 What the session helper does at logon — decided: **nothing new**

The helper stays exactly `unlock::select`: DPAPI if enrolled, else the one startup passphrase
prompt; Hello is never consulted, never prompted. Justification: the helper is unattended (at a
real Explorer logon there is no console and maybe nobody at the desk), D32/R3-M-01/SA-2 forbid
prompts after startup (a Hello consent *is* a prompt), and a Hello-unlocked helper would have to
either cache the store key (violating D24's "the store key is never held") or prompt per flyout
copy (forbidden by D16/D24). If the owner removes the DPAPI blob (D3), the helper starts **locked**
and says so — that is the price of not having a silent tier, and it is a clean state, not a
failure.

### 2.5 Failure paths — always the passphrase, never a dead end

| condition | behaviour |
|---|---|
| Hello unavailable (no TPM/Hello not set up, non-deterministic credential) | enrolment refuses with one sentence naming the reason; nothing is written; passphrase unchanged |
| credential/blob deleted, TPM reset (the key is destroyed) | unlock falls back to the passphrase field with "Windows Hello is no longer enrolled for this vault — unlock with the passphrase and re-enrol"; `--hello-status` says the same |
| PIN reset | consent works again under the new PIN; no re-enrol needed (the credential survives) |
| another PC / restored disk | signature impossible (TPM-bound) ⇒ same fallback message as "deleted" |
| blob for a different store, torn write, garbage | the `matches(header)` / decode / `key_opens_the_store` checks refuse it with the SA-5-style texts that name the fix ("run `--enrol-hello` again, or unlock with the passphrase") |

## 3. `SEALED_VERSION` — no bump, no forced re-enrolment (this is `SA-7`)

**Explicitly: adding Hello does not bump `SEALED_VERSION` and forces nobody to re-enrol.**
`SEALED_VERSION` is the version byte of the *DPAPI blob's plaintext* (`unlock.rs:69`). The Hello
tier is a **new sidecar file with its own `HELLO_VERSION` byte**; `<store>.unlock.dpapi` stays
byte-identical, `--enrol-dpapi` behaviour is untouched, and existing users simply gain an optional
affordance they can enrol later. SA-7's real content (the DPAPI wrap has no app entropy/description)
is *fixed for free in the new tier*: the hello blob is bound to `master/opslimit`, authenticated by
the secretbox tag, and unusable outside the enrolled TPM credential. If someone later adds entropy
to the *DPAPI* call, that is the migration that re-enrols the world — keep it out of this change.

## 4. Locking semantics

* **Lock** = clear the in-memory `StoreKey` and passphrase (`finish_lock`), evict SSH agent keys
  (`vault::evict_all`, unchanged), stop the reveal/copy watches. Both wrapped blobs stay on disk;
  Lock never deletes enrolment.
* Unlock with Hello is **per unlock, no session cache** (unless the owner picks D4).
* The tray flyout and the helper's copy path must not become a silent-unlock bypass: the helper
  never runs Hello (§2.4), `panel_names`/`panel_secret` keep their per-call scoped unlock through
  `select()` (SA-9's deliberate design), and the copy gate (`panel::should_copy` — visible +
  foreground + real-cursor hit-test, SA-1/W-2) is untouched. Hello-only enrolment therefore leaves
  the flyout **locked** until a passphrase tier unlocks the helper — correct, and stated in the
  flyout's locked footer.
* APP-UX §7's *per-copy/reveal* Hello gate is a separate wave (D5).

## 5. Owner decisions (only these; the rest is engineering)

1. **Enrolment policy**: explicit opt-in (`--enrol-hello` / a lock-screen "Set up") — recommended —
   vs auto-enrol on first successful passphrase unlock. Also: is the `wsecret hello …` command
   group wanted instead of `wsecret-session` flags?
2. **Helper prompting at logon**: confirm *no* (recommended, §2.4) — the alternative is one Hello
   prompt at workstation unlock with the store-key cache rules re-litigated.
3. **Coexistence with DPAPI**: when Hello enrols, should the helper's `<store>.unlock.dpapi` be
   deleted? Recommended: `--enrol-hello` warns and offers deletion — while both exist, Hello buys
   nothing against (a)/(b) via the flyout.
4. **"Remember this PC for N days"**: acceptable at all? Recommended: no consent caching (N = 0);
   N days reintroduces a silent-unlock window and is the DPAPI tier again.
5. **Failure & gate policy**: auto-lock the app after N failed Hello attempts? And ship
   copy/reveal-time Hello consent (APP-UX §7) now or later? (Plus the §2.1 override: refuse, vs
   ship a clearly-labelled no-protection consent mode, on non-deterministic-credential devices —
   recommend refuse.)

## 6. Implementation plan (ordered; gates after every step)

| # | step | size | auto-verifiable | owner-only |
|---|---|---|---|---|
| 1 | Owner answers D1–D5; freeze the §2.1 blob format | S | — | decisions |
| 2 | `wsecret-ops::hello`: third `#[cfg_attr(windows, allow(unsafe_code))]` module (W-7 pattern), hand-declared `KeyCredentialManager` externs (**no `windows` crate**, PROJECT.md §2.1), blob codec + `HELLO_VERSION`, `hydro_hash` KEK, enrol/open/status/remove, determinism probe, `key_opens_the_store` moved to `wsecret-ops::store` and delegated from `session/src/unlock.rs`; trait seam `HelloKey` + `FakeHelloKey` test double (real TPM behind the Win32 impl) | L | codec round-trip, version/binding/store-mismatch refusals, non-deterministic refusal, atomic replace, no `unwrap` outside tests | one real face/finger enrolment |
| 3 | App lock screen: Hello plate iff enrolled, background unlock, fallback copy, `probe_silent_unlock` note corrected+extended | M | model tests (affordance/failure states), `--smoke` capture with a render-only `WSECRET_HELLO_ENROLLED=1` stub | real Hello unlock, capture-exclusion eyeball |
| 4 | Surface: `--enrol-hello/--hello-status/--hello-remove` (+ argz/usage if the `hello` group is chosen); error texts name the fallback | S | arg-parsing tests, scripted negative (no Hello on this host ⇒ clean error, exit 1) | — |
| 5 | Helper: no behaviour change; status wording names the tier; a policy-pin test asserts `select()` never returns a Hello provider | S | `cargo test -p wsecret-session` | — |
| 6 | Docs + evidence (below): `DEVIATIONS.md` entry (D3 amendment or D39), `RUNBOOK.md` tier table + trigger table row, `APP-UX.md` §7 note | S | — | sign-off |

Gates on every step: `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D
warnings`, `cargo fmt --all --check`. Total effort ≈ **1 agent-day (2×L/M) + owner verification
time**. The TPM/Hello path itself cannot be exercised by automation on this host (same class as
D38's "typing cannot be injected") — every structural rule is tested through `FakeHelloKey`, and
the real path is proven by the owner once per mode.

## 7. Evidence a reviewer should get

1. Screenshots: enrol flow (terminal output + the system Hello prompt), the lock screen with the
   Hello plate, the failure path (credential deleted → fallback sentence + working passphrase
   field), `--hello-status` in its three states.
2. The §1 comparison table reviewed by the security model (PROJECT.md §6: author ≠ auditor), with
   the face-auto-consent and PIN-reset caveats visibly in the product's enrolment dialog copy.
3. Test list + green gate output (workspace/clippy/fmt), and the `FakeHelloKey` tests named.
4. A recorded `hello enrol → unlock → lock → unlock` cycle with a real face/finger/PIN, and one
   TPM-reset or credential-delete recovery walk-through.
5. Owner's D1–D5 answers appended to §5 as the decision record.
