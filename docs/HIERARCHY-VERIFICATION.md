# Hierarchical Passwords and live Codes verification

## Status and scope

`crates/wsecret-app/tests/passwords-prototype/hierarchy_verify.ps1` is a black-box verification harness, executed successfully on 2026-11-09 with **0 failed and 0 limited checks**. It drives the real `wsecret-app.exe` window through Windows UI Automation (UIA) and creates its encrypted fixture with the real `wsecret.exe` CLI. It does not import Rust modules, use a mock store, inject prototype records, or generate mock screenshots.

The harness covers:

- the native vault navigation selector, including two distinct choices labelled **Default**;
- duplicate `GitHub` containers with vault secondary labels and independent counts;
- virtual-Default normalization and separation from a real mapped vault named `Default`;
- a value-bearing `Private/GitHub` container with a masked payload and an `SSH` child folder;
- nested `Private/GitHub/SSH` navigation and container Back;
- vault/container-scoped Codes, a live six-digit code and shared countdown, clipboard Copy, and **Show in vault**;
- a visible invalid code with no fabricated ready code, countdown, or enabled Copy action;
- a real 900×720-DIP-derived compact window, record detail, and narrow shell Back;
- exact raw-name and encrypted-file preservation, plus fixture and mapping cleanup.

The final run completed with `Failed: 0` and `Limited: 0` in `hierarchy-results.json`. Any future `Limited` entries must be reviewed individually.

## Prerequisites

1. An interactive Windows desktop session. UIA, clipboard input, `SendKeys`, Win32 window sizing, and `PrintWindow` capture are used. A locked workstation or a session that denies all foreground/input routes can prevent a complete run.
2. Windows PowerShell 5.1 or a Windows PowerShell 7 installation with .NET UIA and Windows Forms support.
3. Existing native application and CLI binaries. The harness does not build or modify them.
4. Permission to create and remove one uniquely named value under `HKCU\Software\wsecret\RootMappings`. No existing mapping value is read or overwritten.
5. No concurrently running Passwords prototype verification. The existing `Local\WsecretPasswordsPrototypeVerification` mutex prevents interference.

Run with explicit binaries and an evidence destination, for example:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File crates/wsecret-app/tests/passwords-prototype/hierarchy_verify.ps1 `
  -Exe target/debug/wsecret-app.exe `
  -CliExe target/debug/wsecret.exe `
  -EvidenceDirectory docs/passwords-prototype-evidence/hierarchy
```

`-CountdownTimeoutSeconds` defaults to 40 and accepts 32–120. This is a real-clock observation window, not a mocked timer.

The harness requires the integrated native UI vocabulary already used by the application: `Passphrase`, `All vaults`, `Default`, `Legacy records`, `Mapped vault`, `Private`, `All items`, `Secrets`, `Codes`, `Vault folders`, `Vault items`, `Back`, `Folders`, `Value: value hidden`, `One-time code …`, `Refreshes in …`, `Copy code: …`, `Show in vault`, `Source: …`, and `Code unavailable: …`. Missing controls are failures, not silent skips. The selector functions also accept the explicitly listed `Open source`/`View source` spelling variants, but the agreed implementation uses **Show in vault**.

## Synthetic fixture and isolation

The store is a uniquely named `vault.secret` below a random directory under the OS temporary directory. Every CLI process receives that path through `SECRET_STORE`; the application receives the same path through `--store`. The user's default `.secret` is never selected.

The fixture contains exactly eleven records:

| Exact raw record name | Projection or purpose |
|---|---|
| `GitHub/password` | Legacy non-code record in virtual `Default/GitHub`. |
| `GitHub/totp32` | Valid synthetic code in virtual `Default/GitHub`; must not leak into Private Codes. |
| `Private/GitHub` | Value-bearing container payload; it must remain masked. |
| `Private/GitHub/password` | Ordinary direct entry in the value-bearing container. |
| `Private/GitHub/totp32` | Valid live-code source used for countdown, Copy, and source navigation. |
| `totp32/Private/GitHub` | Deliberately malformed synthetic Base32 material; remains visible as unavailable/invalid. |
| `Private/GitHub/SSH/id_ed25519` | Nested non-code entry. Its stored value is only a placeholder, not an SSH key. |
| `Private/GitHub/SSH/id_rsa` | Second nested non-code entry and placeholder, also not an SSH key. |
| `Default/Imported/password` | Establishes `Imported` under the real mapped vault named `Default`. |
| `Standalone` | Normalizes to virtual `Default/Ungrouped/Standalone`. |
| `Other/totp32` | Valid synthetic out-of-scope code under virtual `Default/Other`. |

Valid code records use a public RFC test-vector value as throwaway material. It is supplied to the CLI on standard input, never placed on a command line, result row, screenshot caption, UIA sidecar, or console log. The malformed value and every ordinary secret value are synthetic too. The harness never invokes Reveal/Show value and never dumps record values. Generated six-digit codes may appear in review PNGs because live-code rendering is a feature under test; they are derived only from the disposable public test material and are redacted from JSON UIA sidecars and omitted from result evidence.

### Deterministic root mappings

Before launch, the harness writes one mapping value for the random store path, using the same UTF-8 FNV-1a fingerprint and versioned hex encoding as `ui/passwords/mapping.rs`:

- raw `GitHub` → virtual Default;
- raw `Other` → virtual Default;
- raw `Private` → named vault `Private`;
- raw `Default` → named vault `Default`.

This makes the branch-mapping scenario deterministic without changing any stored name. The two Default navigation choices are distinguished by their real secondary labels, **Legacy records** and **Mapped vault**, rather than by row index.

In `finally`, only that unique mapping value is removed. The shared registry key and every other user's mapping are left intact. The harness refuses to overwrite a pre-existing value with the same fingerprint.

### Cleanup and non-mutation checks

Before application launch, the harness records the eleven CLI-listed raw names and a SHA-256 hash of the encrypted store. After stopping only the spawned fixture PID, it repeats both checks:

- the raw-name set and count must be unchanged;
- the encrypted bytes must be identical.

Hash values themselves are not logged. No Edit, New item, Reveal, or mapping-correction action is exercised. Finally also restores the previous clipboard data object when available (otherwise clears the synthetic clipboard), removes the mapping value, and recursively removes only the random fixture directory. Cleanup results are written to the report even when an earlier UI assertion aborts the scenario.

## Assertions

Each row below corresponds to explicit `Assert-True`/result entries in the script. A failed prerequisite stops the remaining workflow because later navigation would otherwise produce misleading evidence; cleanup and non-mutation checks still run.

| Area | Required native observation |
|---|---|
| Real application/unlock | `wsecret-app.exe` starts with `--store <throwaway>`, exposes a `ControlType.Edit` passphrase field with `IsPassword = true`, and unlocks to `Vault folders`. Unlock uses native keyboard Enter or the documented UIA/native-message fallback. |
| Global counting | **All items = 11**, **Secrets = 7**, **Codes = 4**. Codes therefore includes the malformed record. `Passkeys` navigation is absent. |
| Duplicate containers | All vaults has exactly two `GitHub` folder rows. One exposes secondary `Default` and two entries; the other exposes `Private`, six entries, and one folder. |
| Virtual Default normalization | The **Default / Legacy records** choice contains `GitHub`, `Other`, and `Ungrouped`, but not `Imported`. |
| Named Default normalization | The **Default / Mapped vault** choice contains `Imported` and excludes `Ungrouped` and legacy `GitHub`. The two Default identities never merge. |
| Value-bearing GitHub | Under Private, opening `GitHub` shows `Value: value hidden`, the exact summary `6 records · 1 folder`, direct entries, and a separate `Folders` section containing `SSH`. |
| Nested SSH/back | Opening `SSH` lists `id_ed25519` and `id_rsa`, with breadcrumb/parent context. The native container **Back** returns to GitHub, its SSH child, and the masked parent payload. |
| Codes vault scope | Selecting Codes returns to the active vault's container root. That root has only `GitHub`; `Other` and legacy GitHub are absent. Opening GitHub yields exactly two code records: valid `Private/GitHub/totp32` and invalid `totp32/Private/GitHub`. |
| Ready code/countdown | `One-time code` exposes six digits and `Refreshes in …` exposes numeric seconds. Within the configured real-time window, seconds must decrease, or a boundary must replace the code and increase the countdown together. Actual code values are omitted from evidence text. |
| Copy | The ready code has an enabled Copy action. After a sentinel roundtrip proves clipboard access, Copy must replace the sentinel with exactly six ungrouped digits. The copied value is not logged. If the OS denies the probe/readback, payload verification is `Limited`, not `Passed`. |
| Source action | **Show in vault** returns to **All items**, restores the three direct GitHub entries, marks the original `Private/GitHub/totp32` row selected, and exposes `Source: Private/GitHub/totp32`. These observations distinguish a working action from a no-op that merely leaves the old code panel visible. Capture safety still rejects any displayed seed. |
| Invalid code | The malformed record stays listed and selected, shows `Code unavailable: …` or an explicit invalid-material error, has no enabled Copy action, and has no ready code/countdown pair. |
| Narrow layout | Win32 `SetWindowPos` sizes the real window using its actual DPI. The compact client must be 720–900 DIP wide and at least 600 DIP high. SSH remains navigable; selecting `id_ed25519` shows the container detail plus shell **Back** without a simultaneous `Vault items` list, and the exact raw SSH entry remains selected in the detail's direct-entry rows. No payload reveal is requested. Back restores both SSH records in the same nested scope. |
| Capture safety | Before every PNG, all visible UIA names and Automation IDs are scanned for every fixture secret, the passphrase, and valid/malformed token material. Any match fails before capture. |
| Preservation/cleanup | Post-shutdown raw names and the encrypted-file hash match their baselines; mapping and temporary fixture are absent after `finally`. |

### Count derivation

The expected values are deliberate, not snapshots of whatever the UI happens to display:

- eleven distinct stored records contribute to **All items**;
- three code records (`GitHub/totp32`, `Private/GitHub/totp32`, and `Other/totp32`) plus the malformed code record contribute to **Codes = 4**;
- the other seven records contribute to **Secrets = 7**;
- `Private/GitHub` has four direct records (its own payload plus `password`, `totp32`, and `broken-totp32`) and two records below its one direct SSH folder, hence six recursive records and one direct folder;
- virtual folders themselves contribute zero records.

## Evidence layout and screenshot review

By default, evidence is written below `docs/passwords-prototype-evidence/hierarchy/`. A custom `-EvidenceDirectory` changes only this output location, not the fixture location.

| Path | Required review subject |
|---|---|
| `00-all-vaults.png` | Two GitHub rows, Default/Private secondary labels, vault navigation, and independent summaries. |
| `01-default-normalized.png` | Legacy Default choice, GitHub/Other/Ungrouped normalization, and no Imported branch. |
| `02-named-default.png` | Mapped Default choice with Imported only; visible distinction from Legacy records. |
| `03-private-github-value.png` | Value-bearing GitHub, masked payload, six-record/one-folder summary, and direct entries before scrolling the detail. |
| `04-private-github-folders.png` | The same container after native `ScrollItemPattern.ScrollIntoView`, showing the separate Folders section and SSH action. Separate views avoid pretending a long detail fits one viewport. |
| `05-private-github-ssh.png` | Nested SSH records and breadcrumb/Back context. |
| `06-codes-private-github-live.png` | Scoped ready code, countdown, exact context/source path, Copy, and Show in vault. |
| `07-code-source-record.png` | Original raw source selected after Show in vault, without exposed token material. |
| `08-code-invalid-configuration.png` | Invalid record remains visible with an error and without fabricated ready UI. |
| `09-narrow-ssh-list.png` | Real compact layout with nested SSH list and reachable actions. |
| `10-narrow-ssh-detail.png` | Compact container detail and shell Back, exact selected SSH entry, no simultaneous list or revealed payload. |
| `11-narrow-ssh-back.png` | Restored nested list after Back, with selection/container scope retained. |
| `NN-….uia.json` | One sanitized UIA geometry/name sidecar per PNG for later bounds and control review. Six-digit code text is replaced by `<live-code>`. |
| `hierarchy-results.json` | Start/end timestamps, binary paths, cleanup flags, error summary, counts of failed/limited checks, and all result records. |

PNGs come from the existing `capture_by_pid.ps1` native client-area `PrintWindow` helper. They are captures of the spawned application PID, not generated images.

A reviewer should inspect every PNG at native scale and confirm:

1. the screenshot is the expected fixture state and not another application or a stale file;
2. duplicate/Default labels are readable and do not collapse into one identity;
3. breadcrumbs and Back affordances match the visible nested scope;
4. no secret value, Base32 material, malformed seed, passphrase, or SSH private-key text is visible;
5. ready and invalid code states are visually distinct, and invalid UI has no plausible placeholder digits/countdown;
6. narrow controls are not clipped or overlapped, text truncation remains intelligible, and 44-DIP actions remain reachable;
7. the corresponding `.uia.json` bounds support the visual assessment, especially where `PrintWindow` omits native outer shadows.

The PNGs and sidecars are retained on both pass and failure for later review. The encrypted fixture is not retained.

## Result interpretation

Each result has `Name`, `Passed`, `Status`, and `Evidence`:

- `Passed` / `Status = "Passed"`: the native observation matched the assertion;
- `Passed = false` / `Status = "Failed"`: a required assertion or cleanup check failed;
- `Passed = null` / `Status = "Limited"`: the environment prevented a distinct observation, such as clipboard readback. This is not a pass for that observation.

The script exits by throwing after writing the report if an execution error or any failed result occurred. The success marker is:

```text
HIERARCHY_NATIVE_VERIFICATION_COMPLETE failures=0 limitations=<count>
```

A nonzero limitation count requires reading the report; it does not automatically invalidate unrelated assertions.

## Explicit limitations

1. **Black-box identity is observable, not exhaustive.** UIA cannot directly inspect `NodeId`, `RecordId`, zeroization, or in-memory branch maps. Exact source-path selection, independent rows/actions, and post-run name/hash equality are the end-to-end proxies. Rust unit tests remain responsible for internal identity, collision, mapping, and wiping proofs.
2. **The UI tree is not a pixel-level secrecy proof.** The pre-capture scan rejects sensitive strings in visible UIA names/IDs and the workflow never reveals values, but a custom renderer could theoretically draw a secret without exposing it through UIA. Human screenshot review is required; passing the scan alone does not prove pixel secrecy.
3. **Captures are client-area images.** They omit some native outer-frame/shadow content. Full desktop occlusion, multiple-monitor clipping, and every DPI/theme/high-contrast combination are not covered. The run uses the current theme and one DPI-derived narrow size.
4. **The countdown uses wall-clock time.** The harness checks an observable transition, not an exact timestamp schedule or a hardcoded expected code. RFC 6238 vectors and atomic runtime behavior require the Rust tests. A heavily stalled UI thread can fail a valid run.
5. **Clipboard verification depends on the Windows session.** The sentinel distinguishes real clipboard replacement from a no-op. If clipboard access is unavailable, only action invocation is observed and payload verification is explicitly `Limited`.
6. **Only malformed Base32 material is exercised.** Conflicting raw/Base32 namespaces, HOTP configurations, unsupported parameter combinations, all algorithms/digit widths, and malformed path-separator review are outside this harness's scenario.
7. **Mappings are provisioned as fixture state.** The harness verifies their native projection and cleans them; it does not test an importer dialog, user mapping-correction workflow, registry ACL hardening, or every automatic branch heuristic.
8. **English accessible names are required.** Localization, Narrator announcement order, full keyboard-only operation, and a platform accessibility certification are not claimed. Selector changes must update the harness deliberately; missing selectors are not treated as success.
9. **No real-world credential compatibility claim is made.** The backend and encrypted format are real, but all records and material are synthetic. No real store, Windows Hello gesture, SSH agent, or private key is used. The user's prior clipboard may be obtained as an opaque `IDataObject` solely for restoration; its formats and values are not inspected or logged. Clipboard readback occurs only after the harness has installed its own sentinel/code.
