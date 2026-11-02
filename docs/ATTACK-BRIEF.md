# Attack brief — round 4 (three independent attackers + one reducer)

**Mission: break wsecret. A finding without a working proof-of-concept is an opinion.**
The previous rounds produced good code review; this round wants *cracks*, especially against the
passphrase/key material. Prefer one demonstrated break over ten theoretical ones.

## 0. Rules of engagement (non-negotiable)

* Work only in `%TEMP%\wsec-attack-<your-letter>\*` and the repo's `spike/` scratch. **Never** touch
  the real store (`%USERPROFILE%\.secret`), `~/.ssh`, or the user's registry beyond a throwaway key
  you install and remove.
* The SSH agent has **one key that belongs to the user** (`momo-@Morgan-RTXSpark`, ECDSA). Adding
  probe keys under a name starting `wsecattack-` is allowed; removing anything you did not add is
  forbidden. `spike/agent-cleanup.py` removes only `smoke|selftest|wsecret` comments — use
  `wsecattack` names and remove them yourself in a `finally`.
* **Never let a process hang.** Every invocation: `export SECRET_NO_CONSOLE=1`, explicit stdin
  (`printf 'pw\n' | …` or `< /dev/null`), and `timeout 30`. A fresh store's first `set` needs
  three lines (passphrase, confirmation, secret). If something hangs, kill the whole
  `bash -c` tree.
* Do not modify the crates (attackers). Do not run git. Do not "fix" what you break — revert it.
* Report collateral damage immediately (keys left in the agent, files left in %TEMP%, processes).
* If you cannot reproduce something, say `NOT VERIFIED` — never inflate.

## 1. Targets

| Entry point | Notes |
|---|---|
| `target/release/wsecret.exe` | CLI: `init list show dump new set renew update pass version ssh {gen,import,load,status,unload,export}` |
| `target/release/wsecret-session.exe` | logon helper/tray: DPAPI unlock, push/evict, WTS watch, autostart |
| `target/release/wsecret-app.exe` | WinUI 3 UI: vault, reveal, clipboard, TOTP |
| the store file | 512-byte blocks; header block is plaintext (version, 32-byte master, u64 LE opslimit) |
| `<store>.unlock.dpapi` | DPAPI-sealed store key, bound to the header |
| `\\.\pipe\openssh-ssh-agent` | the Windows OpenSSH agent (our counterpart, partly out of our control) |
| `HKCU\…\Run` | `wsecret-session --install-autostart` |

Context to read first: `PROJECT.md`, `docs/SSH-ON-WINDOWS.md`, `docs/DEVIATIONS.md`,
`docs/SECURITY-R1.md`, `docs/SECURITY-R3.md`, `docs/APP-UX.md`, `docs/RUNBOOK.md`.

## 2. The five claims you are trying to falsify

1. The store file is confidential without the passphrase (offline attacker).
2. Key material is never written to disk in cleartext, and does not survive in memory when it
   should not.
3. SSH keys pushed by wsecret are not usable by another principal without consent.
4. The format stays interoperable with upstream (a store is not silently weakened).
5. Keys are evicted when the session locks, logs off, or idles.

## 2.1 Known residuals to re-attack (do not re-litigate the closed ones)

These survived round 3 and are the highest-yield targets:

* **`R3-M-03` / `R3-12` (deferred):** secrets cross into the WinUI toolkit as plain, unwiped
  `String`s (`PasswordBox` re-render, reveal `TextBlock`), so the on-screen copy outlives the
  `SecretText`. Prove it: dump the app's memory after closing the reveal window and look for the
  secret's UTF-16 form.
* **`R3-M-01` (mitigated, not fixed):** the passphrase prompt still runs on the window's
  message-loop thread — the helper just disables interactive prompts after its startup unlock
  (`helper.rs:146-152` says so). Wedge the *startup* unlock and see whether a real
  `WTS_SESSION_LOCK` is still processed while the prompt waits.
* **`R3-H-01` residue:** Win32 cannot authenticate window messages. A same-user process that posts
  *lock* then *unlock* while the session really is unlocked can still trigger an unlock; the code
  argues such a process could call `CryptUnprotectData` directly (RUNBOOK §7). Try to make this
  matter in practice.
* **`R3-L-04`:** `Local\wsecret-session` mutex squatting — a squatter makes the logon helper exit 0
  and push nothing, silently. Verify the availability kill and whether anything notices.

## 3. Three distinct mandates (stay in your lane, go deep)

### Attacker A — black-box exploitation of the shipped binaries
Make the products misbehave with attacker-controlled input; you own *runtime* attacks.
Hostile store files (truncated, reordered, duplicated blocks, absurd `slen`, huge `opslimit`,
`DELETED:` abuse, 1 GB file, sparse holes), a hostile/absent/restarted agent (wrong replies,
truncated replies, a key we did not ask for, a 5-minute silence), a hostile `.unlock.dpapi`
(truncated, corrupted, swapped, replayed, world-readable, symlinked), reparse-point/symlink
tricks on the store path, `SECRET_STORE` weirdness (`CON`, `NUL`, UNC, device paths), tray
`PostMessage` spoofing (can a same-user process trigger Unlock/Load/Quit?), autostart value
tampering, clipboard/screen-capture behaviour of the app, and races (two helpers, lock during
write, evict during push). Deliver copy-pasteable PoCs and the exact observed output.

### Attacker B — the passphrase, the crypto, and the memory
You own *cryptanalysis and key lifetime*. The product's weakest link is a human passphrase.
* **Measure, then extrapolate:** time `pwhash` at upstream's default `opslimit = 10000` on this
  machine, derive guesses/second/core, then estimate a realistic offline attack on a stolen store
  (single GPU, 100 GPUs, 1 year) against passphrases of 1–6 random words and 8–12 random chars.
  State plainly what passphrase strength the design actually buys in 2026, given the KDF has **no
  memory hardness**.
* `opslimit` as an attack surface: can an attacker *lower* it (downgrade a victim's store), can a
  victim be tricked into creating a weak store, what is the real cost of `2^24`, and does the new
  `--max-opslimit` create a downgrade or DoS path?
* Offline attacks on the *other* assets in the store: TOTP seeds, SSH private keys, the `pass`
  derivations.
* The `pass` mapping: measure the actual output distribution and length (the <25-char quirk),
  compute the real entropy per derived password, and test for collisions/bias (`b % 94` over
  `b < 188`).
* secretbox usage: fixed `msg_id = 0` with a random IV — hunt for IV reuse, cross-context key
  reuse (`MASTER`/`SECRET`/`PASSWD` from the same master), and whether a store rollback (older
  file copy) is detectable.
* **Prove or disprove the zeroization claims:** as the same user, dump the memory of a running
  `wsecret-app` / `wsecret-session` / `wsecret` process (e.g. ReadProcessMemory via a small
  PowerShell/C# or Python ctypes helper) while it holds an unlocked store, and search for the
  plaintext passphrase, the store key, and an entry secret. Report exactly what you found and how
  long it survived.

### Attacker C — Windows platform and key custody
You own *the OS boundary*. The OpenSSH agent pipe DACL grants `Authenticated Users` read+write
(measured in round 1): what does that actually let an attacker do? Demonstrate: enumerate other
identities, **sign with a key you never added**, push an attacker key that the user's `ssh` then
uses (host-confusion / MITM), and remove a user's key. Then the rest of the boundary: DPAPI
sealing cross-store swap, DACL correctness of the store and `.unlock.dpapi` (verify with
`icacls` at creation time, not after), `Local\` mutex squatting by a second process, WTS session
notification spoofing (can a normal process post a fake unlock/lock?), `ShellExecuteW`/DLL search
order and unquoted paths in autostart, argv exposure of `--passphrase`, environment-variable
injection (`SECRET_STORE`, `WSECRET_*`, `SSH_AUTH_SOCK`), and what a **second local user**
(standard account) can do versus an administrator.

## 4. Deliverables

`docs/ATTACK-<A|B|C>.md`, one row per finding:

| id | severity | claim broken (1–5) | repro (copy-pasteable) | observed vs expected | VERIFIED / NOT VERIFIED | effort (trivial…hard) | impact |

Plus a 10-line "biggest crack" summary at the top, honest about what you could not break, and a
list of collateral damage you cleaned up.

## 5. Reducer (Kimi K3)

Read all three reports. **Re-run every PoC yourself** before accepting it — attackers overclaim.
Then produce `docs/SECURITY-R4-MERGED.md`:

1. deduplicated findings, ranked by *demonstrated* impact, with disagreements resolved and the
   reason stated;
2. a table `finding → attacker(s) → verified by reducer (Y/N) → must-fix-before-v1 (Y/N)`;
3. the "must fix" set with the smallest correct fix for each (no code changes);
4. an honest verdict line: **SHIP / FIX-FIRST / BLOCKED**, judged against `docs/V1-ACCEPTANCE.md`
   §3 (no open CRITICAL/HIGH, every MEDIUM fixed or accepted in writing);
5. the residual risks that the README and UI must state in plain language.
