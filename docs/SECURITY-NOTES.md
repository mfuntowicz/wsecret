<!-- Moved from README.md so the front page can be a front page. This document
     remains the authoritative "read this before you trust it" text. -->

# wsecret — what it does, and what it does **not** protect you from


`wsecret` is a Windows secret store with the file format and the command surface of
[`angt/secret`](https://github.com/angt/secret): one shareable encrypted file, encrypted key names,
native TOTP, deterministic derived passwords — plus native SSH-key custody (keys go into the Windows
OpenSSH agent, never to disk) and a WinUI 3 front end.

**Read this before you trust it with anything.** Everything below was measured against this build
(`docs/SECURITY-R4-MERGED.md` §5 is the source, `docs/REVIEW-R4-RESOLUTION.md` the round-4 status).
None of it is hypothetical, and none of it is fixed by a setting.

---

## The five things that surprise people

1. **Any program running as you can use every SSH key wsecret has loaded — silently, with no
   prompt.** So can any other logged-in account on this machine: the Windows agent pipe grants all
   authenticated users access, and the agent keeps no per-app or per-user separation. Locking the
   screen removes the keys (that is what the logon helper is for); that is the only gate.

2. **The agent itself holds your private keys in plaintext** inside a SYSTEM service, and Windows may
   write them to the pagefile, the hibernation file or a crash dump. "Never written to disk by
   wsecret" does not mean "never on disk".

3. **Your passphrase is the entire vault.** The KDF has no memory hardness and a guess costs about
   1.5 ms: four random diceware words fall in roughly ten days on a rented 100-GPU rig, and common
   human passwords fall in under a second. Use **six random diceware words or twelve random
   alphanumerics**, or better. Anyone who steals the store file gets unlimited offline tries, and a
   cracked store hands over everything — including live 2FA codes and usable SSH identities.

4. **While wsecret is unlocked, the passphrase and the store key exist in process memory**, readable
   by any program running as you (measured, not theoretical). Closing the app does not scrub what
   Windows already paged out.

5. **If your vault suddenly opens empty, or behaves oddly, treat it as an alarm, not a bug.** Anyone
   who can write the store file — a sync client, a backup tool, malware — can change its cost
   parameter (`opslimit`) or hide entries without any error. wsecret now prints a warning on stderr
   whenever the store's `opslimit` is not the default 10 000, and names the value; the warning is the
   alarm. Restore from a backup and do not store new secrets in that file until you have.

## Tampering, in plain words

* **The store has no tamper-evidence.** A deleted entry can be silently brought back by anyone
  holding an old copy of the file plus write access. Deleting a secret does not revoke it — rotate it
  at the service.
* A **duplicated or replayed block** makes the same key name appear twice; `wsecret list` now says so
  on stderr. A **truncated tail** is silently ignored (upstream behaviour, kept for format parity):
  if entries disappear after a crash, check the file size against a backup.
* **Rotate everything if the store file leaks**: every secret, every TOTP seed and every exported SSH
  key is then in the attacker's hands, offline, with no rate limit.

## The agent, the helper and the pipe

* The tray helper **obeys window messages any program running as you can send**: it can be made to
  evict your keys or to quit. It can no longer be made to *load* keys on demand (round 4).
* The helper always talks to the machine-wide OpenSSH agent pipe. **No environment variable can
  redirect it** — that was a key-theft hole (`WSECRET_SSH_AUTH_SOCK`), closed in round 4. To use a
  different agent (a Pageant bridge, a forwarded socket) you must ask for it per invocation:
  `wsecret ssh load --agent <pipe>`. That sends your private keys to that pipe — only point it at an
  agent you own.
* **If the helper is killed, the keys stay in the agent** until something evicts them. Use the tray's
  "Lock (evict keys)" item, or `wsecret ssh unload`.
* **Enrolling DPAPI** (`wsecret-session --enrol-dpapi`) means any program running as you can unwrap
  the store key *without* the passphrase. That tier trades protection against malware for silent
  logon unlocks; the passphrase tier is stronger against malware and weaker against lock-time
  eviction delays.

## Things never to do

* **Never pass a real passphrase via `--smoke --passphrase`.** It is visible in the process list to
  every program running as you, and the app refuses that flag without `--smoke` for exactly this
  reason. The default smoke passphrase is a throwaway.
* **Never point `SECRET_STORE` at a device** (`CON`, `NUL`, `COM1`, …). wsecret refuses those paths
  now; older builds hung or silently discarded writes.
* **Never trust a store you did not create** without checking its `opslimit`: a store planted with
  `opslimit 100` is 100× cheaper to crack, and wsecret will warn about it but will still open it (the
  format has to stay compatible with upstream).

## What the product does do for you

* The store file is created with an owner-only DACL (`init`), so other non-admin accounts cannot read
  it even in a shared folder.
* `opslimit` below upstream's floor (100) is refused before any derivation, so a file writer cannot
  downgrade the KDF to microseconds.
* A hostile `opslimit` (e.g. `2^64-1`) is refused in microseconds by a wall-clock budget instead of
  hanging the CLI or the app; a legitimate `opslimit 50000000` store still opens.
* Every secret buffer is wiped on drop (`hydro_memzero`, not a `fill(0)` the compiler may remove), and
  no secret appears in `Debug`, errors or logs.
* Agent keys are removed again on lock, logoff, disconnect and idle timeout, and only the keys this
  process pushed are ever removed.

---

Format, command parity and the list of deliberate deviations: `PROJECT.md`, `docs/DEVIATIONS.md`,
`docs/SSH-ON-WINDOWS.md`, `docs/RUNBOOK.md`.

## Building what you ship

Use `scripts/dist.sh`, not `cargo build` by hand. It builds the `dist` profile and then **verifies**
each artifact: `wsecret.exe` must be a console image (it is a CLI) and `wsecret-app.exe` /
`wsecret-session.exe` must be GUI images, because a console-subsystem GUI binary makes Windows
allocate a `conhost` window before `main()` — the black window that appears behind the UI. It also
checks the size budget.

This exists because a stale `target/dist/wsecret-app.exe` from a pre-fix build was launched and
showed the console window again while every test stayed green: nothing in `cargo test` builds the
`dist` profile. `tools/pe-subsystem.py <exe>` tells you what any binary actually is.
