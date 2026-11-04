<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/wsecret-header-white.png">
    <img src="assets/wsecret-header-black.png" alt="wsecret" width="420">
  </picture>
</p>

<p align="center">
  <b>A secret store that feels like it belongs on Windows 11.</b><br>
  Passwords, live TOTP codes and SSH keys — one encrypted file, one Fluent window, one tray icon.
</p>

<p align="center">
  <img src="docs/evidence-ui-after/r8/r8-group-totp.png" alt="Grouped vault with a live one-time code" width="252">
  &nbsp;&nbsp;
  <img src="docs/evidence-ui-after/r8/r8-light-groups-all.png" alt="The same vault in the light theme" width="252">
</p>

---

## Why wsecret

Your secrets deserve better than a browser tab and a text file. wsecret keeps them in a single
shareable encrypted store — same file format and command surface as
[`angt/secret`](https://github.com/angt/secret), so a vault travels between machines and tools —
and gives them a real Windows home.

- **A vault you can actually navigate** — vaults and groups, not a wall of filenames. Open a group,
  get one card per thing: copy, reveal, or a live 30-second code with its countdown.
- **SSH keys with a lifetime** — generate or import ed25519 keys and push them into the Windows
  OpenSSH agent. A logon helper evicts them the moment you lock or go idle. Keys never touch disk
  in the clear.
- **A clipboard that forgets** — copies clear after 30 seconds, only if still yours, and opt out of
  clipboard history and cloud sync.
- **Windows Hello** — wrap the store key behind your face, finger or PIN: TPM-resident,
  per-use consent, passphrase stays the master key.
- **1Password in one command** — `wsecret import account.1pux` folds a whole export into vaults and
  groups, one-time passwords included.
- **A real CLI, too** — `init · list · show · dump · new · set · renew · update · pass · ssh · import`,
  for when the window is the wrong tool.

## Quick start

```powershell
scripts\dist.sh                    # or: cargo build --release
target\dist\wsecret.exe init       # create the store (one passphrase)
target\dist\wsecret.exe set gmail  # add a secret
target\dist\wsecret-app.exe        # the window lives in the tray
```

Import what you already have: `wsecret import <account>.1pux --apply`.
Unlock without typing: `wsecret-session --enrol-hello`.
Everything you can click is in the [runbook](docs/RUNBOOK.md).

## What it does not protect you from

It is a secret store, not a fortress. Three things worth knowing before you trust it with anything:

- any process running as you can use SSH keys the agent has loaded — silently;
- your passphrase is the entire vault: use six random words or more;
- a store file that suddenly opens empty is an alarm, not a bug.

The full, uncomfortable version — measured against real builds, not hypotheticals — is
[docs/SECURITY-NOTES.md](docs/SECURITY-NOTES.md). Read it once.

## Documentation

| | |
|---|---|
| [Runbook](docs/RUNBOOK.md) | install, autostart, Hello enrolment, troubleshooting |
| [Project](PROJECT.md) | architecture and the safety rules this code lives by |
| [Deviations](docs/DEVIATIONS.md) | every design decision, with the measurement behind it |
| [Audit R5](docs/SECURITY-AUDIT-R5.md) | the latest security audit — 0 critical, every finding tracked |

---

Windows 11 · Rust 1.95 · ISC · no telemetry, no network, no third-party services.
