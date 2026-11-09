<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/wsecret-header-white.png">
    <img src="assets/wsecret-header-black.png" alt="wsecret" width="420">
  </picture>
</p>

<p align="center">
  <b>A secret store that feels like it belongs on Windows 11.</b><br>
  Passwords, live TOTP codes and SSH keys — one encrypted file and one full Fluent Passwords window.
</p>

<p align="center">
  <img src="docs/passwords-prototype-evidence/refined/default-dark.png" alt="Refined dark full-window Passwords vault" width="420">
  &nbsp;&nbsp;
  <img src="docs/passwords-prototype-evidence/refined/light.png" alt="The refined vault in the light theme" width="420">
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
target\dist\wsecret-app.exe        # unlock the full-window Passwords vault
target\dist\wsecret-app.exe --prototype  # optional fictional UI demo
```

The Passwords window opens centered at 80% of the primary work area's width and 80% of its
height. The passphrase field is focused on launch; press **Enter** to unlock. When Windows Hello
is enrolled for the store, its unlock action appears immediately to the right of that field.
Explicit `--size WIDTHxHEIGHT` capture launches keep their requested dimensions.
**Settings → Theme** follows the Windows system theme by default, with explicit Dark and Light
choices also available; both appearances use the packaged wsecret logo and the same vault functionality.

The sidebar selects **All vaults**, the virtual **Default** namespace for legacy/standalone records,
or imported/mapped vaults such as **Private**. Explicit root mappings take precedence over established
mappings and deterministic branch proposals; **Settings → Vault root mappings** reviews and corrects
ambiguous roots without renaming records. `Github/password` projects to **Default → Github → password**,
while `Private/Github/SSH/private_key` projects to **Private → Github → SSH → private_key**. Containers
can hold both a stored value and child folders, and duplicate container names stay distinct by vault.

**Codes** discovers raw, Base32, and supported `otpauth://totp/` records without duplicating secrets.
It shows current codes, remaining seconds, source context, and actionable invalid configurations. SHA-1,
SHA-256, and SHA-512 with validated digit/period/origin parameters share one clock; copies use the current
instant. Defaults are SHA-1, six digits, 30 seconds, origin zero. Seed values stay concealed, and all code
state is cleared on lock.

Import what you already have: `wsecret import <account>.1pux --apply`.
To unlock without typing, first unlock with your passphrase and choose **Settings → Windows Hello →
Enable Windows Hello on this device**. Later launches offer a Windows Hello action beside the
passphrase field; **Settings → Windows Hello → Disable Windows Hello** returns to passphrase-only
unlock. The CLI equivalent is `wsecret-session --enrol-hello`.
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
