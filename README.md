<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/wsecret-header-white.png">
    <img src="assets/wsecret-header-black.png" alt="wsecret" width="420">
  </picture>
</p>

<p align="center">
  <b>A secret store that feels like it belongs on Windows 11.</b><br>
  Passwords, live TOTP codes and SSH keys — one encrypted file and a read-only Windows search palette.
</p>

---

## Why wsecret

Your secrets deserve better than a browser tab and a text file. wsecret keeps them in a single
shareable encrypted store — same file format and command surface as
[`angt/secret`](https://github.com/angt/secret), so a vault travels between machines and tools —
and gives them a real Windows home.

- **Find and copy without revealing** — search the vault, then copy a password or live code
  from the compact palette. Add or update entries from the CLI.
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
target\dist\wsecret.exe set gmail  # add a standalone secret
target\dist\wsecret-app.exe        # unlock the Windows search palette
```

Press **Enter** to unlock. In the palette, **Enter** copies a password,
**Ctrl+Enter** copies a live TOTP code, and **Ctrl+O** opens the selected
credential’s website when available. Passwords and TOTP seeds are never shown
in the palette.

Import what you already have: `wsecret import <account>.1pux --apply`.
See the [runbook](docs/RUNBOOK.md) for setup and troubleshooting.

### Website credentials in `.secret`

Store the fields as sibling entries under the same prefix. The prefix can be
as deep as you need; for example:

| Entry | Value |
|---|---|
| `Work/Engineering/GitHub/username` | The username you sign in with |
| `Work/Engineering/GitHub/password` | The password you sign in with; the palette copies it without showing it |
| `Work/Engineering/GitHub/url` | The website URL, such as `https://github.com/login` |

Use `wsecret set <entry>` to write each value. The palette uses `url` for the
site icon and for **Open website**. For the icon, Windows requests the site's
HTTPS `/favicon.ico`, not the stored page path, query, or fragment. No
username or password is sent for icon retrieval, and no favicon service is
used. The site can still see the icon request. If the site has no usable icon
or is unreachable, the palette shows a generic icon.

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

Windows 11 · Rust 1.95 · ISC · no telemetry.
