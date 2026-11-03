# UI evidence — before / after the Fluent redesign

Machine: Windows 11 aarch64, ~200 % DPI (window 2026x1391), dark theme.

## Before (v1 UI)

| File | Shows |
|---|---|
| `before-vault.png` | v1 vault page (from `docs/shot-vault.png`, PROJECT.md §7): plain rows, no nav pane, mixed status bar |
| `before-ssh.png` | v1 SSH page (from `docs/shot-ssh.png`) |

## After (redesigned, `crates/wsecret-app` on `windows-reactor 0.100.0`)

Captured from the real app: `wsecret-app --smoke --store <scratch store>
--passphrase …` with `WSECRET_SMOKE_HOLD_MS=10000` and
`WSECRET_SMOKE_ACTION=…`, then
`powershell spike/ui-probe/shotbytitle.ps1 wsecret <file>` (PrintWindow) —
after `spike/ui-probe/wake.ps1`, because an idle/locked display made every
window capture black on this machine. The scratch store (a `$TMP` throwaway,
never a real store) holds fixture entries `gmail`, `me5@domain.com`,
`totp32/github` and `ssh/work`; its TOTP seed (`JBSWY3DPEHPK3PXP`) is the
RFC 6238 test vector, and no real secret is visible in any shot (detail pane
masks; the reveal window is capture-excluded by the app itself).

| File | State |
|---|---|
| `after-none.png` | vault list with all 3 entries, nothing selected ("Select an entry" state) |
| `after-select.png` | entry selected: masked secret, Copy/Reveal, type chip, policy note |
| `after-totp.png` | TOTP entry: code + countdown ring |
| `after-nomatch.png` | live search with no matches |
| `after-ssh.png` | SSH keys: agent summary, key card, add-a-key expander |
| `after-lock.png` | locked screen: unlock card, session chip "locked", agent evicted, no paths on screen |
| `after-failed-unlock.png` | **post-audit fix 1**: failed unlock (wrong passphrase) — the error `InfoBar` is visible and still up after the user retypes (the box shows the retyped characters as dots; `WSECRET_SMOKE_ACTION=retype` queues keystroke-sized `PassphraseChanged` messages because WinUI input cannot be injected from automation) |
| `after-ssh-filled.png` | **post-audit fix 4**: the SSH page with every block filling the content column (no ragged right edge / dead space); the Refresh glyph sits inside its button |
| `after-totp-ring.png` | **polish**: TOTP detail with the live code and the 28 DIP countdown ring |

Note on capture exclusion: the app applies `WDA_EXCLUDEFROMCAPTURE` and
reads it back before any secret may render (fail-closed gate in
`ui/shell.rs` `capture_gate`). Every "after" shot here is taken in `--smoke`
mode, where `probe_window()` deliberately skips the exclusion so automation
can photograph the window (`docs/APP-UX.md` §5.2) — `capture_excluded=false`
in the smoke output is that constant, not a failing read-back (on this host
the read-back succeeds: the reveal path reports `reveal_window=guarded`).
The shots therefore show masked values only; the one TOTP code is from the
RFC 6238 test-vector seed in the scratch store. PrintWindow (per-window
offscreen paint) still renders the window chrome for documentation.
