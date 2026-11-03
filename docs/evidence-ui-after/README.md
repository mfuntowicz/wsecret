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
window capture black on this machine. The scratch store
(`$TMP/wsec-ui/store`) holds three fixture entries; its TOTP seed
(`JBSWY3DPEHPK3PXP`) is the RFC 6238 test vector, and no real secret is
visible in any shot (detail pane masks; the reveal window is capture-
excluded by the app itself).

| File | State |
|---|---|
| `after-none.png` | vault list with all 3 entries, nothing selected ("Select an entry" state) |
| `after-select.png` | entry selected: masked secret, Copy/Reveal, type chip, policy note |
| `after-totp.png` | TOTP entry: code + countdown ring |
| `after-nomatch.png` | live search with no matches |
| `after-ssh.png` | SSH keys: agent summary, key card, add-a-key expander |
| `after-lock.png` | locked screen: unlock card, session chip "locked", agent evicted, no paths on screen |

Note on capture exclusion: the app applies `WDA_EXCLUDEFROMCAPTURE` and
reads it back before any secret may render (fail-closed gate in
`ui/mod.rs` `capture_gate`). On this machine `SetWindowDisplayAffinity`
succeeds but the read-back reports the display is in capture-protected
(RDP) mode, so `--smoke` honestly prints `capture_excluded=false` and the
evidence windows show masked values only. PrintWindow (per-window offscreen
paint) still renders the window chrome for documentation.
