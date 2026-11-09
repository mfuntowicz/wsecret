# Passwords Dark appearance and behavior verification

## Sign-off

**Pass for the requested appearance and tested native behavior on the final integrated binary.**
Dark is the proportional default, Light remains selectable and returns cleanly to Dark, the
simplified navigation and packaged logo are present, and no forbidden demo/fictional/simulated
wording was observed. All nine targeted UIA modes passed. A final full workflow also passed real
clipboard, editor/passkey focus, and overflow checks, and a throwaway encrypted store passed real
passphrase focus and Enter unlock. No unresolved production defect was identified in the exercised
areas. Remaining platform and coverage limitations are stated explicitly below.

## Provenance

Verification used the real WinUI 3 application, not a static mockup or generated rendering.
The final isolated debug binary was built from the integrated sources after the native-title and
navigation-selection fixes:

- Final binary SHA-256: `c561f1630389510054f4708df21dda6f8dbe19298de28bb7d57b996311f18291`
- UI stack: `windows-reactor = "=0.100.0"` / WinUI 3
- Display scale: 200% (`GetDpiForWindow = 192`)
- Final appearance command: `wsecret-app.exe --prototype` with **no** `--size`
- Harnesses: `dark_verify.ps1`, `capture_by_pid.ps1`, `uia_verify.ps1`, and
  `run_targeted.ps1` under `crates/wsecret-app/tests/passwords-prototype/`

The exact `target/debug/wsecret-app.exe` path could not be rebuilt or used for this run. PID 13324,
launched by Explorer without prototype arguments, already occupied that executable as a real-vault
window. Windows denied replacement (`failed to remove file ... Access is denied`). That process was
left untouched. With coordinator approval, an identical binary was built and run from an isolated
temporary target directory. No production Rust file was edited by the verification role, and no
full Rust suite or formatter was run.

## Default proportional outer bounds

`dark_verify.ps1` launched the final binary with only `--prototype`, read the primary work area with
`SPI_GETWORKAREA`, and measured the real outer HWND rectangle with `GetWindowRect`.

| Measurement | Actual | Expected / result |
|---|---:|---:|
| Primary work area | `0,0,3270,2084` = 3270×2084 px | Primary native work area |
| Outer rectangle | `327,312,2943,1771` = 2616×1459 px | 2616×1459 px expected after rounding |
| Width | 80.0000% | Pass: exactly 2616 px (80%) |
| Height | 70.0096% | Pass: 1459 px; 70% of 2084 = 1458.8, rounded to 1459 |
| Center delta | X = 0 px, Y = 0.5 px | Pass: centered within rounding |
| Client rectangle | 2590×1446 px | Outer sizing includes the native frame |

Machine-readable values are in `docs/passwords-prototype-evidence/dark/bounds.json`.
The fixed-size interaction runs separately used explicit `--size` values, including 1440×900 and
900×720; the default proportional launch did not.

## Final native capture review

Both images are real client-area captures from the launched PID using
`PrintWindow(PW_RENDERFULLCONTENT)`, followed by a four-second render-settling delay. The custom
application title and native caption controls are included; the operating-system outer frame is
excluded. Outer dimensions were measured independently as above. Each image was checked for
nonblank pixels and visually inspected.

| Evidence | Pixel check | Visual review |
|---|---|---|
| `docs/passwords-prototype-evidence/dark/default-dark.png` | Mean sampled RGB 36.63; 6,588 samples | Dark is the default. Packaged white wsecret logo; five intended navigation rows; All items owns the selected fill and Settings is unselected. Text, fields, cards, icons, focus outline, and caption controls are legible. |
| `docs/passwords-prototype-evidence/dark/light.png` | Mean sampled RGB 244.17; 6,588 samples | Settings → Theme → Light works. Packaged black wsecret logo; prior light palette, typography, cards, fields, and layout remain available. All items owns the selected fill and Settings is unselected. |

The final PNG pixels also directly confirm the selection paint after returning from Settings:

- Light: All items background RGB `(223,234,252)`; Settings background `(248,247,245)`.
- Dark: All items background RGB `(38,61,82)`; Settings background `(27,29,33)`.

The app returned to Dark after the Light check. UIA independently reported
`All items = "All items, selected"` and `Settings = "Settings"` in both themes. No obvious
legibility or contrast regression was seen in these captures. This was a visual review, not a claim
of a complete WCAG audit.

## Appearance, wording, and accessibility checks

The final `dark_verify.ps1` run completed `DARK_VERIFICATION_COMPLETE` with **43 passed, 0 failed**
recorded checks. Its transcript and structured results are:

- `docs/passwords-prototype-evidence/dark/dark-verify.log`
- `docs/passwords-prototype-evidence/dark/results.json`

Verified behavior includes:

- Navigation actions are All items, Favorites, Passkeys, Passwords, and Settings only. No visible
  native Button exists for Secure Notes, Personal, Work, Vault health, Alex/profile, or the removed
  manual-lock actions.
- `app-logo` is a native Group named Passwords containing one visible Image. Its subtree has no
  Button and no shield/lock accessibility name. The existing `widgets::header` renderer embeds
  `assets/wsecret-header-black.png` and `assets/wsecret-header-white.png`; the screenshots confirm
  the correct dark/light ink swap.
- `DWMWA_USE_IMMERSIVE_DARK_MODE` changed from 1 in Dark to 0 in Light and back to 1. The final
  per-process title lookup coexisted with the separate real-vault Passwords process.
- Native ListItem `SelectionItem.IsSelected = true` was observed for the initial Work email row.
- Settings exposes Dark and Light through the native Theme ComboBox; Dark is selected initially.
- Reduce motion toggles On and Off through the native TogglePattern.
- No visible UIA name containing `demo`, `fictional`, or `simulated` was found on the main surface,
  Settings in either theme, editor, passkey dialog, no-results empty state, revealed credential,
  lock screen, or unlocked surface after lock. The explicit reveal showed the neutral fixture value
  `orchid-trail-river-42`, then restored `Password: value hidden`.

## Targeted native interaction results

The sequential runner used the final binary for all nine modes. Per-mode logs are
`docs/passwords-prototype-evidence/dark/<mode>.log`. A later full workflow rerun replaced the
early locked-session clipboard/focus limitations with passing results in `workflow-final.log`.

| Mode | Final result | Exercised evidence |
|---|---|---|
| `smoke` | Pass | Initial selection/accessibility, case-insensitive search, no-results, clear/select, reveal/hide, Copy confirmation. |
| `workflow` | Pass | Sort orders, Favorites reconciliation, masking, real clipboard username/password equality, copy-status expiry, overflow Copy/Edit and focus, passkey initial/restored focus, editor validation/Cancel/Save/focus, and filtered New Save. |
| `settings` | Pass | Opaque and Contrast-safe ComboBox behavior plus Reduce motion. `opaque.png`, `contrast-safe-reduced-motion.png`, and the successful `contrast-safe-reduced-motion-screen.png` under `crates/wsecret-app/tests/passwords-prototype/evidence/` were inspected and are readable. |
| `filters` | Pass | Passkeys and Passwords membership/counts, selection fallback, All items restoration, website search, and secure-note search exclusion. |
| `modal` | Pass | Initial Title focus, blank-title error/disabled Save, 16 forward Tabs and two reverse Tabs contained away from the vault background, Cancel close, and Edit focus restoration. |
| `overflow` | Pass | First-use Edit, Cancel, and subsequent Copy confirmation. |
| `narrow` | Pass at 900×720 | Back/list routing, Back/Enter keyboard navigation, retained selection, selected-row focus, and detail Back focus. |
| `inactivity` | Pass, 60.3 seconds | Native one-minute setting, synchronized footer, and actual lock after measured inactivity. |
| `add` | Pass | New Save under active search selects the added item, clears incompatible search, and updates the count to seven. |

Commands actually used for these final checks (with `$Exe` set to the isolated binary described
above) were:

```powershell
powershell -File crates/wsecret-app/tests/passwords-prototype/run_targeted.ps1 -Exe $Exe
powershell -File crates/wsecret-app/tests/passwords-prototype/uia_verify.ps1 -Mode workflow -State initial -Size 1440x900 -HoldSeconds 150 -Exe $Exe -AllowExistingProcess
```

### Real encrypted-store fixture

`real_store_verify.ps1` used `target/debug/wsecret.exe` to create a unique temporary store containing
only `Verification/example`, launched the final app with `--store <throwaway-path>`, and removed the
fixture afterward. Final results in `real-store.log` and `real-store-results.json` are all pass:

- Passphrase receives initial focus and is a native Edit with `IsPassword=True`.
- The real lock surface has no forbidden wording. No usable Windows Hello action was exposed for
  the unenrolled fixture, and no Hello gesture was attempted.
- Typing the throwaway passphrase and pressing Enter unlocked the real encrypted store and selected
  `Verification/example`; native SelectionItem state was true and the password remained masked.
- `REAL_STORE_VERIFICATION_COMPLETE` and `FIXTURE_REMOVED True` were both observed. The user's real
  vault was never used.

An auxiliary first-pass harness assertion incorrectly assumed that a native PasswordBox must not
support ValuePattern. The final check instead uses the appropriate UIA `IsPassword` property; the
native element reports `IsPassword=True`, and all functional real-store checks passed.

## Resolved findings from this verification

| Finding | Resolution and final evidence |
|---|---|
| Native title colors used a process-unqualified `FindWindowW("Passwords")`, which could select another Passwords process. | Coordinator changed `platform::apply_title_colors` to `find_own_window`. The final binary was rebuilt and Dark/Light DWM state was verified by the launched PID while the real-vault process remained open. |
| Settings retained the selected brush after returning to All items, although UIA selection was correct. | Coordinator moved selection paint to the stable parent Border and made native Button backgrounds transparent. Delayed final captures and direct pixel samples now show All items selected and Settings unselected in both themes; UIA names remain correct. |

## Precise remaining limitations

1. **Early locked-session failures were environmental and were rerun where possible.** `LockApp.exe`
   initially owned foreground input and blocked keyboard/clipboard checks. After the desktop became
   available, the final workflow passed clipboard equality and all editor/passkey/overflow focus
   checks, modal and narrow keyboard checks passed, and the real-store focus/Enter flow passed.
   The early failed attempts are not treated as product failures or used in place of these passes.
2. **Theme evidence uses client-area `PrintWindow`, not a full-outer desktop capture.** Full-outer
   capture was black during the early locked period. Only delayed, nonblank client-area images with
   valid inspected pixels are used for Dark/Light evidence. Native outer bounds were measured
   successfully with Win32. A later Contrast-safe screen-DC capture succeeded, but no full-outer
   Dark/Light screen-DC capture is claimed.
3. **Optional DWM color getters are unsupported on this build.** Attributes 34–36 returned
   `E_INVALIDARG (0x80070057)`. Attribute 20 was readable and passed for both themes; caption/text/
   border RGB values were reviewed visually instead of claimed as getter-verified.
4. **A usable Windows Hello action was not exercised.** The throwaway store had no enrolled Hello
   credential and exposed no Hello action. The readiness path and safe absence were verified, but a
   real Hello-ready action and authentication gesture remain untested. No real user vault was used.
5. **Static captures do not establish animation timing or system High Contrast behavior.** In-app
   reduced-motion state passed; system-level High Contrast, transition durations, Narrator
   announcements, Windows text-size changes, and other display scales were not exercised.

## Build, appearance commands, and cleanup

The final binary was built and the appearance/real-store checks were run with:

```powershell
cargo build -p wsecret-app --target-dir "$env:LOCALAPPDATA\Temp\wsecret-passwords-verification-SatisfiedBoa-v2"
powershell -File crates/wsecret-app/tests/passwords-prototype/dark_verify.ps1 -Exe $Exe
powershell -File crates/wsecret-app/tests/passwords-prototype/real_store_verify.ps1 -Exe $Exe -CliExe target/debug/wsecret.exe
```

The initial unqualified `cargo build -p wsecret-app` failed only because the user's existing
`target/debug/wsecret-app.exe` process locked the output path; the isolated builds succeeded. No
full Rust test suite, Clippy run, or formatter was run by this verification role.

Both temporary build directories were deleted after verification. The throwaway encrypted fixture
was deleted (`FIXTURE_REMOVED True`), all temporary capture copies were removed, and no
`wsecret-app.exe` process remained at cleanup. The pre-existing real-vault process was never
terminated or modified by a cleanup command.

Verification ownership was limited to `docs/PASSWORDS-DARK-VERIFICATION.md`,
`docs/passwords-prototype-evidence/dark/`, and
`crates/wsecret-app/tests/passwords-prototype/`. Production fixes were made by the coordinator and
then rebuilt and verified; this role did not edit production Rust files or other documentation.
