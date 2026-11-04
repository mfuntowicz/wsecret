# SEC-R5 — hand-declared Win32 audit (unsafe lens)

**Scope:** every hand-written `extern "system"` declaration and `unsafe` block in
`wsecret-app/src/{sys,tray}.rs`, `wsecret-session/src/{sys,panel}.rs`,
`wsecret-ops/src/{clipboard,tray_icon}.rs`, `wsecret-cli/src/{sys,term}.rs` (≈6 300 lines,
~200 unsafe blocks), against `PROJECT.md` §2.1/§3.5, D8/D9/D24/D25/D26/D29, `SECURITY-R1`,
`SECURITY-R3`, `SECURITY-R4-MERGED`. **No code changed, no git, no injection, no PoC run.**

**Baseline:** clippy `-D warnings` clean; `cargo test -p wsecret-ops -p wsecret-session \
-p wsecret-app` = **217 passed, 0 failed** — but no test drives the CLI console prompt, a tray
message, or the flyout handler.

**Counts: 1 HIGH · 6 MEDIUM · 5 LOW · 1 INFO. No signature/ABI error found** (solid, item 1).

---

### W-1 — HIGH · `crates/wsecret-cli/src/term.rs:171-200` (`console_prompt`)
**Wrong:** the CLI console prompt never calls `validate_line`. `sys::Console::read_line`
(`cli/src/sys.rs:274`) returns the line *including CRLF* (the `max + 2` read exists for it) and
`console_prompt` passes it straight to `ask_passphrase`/`Secret:`; only the stdin path validates
(`term.rs:201`). The session's twin validates and documents this exact bug
(`session/src/unlock.rs:303-323`, REVIEW-R3 R3-1), and `LineError::TooLong`/`Invalid` are
unreachable here — the check was lost.
**Scenario:** every interactive unlock derives from `"<pass>\r\n"`, so the *correct* passphrase
reports “no secrets decrypt”; an interactively created store is unopenable from a pipe, and
`set k` stores `secret\r\n` (breaks TOTP/`ssh load`), while control bytes upstream rejects are
accepted. D29 class: no confidentiality loss, total functional loss, wrong diagnosis.
**Fix:** `Ok(validate_line(line?, max)?)` in `console_prompt` (reuse `line_error`), plus a
CRLF-buffer test. **Confidence:** high. **Verify:** injectable-reader unit test; manual
`wsecret init` on a real console, then `printf 'p\n' | wsecret list`.

### W-2 — MEDIUM · `crates/wsecret-session/src/sys.rs:1967` (`panel_proc`)
**Wrong:** the D24 flyout copies a secret on a bare `WM_LBUTTONUP` (row from `lParam`) or
`WM_KEYDOWN VK_RETURN`, with no gesture test — foreground, input freshness, visibility. It is the
R3-H-01/R3-L-05 class the tray had fixed by deleting the double-click shortcut, and
`on_panel_copy` → `clipboard::copy` (`helper.rs:676-689`) is a full read+copy.
**Scenario:** any same-user process finds `wsecret-session-tray` (HWND_MESSAGE) and
`wsecret-session-panel` (top-level popup), posts `WM_APP_TRAY/LBUTTONUP` (creates+shows the
flyout) then `WM_LBUTTONUP` at y = 64, 100, 136… — each reply puts the next entry's secret on the
clipboard for it to read. Works while the helper is unlocked (its normal state), and against a
**passphrase-tier** store the attacker could not otherwise decrypt.
**Fix:** require `GetForegroundWindow()==hwnd` and `GetLastInputInfo` ≤ 1 s before copying.
**Confidence:** high mechanism, medium impact. **Verify:** probe posting both messages at a
`--once` helper on a throwaway store; no clipboard change expected after the fix.

### W-3 — MEDIUM · `crates/wsecret-session/src/sys.rs:1929-1995`, `1836-1912`
**Wrong:** `panel_proc` handles no `WM_DESTROY`/`WM_CLOSE`, and `toggle_panel` never revalidates
`context.panel_hwnd` (`IsWindowVisible` merely returns FALSE for a dead handle).
**Scenario:** one `PostMessage(panel, WM_CLOSE)` destroys the flyout; the stale handle then reaches
`SetWindowPos`/`ShowWindow`/`InvalidateRect` — the flyout never works again, and the value may be
recycled by another of our windows. **Fix:** clear `panel_hwnd` + `GWLP_USERDATA` in a
`WM_DESTROY` arm; `IsWindow` before use. **Confidence:** high. **Verify:**
`WSECRET_SESSION_PANEL=1` helper, post `WM_CLOSE`, click the icon twice.

### W-4 — MEDIUM · `crates/wsecret-ops/src/clipboard.rs:237-287` (`set_text`)
**Wrong:** the secret is copied into a `GMEM_MOVEABLE` block, then `open()?` runs *inside* the
closure (line 261) after the block exists — that early return skips the `GlobalFree` in the
`if !stored` arm, so the block holding the rendered secret leaks, unlocked and unwiped, once per
failed copy. **Scenario:** another process holds the clipboard (10 retries ≈ 550 ms) while the user
clicks copies → each attempt leaves a heap-recoverable secret copy; ordinary use, not a race.
**Fix:** open the clipboard before `GlobalAlloc`, or free *and wipe* on the error path.
**Confidence:** high. **Verify:** hold the clipboard from another process, `copy()` twice, watch
commit/HMEM; or unit-test a failing `open()`.

### W-5 — MEDIUM · `crates/wsecret-session/src/sys.rs:1039-1075`, `2894-2920`
**Wrong:** the helper re-creates the R4-06 defect the CLI fixed: `read_line` builds
`vec![0u16; max]`, converts via `String::from_utf16` → `into_bytes()` (a second plain `Vec<u8>`)
and drops the UTF-16 buffer unwiped; that Vec then reaches `validate_line(&raw, …)`, which adds a
third copy and leaves `raw` unwiped — two or three passphrase copies in the **key-holding**
process. **Scenario:** same-user heap scan (B-05/B-06 technique) recovers the passphrase, which is
the whole vault. **Fix:** mirror `cli/src/sys.rs` — `Zeroizing<Vec<u16>>`, direct UTF-8
conversion, `validate_line(Zeroizing<Vec<u8>>, max)` in place. **Confidence:** high. **Verify:**
needle search of a helper dump after one prompt.

### W-6 — MEDIUM · `crates/wsecret-session/src/helper.rs:746-751`, `sys.rs:1571-1581`
**Wrong:** the session never runs the shared teardown clear — `on_destroy` only evicts keys, while
the app calls `clipboard::clear_pending()` (`ui/shell.rs:1404`) and D25 advertises the R3-11
teardown clear as shared. `arm_clipboard_timer` also ignores `SetTimer`'s return (0 = failure ⇒ no
`WM_TIMER` ⇒ no 30 s clear ever). **Scenario:** copy from the flyout then quit/kill/logoff within
30 s → the secret stays on the clipboard indefinitely. **Fix:** `clear_pending()` in
`on_destroy`; check `SetTimer`, warn via `on_warning`. **Confidence:** high. **Verify:** `--once`
helper + panel copy, exit immediately, read the clipboard.

### W-7 — MEDIUM (policy) · `crates/wsecret-ops/src/lib.rs:20`
**Wrong:** `wsecret-ops` is the only workspace crate without `#![deny(unsafe_code)]` (core/ssh/
cli/app/session/import all have it, each with one named `#[allow(unsafe_code)]` module). Its 23
unsafe blocks sit in `clipboard.rs`/`tray_icon.rs`, not in a `sys` module, and D9/D25 declare no
exemption — so §3.5's fence does not hold for the crate both key-holding binaries link.
**Fix:** crate-level deny + one allowed module (or `ops::sys`); record it in D25.
**Confidence:** high. **Verify:** grep + clippy after the change.

### W-8 — LOW · `crates/wsecret-ops/src/clipboard.rs:92-107`, `333-345`
**Wrong:** the verified clear is verify-then-reopen: `read_text()` closes the clipboard, the
fingerprint is compared, then `clear()` reopens it and calls `EmptyClipboard` unconditionally — the
documented “only if it is still ours” invariant has an open/close gap. **Scenario:** the user copies
something inside that window and we wipe their data. **Fix:** lock, compare, empty, close — one
`OpenClipboard` section. **Confidence:** high. **Verify:** injected writer between the two opens.

### W-9 — LOW · `crates/wsecret-app/src/tray.rs:446-483`, `272-286`
**Wrong:** `show_menu` calls `SetForegroundWindow(owner)` on a **message-only** window (can never be
foregrounded) and never posts `WM_NULL` — the shell recipe the session implements
(`session/sys.rs:1408-1450`) is missing, so the popup can stick; `set_window_icon`/`add_icon` also
create `HICON`s (twice per run) and never `DestroyIcon`. **Fix:** real hidden owner (or current
foreground) + `PostMessage(WM_NULL)`; build the icon once, destroy at shutdown. **Confidence:** high
(code), medium (impact). **Verify:** click the icon then the desktop; count GDI handles.

### W-10 — LOW · `crates/wsecret-app/src/sys.rs:247-320` (`dpapi_roundtrip_ok`)
**Wrong:** the unprotect path checks `protected.pb_data.is_null()` but not `plain.pb_data`: line 294
builds `slice::from_raw_parts(plain.pb_data, probe.len())` guarded only by `cb_data == 19`, so a
null `pb_data` with non-zero `cb_data` is UB in an otherwise `deny(unsafe_code)`-clean crate; the
19-byte probe buffer is never wiped either. **Fix:** add the null check; wipe the probe.
**Confidence:** high for the missing check, negligible exploitability. **Verify:** review only (FFI
blocks miri).

### W-11 — LOW · `crates/wsecret-ops/src/clipboard.rs:291-330` (`read_text`)
**Wrong:** `GlobalLock(handle)` on the clipboard block is never paired with `GlobalUnlock`;
`CloseClipboard` runs with it still locked. **Scenario:** the foreign owner's `GlobalFree` then fails
(non-zero lock count) — a leak in another process. **Fix:** `GlobalUnlock` after the copy.
**Confidence:** medium (Win32 tolerates it). **Verify:** review; lock-count probe.

### W-12 — LOW · `crates/wsecret-app/src/ui/shell.rs:1343-1352`
**Wrong:** `WDA_EXCLUDEFROMCAPTURE` on the **main** window (TOTP codes, detail pane) is applied once
inside a 10 s start-up poll and never re-verified; the read-back gate is stored once, and `--smoke`
skips it deliberately (1347). **Scenario:** anything that re-creates the WinUI `HWND` leaves the new
window capturable while the gate still says “excluded”; `--smoke` on a real store renders secrets
unprotected. **Fix:** re-assert and re-read the affinity on every show/activate; refuse `--smoke` on
a non-throwaway store. **Confidence:** medium (needs proof that the HWND can change). **Verify:**
log `GetWindowDisplayAffinity` across a DPI change.

### W-13 — INFO · `crates/wsecret-app/src/tray.rs:544-551`
**Wrong:** the 32-bit fallbacks are `unsafe fn` stubs that ignore their arguments and return 0, and
`main_window()` treats the result as a handle — on a 32-bit build `toggle()` silently no-ops; neither
stub has a `# Safety` contract. **Fix:** gate the tray module to 64-bit, or forward to
`GetWindowLongW` and document it. **Confidence:** high. **Verify:** 32-bit build + click.

---

## What is solid

1. **No ABI/signature error in ~110 hand-written declarations.** Every prototype checked against the
   SDK: widths (`BOOL`/`i32`, `LPARAM`/`isize`, `WPARAM`/`usize`, `DWORD`/`u32`, `ATOM`/`u16`,
   `HINSTANCE`/`isize`) and owning library (`user32`/`kernel32`/`crypt32`/`advapi32`/`shell32`/
   `wtsapi32`/`gdi32`); characters where the API wants characters (`GetWindowTextW`, `ReadConsoleW`,
   `WriteConsoleW`, `DrawTextW`), bytes where it wants bytes (`GetFileSecurityW`,
   `RegQueryValueExW`, `RegSetValueExW`, `GlobalAlloc`).
2. **Layouts are right:** `MSG`, `WNDCLASSW`, `PAINTSTRUCT` (incl. the 32-byte `rgbReserved`),
   `LASTINPUTINFO`, `SECURITY_ATTRIBUTES`, `NOTIFYICONDATAW` (976 B on x64, `cbSize` = own size),
   `WTSINFOEXW` (Level at 0, union at 8 ⇒ `SessionFlags` at 16) with `Level`/session-id/flag
   validation and `WTSFreeMemory`.
3. **NUL discipline** uniform: every `*const u16` comes from `wide()`/`encode_utf16`+`0` that outlives
   the call; tooltips truncate to 127 and zero-fill.
4. **Handle discipline:** `from_raw_handle` only where ownership transfers (`write_private_file`),
   `ManuallyDrop` where it must not (`with_raw_stdin`), `CloseHandle` on every `CreateFileW` error
   path (incl. the half-open `CONIN$`/`CONOUT$` case), `RegCloseKey` on every path, `DestroyMenu`
   after `TrackPopupMenu`, and `DestroyWindow`/context-freeing ordered so `WM_DESTROY` still sees a
   live `WindowContext`.
5. **R4-02 is real:** `accept_session_notification` + `arms_lock_latch` require
   `WTSQuerySessionInformationW` to confirm the lock before `saw_lock` arms and fail closed on `None`;
   eviction stays unconditional (safe direction).
6. **`EchoGuard` drop order** is correct in both crates (guard declared after `Console`), avoiding a
   `SetConsoleMode`-after-`CloseHandle` trap.
7. **Capture gates:** the reveal window draws nothing until the `0x11` read-back succeeds, and the
   main window refuses to show secrets when it fails (R3-M-02 fixed, fails closed).
8. **Clipboard formats:** all three exclusion formats written as DWORD 0, ownership transferred only
   on `SetClipboardData` success, constant-time fingerprint, volatile wipes, `Zeroizing` reads.

## Needs proof

* Whether the WinUI `HWND` is ever re-created (W-12); needs a DPI/theme-change probe.
* Explorer tray callback version (code assumes legacy `LOWORD(lParam)`; v4 is never enabled) —
  unverified on 24H2. `panel_scale` integer division can pick a neighbouring row at 300 % (cosmetic).
* The DPAPI null-`pb_data` case (W-10) is unreachable without a hooked `crypt32`.
* Carried over from R3/R4 and **not** re-audited here, still visible in the code: R3-M-01 (unlock
  prompt on the message-loop thread), R3-M-03/R3-L-02 (toolkit copies of secrets, `Msg` `Debug`),
  R3-L-04 (mutex squatting), R4-12, R4-15.
