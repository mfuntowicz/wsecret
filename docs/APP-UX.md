# `wsecret-app` — what the window does, and why

`crates/wsecret-app` is the WinUI 3 front end: one window, four screens, one
reveal window. It is a *front end* — every byte of cryptography, every store
write and every agent call happens in `wsecret-core` / `wsecret-ssh`, and every
one of those calls runs off the UI thread (§4).

This document is the contract for the UI layer: what is on screen (§1), what the
keyboard does (§2), the three security decisions that shaped the design (§3),
where key material lives and for how long (§4), the smoke path (§5), and the
`windows-reactor` 0.100 gaps that forced workarounds (§6).

It is deliberately **not** a promise of feature parity with the eventual product:
Windows Hello, the tray, and the named-pipe conversation with `wsecret-session`
are *not* in this crate yet (§7).

---

## 1. Screens

| Screen | When | Contents |
|---|---|---|
| **Unlock** | no session | `wsecret` title, `Unlock your vault`, a `PasswordBox`, an accent **Unlock** button, the store path, the silent-unlock note + probe result, and the standing risk note |
| **Vault** | unlocked, `Page::Vault` | top bar (title, page tabs, **Refresh**, **Lock vault**), search box, entry list, entry detail |
| **SSH keys** | unlocked, `Page::Ssh` | agent line, stored keys with their agent state, **Load** / **Unload** / **Export public**, name + path inputs, **Generate** / **Import**, and the agent risk paragraph |
| **Reveal** (separate window) | *Reveal…* on an entry | entry name + the secret in a large monospace-ish block, nothing else |

Every screen sits on a Mica backdrop in a 1000×660 window with a 760×480
minimum, and every screen ends in the same **status bar**:

```
store: <path>   unlocked|locked|unlocking…   N key(s) loaded   <last action>   note: same-user processes can use the agent silently
```

The last cell is red on purpose: it is the residual risk from
`docs/SECURITY-R1.md` §4.5, and it must be visible whenever the window is.

### 1.1 Unlock

* The passphrase is typed into a `PasswordBox` (`PasswordRevealMode::Hidden` —
  no peek button, because a peek button in a secrets manager is a shoulder-surfing
  feature).
* **Unlock** spawns the unlock task. The button disables and relabels to
  `Unlocking…` while it runs; the UI thread never blocks on the KDF.
* A failed unlock shows an `InfoBar` with the error text and **keeps the
  passphrase box populated** so the user can fix a typo. The passphrase itself is
  never echoed into the error.
* **A store that decrypts zero entries is treated as a failure**, not as an empty
  vault: `no secrets in this store decrypt with that passphrase`. A silently
  empty vault is exactly what a wrong passphrase on a *different* store looks
  like, and "your vault is empty" is the wrong thing to tell someone
  (`docs/SECURITY-R1.md` §4.5).
* Two lines about silent unlock, both honest:
  * the standing note — `Silent unlock (DPAPI): this build has no silent tier —
    wsecret-core exposes none yet — so the passphrase is always required`;
  * the probe (`sys::dpapi_roundtrip_ok`, on a background task), which reports
    whether a DPAPI round-trip works for this user and whether a wrapped-key file
    exists at `%LOCALAPPDATA%\wsecret\store-key.dpapi`.

  It is a **probe, not an unlock**: there is no DPAPI-sealed key yet, so the line
  says what is *possible* on this machine and never claims the vault is
  protected by it.

### 1.2 Vault

* **Search** filters on the entry name, case-insensitively, on every keystroke —
  in memory, over the name list, with no store access.
* The **list** shows names only. Names are not secrets; values never enter the
  list model.
* Selecting an entry fills the **detail panel**:
  * a password entry: `Password entry`, **Copy secret**, **Reveal…**;
  * a TOTP entry (name contains `totp` for a raw seed, `totp32` for base32 —
    the same rule as the CLI): `TOTP entry — the code below is
    recomputed every second`, the code in `123 456` form, a countdown
    `ProgressBar`, `N s left of M s`, **Copy code**, **Reveal…**.
* The TOTP code is recomputed by a one-second chain of background tasks: the
  seed is decrypted, used and wiped inside each tick, and only the six digits
  travel to the UI. The digits are not selectable, so `Ctrl+C` cannot leak them
  behind the clipboard auto-clear's back.
* **Refresh** re-scans the store (someone else may have added an entry with the
  CLI). **Lock vault** drops the session and evicts every key this store loaded
  from the agent.

### 1.3 SSH keys

* The **agent line** is the truth about the agent, not about the store:
  `agent \\.\pipe\openssh-ssh-agent — 3 identities, 1 from this store, 2 other`.
  When the agent is unreachable it says so and the buttons that need it disable.
* Each stored key shows its name, its state (`loaded` / `evicted`), and its
  public key line. The public line is a *public* key: showing it is safe and it
  is what the user pastes into `authorized_keys`.
* **Load** pushes the selected key into the agent; **Unload** removes it;
  **Export public** shows the `authorized_keys` line in the status bar. It does
  not touch the clipboard: a public key is not a secret, and every clipboard
  write in this app goes through the 30 s clear (§3.2), so a second, weaker path
  would only be a second thing to get wrong.
* **Generate** creates an ed25519 key in memory and stores it under the typed
  name; **Import** does the same from an OpenSSH private key file on disk. Neither
  ever writes the private key anywhere except the encrypted store.

Exactly what each button does:

| Button | reads | writes | agent call | can lose a secret |
|---|---|---|---|---|
| **Load** | the entry, decrypts it, parses the key | nothing | `add_identity` (public blob + private key) | no — the private key is wiped when the task ends |
| **Unload** | the entry, decrypts it, takes the **public blob** | nothing | `remove_identity(blob)` — only that key can be evicted, never "all" | no |
| **Generate** | nothing | one new encrypted entry (`ed25519`, in memory → ciphertext) | none (it does not load) | no — the private key only ever exists inside the task, then in the store's ciphertext |
| **Import** | the OpenSSH private key file the user typed | one new encrypted entry | none | the file stays on disk (it was already there) |
| **Export public** | the entry, decrypts it, keeps the public half | nothing | none | no — a public key is not a secret |

Every one of them refuses a name that is already in the store, and every one of
them runs off the UI thread.

* The paragraph at the bottom is the honest version of what **Load** means:
  *Load pushes the key into the Windows OpenSSH agent, where any process of this
  user can use it without asking.*

### 1.4 Reveal window

A separate top-level window titled `wsecret reveal`. It exists so that the one
moment a secret is on screen is a moment with its own lifetime, its own capture
affinity and its own close condition (§3.1, §3.3). It shows the entry name and
the secret and nothing else — no copy button (the main window has one), no
search, no navigation.

---

## 2. Keyboard

| Key | Where | Effect |
|---|---|---|
| `Enter` | unlock screen | unlock |
| `Ctrl+R` | workspace | refresh the list / SSH inventory |
| `Tab` / arrows | everywhere | standard WinUI focus traversal |
| `Esc` | reveal window | not bound; the window closes on focus loss instead (§3.3) |
| — (none) | vault detail | **Copy is mouse-only by design** — see below |

**The pinned toolkit binds `Enter` and `Ctrl+R` only, and those are the only
bindings this app uses.** `windows-reactor` 0.100 accelerators are whole-key
only — `Enter` = Unlock lives on the unlock screen, `Ctrl+R` = Refresh lives on
the page grid, and an arbitrary `Key` + modifier mapping (`Ctrl+F`) does not
exist (API gap 4 in §6). **Copy deliberately has no keyboard accelerator, and
that is a design decision, not a toolkit limitation**: a keystroke that
silently writes secret material to the clipboard — even one that auto-clears —
is an accidental-leak vector, and a password manager must not make secret
exfiltration cheap (`docs/UI-DESIGN.md` §11). Copy is a deliberate click; the
button is the only entry point.

---

## 3. The three security decisions

### 3.1 Screenshot protection is on before anything sensitive is drawn

* The main window is excluded from capture (`SetWindowDisplayAffinity` with
  `WDA_EXCLUDEFROMCAPTURE`) as soon as its `HWND` is known, which is *before*
  the first frame that could contain a secret.
* That guard is **fail-closed** (REVIEW-R3 R3-5, SECURITY-R3 R3-M-02): if the
  affinity call or its read-back fails, the vault refuses to unlock — with an
  error that says so — instead of showing TOTP codes and revealed secrets in a
  capturable window. `--smoke` is the documented exception, because it runs
  against a throwaway store so automation can photograph the window (§5).
* The reveal window goes further: it opens showing a **placeholder**, applies the
  affinity, **reads it back**, and only a successful read-back switches the view
  to the secret. If the read-back fails, the window closes and the secret is
  wiped — it is never drawn unguarded.
* `windows-reactor` 0.100 exposes no window handle, so both windows are found with
  `EnumWindows` filtered by *own process id **and** exact window title*. Filtering
  by class name alone (`WinUIDesktopWin32WindowClass`) would find another WinUI
  app's window and exclude *that* from capture while leaving ours exposed.

Measured (`docs/V1-ACCEPTANCE.md` F7):

| Window | `PrintWindow` | mean RGB of the capture |
|---|---|---|
| main window, interactive run | succeeds | **0** (solid black) |
| reveal window | succeeds | **0** (solid black) |
| main window, `--smoke` run | succeeds | normal (exclusion deliberately skipped, §5) |

A full-desktop `CopyFromScreen` grab taken while the app was running shows the
terminal and the taskbar and **no `wsecret` window at all**.

### 3.2 Clipboard: copy, then clear only what we put there

`Copy` never writes to the clipboard on the UI thread, and it never leaves the
value there indefinitely:

1. the secret is decrypted inside the copy task;
2. the text is written to the clipboard;
3. the task returns a **SHA-1 fingerprint** of exactly the bytes it wrote (the
   secret itself is wiped and never travels to the UI);
4. a 30 s background task re-reads the clipboard, compares the fingerprint in
   **constant time**, and clears the clipboard **only on a match**.

If the user copied something else in the meantime, the clipboard is left alone —
clearing a stranger's clipboard is a bug, not a security feature. The status bar
says which happened: `clipboard cleared (30 s)`, `clipboard was already empty`, or
`clipboard kept: it no longer held the copied secret`.

The copy also writes the three Windows 10/11 exclusion formats
(`CanIncludeInClipboardHistory`, `CanUploadToCloudClipboard`,
`ExcludeClipboardContentFromMonitorProcessing`, each a DWORD `0`) in the same
open/close bracket, so the secret does not land in the Win+V history or in Cloud
Clipboard — the 30 s clear can only empty the *live* clipboard (SECURITY-R3
R3-H-02). They are best effort: if Windows refuses a format the copy still works.

If the window closes before the 30 s timer fires, the pending fingerprint is
remembered process-wide and the same verified clear runs once during teardown, so
a secret copied five seconds before exit does not outlive the app (REVIEW-R3
R3-11).

This is a mitigation, not a guarantee: a process that reads the clipboard during
those 30 s gets the secret. The real fix is the Windows Hello gate that is not in
this crate yet (§7).

### 3.3 Reveal hides as soon as it loses focus

The reveal window closes when `GetForegroundWindow()` stops being its own
`HWND`, polled every 250 ms by a chain of background tasks (there is no timer in
`windows-reactor` 0.100 — §6, gap 2). Closing drops the `SecretText`, which
zeroizes it. The first 3 s after the window appears are a grace period: the
window is still being activated then, and a focus race at start-up must not close
the window before the user has seen anything.

Why focus and not a timeout: the threat is *"the user walked away and the secret
is still on screen"*, and that is exactly the moment focus leaves. A timeout
either closes too early (while the user is reading) or too late (after they left).

Measured: `SMOKE reveal_hidden=focus_lost after_ms=3035` — the window hid 35 ms
after another window was activated.

The grace period is also the fail-closed path: if the reveal window never gets
focus at all (a script opened it, or the app was started from a terminal and
nothing was clicked), it closes itself at the end of the grace period instead of
sitting there unfocused with a secret on screen — `SMOKE
reveal_hidden=focus_lost after_ms=3039` with nobody touching the machine. In the
interactive flow the user just clicked **Reveal…**, so the app owns the
foreground and the window takes focus immediately.

Two smaller rules ride along:

* a second reveal window is refused while one is open (the **Reveal…** button
  disables and the status bar says `reveal window open — it hides when it loses
  focus`), so a user cannot tile three secrets on screen;
* the secret text is **not selectable**, so `Ctrl+C` inside the reveal window
  cannot bypass §3.2.

---

## 4. Where key material lives, and for how long

| Material | Where | Lifetime |
|---|---|---|
| passphrase typed by the user | `Zeroizing<String>` in the shell, copied into a `Zeroizing<Vec<u8>>` for the unlock task | from the last keystroke until the unlock succeeds (then the shell's copy is cleared) or the window closes |
| store key | `Arc<vault::Session>` in the shell | from a successful unlock until **Lock vault**, or until the window closes |
| entry names | `Vec<String>` in the shell | while unlocked (names are not secrets) |
| a decrypted secret | `SecretText` inside the copy / reveal task | the copy task: until the clipboard write returns; the reveal window: until the window closes |
| TOTP seed | decrypted inside each one-second tick | one tick |
| SSH private key | `wsecret_ssh::SshKey` inside the load / generate / import task | one task |
| SSH public key | `PublicKeyRow` in the SSH page state | while unlocked (public by definition) |

Rules that hold everywhere in the crate:

* **No secret is ever formatted.** `SecretText`'s `Debug` is a redaction —
  `SecretText { bytes: "<redacted>" }` — and `PartialEq` compares in constant
  time; no error string, log line or panic message ever contains a value.
* **Nothing is written to disk** except the store file, and only for **Generate**
  / **Import**.
* **The UI thread never blocks.** Unlock, list, TOTP, copy, clear, reveal, load,
  unload, generate, import, export and lock are all `spawn_background` tasks that
  return exactly one message (`Shell::Msg`). The UI thread only builds views.
* **Lock fails closed.** `Lock` drops the session and the key material locally
  *first*, then asks the agent to evict; an eviction error is reported but does
  not keep the session alive.

---

## 5. The smoke path

```
wsecret-app --smoke --store <throwaway store>
```

This is the only way a passphrase reaches this process without a human typing it,
and it is the only way to test the UI in CI, because a WinUI window cannot be
driven by a script.

What it does:

1. opens the window (Mica, 1000×660) and paints one frame;
2. prints `SMOKE window_painted=true paint_ms=<n> capture_excluded=false`;
3. unlocks with the smoke passphrase **without waiting for a click**;
4. runs the list query and prints
   `SMOKE store=<path> list_query=ok entries=<n> corrupt=<n>`;
5. optionally does one more thing (§5.1);
6. closes the window and exits **0** after ~2 s.

What it refuses:

* a store that holds secrets the smoke passphrase cannot decrypt — the run
  reports failure instead of pretending an empty vault is a success;
* `--passphrase` without `--smoke` — a usage error (exit 2), because a passphrase
  on a command line is a secret in the process list for no reason.

Exit codes: `0` success, `1` the smoke check failed, `2` usage error.

### 5.1 Smoke knobs (environment, smoke mode only)

| Variable | Default | Effect |
|---|---|---|
| `WSECRET_SMOKE_HOLD_MS` | `2000` | how long the window stays up before closing — for screenshots and for a human watching |
| `WSECRET_SMOKE_ACTION` | `none` | `ssh` switches to the SSH page after unlocking; `reveal` opens the reveal window for the first password entry |

`WSECRET_SMOKE_ACTION` exists because there is no other way to reach the reveal
window or the SSH page from a script: no input injection, no test hooks in the
component. It is read only when `--smoke` is set, and the smoke path is the only
caller.

### 5.2 Measured output

```
$ SECRET_NO_CONSOLE=1 timeout 30 ./target/dist/wsecret-app.exe --smoke \
    --store C:/Users/momo-/AppData/Local/Temp/wsec-smoke/store < /dev/null
SMOKE unlock_ms=125 entries=3
SMOKE window_painted=true paint_ms=122 capture_excluded=false
SMOKE store=C:/Users/momo-/AppData/Local/Temp/wsec-smoke/store list_query=ok entries=3 corrupt=0

real    0m2.344s
```

Start-to-paint is **122–153 ms** across runs (`docs/V1-ACCEPTANCE.md` §5 budget:
< 400 ms). With `WSECRET_SMOKE_ACTION=reveal`:

```
SMOKE reveal_window=guarded hwnd=0x2AA04E6
SMOKE reveal_hidden=focus_lost after_ms=3035
```

`capture_excluded=false` in smoke mode is deliberate: the smoke window must be
photographable, or nobody could ever look at it in CI. The interactive path
always excludes (§3.1).

---

## 6. `windows-reactor` 0.100 API gaps

Every one of these is a workaround in this crate, not a bug we can fix from
outside. They are listed so the next upgrade can delete the workaround.

1. **No window handle.** `ComponentContext` / `ViewContext` expose no `HWND`, and
   there is no "window created" callback carrying one. Workaround:
   `sys::find_own_window(title)` — `EnumWindows` + own process id + exact title,
   polled from a background task until it appears (`shell.rs`, `reveal.rs`).
2. **No timer.** There is no `set_interval` / `set_timeout` on the context.
   Workaround: repeating work is a chain of `spawn_background` tasks, each of
   which sleeps and then returns one message (TOTP 1 s, reveal focus watch
   250 ms, clipboard clear 30 s). It works, but every tick is a thread-pool
   submission, and the only way to stop a chain is to not re-arm it (each tick
   does check its task token first, so a closing window skips the sleep).
3. **`Msg` cannot be `Clone`.** `ViewContext::message(...)` requires a
   `Clone` message, which a message carrying a `SecretText` must not be.
   Workaround: `views::click(context, || Msg::…)`, which builds the message
   inside a `context.callback` closure instead of cloning it.
4. **Keyboard accelerators are whole-key only.** `KeyAccelerators` binds
   whole keys and fixed combos — `Enter` = Unlock and `Ctrl+R` = Refresh are
   wired and work at the API level (§2; keystrokes cannot be injected into
   WinUI from automation, so the wiring is verified at the API level and the
   buttons remain the tested entry points). What the API does **not** offer is
   an arbitrary `Key` + modifier mapping (`Ctrl+F`) or a built-in "focus
   search" shortcut. Workaround: the search icon button focuses the
   `AutoSuggestBox` via `ElementRef::request_focus`. Copy deliberately carries
   **no** accelerator at all — that is policy (§2), not a gap.
5. **No child-window messaging.** A window opened with
   `ComponentContext::open_window` gets its own pump, and `LocalSender` is
   `!Send`, so the reveal window cannot tell the shell that it closed.
   Workaround: a process-wide `AtomicUsize` (`reveal::OPEN_REVEALS`) that the
   shell reads to refuse a second reveal and to label the button. It is never a
   security decision.
6. **Layout gaps.** `Grid` has no padding (wrap it in a `Border`), `View` does
   not implement `GridChildExt` (wrap children in a `Border` before
   `.grid_column(..)`), `Border::content` is not a `keyed_child_view`, and
   `ThemeBrush::SecondaryTextFallback` does not exist (use `PrimaryText`).
7. **`Input` must be `Clone + PartialEq`.** For `RevealInput` that means the
   secret is compared by `PartialEq`; it is implemented as a constant-time
   comparison so the toolkit's diffing does not become a timing oracle.

---

## 7. What this crate does *not* do yet

| Missing | Consequence | Where it lands |
|---|---|---|
| Windows Hello gate on copy/reveal | copy and reveal are one click, gated only by the unlocked session (`docs/V1-ACCEPTANCE.md` F8) | next UI wave |
| DPAPI silent unlock | the unlock screen probes for it but cannot use it | next UI wave |
| Named-pipe conversation with `wsecret-session` | the app cannot see or drive the tray's unlock state; running both means two independent sessions | `docs/UI-STACK.md` §4.2 |
| Tray | the app has no tray icon; `wsecret-session` owns that | `wsecret-session` |
| `Ctrl+F` (search shortcut) | the search icon button is the only way to focus the search box (§2) | blocked on gap 4 |
| Add / edit / delete entries | the app is read-only over the store; use `wsecret.exe set` / `renew` | next UI wave |
| `pass`-derived password view | not exposed | next UI wave |

The app is therefore a **read-only vault viewer with a copy/reveal gate and an
SSH key manager** — deliberately, until the Hello gate exists. It never mutates
the store except through **Generate** / **Import**, which add a key the user
explicitly asked for.
