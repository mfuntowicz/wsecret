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
| **Unlock** | no session, store present | one form across the content column (16 DIP gutters): `Passphrase` label in `Caption 12`, an opaque well around the `PasswordBox`, a `DANGER` error line, a full-width monochrome **Unlock**, one caption note |
| **No vault on this PC** | no session, store missing | one centred empty state: padlock glyph, `No vault on this PC` (20 SB), the store path it looked for (last two components, full path in the tooltip), and `Create one in Windows Terminal: wsecret init. Then click the tray icon again.` The form is **not** shown: there is nothing to unlock (`docs/UI-QA-R5.md` D-3/§13.2) |
| **Vault** | unlocked, `Page::Vault` | chrome bar (`Vault` / `SSH keys` segments, **Lock**), vault chips, a search field whose placeholder carries the count, a names-only ground list, the entry card under it |
| **SSH keys** | unlocked, `Page::Ssh` | an agent card carrying the risk line, stored keys with their agent state, **Load** / **Unload** / **Export public**, an “Add a key” expander with **Generate** / **Import** |
| **Reveal** (separate window) | *Reveal…* on an entry | entry name + the secret in a large monospace-ish block, nothing else |

Since `docs/DEVIATIONS.md` D22 the window is **monochrome and minimal**; since `D31` it is also
*glass and Fluent* (`docs/UI-REDESIGN.md`): Acrylic backdrop, an opacity ladder instead of shadows,
4/8 radii, one muted tone and one chromatic exception (`DANGER` on failure lines). There is no nav
pane, no state chip and no count line: the chrome bar carries the two page segments, the
residual-risk sentence lives in the SSH agent card (and in the `Copy` tooltip), the store name is the
caption subtitle, and the search placeholder carries the count (`Search 234 entries`,
`Search 3 of 234 · Dev`, `… · 2 unreadable`). The 28 px footer line appears only when there is
something to say (the clipboard countdown, a non-default `opslimit`, unreadable entries, an
eviction failure, a TOTP error, an action result) and renders nothing when it has nothing to say.

### 1.1 Unlock

* The window is a tray bar: **420 DIP of client** wide, 60 % of the work area tall (the OS frame is measured
  and added, `DEVIATIONS.md` D26/D34), bottom-right above the taskbar, with a tray icon that
  toggles it. The vault page is one column: list on top, detail card below.
* **No store on this PC** is a state, not a failed attempt: one `std::fs::metadata` at start-up
  decides it, so the unlock form never appears for a store that does not exist. The state re-probes
  on the same 250 ms beat the click-away watch uses, so `wsecret init` in a terminal turns it back
  into the form without a restart.
* The first segment of an entry name is its vault (`docs/DEVIATIONS.md` D28). Several vaults get a
  chip row (`All` + one chip each, labels shortened to 12 characters) above the search field; with
  `All` selected each row carries its vault as a muted caption. The detail card is capped at
  **200 DIP** and scrolls, and it does not exist at all until a row is selected — nothing selected
  means the list keeps the height.
* The passphrase is typed into a `PasswordBox` (`PasswordRevealMode::Hidden` —
  no peek button, because a peek button in a secrets manager is a shoulder-surfing
  feature) that sits in an **opaque** well, so the dots never sit on glass.
* **Unlock** spawns the unlock task. The button disables and relabels to
  `Unlocking…` while it runs; the UI thread never blocks on the KDF.
* A failed unlock shows an inline error line under the field and **keeps the
  passphrase box populated** so the user can fix a typo. The passphrase itself is
  never echoed into the error, and raw paths are shortened (`docs/UI-DESIGN.md` §11).
* **A store that decrypts zero entries is treated as a failure**, not as an empty
  vault: `no secrets in this store decrypt with that passphrase`. A silently
  empty vault is exactly what a wrong passphrase on a *different* store looks
  like, and "your vault is empty" is the wrong thing to tell someone
  (`docs/SECURITY-R1.md` §4.5).
* **Unlock with Windows Hello** (`DEVIATIONS.md` D41): when the start-up probe's
  `hello::status` report says the tier is *usable* (a `<store>.unlock.hello` enrolment that binds
  this store, whose key matches its fingerprint and proves the per-use gesture), the form gains
  one quiet 32 DIP plate above the `Passphrase` label — `Unlock with Windows Hello`, its tooltip
  naming `wsecret-session --enrol-hello` (enrolment is the session helper's job, never this
  window's). Otherwise the form stays exactly as it is. Clicking the plate runs the Hello
  unwrap on a **background thread** (the Windows Security dialog blocks) and lands on the same
  unlock pipeline as a passphrase unlock: list, vault chips, groups. A failure is one human
  sentence on the inline error line (cancelled, key gone, gate refused, …), every one of which
  points at the passphrase; the passphrase form is never taken away. The tier never auto-unlocks:
  the prompt appears only on the plate's click.
* The unlock-tier probe (a background task) says which tiers exist, and since `DEVIATIONS.md`
  D36/D41 its prose is the **tooltip of the `Passphrase` label** instead of a paragraph under the
  form (the visible form is label + field + error + button). The note reflects reality now:
  Hello available, a stale `<store>.unlock.dpapi` named honestly (Hello enrolment deletes it, a
  refused one leaves it, and while it is there the logon helper can still unlock silently with
  it), or the standing fact that the passphrase is always required. The probe is a **probe, not
  an unlock** — it reads status and file names, and never claims the vault is protected by what
  it finds.

### 1.2 Vault — groups, then one group's entries (`DEVIATIONS.md` D39)

The vault page is **two levels** (the owner's shape: vault → group → entries). The vault is the
chip row (`All` + one chip per vault, `Other` for names without a segment, hidden once a group is
entered); the list shows the **groups** (the 1Password items) and then one group's entries.

* The **group list** shows one row per group: name left, the muted member count and a `· TOTP`
  marker right, and the vault as a trailing caption when `All` is selected. Clicking a row (or
  `Enter`) **enters** the group — a one-entry group drills down exactly like any other (D39). The
  count line above the list reads `5 groups · 9 entries`.
* The **entry list** (inside a group) shows that group's entries **labelled by role** — `Password`
  (the bare group name is the item's password entry), `Username`, `Notes`, `URL`, `One-time
  password`; any other suffix is shown as its field title as-is. The count line reads
  `4 entries in gmail`, and the group's password entry is auto-selected on entry. One 32 DIP
  monochrome `← groups` button in its own row goes back — `Esc` cannot be bound in the pinned
  toolkit (`DEVIATIONS.md` D39) — and lock, refresh and a vault-chip change also leave the group.
* **Search** filters the **current level**, case-insensitively, on every keystroke — in memory, over
  the name list, with no store access: groups by name or member name/role, entries by role or name.
  The placeholder names the level (`Search groups` / `Search entries in gmail`) and changing level
  clears the query.
* The **list** shows names only. Names are not secrets; values never enter the
  list model.
* Selecting an entry fills the **detail card**: the entry's name, the masked value in an opaque
  well, and the action row — **Copy secret** / **Reveal…** (a TOTP entry says **Copy code**). One
  r4 badge, and only for the kinds the well cannot say (`TOTP`, `SSH`) — the `password`/`note`
  plates are deleted (`docs/DEVIATIONS.md` D39).
* A TOTP entry (name contains `totp` for a raw seed, `totp32` for base32 — the same rule as the
  CLI) shows the code in `123 456` form at 28 DIP, a 4 DIP `Rectangle` countdown track filled
  `remaining/period`, and `N s left of M s`. There is no `ProgressRing`/`ProgressBar`: both are
  accent-only in this build with no foreground setter.
* The TOTP code is recomputed by a one-second chain of background tasks: the
  seed is decrypted, used and wiped inside each tick, and only the six digits
  travel to the UI. The digits are not selectable, so `Ctrl+C` cannot leak them
  behind the clipboard auto-clear's back.
* The list **refreshes once per show** (opening the bar, unlocking, switching pages) — there is no
  Refresh button; `Ctrl+R` re-scans on demand for scripts. **Lock** drops the session and evicts
  every key this store loaded from the agent. Clicking another window hides the bar
  (click-away dismissal, §2) without locking it.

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

* The agent card carries the honest version of what the agent means, as one muted line:
  *note: same-user processes can use the agent silently.* The public-key line is selectable (it is
  public, and it is what the user pastes into `authorized_keys`), and an action result is reported
  on the status line instead of in a `Last action` InfoBar.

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
| `Enter` | group level | **open the group** — the highlighted one, else the first that answers (`DEVIATIONS.md` D39); never copies |
| `Enter` | entry level, query non-empty | **select the first match** (moves the card; never copies) |
| `↑` / `↓` | list | native selection; the detail card follows (entry level), and at the group level the highlight decides which group `Enter` opens |
| `Ctrl+R` | workspace | refresh the list / SSH inventory (redundant with refresh-on-show) — a refresh leaves any entered group |
| `Tab` / arrows | everywhere | standard WinUI focus traversal |
| `Esc` | everywhere | **cannot be bound** (the pinned `AcceleratorKey` has no Escape variant, D39); leaving a group is the `← groups` button, dismissal is click-away auto-hide or the tray icon |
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

1. opens the window (Acrylic, 420 DIP wide tray bar — `DEVIATIONS.md` D26/D31) and paints one frame;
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
| `WSECRET_SMOKE_ACTION` | `none` | `group` enters the first visible group; `ssh` switches to the SSH page; `reveal` opens the reveal window for the first password entry (entering a group first); `select`/`totp` select an entry row (entering a group first — `totp` picks the group that holds a TOTP entry); `nomatch` types a query that matches nothing at whichever level is on screen; `lock` returns to the lock screen; `hello` simulates a successful Windows Hello unlock through the same pipeline (`DEVIATIONS.md` D41's render-only stub — no Hello hardware involved); `hover`/`press` set the row pointer chrome; `retype` queues keystrokes after a failed unlock |
| `WSECRET_SMOKE_VAULT` | unset | selects a vault chip before the shot is taken |
| `WSECRET_SMOKE_HELLO` | unset | `usable`/`enrolled`/`gone` pins the lock screen's Windows Hello plate state (plate / no plate / the 'key gone' line, `DEVIATIONS.md` D41) so the three states can be photographed without Hello hardware; the real probe's answer is ignored while it is set |
| `WSECRET_SMOKE_GROUP` | unset | enters the group with this title before the action runs — `WSECRET_SMOKE_GROUP=github WSECRET_SMOKE_ACTION=totp` photographs an entered group with its TOTP entry selected (`DEVIATIONS.md` D39) |
| `WSECRET_SMOKE_THEME` | unset | `light`/`dark` pins the window theme, so the light token column can be photographed on a dark desktop |
| `WSECRET_SMOKE_NOFX` | unset | set: the window paints with `WindowBackdrop::None` (the transparency-off proof) |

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
7. **Click-away dismissal is hand-built.** `AcceleratorKey` has no `Escape`, and there is no timer,
   so the bar closes when another window takes the focus (`Shell::apply_auto_hide`, a 250 ms
   `GetForegroundWindow` poll with a 2 s grace period). Hiding is
   not locking.
8. **`Input` must be `Clone + PartialEq`.** For `RevealInput` that means the
   secret is compared by `PartialEq`; it is implemented as a constant-time
   comparison so the toolkit's diffing does not become a timing oracle.

---

## 7. What this crate does *not* do yet

| Missing | Consequence | Where it lands |
|---|---|---|
| Windows Hello gate on copy/reveal | copy and reveal are one click, gated only by the unlocked session (`docs/V1-ACCEPTANCE.md` F8) | next UI wave |
| Silent unlock *inside the app* | the app never unlocks itself: Hello is per-click (`DEVIATIONS.md` D41) and the DPAPI tier belongs to `wsecret-session` (whose sidecar the note names honestly) | by design |
| Named-pipe conversation with `wsecret-session` | the app cannot see or drive the tray's unlock state; running both means two independent sessions | `docs/UI-STACK.md` §4.2 |
| Tray | the app has no tray icon; `wsecret-session` owns that | `wsecret-session` |
| `Ctrl+F` (search shortcut) | the search icon button is the only way to focus the search box (§2) | blocked on gap 4 |
| Add / edit / delete entries | the app is read-only over the store; use `wsecret.exe set` / `renew` | next UI wave |
| `pass`-derived password view | not exposed | next UI wave |

The app is therefore a **read-only vault viewer with a copy/reveal gate and an
SSH key manager** — deliberately, until the Hello gate on copy/reveal exists. It never mutates
the store except through **Generate** / **Import**, which add a key the user explicitly asked
for.
