# Round-4 proof-of-concept scripts (kept as regression evidence)

These are the reducer's re-runs of the attacker PoCs from `docs/SECURITY-R4-MERGED.md`.
They are **kept in the tree on purpose**: each must-fix item has to leave them failing
(i.e. the attack no longer works). They are Python because they attack the product from
*outside* — a Rust unit test cannot prove that an env var no longer opens a key sink.

| file | finding | what it does | post-fix expectation | observed after the round-4 fix |
|---|---|---|---|---|
| `r4_fakeagent.py` | R4-01 | starts a capturing named pipe and counts connections | the pipe sees **zero** connections from `ssh load` / the helper | **zero connections** with `WSECRET_SSH_AUTH_SOCK` set (CLI and helper); `--agent <pipe>` still connects and captures, which is the documented consent path |
| `verify_capture.py` | R4-01 | re-parses a captured `ADD_IDENTITY` and derives a signature | nothing to capture | the env-var attack produces no `capture.bin` at all (the script exits with `FileNotFoundError`) |
| `a02.py` | R4-02 | posts a forged `WTS_SESSION_LOCK` → `WTS_SESSION_UNLOCK` pair to the helper | helper does **not** re-push while the session is really unlocked | `A-02 RESULT: attack FAILED (key not back)`; the forged LOCK still evicts, the forged UNLOCK is refused |
| `b02.py` | R4-05 | patches the header `opslimit` and checks the CLI output | stderr names the opslimit; the vault is not silently empty | stderr names `100` and says "tampered"; the `2^64-1` store is a **typed refusal in <1 s** instead of an 8 s timeout |
| `b03.py` | R4-05 / R4-07 | duplicate/replay/truncate blocks | (R4-07 is LOW/parity-forced: no format change) | a duplicated block now warns "appear more than once … tampered" on stderr; replay and truncation remain silent by design (README says so) |
| `launch.py` | R4-06 | launches a binary with a clean environment | — (it is the launcher; the scan is the attack) | used by `r4_passphrase_scan.py` below |
| `r4_passphrase_scan.py` | R4-06 | launches `wsecret pass KEY SUB…` and memory-scans it for the passphrase (ASCII + UTF-16) | needle absent after the prompt buffer drops | absent in the **final pass** (was: present 5 ms before exit); the whole post-unlock phase (~0.6 s) has no copy. App: our own buffers are wiped; the WinUI PasswordBox copy and the OS argv block remain (documented) |
| `pipetest.py` | — | tiny pipe helper | — | — |

Run them from a temp directory with `SECRET_NO_CONSOLE=1` and `timeout` — they need the
binaries in `target/release`. The authoritative acceptance is a Rust test in the
workspace (`r4_*` tests, which are named after the findings); these exist so nobody has
to re-derive the attack. `docs/REVIEW-R4-RESOLUTION.md` records the observed result of
each one.
