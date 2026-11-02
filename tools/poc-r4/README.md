# Round-4 proof-of-concept scripts (kept as regression evidence)

These are the reducer's re-runs of the attacker PoCs from `docs/SECURITY-R4-MERGED.md`.
They are **kept in the tree on purpose**: each must-fix item has to leave them failing
(i.e. the attack no longer works). They are Python because they attack the product from
*outside* — a Rust unit test cannot prove that an env var no longer opens a key sink.

| file | finding | what it does | post-fix expectation |
|---|---|---|---|
| `r4_fakeagent.py` | R4-01 | starts a capturing named pipe and counts connections | the pipe sees **zero** connections from `ssh load` / the helper |
| `verify_capture.py` | R4-01 | re-parses a captured `ADD_IDENTITY` and derives a signature | nothing to capture |
| `a02.py` | R4-02 | posts a forged `WTS_SESSION_LOCK` → `WTS_SESSION_UNLOCK` pair to the helper | helper does **not** re-push while the session is really unlocked |
| `b02.py` | R4-05 | patches the header `opslimit` and checks the CLI output | stderr names the opslimit; the vault is not silently empty |
| `b03.py` | R4-05 | `init opslimit 100` | stderr warning |
| `pipetest.py` | — | tiny pipe helper | — |
| `launch.py` | R4-06 | launches a binary and memory-scans it for a passphrase needle | needle absent after the prompt buffer drops |

Run them from a temp directory with `SECRET_NO_CONSOLE=1` and `timeout` — they were written
against HEAD `1a3dd36` and the binaries in `target/release`. The authoritative acceptance is
still a Rust test in the workspace; these exist so nobody has to re-derive the attack.
