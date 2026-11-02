# `upstream.secret` — a store written by the C implementation

This file is **not** produced by the Rust code. It exists because every other
"fixture" in `store.rs` encrypts with the same Rust constants it then reads, so a
wrong `ctx` (`"SECRET"`), a wrong `msg_id`, a wrong offset or a wrong `u16`
endianness would pass every test (REVIEW-R1 R1-3). `docs/WINDOWS-MAPPING.md` §8
requires exactly this row: *C (Linux, WSL) writes a store → Rust opens it*.

## How it was produced

Built and run under WSL2 Ubuntu (aarch64) with the vendored upstream sources in
this repository, unmodified:

```
cd upstream
cc -Wall -O2 secret.c -o /tmp/secret        # upstream/secret.c + upstream/libhydrogen, pinned 6c58976
export SECRET_STORE=/tmp/fixture.secret
/tmp/secret init opslimit 10000
# each of the following was typed at the real /dev/tty (a pty), because
# s_input() opens /dev/tty and flushes it with tcsetattr(TCSAFLUSH):
/tmp/secret set gmail               # passphrase, retype, then "hunter2"
/tmp/secret set me5@domain.com      # "s3cr3t!"
/tmp/secret set totp32/github       # "JBSWY3DPEHPK3PXP"
```

## What is in it

| field | value |
|---|---|
| version | `0` |
| master key | `77f6ac60acd89a320b73b10dabf456e97a2fc2fc3f859b8ef60c7eb25a472073` |
| opslimit | `10000` |
| passphrase | `correct horse battery staple` |
| entries (file order) | `gmail` = `hunter2`, `me5@domain.com` = `s3cr3t!`, `totp32/github` = `JBSWY3DPEHPK3PXP` |
| `pass me5@domain.com` (C output) | `Is\WH'/n{VD0#%Uo}7Y` |
| size | 2048 bytes (4 blocks) |
| sha256 | `c708992a5bae59e05cc41563bc79570a13d01ab8102f69f9ad4537e66bb2562c` |

The ciphertext is not reproducible (upstream fills the tail of every entry with
`hydro_random_buf`), which is why the file is committed rather than regenerated in
a test. `tests/upstream_fixture.rs` opens it read-only; nothing here writes to it.
