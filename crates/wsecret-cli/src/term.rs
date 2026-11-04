//! Terminal interaction: prompts, raw stdin, tty detection, output.
//!
//! Upstream (`upstream/secret.c`) has two input paths and they are not
//! interchangeable:
//!
//! * `s_input()` — always the controlling terminal (`/dev/tty`), echo off, one
//!   line, validated. Used for the passphrase *and* for `Secret: `.
//! * `s_read(0, …)` — raw stdin, no prompt, no trimming, no validation. Used for
//!   `set`/`update` when stdin is **not** a terminal (`echo -n x | secret set k`).
//!
//! [`Term`] models exactly those two, so a test can drive either one without a
//! console. The real implementation is [`RealTerm`], which sits on
//! the crate's private `sys` module and falls back to stdin/stdout with a one-line warning when no
//! console is attached (`docs/WINDOWS-MAPPING.md` §3.1).
//!
//! # Environment escape hatches
//!
//! * `SECRET_NO_CONSOLE=1` — never touch `CONIN$`/`CONOUT$`; read prompts from
//!   stdin. For CI, integration tests and automation, where a console may exist
//!   but nobody is there to type.
//! * `SECRET_FORCE_TTY=1` — treat stdout as a terminal for the "add a trailing
//!   newline" / "print usage" decisions. This is the documented workaround for
//!   the `IsTerminal` false negatives under mintty/MSYS2
//!   (`docs/WINDOWS-MAPPING.md` §3.5).

use std::cell::RefCell;
use std::collections::VecDeque;
use std::fmt;
use std::io::{self, IsTerminal, Write};
use std::rc::Rc;

use wsecret_core::Zeroizing;

use crate::error::{Error, Failure};
use crate::sys::{Console, ConsoleError, CtrlCGuard, LineError};

/// Longest passphrase upstream accepts (`unsigned char pass[128]`).
pub const PASSPHRASE_MAX: usize = 128;

/// Longest interactive secret upstream accepts (`unsigned char secret[512]`).
pub const SECRET_MAX: usize = 512;

/// Environment variable that disables the console entirely (tests, CI).
pub const ENV_NO_CONSOLE: &str = "SECRET_NO_CONSOLE";

/// Environment variable that forces the "stdout is a terminal" answers.
pub const ENV_FORCE_TTY: &str = "SECRET_FORCE_TTY";

/// Environment variable that sets the `opslimit` policy ceiling (deviation D17).
pub const ENV_MAX_OPSLIMIT: &str = "WSECRET_MAX_OPSLIMIT";

/// Environment variable that forbids prompts (deviation D18).
pub const ENV_NONINTERACTIVE: &str = "WSECRET_NONINTERACTIVE";

/// The two input paths and the two output streams of the CLI.
pub trait Term: fmt::Debug {
    /// `isatty(0)`: selects `Secret: ` prompt versus a raw stdin read.
    fn stdin_is_terminal(&self) -> bool;

    /// `isatty(1)`: selects the trailing newline and the usage messages.
    fn stdout_is_terminal(&self) -> bool;

    /// Upstream `s_input()`: write `text`, read one hidden line.
    ///
    /// Returns the line without its line ending, validated (no byte `< ' '`).
    /// An empty result means "no input" and the caller decides
    /// (upstream `s_exit(0)`). `max` is the buffer size upstream would use.
    fn prompt(&mut self, text: &str, max: usize) -> Result<Zeroizing<Vec<u8>>, Failure>;

    /// Upstream `s_read(0, …)`: raw bytes from stdin, no trimming.
    fn read_stdin(&mut self, max: usize) -> Result<Zeroizing<Vec<u8>>, Failure>;

    /// Whether [`Term::prompt`] would need a human at a keyboard.
    ///
    /// True when the prompt would open the console, or when it would read a
    /// terminal's stdin (where the line is echoed). False for a pipe or a file,
    /// which is what `--non-interactive` automation relies on (D18).
    fn prompt_is_interactive(&self) -> bool;

    /// Write to stdout.
    fn out(&mut self, bytes: &[u8]) -> Result<(), Failure>;

    /// Write to stderr.
    fn err(&mut self, bytes: &[u8]) -> Result<(), Failure>;
}

/// Upstream `s_input`'s post-read validation, shared by the console and the
/// stdin fallback so both behave identically.
///
/// `raw` is what the device returned, newline included. Mirrors:
///
/// ```c
/// len = ret - 1;
/// if (buf[len] != '\n') { if (ret == size) fatal("Input too long!"); exit(0); }
/// for (i < len) if (buf[i] < ' ') fatal("Invalid input!");
/// ```
///
/// SECURITY-R4 R4-06: the line is edited **in place** inside the `Zeroizing`
/// buffer it arrived in. The old signature took `&[u8]` and returned `line.to_vec()`,
/// i.e. it left a second, unwiped heap copy of the passphrase behind on every
/// prompt; now the only copy is the one that is wiped on drop.
pub fn validate_line(raw: Zeroizing<Vec<u8>>, max: usize) -> Result<Zeroizing<Vec<u8>>, LineError> {
    let Some(&last) = raw.last() else {
        return Err(LineError::Eof);
    };
    if last != b'\n' {
        if raw.len() >= max {
            return Err(LineError::TooLong);
        }
        return Err(LineError::Eof);
    }
    // A Windows console hands back CRLF where upstream's `ICRNL` termios gives a
    // bare LF; strip it so the same passphrase hashes identically on both.
    let mut line = raw;
    let end = line.len() - 1;
    line.truncate(end);
    if line.last() == Some(&b'\r') {
        let end = line.len() - 1;
        line.truncate(end);
    }
    // Upstream `read(fd, buf, size)` accepts at most `size - 1` characters: the
    // newline has to fit inside the same buffer. A line of exactly `max` bytes is
    // therefore `Input too long!` on both paths (REVIEW-R2 R2-6).
    if line.len() >= max {
        return Err(LineError::TooLong);
    }
    if line.iter().any(|&byte| byte < b' ') {
        return Err(LineError::Invalid);
    }
    Ok(line)
}

/// The real terminal: `CONIN$`/`CONOUT$` when there is a console, stdin/stdout
/// otherwise.
#[derive(Debug)]
pub struct RealTerm {
    force_tty: bool,
    no_console: bool,
    warned: bool,
}

impl RealTerm {
    /// Build from the process environment.
    pub fn from_env() -> RealTerm {
        RealTerm {
            force_tty: std::env::var_os(ENV_FORCE_TTY).is_some_and(|value| !value.is_empty()),
            no_console: std::env::var_os(ENV_NO_CONSOLE).is_some_and(|value| !value.is_empty()),
            warned: false,
        }
    }

    /// Build with explicit switches (used by tests).
    pub fn new(force_tty: bool, no_console: bool) -> RealTerm {
        RealTerm {
            force_tty,
            no_console,
            warned: false,
        }
    }

    fn warn_fallback(&mut self, reason: &str) {
        if self.warned {
            return;
        }
        self.warned = true;
        let line = format!("warning: {reason}; reading input from stdin (it will be echoed)\n");
        let _ = io::stderr().write_all(line.as_bytes());
        let _ = io::stderr().flush();
    }

    fn console_prompt(&mut self, text: &str, max: usize) -> Result<Zeroizing<Vec<u8>>, Failure> {
        let mut console = Console::open().map_err(|error| match error {
            ConsoleError::Busy => Failure::Fatal(Error::ConsoleBusy),
            ConsoleError::Unavailable(source) => Failure::Fatal(Error::Console {
                what: "no console available",
                source,
            }),
            ConsoleError::Io { what, source } => Failure::Fatal(Error::Console { what, source }),
        })?;
        // Ignore Ctrl-C for the whole prompt: an interrupted prompt must never
        // leave the console in no-echo mode.
        let _interrupts = CtrlCGuard::install();
        let echo: crate::sys::EchoGuard = console.mute_echo().map_err(console_error)?;
        let write = console.write(text).map_err(console_error);
        if let Err(error) = write {
            drop(echo);
            return Err(error);
        }
        let line = console.read_line(max + 2).map_err(line_error);
        // Restore echo before the newline, like upstream's tcsetattr-then-"\n".
        drop(echo);
        let newline = console.write("\n").map_err(console_error);
        let line = line?;
        newline?;
        // REVIEW-R3 / audit W-1 (`DEVIATIONS.md` D30): the console path used to
        // return the raw device line — CRLF included — so every passphrase and
        // every typed secret carried "\r\n" into the KDF or into the store.
        // `validate_line` is the same normalisation the stdin path has always
        // done; it must run here too.
        match validate_line(line, max) {
            Ok(line) => Ok(line),
            Err(LineError::TooLong) => Err(Failure::Fatal(Error::InputTooLong)),
            Err(LineError::Invalid) => Err(Failure::Fatal(Error::InvalidInput)),
            Err(LineError::Eof) => Err(Failure::Abort),
            Err(LineError::Io(source)) => {
                Err(Failure::Fatal(Error::io("reading the console", source)))
            }
        }
    }

    fn stdin_prompt(&mut self, text: &str, max: usize) -> Result<Zeroizing<Vec<u8>>, Failure> {
        self.err(text.as_bytes())?;
        let raw = read_line_from_stdin(max)?;
        match validate_line(raw, max) {
            Ok(line) => Ok(line),
            Err(LineError::TooLong) => Err(Failure::Fatal(Error::InputTooLong)),
            Err(LineError::Invalid) => Err(Failure::Fatal(Error::InvalidInput)),
            Err(LineError::Eof) => Ok(Zeroizing::new(Vec::new())),
            Err(LineError::Io(source)) => Err(Failure::Fatal(Error::io("reading stdin", source))),
        }
    }
}

fn console_error(error: ConsoleError) -> Failure {
    match error {
        ConsoleError::Busy => Failure::Fatal(Error::ConsoleBusy),
        ConsoleError::Unavailable(source) => Failure::Fatal(Error::Console {
            what: "no console available",
            source,
        }),
        ConsoleError::Io { what, source } => Failure::Fatal(Error::Console { what, source }),
    }
}

fn line_error(error: LineError) -> Failure {
    match error {
        LineError::TooLong => Failure::Fatal(Error::InputTooLong),
        LineError::Invalid => Failure::Fatal(Error::InvalidInput),
        LineError::Eof => Failure::Abort,
        LineError::Io(source) => Failure::Fatal(Error::io("reading the console", source)),
    }
}

/// Read one line from stdin, byte by byte so the rest of stdin stays available
/// for a following raw read (a passphrase and then the secret on the same pipe).
///
/// SECURITY-R4 R4-06: the buffer is a `Zeroizing<Vec<u8>>` with its capacity
/// reserved up front, so (a) it is wiped when the caller drops it — including on
/// the error paths — and (b) growing it cannot leave a half-filled copy of the
/// passphrase in freed heap memory. The reads go through
/// [`crate::sys::with_raw_stdin`], because `std::io::Stdin` prefetches 8 KiB into a
/// buffer that can never be wiped.
fn read_line_from_stdin(max: usize) -> Result<Zeroizing<Vec<u8>>, Failure> {
    crate::sys::with_raw_stdin(|stdin| {
        let mut raw = Zeroizing::new(Vec::with_capacity(max + 1));
        let mut byte = [0u8; 1];
        loop {
            if raw.len() > max {
                // Over the limit and still no newline: report it the way the console
                // path does.
                return Ok(raw);
            }
            match stdin.read(&mut byte) {
                Ok(0) => return Ok(raw),
                Ok(_) => {
                    raw.push(byte[0]);
                    if byte[0] == b'\n' {
                        return Ok(raw);
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(Failure::Fatal(Error::io("reading stdin", error))),
            }
        }
    })
}

impl Term for RealTerm {
    fn stdin_is_terminal(&self) -> bool {
        io::stdin().is_terminal()
    }

    fn stdout_is_terminal(&self) -> bool {
        self.force_tty || io::stdout().is_terminal()
    }

    fn prompt(&mut self, text: &str, max: usize) -> Result<Zeroizing<Vec<u8>>, Failure> {
        if self.no_console {
            // REVIEW-R2 R2-4: with `SECRET_NO_CONSOLE=1` the stdin path has echo
            // on, so a passphrase typed at a terminal would land in scrollback.
            // Automation (piped stdin) is unaffected; a terminal is a hard error
            // rather than a silent leak.
            if io::stdin().is_terminal() {
                return Err(Failure::Fatal(Error::NoConsoleEcho));
            }
            return self.stdin_prompt(text, max);
        }
        match self.console_prompt(text, max) {
            Ok(line) => Ok(line),
            Err(Failure::Fatal(Error::Console { source, .. })) => {
                self.warn_fallback(&format!("no console ({source})"));
                self.stdin_prompt(text, max)
            }
            Err(Failure::Fatal(Error::ConsoleBusy)) => Err(Failure::Fatal(Error::ConsoleBusy)),
            Err(other) => Err(other),
        }
    }

    fn prompt_is_interactive(&self) -> bool {
        // The console path always needs a human; the stdin path does only when
        // stdin is a terminal (a pipe is scripted input).
        !self.no_console || io::stdin().is_terminal()
    }

    fn read_stdin(&mut self, max: usize) -> Result<Zeroizing<Vec<u8>>, Failure> {
        // SECURITY-R4 R4-06: same reason as `read_line_from_stdin` — `std::io::Stdin`
        // would keep an 8 KiB prefix of the pipe in a buffer nobody can wipe.
        crate::sys::with_raw_stdin(|stdin| {
            let mut out = Zeroizing::new(vec![0u8; max]);
            let mut done = 0usize;
            while done < max {
                match stdin.read(&mut out[done..]) {
                    Ok(0) => break,
                    Ok(n) => done += n,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(Failure::Fatal(Error::io("reading stdin", error))),
                }
            }
            out.truncate(done);
            Ok(out)
        })
    }

    fn out(&mut self, bytes: &[u8]) -> Result<(), Failure> {
        let mut stdout = io::stdout();
        match stdout.write_all(bytes).and_then(|()| stdout.flush()) {
            Ok(()) => Ok(()),
            // Upstream `s_write` silently gives up on a dead pipe.
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
            Err(error) => Err(Failure::Fatal(Error::io("writing stdout", error))),
        }
    }

    fn err(&mut self, bytes: &[u8]) -> Result<(), Failure> {
        let mut stderr = io::stderr();
        match stderr.write_all(bytes).and_then(|()| stderr.flush()) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
            Err(error) => Err(Failure::Fatal(Error::io("writing stderr", error))),
        }
    }
}

/// A scripted terminal for unit tests: no console, no environment, no timing.
#[derive(Debug, Default)]
pub struct FakeTerm {
    /// What `isatty(0)` should answer.
    pub stdin_tty: bool,
    /// What `isatty(1)` should answer.
    pub stdout_tty: bool,
    /// Scripted answers to [`Term::prompt`], in order.
    pub answers: VecDeque<Vec<u8>>,
    /// Scripted bytes for [`Term::read_stdin`].
    pub stdin: VecDeque<u8>,
    /// Everything written to stdout.
    pub out: Vec<u8>,
    /// Everything written to stderr.
    pub err: Vec<u8>,
    /// Every prompt text, in order (so tests can assert the exact wording).
    pub prompts: Vec<String>,
}

impl FakeTerm {
    /// A terminal with piped stdin/stdout and no scripted input.
    pub fn new() -> FakeTerm {
        FakeTerm::default()
    }

    /// Queue one answer to the next [`Term::prompt`] call.
    #[must_use]
    pub fn with_answer(mut self, answer: impl Into<Vec<u8>>) -> FakeTerm {
        self.answers.push_back(answer.into());
        self
    }

    /// Queue raw bytes for the next [`Term::read_stdin`] call.
    #[must_use]
    pub fn with_stdin(mut self, bytes: impl AsRef<[u8]>) -> FakeTerm {
        self.stdin.extend(bytes.as_ref().iter().copied());
        self
    }

    /// Make stdout and stdin look like a terminal.
    #[must_use]
    pub fn as_tty(mut self) -> FakeTerm {
        self.stdin_tty = true;
        self.stdout_tty = true;
        self
    }

    /// Stdout as a `String` (lossy: tests deal in ASCII).
    pub fn stdout(&self) -> String {
        String::from_utf8_lossy(&self.out).into_owned()
    }

    /// Stderr as a `String` (lossy).
    pub fn stderr(&self) -> String {
        String::from_utf8_lossy(&self.err).into_owned()
    }
}

impl Term for FakeTerm {
    fn stdin_is_terminal(&self) -> bool {
        self.stdin_tty
    }

    fn stdout_is_terminal(&self) -> bool {
        self.stdout_tty
    }

    fn prompt(&mut self, text: &str, max: usize) -> Result<Zeroizing<Vec<u8>>, Failure> {
        self.prompts.push(text.to_string());
        let answer = self.answers.pop_front().unwrap_or_default();
        if answer.len() > max {
            return Err(Failure::Fatal(Error::InputTooLong));
        }
        if answer.iter().any(|&byte| byte < b' ') {
            return Err(Failure::Fatal(Error::InvalidInput));
        }
        Ok(Zeroizing::new(answer))
    }

    fn prompt_is_interactive(&self) -> bool {
        self.stdin_tty
    }

    fn read_stdin(&mut self, max: usize) -> Result<Zeroizing<Vec<u8>>, Failure> {
        let take = max.min(self.stdin.len());
        let bytes: Vec<u8> = self.stdin.drain(..take).collect();
        Ok(Zeroizing::new(bytes))
    }

    fn out(&mut self, bytes: &[u8]) -> Result<(), Failure> {
        self.out.extend_from_slice(bytes);
        Ok(())
    }

    fn err(&mut self, bytes: &[u8]) -> Result<(), Failure> {
        self.err.extend_from_slice(bytes);
        Ok(())
    }
}

/// A [`FakeTerm`] that the test keeps a handle to, so it can script input and
/// read the output *after* the command has run.
#[derive(Debug, Clone, Default)]
pub struct SharedTerm(Rc<RefCell<FakeTerm>>);

impl SharedTerm {
    /// Wrap a scripted terminal.
    pub fn new(fake: FakeTerm) -> SharedTerm {
        SharedTerm(Rc::new(RefCell::new(fake)))
    }

    /// Queue one answer to the next prompt.
    pub fn push_answer(&self, answer: impl Into<Vec<u8>>) {
        self.0.borrow_mut().answers.push_back(answer.into());
    }

    /// Queue bytes for the next raw stdin read.
    pub fn push_stdin(&self, bytes: impl AsRef<[u8]>) {
        self.0
            .borrow_mut()
            .stdin
            .extend(bytes.as_ref().iter().copied());
    }

    /// Make stdout (or stdin) look like a terminal.
    pub fn set_stdout_tty(&self, value: bool) {
        self.0.borrow_mut().stdout_tty = value;
    }

    /// Make stdin look like a terminal.
    pub fn set_stdin_tty(&self, value: bool) {
        self.0.borrow_mut().stdin_tty = value;
    }

    /// Everything written to stdout so far.
    pub fn stdout(&self) -> String {
        self.0.borrow().stdout()
    }

    /// Everything written to stderr so far.
    pub fn stderr(&self) -> String {
        self.0.borrow().stderr()
    }

    /// Every prompt text asked so far.
    pub fn prompts(&self) -> Vec<String> {
        self.0.borrow().prompts.clone()
    }

    /// Forget what was written so far, so a test can assert per command.
    pub fn clear_output(&self) {
        let mut fake = self.0.borrow_mut();
        fake.out.clear();
        fake.err.clear();
    }
}

impl Term for SharedTerm {
    fn stdin_is_terminal(&self) -> bool {
        self.0.borrow().stdin_tty
    }

    fn stdout_is_terminal(&self) -> bool {
        self.0.borrow().stdout_tty
    }

    fn prompt(&mut self, text: &str, max: usize) -> Result<Zeroizing<Vec<u8>>, Failure> {
        self.0.borrow_mut().prompt(text, max)
    }

    fn prompt_is_interactive(&self) -> bool {
        self.0.borrow().prompt_is_interactive()
    }

    fn read_stdin(&mut self, max: usize) -> Result<Zeroizing<Vec<u8>>, Failure> {
        self.0.borrow_mut().read_stdin(max)
    }

    fn out(&mut self, bytes: &[u8]) -> Result<(), Failure> {
        self.0.borrow_mut().out(bytes)
    }

    fn err(&mut self, bytes: &[u8]) -> Result<(), Failure> {
        self.0.borrow_mut().err(bytes)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    /// SECURITY-R4 R4-06: `validate_line` edits the caller's `Zeroizing` buffer in
    /// place, so the passphrase never gains a second heap copy. `zeroized` is the
    /// one-copy helper these tests use.
    fn zeroized(bytes: &[u8]) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(bytes.to_vec())
    }

    #[test]
    fn a_normal_line_is_returned_without_its_ending() {
        assert_eq!(
            &*validate_line(zeroized(b"passphrase\n"), 128).unwrap(),
            b"passphrase"
        );
        assert_eq!(
            &*validate_line(zeroized(b"passphrase\r\n"), 128).unwrap(),
            b"passphrase"
        );
        assert_eq!(&*validate_line(zeroized(b"\n"), 128).unwrap(), b"");
    }

    #[test]
    fn a_full_buffer_without_a_newline_is_input_too_long() {
        let full = vec![b'a'; 128];
        assert!(matches!(
            validate_line(Zeroizing::new(full), 128),
            Err(LineError::TooLong)
        ));
        // One byte short is "end of input", which upstream turns into exit 0.
        let short = vec![b'a'; 127];
        assert!(matches!(
            validate_line(Zeroizing::new(short), 128),
            Err(LineError::Eof)
        ));
        // A newline at the last position still fits.
        let mut exact = vec![b'a'; 127];
        exact.push(b'\n');
        assert_eq!(
            validate_line(Zeroizing::new(exact), 128).unwrap().len(),
            127
        );
    }

    #[test]
    fn control_bytes_below_space_are_invalid() {
        assert!(matches!(
            validate_line(zeroized(b"pa\tss\n"), 128),
            Err(LineError::Invalid)
        ));
        assert!(matches!(
            validate_line(zeroized(b"pa\x01ss\n"), 128),
            Err(LineError::Invalid)
        ));
        // 0x20 and above are fine; non-ASCII UTF-8 bytes are above 0x20 too.
        assert_eq!(
            &*validate_line(zeroized(b"a b~\xff\n"), 128).unwrap(),
            b"a b~\xff"
        );
    }

    #[test]
    fn nothing_at_all_is_end_of_input() {
        assert!(matches!(
            validate_line(zeroized(b""), 128),
            Err(LineError::Eof)
        ));
    }

    #[test]
    fn the_fake_terminal_scripts_both_input_paths() {
        let mut term = FakeTerm::new()
            .with_answer(b"secret".to_vec())
            .with_stdin(b"raw bytes");
        assert_eq!(&*term.prompt("Passphrase: ", 128).unwrap(), b"secret");
        assert_eq!(&*term.read_stdin(512).unwrap(), b"raw bytes");
        assert_eq!(term.prompts, vec!["Passphrase: ".to_string()]);
        // stdin is drained, exactly like a pipe.
        assert!(term.read_stdin(512).unwrap().is_empty());
    }

    #[test]
    fn the_fake_terminal_enforces_the_prompt_limit() {
        let mut term = FakeTerm::new().with_answer(vec![b'x'; 200]);
        assert!(matches!(
            term.prompt("Passphrase: ", 128),
            Err(Failure::Fatal(Error::InputTooLong))
        ));
        let mut term = FakeTerm::new().with_answer(b"a\tb".to_vec());
        assert!(matches!(
            term.prompt("Passphrase: ", 128),
            Err(Failure::Fatal(Error::InvalidInput))
        ));
    }

    #[test]
    fn read_stdin_never_returns_more_than_asked_for() {
        let mut term = FakeTerm::new().with_stdin(vec![b'z'; 600]);
        assert_eq!(term.read_stdin(SECRET_MAX).unwrap().len(), SECRET_MAX);
        assert_eq!(term.read_stdin(SECRET_MAX).unwrap().len(), 600 - SECRET_MAX);
    }

    #[test]
    fn the_real_terminal_reads_its_switches_from_the_environment() {
        let term = RealTerm::new(true, true);
        assert!(term.stdout_is_terminal(), "forced");
        assert!(term.no_console);
        let plain = RealTerm::new(false, false);
        assert!(!plain.no_console);
    }

    /// REVIEW-R2 R2-4 / deviation D18: "would this prompt need a human?" is what
    /// `--non-interactive` keys on. The console path always does; the
    /// `SECRET_NO_CONSOLE` path does only when stdin is a terminal (which is also
    /// the case the echo guard refuses).
    #[test]
    fn r2_4_only_a_console_or_a_terminal_stdin_counts_as_interactive() {
        // No `SECRET_NO_CONSOLE`: the console prompt is always interactive.
        assert!(RealTerm::new(false, false).prompt_is_interactive());
        // `SECRET_NO_CONSOLE` with a pipe (the automation path): not interactive.
        assert!(!RealTerm::new(false, true).prompt_is_interactive());
    }
    /// Audit `W-1` / `DEVIATIONS.md` D30: `console_prompt` must run the same line
    /// validation as the stdin path. The wiring cannot be exercised headlessly
    /// (it needs a real `CONIN$`), so this is a source-level pin — it failed on
    /// the old code and it is the guard that caught the reverted fix.
    #[test]
    fn w1_console_prompt_validates_the_line_like_the_stdin_path() {
        let source = include_str!("term.rs");
        let start = source
            .find("fn console_prompt")
            .expect("console_prompt exists");
        let end = source
            .find("fn stdin_prompt")
            .expect("stdin_prompt follows");
        let body = &source[start..end];
        assert!(
            body.contains("validate_line(line, max)"),
            "console_prompt must normalise the console line (W-1/D30)"
        );
    }
}
