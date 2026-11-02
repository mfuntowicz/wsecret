//! A faithful port of `upstream/argz/argz.c` (the parts `secret.c` uses).
//!
//! The protocol is tiny and shell completion depends on it byte for byte, so it
//! is reproduced rather than reinterpreted:
//!
//! * `argv[0]` is the command being described; `argv[1..]` are its arguments.
//! * A `help` token **anywhere** in `argv[1..]` prints the usage and stops with a
//!   negative code (upstream `argz_help`, exit code 255).
//! * No arguments at all prints the command list and exits **0**.
//! * A second command from the same group is `Option x is not compatible with y`
//!   on stderr, an unknown token is `Option x is unknown`; both exit **255**.
//! * `argz_print_help` is `"  %-14s  %s\n"`, exactly (`ARGZ_LEN = 14`).
//!
//! Command handlers return upstream's "number of unconsumed trailing arguments",
//! so the dispatcher advances by `argc - ret` exactly like the C loop.

use crate::error::{Failure, Outcome};
use crate::App;

/// Width of the command column in the usage table (upstream `ARGZ_LEN`).
pub const ARGZ_LEN: usize = 14;

/// One entry of an `argz` table.
#[derive(Debug)]
pub struct Command {
    /// The token the user types.
    pub name: &'static str,
    /// One line of help, printed by the usage table.
    pub help: &'static str,
    /// Commands sharing a positive group are mutually exclusive (upstream
    /// `.grp`); `0` means "no group", `-1` would mean "mandatory".
    pub group: i8,
    /// The handler, called with `argv` starting at the command name.
    pub run: fn(&mut App, &[String]) -> Outcome,
}

/// Upstream `argz_help`: is there a `help` token in the arguments?
pub fn help_requested(args: &[String]) -> bool {
    args.iter().any(|arg| arg == "help")
}

/// Upstream `argz_print_help` + `argz_print`: the whole table, in order.
pub fn print_table(app: &mut App, table: &[Command]) -> Result<(), Failure> {
    for command in table {
        let line = format!(
            "  {:<width$}  {}\n",
            command.name,
            command.help,
            width = ARGZ_LEN
        );
        app.out(line.as_bytes())?;
    }
    Ok(())
}

/// A `u64` option with optional bounds, as `argz_ull` models it.
#[derive(Debug, Clone, Copy)]
pub struct U64Opt {
    /// Smallest accepted value (upstream `.min`), reported on `help`.
    pub min: Option<u64>,
    /// Largest accepted value (upstream `.max`).
    pub max: Option<u64>,
    /// Current value (upstream `.value`), also the default.
    pub value: u64,
}

impl U64Opt {
    /// The value `argz_ull` prints for `help`: clamped into `[min, max]`.
    pub fn clamped(&self) -> u64 {
        let mut value = self.value;
        if let Some(min) = self.min {
            if min > value {
                value = min;
            }
        }
        if let Some(max) = self.max {
            if max < value {
                value = max;
            }
        }
        value
    }
}

/// Why a `u64` could not be parsed, in upstream's vocabulary.
#[derive(Debug, PartialEq, Eq)]
pub enum NumberError {
    /// No digits at all (`Option x is not a valid number`).
    NotANumber,
    /// `ERANGE` (`Option x is out of range`).
    OutOfRange,
    /// Trailing junk (`Option x is badly suffixed`).
    BadSuffix,
}

/// `strtoull(value, &end, base)` with `base == 0`, as upstream calls it.
///
/// Base auto-detection follows C: `0x`/`0X` is hexadecimal, a leading `0` is
/// octal, everything else is decimal. A leading `-` wraps like `strtoull` does.
pub fn parse_ull(text: &str) -> Result<u64, NumberError> {
    // C's `strtoull` skips `isspace()` in the C locale, which is ASCII only.
    // `str::trim_start` would also eat U+00A0 and friends, so an NBSP-prefixed
    // value would parse here and be "not a valid number" upstream (REVIEW-R2 R2-8).
    let trimmed = text.trim_start_matches(|c: char| c.is_ascii_whitespace());
    let (negative, rest) = match trimmed.as_bytes().first() {
        Some(b'-') => (true, &trimmed[1..]),
        Some(b'+') => (false, &trimmed[1..]),
        _ => (false, trimmed),
    };

    let hex_digits = rest.len() > 2
        && (rest.starts_with("0x") || rest.starts_with("0X"))
        // `strtoull("0x_1", 0)` finds no hex digit after the prefix, backs up to
        // the leading `0` and reports a suffix error - it does not report "not a
        // number" (REVIEW-R2 R2-8).
        && rest
            .as_bytes()
            .get(2)
            .is_some_and(|byte| (*byte as char).is_ascii_hexdigit());
    let (radix, digits) = if hex_digits {
        (16u32, &rest[2..])
    } else if rest.starts_with('0') {
        (8u32, rest)
    } else {
        (10u32, rest)
    };

    let mut value: u64 = 0;
    let mut consumed = 0usize;
    let mut overflowed = false;
    for (index, byte) in digits.bytes().enumerate() {
        let Some(digit) = (byte as char).to_digit(radix) else {
            break;
        };
        consumed = index + 1;
        match value
            .checked_mul(u64::from(radix))
            .and_then(|value| value.checked_add(u64::from(digit)))
        {
            Some(next) => value = next,
            None => overflowed = true,
        }
    }
    if consumed == 0 {
        return Err(NumberError::NotANumber);
    }
    if overflowed {
        return Err(NumberError::OutOfRange);
    }
    if consumed != digits.len() {
        return Err(NumberError::BadSuffix);
    }
    Ok(if negative {
        value.wrapping_neg()
    } else {
        value
    })
}

/// Upstream `argz_ull`: parse `argv[1]` into `opt`, printing upstream's errors.
///
/// Returns `Ok(-1)` on any error (the caller turns that into exit code 255) or
/// `Ok(argc - 2)`, the number of trailing arguments left over.
pub fn ull(app: &mut App, argv: &[String], name: &str, opt: &mut U64Opt) -> Result<i32, Failure> {
    // `argz_help_me(argc > 2 ? 2 : argc, argv)`: only the value slot is checked.
    let help_scope = if argv.len() > 2 { 2 } else { argv.len() };
    if argv
        .iter()
        .take(help_scope)
        .skip(1)
        .any(|arg| arg == "help")
    {
        let line = format!("{}\n", opt.clamped());
        app.out(line.as_bytes())?;
        return Ok(-1);
    }
    let Some(value) = argv.get(1) else {
        let line = format!("Option {name} requires a number\n");
        app.err(line.as_bytes())?;
        return Ok(-1);
    };
    match parse_ull(value) {
        Ok(parsed) => {
            if let Some(min) = opt.min {
                if parsed < min {
                    let line =
                        format!("Option {name} must be a number greater than or equal to {min}\n");
                    app.err(line.as_bytes())?;
                    return Ok(-1);
                }
            }
            if let Some(max) = opt.max {
                if parsed > max {
                    let line =
                        format!("Option {name} must be a number less than or equal to {max}\n");
                    app.err(line.as_bytes())?;
                    return Ok(-1);
                }
            }
            opt.value = parsed;
            Ok(argv.len() as i32 - 2)
        }
        Err(NumberError::OutOfRange) => {
            let line = format!("Option {name} is out of range\n");
            app.err(line.as_bytes())?;
            Ok(-1)
        }
        Err(NumberError::NotANumber) => {
            let line = format!("Option {name} is not a valid number\n");
            app.err(line.as_bytes())?;
            Ok(-1)
        }
        Err(NumberError::BadSuffix) => {
            let line = format!("Option {name} is badly suffixed\n");
            app.err(line.as_bytes())?;
            Ok(-1)
        }
    }
}

/// Upstream `argz`: walk `argv[1..]`, running one command, printing `help`.
pub fn argz(app: &mut App, argv: &[String], table: &[Command]) -> Outcome {
    let argc = argv.len();
    let mut index = 1usize;
    let mut set = vec![false; table.len()];

    while index < argc {
        if argv.get(index).is_some_and(|token| token == "help") {
            print_table(app, table)?;
            return Ok(-2);
        }
        let mut matched = false;
        for (position, command) in table.iter().enumerate() {
            if argv.get(index).is_none_or(|token| token != command.name) {
                continue;
            }
            if set[position] {
                let line = format!("Option {} is already set\n", command.name);
                app.err(line.as_bytes())?;
                return Ok(-1);
            }
            if command.group > 0 {
                if let Some(other) = table
                    .iter()
                    .enumerate()
                    .find(|(k, candidate)| set[*k] && candidate.group == command.group)
                {
                    let line = format!(
                        "Option {} is not compatible with {}\n",
                        command.name, other.1.name
                    );
                    app.err(line.as_bytes())?;
                    return Ok(-1);
                }
            }
            set[position] = true;
            matched = true;
            let ret = (command.run)(app, &argv[index..])?;
            if ret < 0 {
                if ret == -2 {
                    print_table(app, table)?;
                }
                return Ok(ret);
            }
            // Upstream: `a = argc - ret`. `ret <= argc - index - 1` for every
            // handler, so this always advances; `checked_sub` keeps a buggy
            // handler from panicking.
            match argc.checked_sub(ret as usize) {
                Some(next) if next > index => index = next,
                _ => return Ok(-1),
            }
            break;
        }
        if !matched {
            break;
        }
    }

    for (position, command) in table.iter().enumerate() {
        if set[position] || command.group >= 0 {
            continue;
        }
        let line = format!("Option {} is mandatory\n", command.name);
        app.err(line.as_bytes())?;
        return Ok(-1);
    }

    Ok(i32::try_from(argc - index).unwrap_or(0))
}

/// Upstream `argz_main`: `argz` plus the "unknown option" report.
pub fn argz_main(app: &mut App, argv: &[String], table: &[Command]) -> Outcome {
    let ret = argz(app, argv, table)?;
    if ret > 0 {
        let position = argv.len().checked_sub(ret as usize);
        if let Some(token) = position.and_then(|position| argv.get(position)) {
            let line = format!("Option {token} is unknown\n");
            app.err(line.as_bytes())?;
            return Ok(-1);
        }
    }
    Ok(ret)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn the_usage_column_is_exactly_argz() {
        // `printf("  %-14s  %s\n", …)`
        let line = format!("  {:<width$}  {}\n", "list", "List all", width = ARGZ_LEN);
        assert_eq!(line, "  list            List all\n");
        assert_eq!(line.len(), 2 + 14 + 2 + "List all".len() + 1);
        // A name longer than the column is not truncated, exactly like printf.
        let long = format!(
            "  {:<width$}  {}\n",
            "averylongcommand",
            "x",
            width = ARGZ_LEN
        );
        assert_eq!(long, "  averylongcommand  x\n");
    }

    #[test]
    fn decimal_hexadecimal_and_octal_parse_like_strtoull() {
        assert_eq!(parse_ull("20000"), Ok(20_000));
        assert_eq!(parse_ull("0"), Ok(0));
        assert_eq!(parse_ull("0x100"), Ok(256));
        assert_eq!(parse_ull("010"), Ok(8));
        assert_eq!(parse_ull("  42"), Ok(42));
        assert_eq!(parse_ull("+7"), Ok(7));
        assert_eq!(parse_ull("100"), Ok(100));
    }

    #[test]
    fn bad_numbers_are_reported_in_upstream_wording() {
        assert_eq!(parse_ull(""), Err(NumberError::NotANumber));
        assert_eq!(parse_ull("abc"), Err(NumberError::NotANumber));
        // `strtoull("0x")` stops after the leading `0`, so this is a suffix error.
        assert_eq!(parse_ull("0x"), Err(NumberError::BadSuffix));
        assert_eq!(parse_ull("5x"), Err(NumberError::BadSuffix));
        assert_eq!(parse_ull("1 000"), Err(NumberError::BadSuffix));
        assert_eq!(
            parse_ull("18446744073709551616"),
            Err(NumberError::OutOfRange)
        );
        assert_eq!(parse_ull("18446744073709551615"), Ok(u64::MAX));
    }

    /// REVIEW-R2 R2-8: two `strtoull` edges, both of which only change the message.
    #[test]
    fn r2_8_parse_edges_match_strtoull() {
        // ASCII whitespace only: a NBSP is not skipped by C's `isspace`.
        assert_eq!(parse_ull("\u{a0}42"), Err(NumberError::NotANumber));
        assert_eq!(parse_ull("\t42"), Ok(42));
        assert_eq!(parse_ull("\r\n42"), Ok(42));
        // `0x` with no hex digit after it backs up to the `0` and stops at `x`.
        assert_eq!(parse_ull("0x_1"), Err(NumberError::BadSuffix));
        assert_eq!(parse_ull("0x"), Err(NumberError::BadSuffix));
        // …while a real hexadecimal value still parses.
        assert_eq!(parse_ull("0x1f"), Ok(31));
        assert_eq!(parse_ull("0X1F"), Ok(31));
    }

    #[test]
    fn the_help_value_is_clamped_into_the_bounds() {
        let opt = U64Opt {
            min: Some(100),
            max: None,
            value: 10_000,
        };
        assert_eq!(opt.clamped(), 10_000);
        let below = U64Opt {
            min: Some(100),
            max: None,
            value: 1,
        };
        assert_eq!(below.clamped(), 100);
        let above = U64Opt {
            min: Some(100),
            max: Some(500),
            value: 10_000,
        };
        assert_eq!(above.clamped(), 500);
    }

    #[test]
    fn a_help_token_is_found_anywhere_after_the_command() {
        assert!(!help_requested(&["show".to_string()]));
        assert!(help_requested(&["show".to_string(), "help".to_string()]));
        assert!(help_requested(&[
            "ssh".to_string(),
            "gen".to_string(),
            "help".to_string()
        ]));
        // An empty argument list has no help token at all.
        assert!(!help_requested(&[]));
    }
}
