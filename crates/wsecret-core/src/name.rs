//! Key-name rules, exactly as upstream `s_keylen`.
//!
//! Upstream validates with a C string walk:
//!
//! ```c
//! if (!str || !str[0])          s_fatal("Empty keys are not allowed");
//! for (i = 0; i <= 255; i++) {
//!     if (!str[i])              return i;
//!     if (str[i] > 0 && str[i] <= ' ')
//!         s_fatal("Special characaters are not allowed in keys");
//! }
//! s_fatal("Keys are limited to 255 bytes");
//! ```
//!
//! So: non-empty, at most 255 bytes, and no byte `<= ' '` (which rules out
//! spaces, tabs, newlines and every control character). Bytes `>= 0x21` are
//! accepted verbatim, including non-ASCII UTF-8; upstream never validates the
//! encoding, and neither do we (a store written elsewhere must stay readable).

use crate::error::{Error, Result};
use crate::format::KEY_MAX;

/// Validate a key name, returning its length in bytes.
///
/// The returned length is always `<= `[`KEY_MAX`].
pub fn validate(key: &[u8]) -> Result<usize> {
    if key.is_empty() {
        return Err(Error::EmptyKey);
    }
    if key.len() > KEY_MAX {
        return Err(Error::KeyTooLong);
    }
    if key.iter().any(|&b| b <= b' ') {
        return Err(Error::KeySpecialChars);
    }
    Ok(key.len())
}

/// Validate a key name and return it as a `&str`, for callers that already know
/// the name is UTF-8.
pub fn validate_str(key: &str) -> Result<&str> {
    validate(key.as_bytes())?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn accepts_ordinary_names() {
        assert_eq!(validate(b"gmail").unwrap(), 5);
        assert_eq!(validate(b"me5@domain.com").unwrap(), 14);
        assert_eq!(validate(b"a").unwrap(), 1);
        assert_eq!(
            validate("Ünïcode-key".as_bytes()).unwrap(),
            "Ünïcode-key".len()
        );
        assert_eq!(validate(b"totp32/github").unwrap(), 13);
        // 0x7f and 0x80..0xff are not "special" for upstream.
        assert!(validate(&[0x7f, 0x80, 0xff]).is_ok());
    }

    #[test]
    fn rejects_empty() {
        assert!(matches!(validate(b""), Err(Error::EmptyKey)));
    }

    #[test]
    fn rejects_every_byte_up_to_space() {
        for b in 0u8..=0x20 {
            let key = [b'k', b, b'k'];
            assert!(
                matches!(validate(&key), Err(Error::KeySpecialChars)),
                "byte {b:#04x} must be rejected"
            );
        }
        assert!(matches!(
            validate(b"two words"),
            Err(Error::KeySpecialChars)
        ));
        assert!(matches!(
            validate(b"tab\there"),
            Err(Error::KeySpecialChars)
        ));
        assert!(matches!(validate(b"nl\n"), Err(Error::KeySpecialChars)));
        assert!(matches!(validate(b"nul\0"), Err(Error::KeySpecialChars)));
    }

    #[test]
    fn caps_at_255_bytes() {
        let ok = vec![b'k'; 255];
        assert_eq!(validate(&ok).unwrap(), 255);
        let too_long = vec![b'k'; 256];
        assert!(matches!(validate(&too_long), Err(Error::KeyTooLong)));
        assert!(matches!(
            validate(&vec![b'k'; 1024]),
            Err(Error::KeyTooLong)
        ));
    }

    #[test]
    fn str_helper_keeps_the_same_rules() {
        assert_eq!(validate_str("abc").unwrap(), "abc");
        assert!(validate_str("").is_err());
        assert!(validate_str("a b").is_err());
    }
}
