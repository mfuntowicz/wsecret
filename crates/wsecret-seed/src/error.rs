use core::fmt;

/// Failures are deliberately redacted: no seed, private component, or native
/// provider error string is included.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SeedError {
    UnknownAlgorithm,
    InvalidComment,
    InvalidFlags(u32),
    OutputLength { expected: usize, actual: usize },
    CapacityExceeded,
    DerivationFailed,
    CryptoFailure,
    RandomFailure,
    InvalidEncoding,
}

impl fmt::Display for SeedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownAlgorithm => f.write_str("unknown SSH seed algorithm"),
            Self::InvalidComment => f.write_str("comment contains a forbidden control byte"),
            Self::InvalidFlags(flags) => write!(f, "unsupported SSH agent signature flags {flags}"),
            Self::OutputLength { expected, actual } => {
                write!(
                    f,
                    "output length {actual} does not match required length {expected}"
                )
            }
            Self::CapacityExceeded => f.write_str("SSH encoding exceeds the v0.1 capacity"),
            Self::DerivationFailed => f.write_str("SSH seed key derivation failed"),
            Self::CryptoFailure => f.write_str("cryptographic operation failed"),
            Self::RandomFailure => f.write_str("cryptographic random number generation failed"),
            Self::InvalidEncoding => f.write_str("invalid SSH encoding"),
        }
    }
}

impl std::error::Error for SeedError {}
