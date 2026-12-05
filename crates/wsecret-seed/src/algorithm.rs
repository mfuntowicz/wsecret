use core::{fmt, str::FromStr};

use crate::SeedError;

/// The four identities released by ssh-seed v0.1.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Algorithm {
    #[default]
    Mldsa44Ed25519,
    Mldsa87P384,
    P384,
    Rsa4096,
}

impl Algorithm {
    pub const ALL: [Self; 4] = [
        Self::Mldsa44Ed25519,
        Self::Mldsa87P384,
        Self::P384,
        Self::Rsa4096,
    ];

    /// Command-line selector. This is not a seed-derivation input.
    pub const fn selector(self) -> &'static str {
        match self {
            Self::Mldsa44Ed25519 => "mldsa44-ed25519",
            Self::Mldsa87P384 => "mldsa87-p384",
            Self::P384 => "p384",
            Self::Rsa4096 => "rsa4096",
        }
    }

    /// SSH public-key identifier (RSA deliberately uses `ssh-rsa`).
    pub const fn ssh_name(self) -> &'static str {
        match self {
            Self::Mldsa44Ed25519 => "ssh-mldsa44-ed25519",
            Self::Mldsa87P384 => "ssh-mldsa87-p384",
            Self::P384 => "ecdsa-sha2-nistp384",
            Self::Rsa4096 => "ssh-rsa",
        }
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.selector())
    }
}

impl FromStr for Algorithm {
    type Err = SeedError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "mldsa44-ed25519" => Ok(Self::Mldsa44Ed25519),
            "mldsa87-p384" => Ok(Self::Mldsa87P384),
            "p384" => Ok(Self::P384),
            "rsa4096" => Ok(Self::Rsa4096),
            _ => Err(SeedError::UnknownAlgorithm),
        }
    }
}
