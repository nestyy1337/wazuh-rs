use crate::{Error, Result};
use std::{borrow::Cow, net::IpAddr};

/// An IP address, file digest or username to look for in event data.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Indicator {
    Ip(IpAddr),
    FileHash(String),
    User(String),
}

impl Indicator {
    /// Validates and lowercases an MD5, SHA-1 or SHA-256 hex digest.
    pub fn file_hash(hash: impl Into<String>) -> Result<Self> {
        let mut hash = hash.into();
        validate_hash(&hash)?;
        hash.make_ascii_lowercase();
        Ok(Self::FileHash(hash))
    }

    // Callers can construct the variants directly, bypassing `file_hash`.
    pub(crate) fn normalized_value(&self) -> Result<Cow<'_, str>> {
        match self {
            Self::Ip(ip) => Ok(Cow::Owned(ip.to_string())),
            Self::User(user) if user.is_empty() => Err(Error::invalid("user", "cannot be empty")),
            Self::User(user) => Ok(Cow::Borrowed(user)),
            Self::FileHash(hash) => {
                validate_hash(hash)?;
                if hash.bytes().any(|b| b.is_ascii_uppercase()) {
                    Ok(Cow::Owned(hash.to_ascii_lowercase()))
                } else {
                    Ok(Cow::Borrowed(hash))
                }
            }
        }
    }
}

fn validate_hash(hash: &str) -> Result<()> {
    if !matches!(hash.len(), 32 | 40 | 64) || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::invalid(
            "hash",
            "must be an MD5, SHA-1 or SHA-256 hex digest",
        ));
    }
    Ok(())
}
