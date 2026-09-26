use std::fmt;

pub type Result<T> = std::result::Result<T, Error>;

/// Whether a failed request may have reached the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    NotSent,
    Unknown,
}

/// Response bodies and server messages are available explicitly, but omitted
/// from Display and Debug because servers can echo credentials or event data.
#[derive(thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("invalid input: {0}")]
    InvalidInput(&'static str),
    #[error("HTTP transport failed; request delivery: {delivery:?}")]
    Transport {
        delivery: Delivery,
        #[source]
        source: reqwest::Error,
    },
    #[error("server returned HTTP {status}")]
    Http {
        status: u16,
        body: serde_json::Value,
    },
    #[error("Wazuh API returned error {code}")]
    Api {
        code: u64,
        details: serde_json::Value,
    },
    #[error("response exceeds the configured size limit")]
    ResponseTooLarge,
    #[error("invalid response JSON")]
    Decode(#[source] serde_json::Error),
    #[error("invalid server response: {0}")]
    Protocol(&'static str),
    #[error("unsupported Wazuh version; this client targets 4.14.x")]
    UnsupportedVersion { version: String },
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl From<serde_json::Error> for Error {
    fn from(value: serde_json::Error) -> Self {
        Self::Decode(value)
    }
}

impl Error {
    pub(crate) fn transport(source: reqwest::Error) -> Self {
        let delivery = if source.is_connect() || source.is_builder() {
            Delivery::NotSent
        } else {
            Delivery::Unknown
        };
        Self::Transport {
            delivery,
            source: source.without_url(),
        }
    }
}
