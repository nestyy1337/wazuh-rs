use std::{fmt, time::Duration};

use reqwest::{StatusCode, header::HeaderMap};

pub type Result<T> = std::result::Result<T, Error>;

/// Whether a failed request may have reached the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    NotSent,
    Unknown,
}

/// HTTP evidence available even when a body cannot be read or decoded.
#[derive(Clone)]
pub struct ResponseMetadata {
    pub status: StatusCode,
    pub headers: HeaderMap,
}

impl fmt::Debug for ResponseMetadata {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResponseMetadata")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

/// Ordinary diagnostics expose position and category, never response values.
pub struct DecodeError {
    source: serde_json::Error,
    pub response: Option<Box<ResponseMetadata>>,
}

impl DecodeError {
    pub fn category(&self) -> serde_json::error::Category {
        self.source.classify()
    }

    pub fn line(&self) -> usize {
        self.source.line()
    }

    pub fn column(&self) -> usize {
        self.source.column()
    }

    /// May contain response values. Do not include this in ordinary logs.
    pub fn details(&self) -> &serde_json::Error {
        &self.source
    }
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "JSON {:?} error at {}:{}",
            self.category(),
            self.line(),
            self.column()
        )
    }
}

impl fmt::Debug for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl std::error::Error for DecodeError {}

/// Bodies, headers and full decode details require explicit access because
/// servers can echo credentials or event data.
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
        headers: Box<HeaderMap>,
        body: serde_json::Value,
        body_truncated: bool,
        body_incomplete: bool,
        #[source]
        body_error: Option<Box<Error>>,
    },
    #[error("Wazuh API returned error {code}")]
    Api {
        code: u64,
        details: serde_json::Value,
    },
    #[error("response exceeds the configured size limit")]
    ResponseTooLarge {
        response: Box<ResponseMetadata>,
        received: usize,
        limit: usize,
    },
    #[error("response body interrupted after {received} bytes")]
    Body {
        response: Box<ResponseMetadata>,
        received: usize,
        #[source]
        source: reqwest::Error,
    },
    #[error("operation deadline exceeded; request delivery: {delivery:?}")]
    Deadline {
        delivery: Delivery,
        response: Option<Box<ResponseMetadata>>,
    },
    #[error("invalid response JSON")]
    Decode(#[source] DecodeError),
    #[error("response text is not UTF-8")]
    Text { response: Box<ResponseMetadata> },
    #[error("pagination stopped after {pages} pages with more results remaining")]
    PageLimit { pages: usize },
    #[error("invalid server response: {0}")]
    Protocol(&'static str),
    #[error("unsupported Wazuh version; this client targets 4.14.x")]
    UnsupportedVersion { version: String },
    #[error("{operation} is not reviewed for Wazuh {version}")]
    UnsupportedOperation {
        operation: &'static str,
        version: String,
    },
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl From<serde_json::Error> for Error {
    fn from(source: serde_json::Error) -> Self {
        Self::Decode(DecodeError {
            source,
            response: None,
        })
    }
}

impl Error {
    pub fn status(&self) -> Option<StatusCode> {
        match self {
            Self::Http { status, .. } => StatusCode::from_u16(*status).ok(),
            Self::Body { response, .. }
            | Self::ResponseTooLarge { response, .. }
            | Self::Text { response } => Some(response.status),
            Self::Deadline { response, .. } => response.as_ref().map(|r| r.status),
            Self::Decode(error) => error.response.as_ref().map(|r| r.status),
            _ => None,
        }
    }

    pub fn headers(&self) -> Option<&HeaderMap> {
        match self {
            Self::Http { headers, .. } => Some(headers),
            Self::Body { response, .. }
            | Self::ResponseTooLarge { response, .. }
            | Self::Text { response } => Some(&response.headers),
            Self::Deadline { response, .. } => response.as_ref().map(|r| &r.headers),
            Self::Decode(error) => error.response.as_ref().map(|r| &r.headers),
            _ => None,
        }
    }

    pub fn retry_after(&self) -> Option<Duration> {
        retry_after(self.headers()?)
    }

    pub(crate) fn decode(source: serde_json::Error, response: ResponseMetadata) -> Self {
        Self::Decode(DecodeError {
            source,
            response: Some(Box::new(response)),
        })
    }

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

pub(crate) fn retry_after(headers: &HeaderMap) -> Option<Duration> {
    let value = headers.get(reqwest::header::RETRY_AFTER)?.to_str().ok()?;
    value
        .parse::<u64>()
        .ok()
        .map(Duration::from_secs)
        .or_else(|| {
            httpdate::parse_http_date(value).ok().map(|date| {
                date.duration_since(std::time::SystemTime::now())
                    .unwrap_or_default()
            })
        })
}
