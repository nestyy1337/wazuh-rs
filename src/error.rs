//! Manager and indexer errors, request delivery and redacted diagnostics.

use std::{fmt, time::Duration};

use reqwest::{StatusCode, header::HeaderMap};

pub type Result<T> = std::result::Result<T, Error>;

/// Whether a failed request may have reached the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Delivery {
    NotSent,
    Unknown,
}

/// HTTP evidence available even when a body cannot be read or decoded.
#[derive(Clone)]
#[non_exhaustive]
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
#[non_exhaustive]
pub struct DecodeError {
    source: serde_json::Error,
    pub response: Option<Box<ResponseMetadata>>,
    body: Option<Vec<u8>>,
    body_truncated: bool,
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

    /// Up to 16 KiB of original response bytes. May contain secrets or event data.
    pub fn body_excerpt(&self) -> Option<&[u8]> {
        self.body.as_deref()
    }

    pub fn body_truncated(&self) -> bool {
        self.body_truncated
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
    /// A caller-supplied value was rejected before any request was sent.
    /// `field` names the argument or builder setting; the value itself is
    /// never retained because it can be a credential.
    #[error("invalid {field}: {reason}")]
    #[non_exhaustive]
    InvalidInput {
        field: &'static str,
        reason: &'static str,
    },
    #[error("HTTP transport failed; request delivery: {delivery:?}")]
    #[non_exhaustive]
    Transport {
        delivery: Delivery,
        #[source]
        source: reqwest::Error,
    },
    /// A non-success HTTP status. The body excerpt can be truncated or interrupted.
    #[error("server returned HTTP {status}")]
    #[non_exhaustive]
    Http {
        status: StatusCode,
        headers: Box<HeaderMap>,
        body: serde_json::Value,
        body_truncated: bool,
        body_incomplete: bool,
        #[source]
        body_error: Option<Box<Error>>,
    },
    /// The manager reported an API error inside an HTTP response.
    #[error("Wazuh API returned error {code}")]
    #[non_exhaustive]
    Api {
        code: u64,
        details: serde_json::Value,
        response: Box<ResponseMetadata>,
    },
    #[error("response exceeds the configured size limit")]
    #[non_exhaustive]
    ResponseTooLarge {
        response: Box<ResponseMetadata>,
        received: usize,
        limit: usize,
    },
    #[error("response body interrupted after {received} bytes")]
    #[non_exhaustive]
    Body {
        response: Box<ResponseMetadata>,
        received: usize,
        #[source]
        source: reqwest::Error,
    },
    /// The operation ran out of time. Check `delivery` before repeating a mutation.
    #[error("operation deadline exceeded; request delivery: {delivery:?}")]
    #[non_exhaustive]
    Deadline {
        delivery: Delivery,
        response: Option<Box<ResponseMetadata>>,
    },
    #[error("invalid response JSON")]
    Decode(#[source] DecodeError),
    #[error("response text is not UTF-8")]
    #[non_exhaustive]
    Text { response: Box<ResponseMetadata> },
    #[error("pagination stopped after {pages} pages with more results remaining")]
    #[non_exhaustive]
    PageLimit { pages: usize },
    /// The server answered in a shape this client cannot act on, such as a
    /// missing identifier or a page that made no progress.
    #[error("invalid server response: {message}")]
    #[non_exhaustive]
    Protocol {
        message: &'static str,
        response: Option<Box<ResponseMetadata>>,
    },
    /// Item failures surfaced by [`crate::Batch::into_result`], item traversal or a
    /// rejected configuration. `failed_items` has the reasons.
    #[error("the manager reported {total_failed_items} failed items, API code {code}")]
    #[non_exhaustive]
    PartialBatch {
        code: u64,
        total_failed_items: usize,
        failed_items: Vec<crate::manager::ItemFailure>,
        message: Option<String>,
        extra: std::collections::BTreeMap<String, serde_json::Value>,
    },
    #[error("unsupported Wazuh version; expected a stable release from 4.10.5 through 4.14.x")]
    #[non_exhaustive]
    UnsupportedVersion { version: String },
    #[error("{operation} is not reviewed for Wazuh {version}")]
    #[non_exhaustive]
    UnsupportedOperation {
        operation: &'static str,
        version: String,
    },
}

/// Report diagnostics without response bodies, headers, URLs or server messages.
/// Inspect the original error explicitly when response values are needed.
#[derive(Debug, Clone, serde::Serialize)]
#[non_exhaustive]
pub struct ErrorDiagnostics {
    pub kind: &'static str,
    /// The rejected input for `invalid_input`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<&'static str>,
    /// The client's static explanation for `invalid_input` and `protocol`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_code: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivery: Option<Delivery>,
    pub timed_out: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_truncated: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_incomplete: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cause: Option<Box<ErrorDiagnostics>>,
}

/// Shows the variant and its non-sensitive fields. Bodies, API details, server
/// messages and header values are omitted; header names are kept.
impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fn names(headers: &HeaderMap) -> Vec<&str> {
            headers
                .keys()
                .map(reqwest::header::HeaderName::as_str)
                .collect()
        }
        match self {
            Self::InvalidInput { field, reason } => f
                .debug_struct("InvalidInput")
                .field("field", field)
                .field("reason", reason)
                .finish(),
            Self::Transport { delivery, source } => f
                .debug_struct("Transport")
                .field("delivery", delivery)
                .field("source", source)
                .finish(),
            Self::Http {
                status,
                headers,
                body_truncated,
                body_incomplete,
                body_error,
                ..
            } => f
                .debug_struct("Http")
                .field("status", status)
                .field("headers", &names(headers))
                .field("body_truncated", body_truncated)
                .field("body_incomplete", body_incomplete)
                .field("body_error", body_error)
                .finish_non_exhaustive(),
            Self::Api { code, response, .. } => f
                .debug_struct("Api")
                .field("code", code)
                .field("response", response)
                .finish_non_exhaustive(),
            Self::ResponseTooLarge {
                response,
                received,
                limit,
            } => f
                .debug_struct("ResponseTooLarge")
                .field("response", response)
                .field("received", received)
                .field("limit", limit)
                .finish(),
            Self::Body {
                response,
                received,
                source,
            } => f
                .debug_struct("Body")
                .field("response", response)
                .field("received", received)
                .field("source", source)
                .finish(),
            Self::Deadline { delivery, response } => f
                .debug_struct("Deadline")
                .field("delivery", delivery)
                .field("response", response)
                .finish(),
            Self::Decode(error) => f.debug_tuple("Decode").field(error).finish(),
            Self::Text { response } => f.debug_struct("Text").field("response", response).finish(),
            Self::PageLimit { pages } => f.debug_struct("PageLimit").field("pages", pages).finish(),
            Self::Protocol { message, response } => f
                .debug_struct("Protocol")
                .field("message", message)
                .field("response", response)
                .finish(),
            Self::PartialBatch {
                code,
                total_failed_items,
                failed_items,
                ..
            } => f
                .debug_struct("PartialBatch")
                .field("code", code)
                .field("total_failed_items", total_failed_items)
                .field("retained_failed_items", &failed_items.len())
                .finish_non_exhaustive(),
            Self::UnsupportedVersion { version } => f
                .debug_struct("UnsupportedVersion")
                .field("version", version)
                .finish(),
            Self::UnsupportedOperation { operation, version } => f
                .debug_struct("UnsupportedOperation")
                .field("operation", operation)
                .field("version", version)
                .finish(),
        }
    }
}

impl Error {
    /// Summarizes the failure without server messages, headers or response bodies.
    pub fn diagnostics(&self) -> ErrorDiagnostics {
        let mut diagnostics = ErrorDiagnostics {
            field: None,
            reason: None,
            kind: match self {
                Self::InvalidInput { .. } => "invalid_input",
                Self::Transport { .. } => "transport",
                Self::Http { .. } => "http",
                Self::Api { .. } => "api",
                Self::ResponseTooLarge { .. } => "response_too_large",
                Self::Body { .. } => "body",
                Self::Deadline { .. } => "deadline",
                Self::Decode(_) => "decode",
                Self::Text { .. } => "text",
                Self::PageLimit { .. } => "page_limit",
                Self::Protocol { .. } => "protocol",
                Self::PartialBatch { .. } => "partial_batch",
                Self::UnsupportedVersion { .. } => "unsupported_version",
                Self::UnsupportedOperation { .. } => "unsupported_operation",
            },
            http_status: self.status().map(|status| status.as_u16()),
            api_code: None,
            delivery: None,
            timed_out: false,
            retry_after_seconds: self.retry_after().map(|duration| duration.as_secs()),
            body_truncated: None,
            body_incomplete: None,
            cause: None,
        };
        match self {
            Self::InvalidInput { field, reason } => {
                diagnostics.field = Some(field);
                diagnostics.reason = Some(reason);
            }
            Self::Protocol { message, .. } => diagnostics.reason = Some(message),
            Self::Transport { delivery, source } => {
                diagnostics.delivery = Some(*delivery);
                diagnostics.timed_out = source.is_timeout();
            }
            Self::Deadline { delivery, .. } => {
                diagnostics.delivery = Some(*delivery);
                diagnostics.timed_out = true;
            }
            Self::Http {
                body,
                body_truncated,
                body_incomplete,
                body_error,
                ..
            } => {
                diagnostics.api_code = body.get("error").and_then(serde_json::Value::as_u64);
                diagnostics.timed_out = wazuh_timeout(body);
                diagnostics.body_truncated = Some(*body_truncated);
                diagnostics.body_incomplete = Some(*body_incomplete);
                diagnostics.cause = body_error
                    .as_ref()
                    .map(|error| Box::new(error.diagnostics()));
            }
            Self::Api { code, details, .. } => {
                diagnostics.api_code = Some(*code);
                diagnostics.timed_out = wazuh_timeout(details);
            }
            Self::PartialBatch { code, .. } => diagnostics.api_code = Some(*code),
            Self::Decode(error) if error.body.is_some() => {
                diagnostics.body_truncated = Some(error.body_truncated);
                diagnostics.body_incomplete = Some(false);
            }
            Self::Body { source, .. } => {
                diagnostics.delivery = Some(Delivery::Unknown);
                diagnostics.timed_out = source.is_timeout();
            }
            _ => {}
        }
        diagnostics
    }

    /// The HTTP status of the response behind this error, when one arrived.
    /// Match it to tell 401 from 403. An [`Error::Api`] can carry 200,
    /// because Wazuh reports some failures only in the response body.
    pub fn status(&self) -> Option<StatusCode> {
        match self {
            Self::Http { status, .. } => Some(*status),
            Self::Body { response, .. }
            | Self::ResponseTooLarge { response, .. }
            | Self::Api { response, .. }
            | Self::Text { response } => Some(response.status),
            Self::Deadline { response, .. } | Self::Protocol { response, .. } => {
                response.as_ref().map(|r| r.status)
            }
            Self::Decode(error) => error.response.as_ref().map(|r| r.status),
            _ => None,
        }
    }

    /// The response headers behind this error, when a response arrived.
    pub fn headers(&self) -> Option<&HeaderMap> {
        match self {
            Self::Http { headers, .. } => Some(headers),
            Self::Body { response, .. }
            | Self::ResponseTooLarge { response, .. }
            | Self::Api { response, .. }
            | Self::Text { response } => Some(&response.headers),
            Self::Deadline { response, .. } | Self::Protocol { response, .. } => {
                response.as_ref().map(|r| &r.headers)
            }
            Self::Decode(error) => error.response.as_ref().map(|r| &r.headers),
            _ => None,
        }
    }

    /// The server's `Retry-After` delay, in seconds or as an HTTP date.
    pub fn retry_after(&self) -> Option<Duration> {
        retry_after(self.headers()?)
    }

    pub(crate) fn decode_with_body(
        source: serde_json::Error,
        response: ResponseMetadata,
        body: Vec<u8>,
        body_truncated: bool,
    ) -> Self {
        Self::Decode(DecodeError {
            source,
            response: Some(Box::new(response)),
            body: Some(body),
            body_truncated,
        })
    }

    pub(crate) fn invalid(field: &'static str, reason: &'static str) -> Self {
        Self::InvalidInput { field, reason }
    }

    pub(crate) fn protocol(message: &'static str) -> Self {
        Self::Protocol {
            message,
            response: None,
        }
    }

    pub(crate) fn response_protocol(message: &'static str, response: ResponseMetadata) -> Self {
        Self::Protocol {
            message,
            response: Some(Box::new(response)),
        }
    }

    /// A typed value could not be read from JSON the server already returned.
    pub(crate) fn decode(source: serde_json::Error) -> Self {
        Self::Decode(DecodeError {
            source,
            response: None,
            body: None,
            body_truncated: false,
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

/// The manager gave up on the request after `intervals.request_timeout` (10
/// seconds by default). Match the code: the text is in `detail` and can change.
fn wazuh_timeout(body: &serde_json::Value) -> bool {
    body.get("error").and_then(serde_json::Value::as_u64) == Some(3021)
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

/// The first rejected builder setting, reported when the request is sent so
/// that builder chains never need `?` part-way through.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Deferred(Option<(&'static str, &'static str)>);

impl Deferred {
    /// Keeps the value of a successful check and remembers the first failure.
    pub(crate) fn record<T>(&mut self, result: Result<T>) -> Option<T> {
        match result {
            Ok(value) => Some(value),
            Err(error) => {
                let (field, reason) = match error {
                    Error::InvalidInput { field, reason } => (field, reason),
                    _ => ("input", "was rejected"),
                };
                self.0.get_or_insert((field, reason));
                None
            }
        }
    }

    pub(crate) fn check(self) -> Result<()> {
        self.0
            .map_or(Ok(()), |(field, reason)| Err(Error::invalid(field, reason)))
    }
}
