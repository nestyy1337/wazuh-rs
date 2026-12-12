//! Same-origin manager and indexer requests and bounded response readers.
//!
//! # Read a raw response with an operation timeout
//!
//! The timeout covers authentication, retries and body reads. The scoped client
//! shares the original client's connection pool without changing its settings.
//!
//! ```no_run
//! use std::time::Duration;
//! use wazuh_rs::{ManagerClient, Method, RequestOptions};
//!
//! async fn read_rule(manager: &ManagerClient) -> wazuh_rs::Result<Vec<u8>> {
//!     let options = RequestOptions::new().operation_timeout(Duration::from_secs(10));
//!     let path = &["rules", "files", "local_rules.xml"];
//!     let query = &[("raw".into(), "true".into())];
//!
//!     let response = manager
//!         .with_request_options(options)
//!         .raw(Method::GET, path, query, None)
//!         .await?;
//!
//!     response.bytes().await
//! }
//! ```

use crate::{
    Error, Result,
    error::{Delivery, ResponseMetadata},
    types::Deferred,
};
use futures_core::Stream;
use reqwest::{
    StatusCode,
    header::{HeaderMap, HeaderName, HeaderValue},
};
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::{
    fmt,
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{sync::OwnedSemaphorePermit, time::Instant};

/// Borrowed request content. JSON and file bytes use the same authentication.
#[derive(Clone, Copy)]
pub enum RequestBody<'a> {
    Json(&'a Value),
    Bytes {
        bytes: &'a [u8],
        content_type: &'a str,
    },
}

impl RequestBody<'_> {
    pub(crate) fn validate(&self) -> Result<()> {
        if let Self::Bytes { content_type, .. } = self
            && (content_type.is_empty() || HeaderValue::from_str(content_type).is_err())
        {
            return Err(Error::invalid(
                "content_type",
                "must be a nonempty header value",
            ));
        }
        Ok(())
    }
}

impl fmt::Debug for RequestBody<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Json(_) => "Json([REDACTED])",
            Self::Bytes { .. } => "Bytes([REDACTED])",
        })
    }
}

/// Applies to one raw request, or a scoped clone of either client.
#[derive(Clone, Default)]
#[must_use]
pub struct RequestOptions {
    pub(crate) headers: HeaderMap,
    pub(crate) request_timeout: Option<Duration>,
    operation_timeout: Option<Duration>,
    deadline: Option<Instant>,
    pub(crate) response_observer: Option<Arc<dyn Fn(ResponseEvent) + Send + Sync>>,
    invalid: Deferred,
}

/// Headers for one HTTP attempt, including successful named typed calls.
/// Authentication and retries emit their own events with the same operation ID.
#[derive(Clone)]
#[non_exhaustive]
pub struct ResponseEvent {
    pub operation_id: u64,
    pub request_id: u64,
    pub operation: &'static str,
    pub method: reqwest::Method,
    pub attempt: usize,
    pub response: ResponseMetadata,
}

impl fmt::Debug for ResponseEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResponseEvent")
            .field("operation_id", &self.operation_id)
            .field("request_id", &self.request_id)
            .field("operation", &self.operation)
            .field("method", &self.method)
            .field("attempt", &self.attempt)
            .field("status", &self.response.status)
            .finish_non_exhaustive()
    }
}

pub(crate) fn next_id() -> u64 {
    static IDS: AtomicU64 = AtomicU64::new(1);
    IDS.fetch_add(1, Ordering::Relaxed)
}

impl RequestOptions {
    /// Invoked when headers arrive, before retry or body decoding. The observer
    /// should return promptly and must not panic. Retention is caller-controlled.
    pub fn observe_responses(
        mut self,
        observer: impl Fn(ResponseEvent) + Send + Sync + 'static,
    ) -> Self {
        self.response_observer = Some(Arc::new(observer));
        self
    }
    pub fn new() -> Self {
        Self::default()
    }

    /// Per HTTP attempt. Does not replace the overall operation budget.
    pub fn request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = Some(timeout);
        self
    }

    /// Includes queueing, login, refresh, retry sleeps and response reads.
    /// Zero expires before any request. A raw response keeps the same deadline.
    pub fn operation_timeout(mut self, timeout: Duration) -> Self {
        self.operation_timeout = Some(timeout);
        self
    }

    /// An absolute budget shared by multiple observations or requests.
    pub fn deadline(mut self, deadline: Instant) -> Self {
        self.deadline = Some(
            self.deadline
                .map_or(deadline, |current| current.min(deadline)),
        );
        self
    }

    /// Authentication, routing and framing headers cannot be overridden. An
    /// invalid or managed header fails every request made with these options.
    pub fn header(mut self, name: &str, value: &str) -> Self {
        if let Some((name, value)) = self.invalid.record(checked_header(name, value)) {
            self.headers.insert(name, value);
        }
        self
    }

    pub(crate) fn operation(&self) -> Result<Operation> {
        self.invalid.check()?;
        if self
            .request_timeout
            .is_some_and(|timeout| timeout.is_zero())
        {
            return Err(Error::invalid("request_timeout", "must be positive"));
        }
        let relative = self
            .operation_timeout
            .map(|timeout| {
                Instant::now()
                    .checked_add(timeout)
                    .ok_or(Error::invalid("operation_timeout", "is too large"))
            })
            .transpose()?;
        Ok(Operation {
            id: next_id(),
            deadline: match (relative, self.deadline) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            },
        })
    }
}

fn checked_header(name: &str, value: &str) -> Result<(HeaderName, HeaderValue)> {
    let name = HeaderName::from_bytes(name.as_bytes())
        .map_err(|_| Error::invalid("header_name", "is not a valid header name"))?;
    if matches!(
        name.as_str(),
        "authorization"
            | "proxy-authorization"
            | "host"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "content-type"
    ) {
        return Err(Error::invalid("header_name", "is managed by the transport"));
    }
    let value = HeaderValue::from_str(value)
        .map_err(|_| Error::invalid("header_value", "is not a valid header value"))?;
    Ok((name, value))
}

impl fmt::Debug for RequestOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestOptions")
            .field("request_timeout", &self.request_timeout)
            .field("operation_timeout", &self.operation_timeout)
            .field("deadline", &self.deadline)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Operation {
    pub(crate) id: u64,
    pub(crate) deadline: Option<Instant>,
}

impl Operation {
    pub(crate) async fn run<T>(
        &self,
        future: impl Future<Output = Result<T>>,
        delivery: Delivery,
    ) -> Result<T> {
        match self.deadline {
            Some(deadline) if Instant::now() >= deadline => Err(Error::Deadline {
                delivery,
                response: None,
            }),
            Some(deadline) => tokio::time::timeout_at(deadline, future)
                .await
                .map_err(|_| Error::Deadline {
                    delivery,
                    response: None,
                })?,
            None => future.await,
        }
    }
}

/// Response headers are available before body reads. Dropping the response or
/// its stream releases the in-flight permit. All readers enforce the body cap.
pub struct HttpResponse {
    pub(crate) inner: reqwest::Response,
    pub(crate) _permit: OwnedSemaphorePermit,
    pub(crate) limit: usize,
    pub(crate) operation: Operation,
    pub(crate) request_id: u64,
    pub(crate) operation_name: &'static str,
}

impl fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpResponse")
            .field("status", &self.status())
            .finish_non_exhaustive()
    }
}

impl HttpResponse {
    pub fn request_id(&self) -> u64 {
        self.request_id
    }

    pub fn operation_id(&self) -> u64 {
        self.operation.id
    }

    pub fn operation_name(&self) -> &'static str {
        self.operation_name
    }

    pub fn status(&self) -> StatusCode {
        self.inner.status()
    }

    /// Headers can contain sensitive values. They are omitted from Debug.
    pub fn headers(&self) -> &HeaderMap {
        self.inner.headers()
    }

    pub fn metadata(&self) -> ResponseMetadata {
        ResponseMetadata {
            status: self.status(),
            headers: self.headers().clone(),
        }
    }

    async fn chunk(&mut self, received: usize) -> Result<Option<Vec<u8>>> {
        let metadata = self.metadata();
        let result = self
            .operation
            .run(
                async {
                    self.inner
                        .chunk()
                        .await
                        .map(|chunk| chunk.map(|bytes| bytes.to_vec()))
                        .map_err(|source| Error::Body {
                            response: Box::new(metadata.clone()),
                            received,
                            source: source.without_url(),
                        })
                },
                Delivery::Unknown,
            )
            .await
            .map_err(|error| match error {
                Error::Deadline { delivery, .. } => Error::Deadline {
                    delivery,
                    response: Some(Box::new(metadata)),
                },
                error => error,
            });
        #[cfg(feature = "tracing")]
        if result.is_err() {
            tracing::debug!(target: "wazuh_rs", operation = self.operation_name, operation_id = self.operation.id, request_id = self.request_id, status = self.status().as_u16(), bytes = received, "response body interrupted");
        }
        result
    }

    async fn http_error(mut self) -> Error {
        let metadata = self.metadata();
        let limit = self.limit.min(16 * 1024);
        let mut bytes = Vec::new();
        let mut body_truncated = false;
        let mut body_incomplete = false;
        let mut body_error = None;
        loop {
            match self.chunk(bytes.len()).await {
                Ok(Some(chunk)) => {
                    let remaining = limit.saturating_sub(bytes.len());
                    bytes.extend_from_slice(&chunk[..chunk.len().min(remaining)]);
                    if chunk.len() > remaining {
                        body_truncated = true;
                        break;
                    }
                }
                Ok(None) => break,
                Err(error) => {
                    body_incomplete = true;
                    body_error = Some(Box::new(error));
                    break;
                }
            }
        }
        let body = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
        #[cfg(feature = "tracing")]
        tracing::debug!(target: "wazuh_rs", operation = self.operation_name, operation_id = self.operation.id, request_id = self.request_id, status = metadata.status.as_u16(), bytes = bytes.len(), body_truncated, body_incomplete, "HTTP error response");
        Error::Http {
            status: metadata.status,
            headers: Box::new(metadata.headers),
            body,
            body_truncated,
            body_incomplete,
            body_error,
        }
    }

    /// Streams a successful body under one cumulative byte limit.
    ///
    /// A non-success status yields [`Error::Http`] instead of body chunks.
    pub fn bytes_stream(mut self) -> impl Stream<Item = Result<Vec<u8>>> + Send {
        async_stream::try_stream! {
            if !self.status().is_success() {
                Err(self.http_error().await)?;
                return;
            }

            if self.inner.content_length().is_some_and(|length| length > self.limit as u64) {
                Err(self.too_large(0))?;
            }

            let mut received = 0usize;
            while let Some(chunk) = self.chunk(received).await? {
                if chunk.len() > self.limit.saturating_sub(received) {
                    Err(self.too_large(received))?;
                }
                received += chunk.len();
                yield chunk;
            }

            #[cfg(feature = "tracing")]
            tracing::debug!(target: "wazuh_rs", operation = self.operation_name, operation_id = self.operation.id, request_id = self.request_id, status = self.status().as_u16(), bytes = received, "response body complete");
        }
    }

    fn too_large(&self, received: usize) -> Error {
        #[cfg(feature = "tracing")]
        tracing::debug!(target: "wazuh_rs", operation = self.operation_name, operation_id = self.operation.id, request_id = self.request_id, status = self.status().as_u16(), bytes = received, limit = self.limit, "response body exceeds limit");
        Error::ResponseTooLarge {
            response: Box::new(self.metadata()),
            received,
            limit: self.limit,
        }
    }

    pub async fn bytes(self) -> Result<Vec<u8>> {
        use futures_util::{StreamExt, pin_mut};
        let stream = self.bytes_stream();
        pin_mut!(stream);
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            bytes.extend_from_slice(&chunk?);
        }
        Ok(bytes)
    }

    /// Reads a bounded body as UTF-8, rejecting invalid byte sequences.
    pub async fn text(self) -> Result<String> {
        let metadata = self.metadata();
        let bytes = self.bytes().await?;
        String::from_utf8(bytes).map_err(|_| Error::Text {
            response: Box::new(metadata),
        })
    }

    /// Decodes the bounded body without interpreting manager API error codes.
    pub async fn json<T: DeserializeOwned>(self) -> Result<T> {
        self.json_with_evidence().await.map(|(value, _, _)| value)
    }

    pub(crate) async fn json_with_evidence<T: DeserializeOwned>(
        self,
    ) -> Result<(T, Vec<u8>, bool)> {
        #[cfg(feature = "tracing")]
        let (operation, operation_id, request_id) =
            (self.operation_name, self.operation.id, self.request_id);
        let metadata = self.metadata();
        let bytes = self.bytes().await?;
        let excerpt = bytes[..bytes.len().min(16 * 1024)].to_vec();
        let truncated = excerpt.len() < bytes.len();
        let value = serde_json::from_slice(&bytes).map_err(|source| {
            #[cfg(feature = "tracing")]
            tracing::debug!(target: "wazuh_rs", operation, operation_id, request_id, status = metadata.status.as_u16(), "response decode failed");
            Error::decode_with_body(source, metadata, excerpt.clone(), truncated)
        })?;
        Ok((value, excerpt, truncated))
    }
}
