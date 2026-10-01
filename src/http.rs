//! Same-origin raw requests and bounded response readers.

use crate::{
    Error, Result,
    error::{Delivery, ResponseMetadata},
};
use futures_core::Stream;
use reqwest::{
    StatusCode,
    header::{HeaderMap, HeaderName, HeaderValue},
};
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::{fmt, future::Future, time::Duration};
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
            return Err(Error::InvalidInput("invalid content type"));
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
pub struct RequestOptions {
    pub(crate) headers: HeaderMap,
    pub(crate) request_timeout: Option<Duration>,
    operation_timeout: Option<Duration>,
    deadline: Option<Instant>,
}

impl RequestOptions {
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

    /// Authentication, routing and framing headers cannot be overridden.
    pub fn header(mut self, name: &str, value: &str) -> Result<Self> {
        let name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| Error::InvalidInput("invalid header name"))?;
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
            return Err(Error::InvalidInput("header is managed by the transport"));
        }
        let value = HeaderValue::from_str(value)
            .map_err(|_| Error::InvalidInput("invalid header value"))?;
        self.headers.insert(name, value);
        Ok(self)
    }

    pub(crate) fn operation(&self) -> Result<Operation> {
        if self
            .request_timeout
            .is_some_and(|timeout| timeout.is_zero())
        {
            return Err(Error::InvalidInput("request timeout must be positive"));
        }
        let relative = self
            .operation_timeout
            .map(|timeout| {
                Instant::now()
                    .checked_add(timeout)
                    .ok_or(Error::InvalidInput("operation timeout is too large"))
            })
            .transpose()?;
        Ok(Operation {
            deadline: match (relative, self.deadline) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            },
        })
    }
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
}

impl fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpResponse")
            .field("status", &self.status())
            .finish_non_exhaustive()
    }
}

impl HttpResponse {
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
            tracing::debug!(target: "wazuh_rs", status = self.status().as_u16(), bytes = received, "response body interrupted");
        }
        result
    }

    async fn http_error(mut self) -> Error {
        let metadata = self.metadata();
        let limit = self.limit.min(16 * 1024);
        let mut bytes = Vec::new();
        let mut body_truncated = false;
        let mut body_incomplete = false;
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
                Err(_) => {
                    body_incomplete = true;
                    break;
                }
            }
        }
        let body = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
        #[cfg(feature = "tracing")]
        tracing::debug!(target: "wazuh_rs", status = metadata.status.as_u16(), bytes = bytes.len(), body_truncated, body_incomplete, "HTTP error response");
        Error::Http {
            status: metadata.status.as_u16(),
            headers: Box::new(metadata.headers),
            body,
            body_truncated,
            body_incomplete,
        }
    }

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
            tracing::debug!(target: "wazuh_rs", status = self.status().as_u16(), bytes = received, "response body complete");
        }
    }

    fn too_large(&self, received: usize) -> Error {
        #[cfg(feature = "tracing")]
        tracing::debug!(target: "wazuh_rs", status = self.status().as_u16(), bytes = received, limit = self.limit, "response body exceeds limit");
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

    pub async fn text(self) -> Result<String> {
        let metadata = self.metadata();
        let bytes = self.bytes().await?;
        String::from_utf8(bytes).map_err(|_| Error::Text {
            response: Box::new(metadata),
        })
    }

    pub async fn json<T: DeserializeOwned>(self) -> Result<T> {
        let metadata = self.metadata();
        let bytes = self.bytes().await?;
        serde_json::from_slice(&bytes).map_err(|source| {
            #[cfg(feature = "tracing")]
            tracing::debug!(target: "wazuh_rs", status = metadata.status.as_u16(), "response decode failed");
            Error::decode(source, metadata)
        })
    }
}
