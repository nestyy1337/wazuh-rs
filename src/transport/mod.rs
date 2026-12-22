//! Shared HTTP transport. Clients supply static route labels and decide which reads can be replayed.

mod connection;
pub mod http;

pub use connection::ConnectionOptions;

use crate::{
    Error, Result,
    error::{Delivery, retry_after},
};
use http::{HttpResponse, Operation, RequestBody, RequestOptions, ResponseEvent, next_id};
use reqwest::{
    Client, Method,
    header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue, RETRY_AFTER},
};
use serde_json::Value;
use std::{sync::Arc, time::Duration};
use tokio::sync::Semaphore;
use url::Url;

pub(crate) fn segment(field: &'static str, value: &str) -> Result<()> {
    if value.is_empty()
        || value == "."
        || value == ".."
        || value.contains(['/', '\\', '%', '?', '#'])
        || value.chars().any(char::is_control)
    {
        return Err(Error::invalid(field, "is not a valid path segment"));
    }
    Ok(())
}

#[derive(Clone)]
pub(crate) struct Transport {
    client: Client,
    base: Url,
    options: ConnectionOptions,
    permits: Arc<Semaphore>,
    operation_name: fn(&[&str]) -> &'static str,
}

impl Transport {
    pub(crate) fn base(&self) -> &str {
        self.base.as_str()
    }

    pub(crate) fn validate(
        &self,
        path: &[&str],
        query: &[(String, String)],
        body: Option<RequestBody<'_>>,
    ) -> Result<Url> {
        let mut url = self.base.clone();
        {
            let mut segments = url
                .path_segments_mut()
                .map_err(|()| Error::invalid("base_url", "cannot be used as a base for paths"))?;
            segments.pop_if_empty();
            for part in path {
                segment("path", part)?;
                segments.push(part);
            }
        }

        if !query.is_empty() {
            url.query_pairs_mut()
                .extend_pairs(query.iter().map(|(key, value)| (key, value)));
        }

        if let Some(body) = body {
            body.validate()?;
        }
        Ok(url)
    }

    /// Only callers that know an operation is replay-safe may enable retries.
    #[expect(
        clippy::too_many_arguments,
        reason = "the request parts and the per-client authentication and options"
    )]
    pub(crate) async fn send(
        &self,
        method: Method,
        path: &[&str],
        query: &[(String, String)],
        body: Option<RequestBody<'_>>,
        auth: &HeaderValue,
        replay_safe: bool,
        request_options: &RequestOptions,
        operation: Operation,
    ) -> Result<HttpResponse> {
        let url = self.validate(path, query, body)?;
        let operation_name = (self.operation_name)(path);
        let retries = if replay_safe {
            self.options.read_retries
        } else {
            0
        };

        for attempt in 0..=retries {
            let delivery = if attempt == 0 {
                Delivery::NotSent
            } else {
                Delivery::Unknown
            };
            let permit = operation
                .run(
                    async {
                        self.permits
                            .clone()
                            .acquire_owned()
                            .await
                            .map_err(|_| Error::protocol("connection pool closed"))
                    },
                    delivery,
                )
                .await?;

            let request = self.request(&method, &url, body, auth, request_options);
            #[cfg(feature = "tracing")]
            let started = std::time::Instant::now();
            let request_id = next_id();
            let response = operation
                .run(
                    async { request.send().await.map_err(Error::transport) },
                    Delivery::Unknown,
                )
                .await;
            #[cfg(feature = "tracing")]
            tracing::debug!(target: "wazuh_rs", operation = operation_name, operation_id = operation.id, request_id, method = method.as_str(), attempt, status = response.as_ref().ok().map(|r| r.status().as_u16()), elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX), failed = response.is_err(), "HTTP attempt");

            let response = match response {
                Ok(response) => response,
                // Covers failed connections, timeouts and connections that the
                // server closed before answering. Only replay-safe reads get here.
                Err(Error::Transport { source, .. })
                    if attempt < retries && source.is_request() =>
                {
                    drop(permit);
                    backoff(operation, Duration::from_millis(100 * (1 << attempt))).await?;
                    continue;
                }
                Err(error) => return Err(error),
            };

            let delay = if response.headers().contains_key(RETRY_AFTER) {
                retry_after(response.headers()).unwrap_or(Duration::MAX)
            } else {
                Duration::from_millis(100 * (1 << attempt))
            };

            if let Some(observer) = &request_options.response_observer {
                observer(ResponseEvent {
                    operation_id: operation.id,
                    request_id,
                    operation: operation_name,
                    method: method.clone(),
                    attempt,
                    response: crate::error::ResponseMetadata {
                        status: response.status(),
                        headers: response.headers().clone(),
                    },
                });
            }

            if attempt < retries
                && matches!(response.status().as_u16(), 429 | 502 | 503 | 504)
                && delay <= Duration::from_secs(5)
            {
                drop(response);
                drop(permit);
                backoff(operation, delay).await?;
                continue;
            }

            return Ok(HttpResponse {
                inner: response,
                _permit: permit,
                limit: self.options.max_response_bytes,
                operation,
                request_id,
                operation_name,
            });
        }
        unreachable!("the final attempt always returns")
    }

    fn request(
        &self,
        method: &Method,
        url: &Url,
        body: Option<RequestBody<'_>>,
        auth: &HeaderValue,
        options: &RequestOptions,
    ) -> reqwest::RequestBuilder {
        let mut request = self
            .client
            .request(method.clone(), url.clone())
            .headers(options.headers.clone())
            .header(AUTHORIZATION, auth.clone());
        if let Some(timeout) = options.request_timeout {
            request = request.timeout(timeout);
        }
        match body {
            Some(RequestBody::Json(value)) => request.json(value),
            Some(RequestBody::Bytes {
                bytes,
                content_type,
            }) => request
                .header(CONTENT_TYPE, content_type)
                .body(bytes.to_vec()),
            None => request,
        }
    }
}

/// Waits before a retry, within the operation deadline.
async fn backoff(operation: Operation, delay: Duration) -> Result<()> {
    operation
        .run(
            async {
                tokio::time::sleep(delay).await;
                Ok(())
            },
            Delivery::Unknown,
        )
        .await
}

pub(crate) fn bearer(value: &str) -> Result<HeaderValue> {
    if value.is_empty() {
        return Err(Error::invalid("token", "cannot be empty"));
    }
    let mut value = HeaderValue::from_str(&format!("Bearer {value}"))
        .map_err(|_| Error::invalid("token", "is not a valid header value"))?;
    value.set_sensitive(true);
    Ok(value)
}

pub(crate) fn basic(username: &str, password: &str) -> Result<HeaderValue> {
    use base64::Engine;
    if username.is_empty() || username.contains(':') {
        return Err(Error::invalid(
            "username",
            "cannot be empty or contain a colon",
        ));
    }
    let encoded =
        base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"));
    let mut value = HeaderValue::from_str(&format!("Basic {encoded}"))
        .map_err(|_| Error::invalid("password", "is not a valid header value"))?;
    value.set_sensitive(true);
    Ok(value)
}

pub(crate) struct JsonResponse {
    pub value: Value,
    pub metadata: crate::error::ResponseMetadata,
    pub excerpt: Vec<u8>,
    pub truncated: bool,
}

impl JsonResponse {
    pub(crate) async fn read(response: HttpResponse) -> Result<Self> {
        let metadata = response.metadata();
        let (value, excerpt, truncated) = response.json_with_evidence().await?;
        Ok(Self {
            value,
            metadata,
            excerpt,
            truncated,
        })
    }

    pub(crate) fn decode<T: serde::de::DeserializeOwned>(self) -> Result<T> {
        serde_json::from_value(self.value).map_err(|error| {
            Error::decode_with_body(error, self.metadata, self.excerpt, self.truncated)
        })
    }
}

/// Match static operation names against typed contract templates, including
/// routes where callers provide path parameters.
#[cfg(test)]
pub(crate) fn assert_operation_names(manifest: &str, operation_name: fn(&[&str]) -> &'static str) {
    let mut mismatches = Vec::new();
    let manifest: Value = serde_json::from_str(manifest).unwrap();
    for route in manifest["typed"].as_object().unwrap().keys() {
        let template = route.split_once(' ').unwrap().1;
        let path: Vec<&str> = template
            .split('/')
            .filter(|part| !part.is_empty())
            .map(|part| {
                if part.starts_with('{') {
                    "sample"
                } else {
                    part
                }
            })
            .collect();
        let name = operation_name(&path);
        if name != template {
            mismatches.push(format!("{route} -> {name}"));
        }
    }
    assert!(mismatches.is_empty(), "{mismatches:#?}");
}
