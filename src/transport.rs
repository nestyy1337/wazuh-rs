use crate::{
    Error, Result, SecretString,
    error::{Delivery, retry_after},
    http::{HttpResponse, Operation, RequestBody, RequestOptions},
    types::segment,
};
use reqwest::{
    Client, Method,
    header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue, RETRY_AFTER},
};
use serde_json::Value;
use std::{sync::Arc, time::Duration};
use tokio::sync::Semaphore;
use url::Url;

/// Bounded async connections. HTTPS and certificate verification are enabled
/// unless HTTP is explicitly allowed for an isolated local test server.
#[derive(Debug, Clone)]
pub struct ConnectionOptions {
    timeout: Duration,
    connect_timeout: Duration,
    max_response_bytes: usize,
    max_in_flight: usize,
    read_retries: usize,
    allow_http: bool,
    roots: Vec<Vec<u8>>,
    proxy: Proxy,
}

#[derive(Debug, Clone, Default)]
enum Proxy {
    #[default]
    System,
    Disabled,
    Explicit(SecretString),
}

impl Default for ConnectionOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(30),
            connect_timeout: Duration::from_secs(5),
            max_response_bytes: 8 * 1024 * 1024,
            max_in_flight: 16,
            read_retries: 2,
            allow_http: false,
            roots: Vec::new(),
            proxy: Proxy::System,
        }
    }
}

impl ConnectionOptions {
    pub fn timeout(mut self, value: Duration) -> Self {
        self.timeout = value;
        self
    }
    pub fn connect_timeout(mut self, value: Duration) -> Self {
        self.connect_timeout = value;
        self
    }
    pub fn max_response_bytes(mut self, value: usize) -> Self {
        self.max_response_bytes = value;
        self
    }
    pub fn max_in_flight(mut self, value: usize) -> Self {
        self.max_in_flight = value;
        self
    }
    pub fn read_retries(mut self, value: usize) -> Self {
        self.read_retries = value;
        self
    }
    pub fn allow_http(mut self, value: bool) -> Self {
        self.allow_http = value;
        self
    }
    pub fn root_certificate_pem(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.roots.push(pem.into());
        self
    }

    pub fn proxy(mut self, url: impl Into<String>) -> Self {
        self.proxy = Proxy::Explicit(SecretString::new(url));
        self
    }
    pub fn no_proxy(mut self) -> Self {
        self.proxy = Proxy::Disabled;
        self
    }
}

#[derive(Clone)]
pub(crate) struct Transport {
    client: Client,
    base: Url,
    options: ConnectionOptions,
    permits: Arc<Semaphore>,
}

impl Transport {
    pub fn new(base: &str, options: ConnectionOptions) -> Result<Self> {
        let mut base = Url::parse(base).map_err(|_| Error::InvalidInput("invalid base URL"))?;
        if !base.username().is_empty()
            || base.password().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
        {
            return Err(Error::InvalidInput(
                "base URL cannot contain credentials, query or fragment",
            ));
        }
        if base.host_str().is_none()
            || !(base.scheme() == "https" || options.allow_http && base.scheme() == "http")
        {
            return Err(Error::InvalidInput(
                "HTTPS is required unless HTTP is explicitly enabled",
            ));
        }
        if options.max_in_flight == 0
            || options.max_response_bytes == 0
            || options.timeout.is_zero()
            || options.connect_timeout.is_zero()
            || options.read_retries > 5
        {
            return Err(Error::InvalidInput(
                "connection limits must be positive and read retries at most 5",
            ));
        }
        if !base.path().ends_with('/') {
            base.set_path(&format!("{}/", base.path()));
        }

        let mut builder = Client::builder()
            .timeout(options.timeout)
            .connect_timeout(options.connect_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .https_only(!options.allow_http)
            .user_agent(concat!("wazuh-rs/", env!("CARGO_PKG_VERSION")));
        match &options.proxy {
            Proxy::System => {}
            Proxy::Disabled => {
                builder = builder.no_proxy();
            }
            Proxy::Explicit(secret) => {
                let proxy = Url::parse(secret.expose_secret())
                    .map_err(|_| Error::InvalidInput("invalid proxy URL"))?;
                if !matches!(proxy.scheme(), "http" | "https")
                    || proxy.host_str().is_none()
                    || proxy.query().is_some()
                    || proxy.fragment().is_some()
                {
                    return Err(Error::InvalidInput("invalid proxy URL"));
                }
                builder = builder
                    .no_proxy()
                    .proxy(reqwest::Proxy::all(proxy).map_err(Error::transport)?);
            }
        }
        for pem in &options.roots {
            let certificates =
                reqwest::Certificate::from_pem_bundle(pem).map_err(Error::transport)?;
            if certificates.is_empty() {
                return Err(Error::InvalidInput("empty CA certificate bundle"));
            }
            for cert in certificates {
                builder = builder.add_root_certificate(cert);
            }
        }
        let client = builder.build().map_err(Error::transport)?;
        let permits = Arc::new(Semaphore::new(options.max_in_flight));
        Ok(Self {
            client,
            base,
            options,
            permits,
        })
    }

    fn url(&self, path: &[&str], query: &[(String, String)]) -> Result<Url> {
        let mut url = self.base.clone();
        {
            let mut segments = url
                .path_segments_mut()
                .map_err(|_| Error::InvalidInput("base URL cannot contain path segments"))?;
            segments.pop_if_empty();
            for part in path {
                segment(part)?;
                segments.push(part);
            }
        }
        if !query.is_empty() {
            url.query_pairs_mut()
                .extend_pairs(query.iter().map(|(key, value)| (key, value)));
        }
        Ok(url)
    }

    pub(crate) fn validate(
        &self,
        path: &[&str],
        query: &[(String, String)],
        body: Option<RequestBody<'_>>,
    ) -> Result<()> {
        self.url(path, query)?;
        if let Some(body) = body {
            body.validate()?;
        }
        Ok(())
    }

    /// Only callers that know an operation is replay-safe may enable retries.
    #[allow(clippy::too_many_arguments)]
    pub async fn send(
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
        self.validate(path, query, body)?;
        let url = self.url(path, query)?;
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
                            .map_err(|_| Error::Protocol("connection pool closed"))
                    },
                    delivery,
                )
                .await?;

            let mut request = self
                .client
                .request(method.clone(), url.clone())
                .headers(request_options.headers.clone())
                .header(AUTHORIZATION, auth.clone());
            if let Some(timeout) = request_options.request_timeout {
                request = request.timeout(timeout);
            }
            if let Some(body) = body {
                request = match body {
                    RequestBody::Json(value) => request.json(value),
                    RequestBody::Bytes {
                        bytes,
                        content_type,
                    } => request
                        .header(CONTENT_TYPE, content_type)
                        .body(bytes.to_vec()),
                };
            }
            #[cfg(feature = "tracing")]
            let started = std::time::Instant::now();
            let response = operation
                .run(
                    async { request.send().await.map_err(Error::transport) },
                    Delivery::Unknown,
                )
                .await;
            #[cfg(feature = "tracing")]
            tracing::debug!(target: "wazuh_rs", method = method.as_str(), attempt, status = response.as_ref().ok().map(|r| r.status().as_u16()), elapsed_ms = started.elapsed().as_millis() as u64, failed = response.is_err(), "HTTP attempt");
            let response = match response {
                Ok(response) => response,
                Err(Error::Transport { source, .. })
                    if attempt < retries && (source.is_connect() || source.is_timeout()) =>
                {
                    drop(permit);
                    operation
                        .run(
                            async {
                                tokio::time::sleep(Duration::from_millis(100 * (1 << attempt)))
                                    .await;
                                Ok(())
                            },
                            Delivery::Unknown,
                        )
                        .await?;
                    continue;
                }
                Err(error) => return Err(error),
            };
            let delay = if response.headers().contains_key(RETRY_AFTER) {
                retry_after(response.headers()).unwrap_or(Duration::MAX)
            } else {
                Duration::from_millis(100 * (1 << attempt))
            };
            if attempt < retries
                && matches!(response.status().as_u16(), 429 | 502 | 503 | 504)
                && delay <= Duration::from_secs(5)
            {
                drop(response);
                drop(permit);
                operation
                    .run(
                        async {
                            tokio::time::sleep(delay).await;
                            Ok(())
                        },
                        Delivery::Unknown,
                    )
                    .await?;
                continue;
            }
            return Ok(HttpResponse {
                inner: response,
                _permit: permit,
                limit: self.options.max_response_bytes,
                operation,
            });
        }
        unreachable!("the final attempt always returns")
    }
}

pub(crate) fn bearer(value: &str) -> Result<HeaderValue> {
    if value.is_empty() {
        return Err(Error::InvalidInput("empty bearer token"));
    }
    let mut value = HeaderValue::from_str(&format!("Bearer {value}"))
        .map_err(|_| Error::InvalidInput("invalid bearer token"))?;
    value.set_sensitive(true);
    Ok(value)
}

pub(crate) fn basic(username: &str, password: &str) -> Result<HeaderValue> {
    use base64::Engine;
    if username.is_empty() || username.contains(':') {
        return Err(Error::InvalidInput("invalid basic-auth username"));
    }
    let encoded =
        base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"));
    let mut value = HeaderValue::from_str(&format!("Basic {encoded}"))
        .map_err(|_| Error::InvalidInput("invalid basic credentials"))?;
    value.set_sensitive(true);
    Ok(value)
}

pub(crate) struct JsonResponse {
    pub value: Value,
    pub metadata: crate::error::ResponseMetadata,
}

impl JsonResponse {
    pub async fn read(response: HttpResponse) -> Result<Self> {
        let metadata = response.metadata();
        let value = response.json().await?;
        Ok(Self { value, metadata })
    }

    pub fn decode<T: serde::de::DeserializeOwned>(self) -> Result<T> {
        serde_json::from_value(self.value).map_err(|error| Error::decode(error, self.metadata))
    }
}
