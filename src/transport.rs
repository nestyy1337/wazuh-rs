use crate::{Error, Result, types::segment};
use reqwest::{
    Client, Method, StatusCode,
    header::{AUTHORIZATION, HeaderValue, RETRY_AFTER},
};
use serde_json::Value;
use std::{sync::Arc, time::Duration};
use tokio::sync::Semaphore;
use url::Url;

/// Bounded async HTTP connections. HTTPS and certificate verification are on by
/// default. HTTP must be explicitly enabled for an isolated local test server.
#[derive(Debug, Clone)]
pub struct ConnectionOptions {
    timeout: Duration,
    connect_timeout: Duration,
    max_response_bytes: usize,
    max_in_flight: usize,
    read_retries: usize,
    allow_http: bool,
    roots: Vec<Vec<u8>>,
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
}

#[derive(Clone)]
pub(crate) struct Transport {
    client: Client,
    base: Url,
    options: ConnectionOptions,
    permits: Arc<Semaphore>,
}

pub(crate) struct Response {
    pub status: StatusCode,
    pub bytes: Vec<u8>,
}

impl Response {
    pub fn json(self) -> Result<Value> {
        if !self.status.is_success() {
            let body = serde_json::from_slice(&self.bytes).unwrap_or_else(|_| {
                Value::String(String::from_utf8_lossy(&self.bytes).into_owned())
            });
            return Err(Error::Http {
                status: self.status.as_u16(),
                body,
            });
        }
        Ok(serde_json::from_slice(&self.bytes)?)
    }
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
                .extend_pairs(query.iter().map(|(k, v)| (k, v)));
        }
        Ok(url)
    }

    /// Only callers that know an operation is replay-safe may enable retries.
    pub async fn send(
        &self,
        method: Method,
        path: &[&str],
        query: &[(String, String)],
        body: Option<&Value>,
        auth: &HeaderValue,
        replay_safe: bool,
    ) -> Result<Response> {
        let url = self.url(path, query)?;
        let retries = if replay_safe {
            self.options.read_retries
        } else {
            0
        };
        for attempt in 0..=retries {
            let permit = self
                .permits
                .acquire()
                .await
                .map_err(|_| Error::Protocol("connection pool closed"))?;
            let mut request = self
                .client
                .request(method.clone(), url.clone())
                .header(AUTHORIZATION, auth.clone());
            if let Some(body) = body {
                request = request.json(body);
            }
            let mut response = match request.send().await {
                Ok(response) => response,
                Err(error) if attempt < retries && (error.is_connect() || error.is_timeout()) => {
                    drop(permit);
                    tokio::time::sleep(Duration::from_millis(100 * (1 << attempt))).await;
                    continue;
                }
                Err(error) => return Err(Error::transport(error)),
            };
            let status = response.status();
            let retry_delay = match response.headers().get(RETRY_AFTER) {
                None => Duration::from_millis(100 * (1 << attempt)),
                Some(value) => value
                    .to_str()
                    .ok()
                    .and_then(|value| {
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
                    })
                    .unwrap_or(Duration::MAX),
            };
            if attempt < retries
                && matches!(status.as_u16(), 429 | 502 | 503 | 504)
                && retry_delay <= Duration::from_secs(5)
            {
                drop(response);
                drop(permit);
                tokio::time::sleep(retry_delay).await;
                continue;
            }
            if response
                .content_length()
                .is_some_and(|n| n > self.options.max_response_bytes as u64)
            {
                return Err(Error::ResponseTooLarge);
            }
            let mut bytes = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(Error::transport)? {
                if chunk.len() > self.options.max_response_bytes.saturating_sub(bytes.len()) {
                    return Err(Error::ResponseTooLarge);
                }
                bytes.extend_from_slice(&chunk);
            }
            return Ok(Response { status, bytes });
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
