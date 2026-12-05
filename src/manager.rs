//! Manager API client, authentication and shared request plumbing.

use crate::{
    Acknowledgement, Batch, ConnectionOptions, Error, HttpResponse, Query, RequestBody,
    RequestOptions, Result, SecretString,
    error::Delivery,
    http::Operation,
    transport::{JsonResponse, Transport, basic, bearer},
};
use base64::Engine;
use futures_core::Stream;
use reqwest::{Method, StatusCode, header::HeaderValue};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::{collections::BTreeMap, fmt, sync::Arc};
use tokio::sync::Mutex;

#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum ManagerAuth {
    Credentials {
        username: String,
        password: SecretString,
    },
    Bearer(SecretString),
}

impl ManagerAuth {
    pub fn credentials(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self::Credentials {
            username: username.into(),
            password: SecretString::new(password),
        }
    }
    pub fn bearer(token: impl Into<String>) -> Self {
        Self::Bearer(SecretString::new(token))
    }
}

#[derive(Clone)]
pub struct ManagerClient(Arc<Inner>, RequestOptions);

impl fmt::Debug for ManagerClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManagerClient")
            .field("base", &self.0.transport.base())
            .field("options", &self.1)
            .finish_non_exhaustive()
    }
}

struct Inner {
    transport: Transport,
    auth: ManagerAuth,
    token: Mutex<Option<Token>>,
}

struct Token {
    header: HeaderValue,
    generation: u64,
    expires_at: Option<i64>,
}

#[must_use]
pub struct ManagerBuilder {
    base: String,
    auth: ManagerAuth,
    connection: ConnectionOptions,
}

/// Omits the base URL, which is not validated until `build`.
impl fmt::Debug for ManagerBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManagerBuilder")
            .field("auth", &self.auth)
            .field("connection", &self.connection)
            .finish_non_exhaustive()
    }
}

impl ManagerBuilder {
    pub fn connection(mut self, connection: ConnectionOptions) -> Self {
        self.connection = connection;
        self
    }
    pub fn build(self) -> Result<ManagerClient> {
        match &self.auth {
            ManagerAuth::Credentials { username, password } => {
                basic(username, password.expose_secret())?;
            }
            ManagerAuth::Bearer(secret) => {
                bearer(secret.expose_secret())?;
            }
        }
        Ok(ManagerClient(
            Arc::new(Inner {
                transport: Transport::new(&self.base, self.connection)?,
                auth: self.auth,
                token: Mutex::new(None),
            }),
            RequestOptions::default(),
        ))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ManagerInfo {
    pub api_version: String,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl ManagerClient {
    pub fn builder(base: impl Into<String>, auth: ManagerAuth) -> ManagerBuilder {
        ManagerBuilder {
            base: base.into(),
            auth,
            connection: ConnectionOptions::default(),
        }
    }
    pub fn new(base: impl Into<String>, auth: ManagerAuth) -> Result<Self> {
        Self::builder(base, auth).build()
    }

    /// Shares credentials, JWT cache and connection limits, without changing
    /// request options on this client or any other clone.
    #[must_use]
    pub fn with_request_options(&self, options: RequestOptions) -> Self {
        Self(self.0.clone(), options)
    }

    pub(crate) fn with_deadline(&self, deadline: tokio::time::Instant) -> Self {
        Self(self.0.clone(), self.1.clone().deadline(deadline))
    }

    /// Reads the actual server identity without declaring version support.
    pub async fn info(&self) -> Result<ManagerInfo> {
        self.data(Method::GET, &[], &[], None).await
    }

    /// Inspect the server before using the typed 4.14.x operations. Raw requests
    /// remain available for explicitly handling other versions.
    pub async fn check_compatibility(&self) -> Result<ManagerInfo> {
        let info = self.info().await?;
        let version = info.api_version.trim_start_matches('v');
        if !version.starts_with("4.14.") {
            return Err(Error::UnsupportedVersion {
                version: info.api_version,
            });
        }
        Ok(info)
    }

    pub fn agents(&self) -> crate::agents::Agents<'_> {
        crate::agents::Agents(self)
    }
    pub fn inventory(&self) -> crate::inventory::Inventory<'_> {
        crate::inventory::Inventory(self)
    }
    pub fn fim(&self) -> crate::fim::Fim<'_> {
        crate::fim::Fim(self)
    }
    pub fn sca(&self) -> crate::sca::Sca<'_> {
        crate::sca::Sca(self)
    }
    pub fn response(&self) -> crate::response::ActiveResponse<'_> {
        crate::response::ActiveResponse(self)
    }
    pub fn detection(&self) -> crate::detection::Detection<'_> {
        crate::detection::Detection(self)
    }
    pub fn health(&self) -> crate::health::Health<'_> {
        crate::health::Health(self)
    }

    pub fn configuration(&self) -> crate::configuration::Configuration<'_> {
        crate::configuration::Configuration(self)
    }

    pub fn content(&self, kind: crate::content::ContentKind) -> crate::content::ContentFiles<'_> {
        crate::content::ContentFiles::new(self, kind)
    }

    pub fn upgrades(&self) -> crate::tasks::Upgrades<'_> {
        crate::tasks::Upgrades(self)
    }
    pub fn tasks(&self) -> crate::tasks::Tasks<'_> {
        crate::tasks::Tasks(self)
    }

    pub fn security(&self) -> crate::security::Security<'_> {
        crate::security::Security(self)
    }

    pub fn rootcheck(&self) -> crate::rootcheck::Rootcheck<'_> {
        crate::rootcheck::Rootcheck(self)
    }

    pub fn mitre(&self) -> crate::mitre::Mitre<'_> {
        crate::mitre::Mitre(self)
    }

    async fn token(
        &self,
        rejected: Option<u64>,
        operation: Operation,
    ) -> Result<(HeaderValue, u64)> {
        if let ManagerAuth::Bearer(secret) = &self.0.auth {
            return Ok((bearer(secret.expose_secret())?, 0));
        }
        let mut cached = self.0.token.lock().await;
        if let Some(token) = cached.as_ref() {
            let fresh = token
                .expires_at
                .is_none_or(|exp| exp > jiff::Timestamp::now().as_second() + 30);
            if fresh && rejected != Some(token.generation) {
                return Ok((token.header.clone(), token.generation));
            }
        }
        let ManagerAuth::Credentials { username, password } = &self.0.auth else {
            unreachable!()
        };
        let auth = basic(username, password.expose_secret())?;
        let response = self
            .0
            .transport
            .send(
                Method::POST,
                &["security", "user", "authenticate"],
                &[],
                None,
                &auth,
                false,
                &self.1,
                operation,
            )
            .await?;
        let body = JsonResponse::read(response).await?;
        api_code(&body.value, &body.metadata)?;
        let secret = body
            .value
            .pointer("/data/token")
            .and_then(Value::as_str)
            .filter(|t| !t.is_empty())
            .ok_or_else(|| {
                Error::response_protocol(
                    "authentication response has no token",
                    body.metadata.clone(),
                )
            })?;
        let header = bearer(secret)?;
        let expires_at = secret
            .split('.')
            .nth(1)
            .and_then(|part| {
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(part)
                    .ok()
            })
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .and_then(|claims| claims.get("exp").and_then(Value::as_i64));
        let generation = cached.as_ref().map_or(1, |token| token.generation + 1);
        *cached = Some(Token {
            header: header.clone(),
            generation,
            expires_at,
        });
        Ok((header, generation))
    }

    /// Same-origin JSON escape hatch. `path` contains unescaped path segments.
    /// GET/HEAD can retry transient HTTP failures. Mutations can only be retried
    /// after an explicit 401, once, using a newly authenticated token.
    /// Wazuh's JSON `error` field is preserved for the caller to interpret.
    pub async fn raw_json(
        &self,
        method: Method,
        path: &[&str],
        query: &[(String, String)],
        body: Option<&Value>,
    ) -> Result<Value> {
        self.raw(method, path, query, body.map(RequestBody::Json))
            .await?
            .json()
            .await
    }

    /// Same-origin raw content. Headers are available before reading the body;
    /// non-success responses become errors when a body reader is called.
    pub async fn raw(
        &self,
        method: Method,
        path: &[&str],
        query: &[(String, String)],
        body: Option<RequestBody<'_>>,
    ) -> Result<HttpResponse> {
        self.0.transport.validate(path, query, body)?;
        let operation = self.1.operation()?;
        let (header, generation) = operation
            .run(self.token(None, operation), Delivery::NotSent)
            .await?;
        let replay_safe = method == Method::GET || method == Method::HEAD;
        let response = self
            .0
            .transport
            .send(
                method.clone(),
                path,
                query,
                body,
                &header,
                replay_safe,
                &self.1,
                operation,
            )
            .await?;
        if response.status() == StatusCode::UNAUTHORIZED
            && matches!(self.0.auth, ManagerAuth::Credentials { .. })
        {
            drop(response);
            let (header, _) = operation
                .run(self.token(Some(generation), operation), Delivery::NotSent)
                .await?;
            return self
                .0
                .transport
                .send(
                    method,
                    path,
                    query,
                    body,
                    &header,
                    replay_safe,
                    &self.1,
                    operation,
                )
                .await;
        }
        Ok(response)
    }

    async fn response_json(
        &self,
        method: Method,
        path: &[&str],
        query: &[(String, String)],
        body: Option<RequestBody<'_>>,
    ) -> Result<JsonResponse> {
        JsonResponse::read(self.raw(method, path, query, body).await?).await
    }

    pub(crate) async fn data<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &[&str],
        query: &[(String, String)],
        body: Option<&Value>,
    ) -> Result<T> {
        let response = self
            .response_json(method, path, query, body.map(RequestBody::Json))
            .await?;
        api_code(&response.value, &response.metadata)?;
        serde_json::from_value(response.value.get("data").cloned().ok_or_else(|| {
            Error::response_protocol("missing response data", response.metadata.clone())
        })?)
        .map_err(|error| {
            Error::decode_with_body(
                error,
                response.metadata,
                response.excerpt,
                response.truncated,
            )
        })
    }

    pub(crate) async fn batch<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &[&str],
        query: &[(String, String)],
        body: Option<&Value>,
    ) -> Result<Batch<T>> {
        self.batch_body(method, path, query, body.map(RequestBody::Json))
            .await
    }

    pub(crate) async fn batch_body<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &[&str],
        query: &[(String, String)],
        body: Option<RequestBody<'_>>,
    ) -> Result<Batch<T>> {
        let response = self.response_json(method, path, query, body).await?;
        let excerpt = response.excerpt;
        let truncated = response.truncated;
        let metadata = response.metadata;
        let response = response.value;
        let code = response
            .get("error")
            .and_then(Value::as_u64)
            .ok_or_else(|| {
                Error::response_protocol("missing API outcome code", metadata.clone())
            })?;
        if code > 2 || (code != 0 && response.get("data").is_none()) {
            return Err(Error::Api {
                code,
                details: response,
                response: Box::new(metadata),
            });
        }
        let mut batch: Batch<T> = serde_json::from_value(
            response
                .get("data")
                .cloned()
                .ok_or_else(|| Error::response_protocol("missing batch data", metadata.clone()))?,
        )
        .map_err(|error| Error::decode_with_body(error, metadata.clone(), excerpt, truncated))?;
        batch.error = code;
        batch.message = response
            .get("message")
            .and_then(Value::as_str)
            .map(str::to_owned);
        if code != 0 && batch.total_failed_items == 0 && batch.failed_items.is_empty() {
            return Err(Error::Api {
                code,
                details: response,
                response: Box::new(metadata),
            });
        }
        Ok(batch)
    }

    /// Lazily fetch pages, preserving every page's partial-failure metadata.
    /// A partial/failed batch is yielded once and ends the stream.
    pub fn pages<T: DeserializeOwned + Send + 'static>(
        &self,
        path: Vec<String>,
        query: Query,
    ) -> impl Stream<Item = Result<Batch<T>>> + Send + 'static {
        self.page_stream(path, query, None)
    }

    /// Yields `PageLimit` after the last allowed page if more items remain.
    /// A zero bound sends nothing. Partial batches remain intact and terminate.
    pub fn bounded_pages<T: DeserializeOwned + Send + 'static>(
        &self,
        path: Vec<String>,
        query: Query,
        max_pages: usize,
    ) -> impl Stream<Item = Result<Batch<T>>> + Send + 'static {
        self.page_stream(path, query, Some(max_pages))
    }

    pub fn items<T: DeserializeOwned + Send + 'static>(
        &self,
        path: Vec<String>,
        query: Query,
    ) -> impl Stream<Item = Result<T>> + Send + 'static {
        crate::pagination::items(self.pages(path, query))
    }

    pub fn bounded_items<T: DeserializeOwned + Send + 'static>(
        &self,
        path: Vec<String>,
        query: Query,
        max_pages: usize,
    ) -> impl Stream<Item = Result<T>> + Send + 'static {
        crate::pagination::items(self.bounded_pages(path, query, max_pages))
    }

    fn page_stream<T: DeserializeOwned + Send + 'static>(
        &self,
        path: Vec<String>,
        mut query: Query,
        max_pages: Option<usize>,
    ) -> impl Stream<Item = Result<Batch<T>>> + Send + 'static {
        let client = self.clone();
        async_stream::try_stream! {
            let mut pages = 0usize;
            loop {
                if max_pages.is_some_and(|max| pages >= max) {
                    Err(Error::PageLimit { pages })?;
                }

                let parts: Vec<_> = path.iter().map(String::as_str).collect();
                let batch = client.batch::<T>(Method::GET, &parts, &query.params()?, None).await?;
                let count = batch.affected_items.len();
                let more = batch.is_success() && batch.has_more(query.offset);
                if more && count == 0 {
                    Err(Error::protocol("pagination made no progress"))?;
                }
                query.offset = query.offset.checked_add(count).ok_or(Error::protocol("pagination offset overflow"))?;
                pages += 1;
                yield batch;
                if !more {
                    break;
                }
            }
        }
    }

    pub(crate) async fn acknowledged(
        &self,
        method: Method,
        path: &[&str],
        query: &[(String, String)],
        body: Option<&Value>,
    ) -> Result<Acknowledgement> {
        self.acknowledged_body(method, path, query, body.map(RequestBody::Json))
            .await
    }

    pub(crate) async fn acknowledged_body(
        &self,
        method: Method,
        path: &[&str],
        query: &[(String, String)],
        body: Option<RequestBody<'_>>,
    ) -> Result<Acknowledgement> {
        let mut response = self.response_json(method, path, query, body).await?;
        api_code(&response.value, &response.metadata)?;
        if let Some(object) = response.value.as_object_mut() {
            object.remove("error");
        }
        serde_json::from_value(response.value).map_err(|error| {
            Error::decode_with_body(
                error,
                response.metadata,
                response.excerpt,
                response.truncated,
            )
        })
    }
}

fn api_code(response: &Value, metadata: &crate::error::ResponseMetadata) -> Result<()> {
    let code = response
        .get("error")
        .and_then(Value::as_u64)
        .ok_or_else(|| Error::response_protocol("missing API outcome code", metadata.clone()))?;
    if code != 0 {
        return Err(Error::Api {
            code,
            details: response.clone(),
            response: Box::new(metadata.clone()),
        });
    }
    Ok(())
}
