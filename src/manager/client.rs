mod auth;

use super::{
    agents, configuration, content, detection, fim, health, inventory, mitre,
    protocol::{acknowledgement_from, batch_from, data_from},
    response, rootcheck, routes, sca, security, tasks,
};
use crate::{
    Acknowledgement, Batch, ConnectionOptions, Error, HttpResponse, RequestBody, RequestOptions,
    Result,
    error::Delivery,
    transport::{JsonResponse, Transport},
};
pub use auth::ManagerAuth;
use auth::Token;
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fmt,
    sync::{Arc, atomic::AtomicBool},
};
use tokio::sync::Mutex;

/// Clones share a connection pool, request permits and a manager JWT cache.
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
    /// Set after a logout. A flag, because a login of a clone can hold `token`
    /// for longer than the caller's deadline allows.
    logged_out: AtomicBool,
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
        self.auth.validate()?;
        Ok(ManagerClient(
            Arc::new(Inner {
                transport: Transport::new(&self.base, self.connection, routes::operation_name)?,
                auth: self.auth,
                token: Mutex::new(None),
                logged_out: AtomicBool::new(false),
            }),
            RequestOptions::default(),
        ))
    }
}

/// Identity reported by `GET /`, before any compatibility check.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ManagerInfo {
    pub api_version: String,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Wazuh may prefix a stable API version with a single `v`.
pub(super) fn stable_version(version: &str) -> Option<(u32, u32, u32)> {
    let mut parts = version.strip_prefix('v').unwrap_or(version).split('.');
    let mut number = || {
        let part = parts.next()?;
        if part.starts_with('+') || (part.starts_with('0') && part.len() > 1) {
            return None;
        }
        part.parse().ok()
    };
    let parsed = (number()?, number()?, number()?);
    parts.next().is_none().then_some(parsed)
}

impl ManagerClient {
    pub fn builder(base: impl Into<String>, auth: ManagerAuth) -> ManagerBuilder {
        ManagerBuilder {
            base: base.into(),
            auth,
            connection: ConnectionOptions::default(),
        }
    }

    /// Builds a client without logging in or checking the manager version.
    pub fn new(base: impl Into<String>, auth: ManagerAuth) -> Result<Self> {
        Self::builder(base, auth).build()
    }

    /// Shares credentials, JWT cache and connection limits, without changing
    /// request options on this client or any other clone.
    #[must_use]
    pub fn with_request_options(&self, options: RequestOptions) -> Self {
        Self(self.0.clone(), options)
    }

    pub(super) fn with_deadline(&self, deadline: tokio::time::Instant) -> Self {
        Self(self.0.clone(), self.1.clone().deadline(deadline))
    }

    /// Reads the actual server identity without declaring version support.
    pub async fn info(&self) -> Result<ManagerInfo> {
        self.data(Method::GET, &[], &[], None).await
    }

    /// Accepts stable manager API versions from 4.10.5 through 4.14.x.
    /// This checks the reported version, not individual endpoint availability.
    /// Use [`Self::info`] to inspect other versions without enforcing this range.
    pub async fn check_compatibility(&self) -> Result<ManagerInfo> {
        let info = self.info().await?;
        if !matches!(
            stable_version(&info.api_version),
            Some((4, 10, 5..) | (4, 11..=14, _))
        ) {
            return Err(Error::UnsupportedVersion {
                version: info.api_version,
            });
        }
        Ok(info)
    }

    pub fn agents(&self) -> agents::Agents<'_> {
        agents::Agents(self)
    }

    pub fn inventory(&self) -> inventory::Inventory<'_> {
        inventory::Inventory(self)
    }

    pub fn fim(&self) -> fim::Fim<'_> {
        fim::Fim(self)
    }

    pub fn sca(&self) -> sca::Sca<'_> {
        sca::Sca(self)
    }

    pub fn response(&self) -> response::ActiveResponse<'_> {
        response::ActiveResponse(self)
    }

    pub fn detection(&self) -> detection::Detection<'_> {
        detection::Detection(self)
    }

    pub fn health(&self) -> health::Health<'_> {
        health::Health(self)
    }

    pub fn configuration(&self) -> configuration::Configuration<'_> {
        configuration::Configuration(self)
    }

    pub fn content(&self, kind: content::ContentKind) -> content::ContentFiles<'_> {
        content::ContentFiles::new(self, kind)
    }

    pub fn upgrades(&self) -> tasks::Upgrades<'_> {
        tasks::Upgrades(self)
    }

    pub fn tasks(&self) -> tasks::Tasks<'_> {
        tasks::Tasks(self)
    }

    pub fn security(&self) -> security::Security<'_> {
        security::Security(self)
    }

    pub fn rootcheck(&self) -> rootcheck::Rootcheck<'_> {
        rootcheck::Rootcheck(self)
    }

    pub fn mitre(&self) -> mitre::Mitre<'_> {
        mitre::Mitre(self)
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
            && !matches!(self.0.auth, ManagerAuth::Bearer(_))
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

    pub(super) async fn response_json(
        &self,
        method: Method,
        path: &[&str],
        query: &[(String, String)],
        body: Option<RequestBody<'_>>,
    ) -> Result<JsonResponse> {
        JsonResponse::read(self.raw(method, path, query, body).await?).await
    }

    pub(super) async fn data<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &[&str],
        query: &[(String, String)],
        body: Option<&Value>,
    ) -> Result<T> {
        let response = self
            .response_json(method, path, query, body.map(RequestBody::Json))
            .await?;
        data_from(response)
    }

    pub(super) async fn batch<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &[&str],
        query: &[(String, String)],
        body: Option<&Value>,
    ) -> Result<Batch<T>> {
        self.batch_body(method, path, query, body.map(RequestBody::Json))
            .await
    }

    pub(super) async fn batch_body<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &[&str],
        query: &[(String, String)],
        body: Option<RequestBody<'_>>,
    ) -> Result<Batch<T>> {
        batch_from(self.response_json(method, path, query, body).await?)
    }

    pub(super) async fn acknowledged(
        &self,
        method: Method,
        path: &[&str],
        query: &[(String, String)],
        body: Option<&Value>,
    ) -> Result<Acknowledgement> {
        self.acknowledged_body(method, path, query, body.map(RequestBody::Json))
            .await
    }

    pub(super) async fn acknowledged_body(
        &self,
        method: Method,
        path: &[&str],
        query: &[(String, String)],
        body: Option<RequestBody<'_>>,
    ) -> Result<Acknowledgement> {
        acknowledgement_from(self.response_json(method, path, query, body).await?)
    }
}
