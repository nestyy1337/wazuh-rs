use super::{
    Alert, AlertQuery, InventoryDocument, InventoryKind, InventoryQuery, Scroll, SearchResponse,
    Vulnerability, VulnerabilityQuery, routes::operation_name, security::IndexerSecurity,
};
use crate::{
    ConnectionOptions, HttpResponse, RequestBody, RequestOptions, Result, SecretString,
    transport::{JsonResponse, Transport, basic, bearer, segment},
};
use reqwest::{Method, header::HeaderValue};
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::{collections::BTreeMap, fmt, sync::Arc, time::Duration};

/// Credentials sent directly to the indexer, without a manager JWT exchange.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum IndexerAuth {
    Basic {
        username: String,
        password: SecretString,
    },
    Bearer(SecretString),
}

impl IndexerAuth {
    pub fn basic(username: impl Into<String>, password: impl Into<SecretString>) -> Self {
        Self::Basic {
            username: username.into(),
            password: password.into(),
        }
    }

    pub fn bearer(token: impl Into<SecretString>) -> Self {
        Self::Bearer(token.into())
    }
}

/// An `OpenSearch` client with its own credentials and connection pool.
///
/// Typed searches use `POST /{index}/_search` and reject missing indices.
/// Timeouts and shard failures can still leave usable hits in a response.
#[derive(Clone)]
pub struct IndexerClient(Arc<Inner>, RequestOptions);

impl fmt::Debug for IndexerClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IndexerClient")
            .field("base", &self.0.transport.base())
            .field("options", &self.1)
            .finish_non_exhaustive()
    }
}

struct Inner {
    transport: Transport,
    auth: HeaderValue,
    alerts: String,
    vulnerabilities: String,
    inventory: BTreeMap<InventoryKind, String>,
}

#[must_use]
pub struct IndexerBuilder {
    base: String,
    auth: IndexerAuth,
    connection: ConnectionOptions,
    alerts: String,
    vulnerabilities: String,
    inventory: BTreeMap<InventoryKind, String>,
}

/// Omits the base URL, which is not validated until `build`.
impl fmt::Debug for IndexerBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IndexerBuilder")
            .field("auth", &self.auth)
            .field("connection", &self.connection)
            .finish_non_exhaustive()
    }
}

impl IndexerBuilder {
    pub fn connection(mut self, options: ConnectionOptions) -> Self {
        self.connection = options;
        self
    }

    /// Overrides `wazuh-alerts-*` for both searches and scrolls.
    pub fn alert_indices(mut self, pattern: impl Into<String>) -> Self {
        self.alerts = pattern.into();
        self
    }

    /// Overrides `wazuh-states-vulnerabilities-*` for both searches and scrolls.
    pub fn vulnerability_indices(mut self, pattern: impl Into<String>) -> Self {
        self.vulnerabilities = pattern.into();
        self
    }

    pub fn inventory_indices(mut self, kind: InventoryKind, pattern: impl Into<String>) -> Self {
        self.inventory.insert(kind, pattern.into());
        self
    }

    pub fn build(self) -> Result<IndexerClient> {
        segment("alert_indices", &self.alerts)?;
        segment("vulnerability_indices", &self.vulnerabilities)?;
        for pattern in self.inventory.values() {
            segment("inventory_indices", pattern)?;
        }
        let auth = match self.auth {
            IndexerAuth::Basic { username, password } => {
                basic(&username, password.expose_secret())?
            }
            IndexerAuth::Bearer(token) => bearer(token.expose_secret())?,
        };
        Ok(IndexerClient(
            Arc::new(Inner {
                transport: Transport::new(&self.base, self.connection, operation_name)?,
                auth,
                alerts: self.alerts,
                vulnerabilities: self.vulnerabilities,
                inventory: self.inventory,
            }),
            RequestOptions::default(),
        ))
    }
}

impl IndexerClient {
    /// Administers native indexer users, roles and mappings, not manager RBAC.
    pub fn security(&self) -> IndexerSecurity<'_> {
        IndexerSecurity(self)
    }

    pub fn builder(base: impl Into<String>, auth: IndexerAuth) -> IndexerBuilder {
        IndexerBuilder {
            base: base.into(),
            auth,
            connection: ConnectionOptions::default(),
            alerts: "wazuh-alerts-*".into(),
            vulnerabilities: "wazuh-states-vulnerabilities-*".into(),
            inventory: BTreeMap::new(),
        }
    }

    pub fn new(base: impl Into<String>, auth: IndexerAuth) -> Result<Self> {
        Self::builder(base, auth).build()
    }

    /// Shares the pool and credentials while keeping request options local to this clone.
    #[must_use]
    pub fn with_request_options(&self, options: RequestOptions) -> Self {
        Self(self.0.clone(), options)
    }

    /// Raw same-origin JSON request. Only GET/HEAD retry transient failures, except
    /// `_search/scroll`, where a repeated request would skip a page.
    pub async fn raw_json(
        &self,
        method: Method,
        path: &[&str],
        query: &[(String, String)],
        body: Option<&Value>,
    ) -> Result<Value> {
        let safe = replay_safe(&method, path);
        Ok(self.request(method, path, query, body, safe).await?.value)
    }

    /// Sends a same-origin request and defers status checks to the bounded body readers.
    /// Retries like [`Self::raw_json`].
    pub async fn raw(
        &self,
        method: Method,
        path: &[&str],
        query: &[(String, String)],
        body: Option<RequestBody<'_>>,
    ) -> Result<HttpResponse> {
        let safe = replay_safe(&method, path);
        self.0
            .transport
            .send(
                method,
                path,
                query,
                body,
                &self.0.auth,
                safe,
                &self.1,
                self.1.operation()?,
            )
            .await
    }

    pub(super) async fn request(
        &self,
        method: Method,
        path: &[&str],
        query: &[(String, String)],
        body: Option<&Value>,
        replay_safe: bool,
    ) -> Result<JsonResponse> {
        let response = self
            .0
            .transport
            .send(
                method,
                path,
                query,
                body.map(RequestBody::Json),
                &self.0.auth,
                replay_safe,
                &self.1,
                self.1.operation()?,
            )
            .await?;
        JsonResponse::read(response).await
    }

    /// Reads one page from the alert indices. Use [`Self::scroll_alerts`] for a snapshot.
    pub async fn search_alerts(&self, query: &AlertQuery) -> Result<SearchResponse<Alert>> {
        self.search(&self.0.alerts, &query.body()?).await
    }

    /// Reads one page of vulnerability state. Check [`SearchResponse::is_complete`].
    pub async fn search_vulnerabilities(
        &self,
        query: &VulnerabilityQuery,
    ) -> Result<SearchResponse<Vulnerability>> {
        self.search(&self.0.vulnerabilities, &query.body()?).await
    }

    fn inventory_indices(&self, kind: InventoryKind) -> &str {
        self.0
            .inventory
            .get(&kind)
            .map_or_else(|| kind.default_indices(), String::as_str)
    }

    /// Searches stored fleet state. No missing index or permission error is
    /// converted into a successful empty result.
    pub async fn search_inventory(
        &self,
        query: &InventoryQuery,
    ) -> Result<SearchResponse<InventoryDocument>> {
        Ok(self.search_inventory_with_body(query).await?.0)
    }

    // SOC reports include the original request, which may contain a custom DSL.
    pub(crate) async fn search_inventory_with_body(
        &self,
        query: &InventoryQuery,
    ) -> Result<(SearchResponse<InventoryDocument>, Value)> {
        let body = query.body()?;
        let response = self
            .search(self.inventory_indices(query.kind()), &body)
            .await?;
        Ok((response, body))
    }

    /// Opens a snapshot of fleet inventory and buffers the first page for [`Scroll::next_page`].
    pub async fn scroll_inventory(
        &self,
        query: &InventoryQuery,
        keep_alive: Duration,
    ) -> Result<Scroll<InventoryDocument>> {
        self.scroll(
            self.inventory_indices(query.kind()),
            query.body()?,
            keep_alive,
            query.options.scroll_sort()?,
        )
        .await
    }

    async fn search<T: DeserializeOwned>(
        &self,
        index: &str,
        body: &Value,
    ) -> Result<SearchResponse<T>> {
        let response = self
            .request(
                Method::POST,
                &[index, "_search"],
                &[
                    ("allow_no_indices".into(), "false".into()),
                    ("ignore_unavailable".into(), "false".into()),
                ],
                Some(body),
                true,
            )
            .await?;
        response.decode()
    }

    /// Opens a snapshot of alert history and buffers the first page for [`Scroll::next_page`].
    pub async fn scroll_alerts(
        &self,
        query: &AlertQuery,
        keep_alive: Duration,
    ) -> Result<Scroll<Alert>> {
        self.scroll(
            &self.0.alerts,
            query.body()?,
            keep_alive,
            query.options.scroll_sort()?,
        )
        .await
    }

    /// Opens a snapshot of vulnerability state and buffers the first page for [`Scroll::next_page`].
    pub async fn scroll_vulnerabilities(
        &self,
        query: &VulnerabilityQuery,
        keep_alive: Duration,
    ) -> Result<Scroll<Vulnerability>> {
        self.scroll(
            &self.0.vulnerabilities,
            query.body()?,
            keep_alive,
            query.options.scroll_sort()?,
        )
        .await
    }
}

/// The indexer also accepts GET to advance a scroll. If the answer is lost, a
/// repeated request returns the page after it.
fn replay_safe(method: &Method, path: &[&str]) -> bool {
    (*method == Method::GET || *method == Method::HEAD) && !path.starts_with(&["_search", "scroll"])
}
