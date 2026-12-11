//! Indexer alert, vulnerability and inventory searches with explicit async scroll cleanup.

pub use crate::inventory_search::{InventoryDocument, InventoryKind, InventoryQuery};
pub use crate::search::{
    Aggregation, DateHistogramAggregation, SearchOptions, SortOrder, TermsAggregation,
};

use crate::{
    AgentId, ConnectionOptions, Error, HttpResponse, RequestBody, RequestOptions, Result,
    SecretString,
    transport::{JsonResponse, Transport, basic, bearer},
    types::{Deferred, segment, wazuh_time},
};
use jiff::Timestamp;
use reqwest::{Method, header::HeaderValue};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{collections::BTreeMap, fmt, net::IpAddr, sync::Arc, time::Duration};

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
                transport: Transport::new(&self.base, self.connection)?,
                auth,
                alerts: self.alerts,
                vulnerabilities: self.vulnerabilities,
                inventory: self.inventory,
            }),
            RequestOptions::default(),
        ))
    }
}

/// A fixed interval, so paginated investigations do not move with `now`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimeRange {
    start: Timestamp,
    end: Timestamp,
}

impl TimeRange {
    /// Includes both endpoints in alert searches and rejects a start after the end.
    pub fn new(start: Timestamp, end: Timestamp) -> Result<Self> {
        if start > end {
            return Err(Error::invalid("time_range", "starts after it ends"));
        }
        Ok(Self { start, end })
    }
    pub fn start(&self) -> Timestamp {
        self.start
    }
    pub fn end(&self) -> Timestamp {
        self.end
    }
    fn filter(&self) -> Result<Value> {
        if self.start > self.end {
            return Err(Error::invalid("time_range", "starts after it ends"));
        }
        Ok(
            json!({"range": {"timestamp": {"gte": self.start.to_string(), "lte": self.end.to_string()}}}),
        )
    }
}

/// Normalizes the prefix to `CVE` and checks for a four-digit year and at least
/// four sequence digits. It does not check whether the ID was issued.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct CveId(String);
impl CveId {
    pub fn new(id: impl Into<String>) -> Result<Self> {
        let id = id.into().to_ascii_uppercase();
        let parts: Vec<_> = id.split('-').collect();
        if parts.len() != 3
            || parts[0] != "CVE"
            || parts[1].len() != 4
            || parts[2].len() < 4
            || !parts[1..]
                .iter()
                .all(|v| v.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err(Error::invalid("cve", "must look like CVE-YYYY-NNNN"));
        }
        Ok(Self(id))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl TryFrom<String> for CveId {
    type Error = Error;
    fn try_from(value: String) -> Result<Self> {
        Self::new(value)
    }
}
impl From<CveId> for String {
    fn from(value: CveId) -> Self {
        value.0
    }
}
impl fmt::Display for CveId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(&self.0)
    }
}
impl std::str::FromStr for CveId {
    type Err = Error;
    fn from_str(value: &str) -> Result<Self> {
        Self::new(value)
    }
}

/// Matches any one of the built-in alert fields with an exact term query.
/// Use [`AlertQuery::filter`] for deployment-specific mappings.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Indicator {
    /// Searches `data.srcip`, `data.dstip` and `data.win.eventdata.ipAddress`.
    Ip(IpAddr),
    /// Searches FIM before and after hashes, `data.virustotal` and `data`.
    FileHash(String),
    /// Searches `data.srcuser`, `data.dstuser` and `data.win.eventdata.targetUserName`.
    User(String),
}

impl Indicator {
    /// Validates and lowercases an MD5, SHA-1 or SHA-256 hex digest.
    pub fn file_hash(hash: impl Into<String>) -> Result<Self> {
        let hash = hash.into();
        if !matches!(hash.len(), 32 | 40 | 64) || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::invalid(
                "hash",
                "must be an MD5, SHA-1 or SHA-256 hex digest",
            ));
        }
        Ok(Self::FileHash(hash.to_ascii_lowercase()))
    }
    fn filter(&self) -> Result<Value> {
        let (fields, value): (Vec<String>, String) = match self {
            Self::Ip(ip) => (
                vec![
                    "data.srcip".into(),
                    "data.dstip".into(),
                    "data.win.eventdata.ipAddress".into(),
                ],
                ip.to_string(),
            ),
            Self::User(user) if !user.is_empty() => (
                vec![
                    "data.srcuser".into(),
                    "data.dstuser".into(),
                    "data.win.eventdata.targetUserName".into(),
                ],
                user.clone(),
            ),
            Self::User(_) => return Err(Error::invalid("user", "cannot be empty")),
            Self::FileHash(hash) => {
                Self::file_hash(hash)?;
                let algorithm = match hash.len() {
                    32 => "md5",
                    40 => "sha1",
                    _ => "sha256",
                };
                (
                    vec![
                        format!("syscheck.{algorithm}_after"),
                        format!("syscheck.{algorithm}_before"),
                        format!("data.virustotal.{algorithm}"),
                        format!("data.{algorithm}"),
                    ],
                    hash.to_ascii_lowercase(),
                )
            }
        };
        let should: Vec<_> = fields
            .iter()
            .map(|field| json!({"term": {(field): value}}))
            .collect();
        Ok(json!({"bool": {"should": should, "minimum_should_match": 1}}))
    }
}

/// Searches alert history in a fixed time range, newest first by default.
#[derive(Debug, Clone)]
#[must_use]
pub struct AlertQuery {
    time: TimeRange,
    filters: Vec<Value>,
    size: usize,
    options: SearchOptions,
    invalid: Deferred,
}
impl AlertQuery {
    pub fn new(time: TimeRange) -> Self {
        Self {
            time,
            filters: Vec::new(),
            size: 100,
            options: SearchOptions::default(),
            invalid: Deferred::default(),
        }
    }
    pub fn agent(mut self, agent: &AgentId) -> Self {
        self.filters
            .push(json!({"term": {"agent.id": agent.as_str()}}));
        self
    }
    /// Matches the agent name recorded in each document. Names can be reused
    /// after re-enrollment; prefer `agent` when the ID is known.
    pub fn agent_name(mut self, name: impl Into<String>) -> Self {
        self.filters
            .push(json!({"term": {"agent.name": name.into()}}));
        self
    }
    pub fn minimum_level(mut self, level: u8) -> Self {
        self.filters
            .push(json!({"range": {"rule.level": {"gte": level}}}));
        self
    }
    pub fn rule(mut self, id: impl Into<String>) -> Self {
        self.filters.push(json!({"term": {"rule.id": id.into()}}));
        self
    }
    pub fn mitre_technique(mut self, id: impl Into<String>) -> Self {
        self.filters
            .push(json!({"term": {"rule.mitre.id": id.into()}}));
        self
    }
    pub fn indicator(mut self, indicator: &Indicator) -> Self {
        if let Some(filter) = self.invalid.record(indicator.filter()) {
            self.filters.push(filter);
        }
        self
    }
    /// Adds one JSON query clause to `bool.filter`, not a complete search body.
    pub fn filter(mut self, query_dsl: Value) -> Self {
        self.filters.push(query_dsl);
        self
    }
    /// Requests 1 to 5000 hits per page (default 100). Validation runs at search time.
    pub fn page_size(mut self, size: usize) -> Self {
        self.size = size;
        self
    }
    pub fn time_range(&self) -> &TimeRange {
        &self.time
    }
    pub fn options(mut self, options: SearchOptions) -> Self {
        self.options = options;
        self
    }
    fn body(&self) -> Result<Value> {
        self.invalid.check()?;
        let mut filters = self.filters.clone();
        filters.push(self.time.filter()?);
        let mut body = search_body(&filters, self.size)?;
        body["sort"] = json!([{"timestamp": "desc"}]);
        self.options.apply(&mut body)?;
        Ok(body)
    }
}

/// Searches indexed vulnerability state, not a history of detections.
#[derive(Debug, Clone)]
#[must_use]
pub struct VulnerabilityQuery {
    filters: Vec<Value>,
    size: usize,
    options: SearchOptions,
    priority_order: bool,
}
impl Default for VulnerabilityQuery {
    fn default() -> Self {
        Self {
            filters: Vec::new(),
            size: 100,
            options: SearchOptions::default(),
            priority_order: false,
        }
    }
}
impl VulnerabilityQuery {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn agent(mut self, agent: &AgentId) -> Self {
        self.filters
            .push(json!({"term": {"agent.id": agent.as_str()}}));
        self
    }
    /// Matches the agent name recorded in each document. Names can be reused
    /// after re-enrollment; prefer `agent` when the ID is known.
    pub fn agent_name(mut self, name: impl Into<String>) -> Self {
        self.filters
            .push(json!({"term": {"agent.name": name.into()}}));
        self
    }
    pub fn cve(mut self, id: &CveId) -> Self {
        self.filters
            .push(json!({"term": {"vulnerability.id": id.as_str()}}));
        self
    }
    pub fn severity(mut self, severity: impl Into<String>) -> Self {
        self.filters
            .push(json!({"term": {"vulnerability.severity": severity.into()}}));
        self
    }
    pub fn package(mut self, name: impl Into<String>) -> Self {
        self.filters
            .push(json!({"term": {"package.name": name.into()}}));
        self
    }
    /// Adds one JSON query clause to `bool.filter`, not a complete search body.
    pub fn filter(mut self, query_dsl: Value) -> Self {
        self.filters.push(query_dsl);
        self
    }
    /// Requests 1 to 5000 hits per page (default 100). Validation runs at search time.
    pub fn page_size(mut self, size: usize) -> Self {
        self.size = size;
        self
    }
    pub fn options(mut self, options: SearchOptions) -> Self {
        self.options = options;
        self
    }
    /// Orders Critical, High, Medium and Low findings before unknown severities,
    /// then by descending CVSS. An explicit sort in `SearchOptions` overrides this order.
    pub fn priority_order(mut self) -> Self {
        self.priority_order = true;
        self
    }
    fn body(&self) -> Result<Value> {
        let mut body = search_body(&self.filters, self.size)?;
        if self.priority_order {
            let query = body["query"].take();
            body["query"] = json!({"function_score": {
                "query": query,
                "score_mode": "max",
                "boost_mode": "replace",
                "functions": [
                    {"filter": {"terms": {"vulnerability.severity": ["Critical", "critical", "CRITICAL"]}}, "weight": 4},
                    {"filter": {"terms": {"vulnerability.severity": ["High", "high", "HIGH"]}}, "weight": 3},
                    {"filter": {"terms": {"vulnerability.severity": ["Medium", "medium", "MEDIUM"]}}, "weight": 2},
                    {"filter": {"terms": {"vulnerability.severity": ["Low", "low", "LOW"]}}, "weight": 1},
                    {"filter": {"match_all": {}}, "weight": 0}
                ]
            }});
            body["sort"] = json!([
                {"_score": {"order": "desc"}},
                {"vulnerability.score.base": {"order": "desc", "missing": "_last", "unmapped_type": "float"}},
                {"vulnerability.id": {"order": "asc", "missing": "_last", "unmapped_type": "keyword"}},
                {"package.name": {"order": "asc", "missing": "_last", "unmapped_type": "keyword"}},
                {"package.version": {"order": "asc", "missing": "_last", "unmapped_type": "keyword"}},
                {"package.architecture": {"order": "asc", "missing": "_last", "unmapped_type": "keyword"}}
            ]);
        }
        self.options.apply(&mut body)?;
        Ok(body)
    }
}

pub(crate) fn search_body(filters: &[Value], size: usize) -> Result<Value> {
    if !(1..=5000).contains(&size) {
        return Err(Error::invalid("page_size", "must be 1 to 5000"));
    }
    if filters.iter().any(|filter| !filter.is_object()) {
        return Err(Error::invalid("filter", "must be a JSON object"));
    }
    Ok(json!({"size": size, "track_total_hits": true, "query": {"bool": {"filter": filters}}}))
}

/// Agent identity as indexed with the document, not a live manager lookup.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct EventAgent {
    #[serde(default)]
    pub id: Option<AgentId>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub ip: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Alert {
    #[serde(default)]
    pub timestamp: Option<String>,
    #[serde(default)]
    pub agent: Option<EventAgent>,
    #[serde(default)]
    pub rule: Option<crate::detection::Rule>,
    #[serde(default)]
    pub full_log: Option<String>,
    #[serde(default)]
    pub data: Option<Value>,
    #[serde(default)]
    pub syscheck: Option<Value>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl Alert {
    /// When the manager raised the alert.
    pub fn time(&self) -> Result<Option<Timestamp>> {
        wazuh_time(self.timestamp.as_deref())
    }

    /// A string the decoder extracted, such as `srcip`, `srcuser`, `dstuser`
    /// or `url`. Decoders differ, so `data` stays untyped; a missing or
    /// non-string field is `None`.
    pub fn data_str(&self, field: &str) -> Option<&str> {
        self.data.as_ref()?.get(field)?.as_str()
    }

    /// A string from the FIM event, such as `path`, `event` or `sha256_after`.
    pub fn syscheck_str(&self, field: &str) -> Option<&str> {
        self.syscheck.as_ref()?.get(field)?.as_str()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Vulnerability {
    #[serde(default)]
    pub agent: Option<EventAgent>,
    #[serde(default)]
    pub package: Option<AffectedPackage>,
    #[serde(default)]
    pub vulnerability: Option<VulnerabilityDetails>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AffectedPackage {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub architecture: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct VulnerabilityDetails {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub detected_at: Option<String>,
    #[serde(default)]
    pub published_at: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub score: Option<Value>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl VulnerabilityDetails {
    pub fn detected_time(&self) -> Result<Option<Timestamp>> {
        wazuh_time(self.detected_at.as_deref())
    }

    pub fn published_time(&self) -> Result<Option<Timestamp>> {
        wazuh_time(self.published_at.as_deref())
    }
}

/// An indexed document with its original index and document ID.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SearchHit<T> {
    #[serde(rename = "_index")]
    pub index: String,
    #[serde(rename = "_id")]
    pub id: String,
    #[serde(rename = "_source")]
    pub source: T,
    /// Pass the last hit’s values to [`SearchOptions::search_after`] to continue the same sort.
    #[serde(default)]
    pub sort: Vec<Value>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// The reported hit count can be a lower bound rather than an exact total.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum TotalHits {
    Object { value: usize, relation: String },
    Number(usize),
}
impl TotalHits {
    pub fn value(&self) -> usize {
        match self {
            Self::Object { value, .. } | Self::Number(value) => *value,
        }
    }
    /// Treats numeric totals and objects with `relation` equal to `eq` as exact.
    pub fn is_exact(&self) -> bool {
        match self {
            Self::Object { relation, .. } => relation == "eq",
            Self::Number(_) => true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Hits<T> {
    pub total: TotalHits,
    pub hits: Vec<SearchHit<T>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Shards {
    pub failed: usize,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// One page of hits, which can be incomplete even after HTTP success.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SearchResponse<T> {
    pub hits: Hits<T>,
    pub timed_out: bool,
    #[serde(rename = "_shards")]
    pub shards: Shards,
    #[serde(default)]
    pub took: Option<u64>,
    #[serde(default)]
    pub aggregations: BTreeMap<String, Value>,
    #[serde(default, skip_serializing)]
    _scroll_id: Option<SecretString>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl<T> SearchResponse<T> {
    /// Decodes a named result without consuming it. A missing name is a protocol error.
    pub fn aggregation<A: DeserializeOwned>(&self, name: &str) -> Result<A> {
        let value = self
            .aggregations
            .get(name)
            .ok_or(Error::protocol("requested aggregation is missing"))?;
        serde_json::from_value(value.clone()).map_err(Error::decode)
    }
    /// Checks for server timeouts and failed shards, not whether all hits fit on this page.
    pub fn is_complete(&self) -> bool {
        !self.timed_out && self.shards.failed == 0
    }
    /// Returns true if this page alone holds fewer hits than reported or the total is inexact.
    /// Use [`Self::has_more`] with the page offset to account for previous pages.
    pub fn is_truncated(&self) -> bool {
        self.has_more(0)
    }
    /// Whether the reported total permits another page after this offset.
    /// Inexact totals remain conservative. Also inspect `is_complete()`.
    pub fn has_more(&self, offset: usize) -> bool {
        !self.hits.total.is_exact()
            || offset.saturating_add(self.hits.hits.len()) < self.hits.total.value()
    }
}

impl IndexerClient {
    /// Administers native indexer users, roles and mappings, not manager RBAC.
    pub fn security(&self) -> crate::indexer_security::IndexerSecurity<'_> {
        crate::indexer_security::IndexerSecurity(self)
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

    /// Raw same-origin JSON request. Only GET/HEAD retry transient HTTP errors.
    pub async fn raw_json(
        &self,
        method: Method,
        path: &[&str],
        query: &[(String, String)],
        body: Option<&Value>,
    ) -> Result<Value> {
        let safe = method == Method::GET || method == Method::HEAD;
        Ok(self.request(method, path, query, body, safe).await?.value)
    }

    /// Sends a same-origin request and defers status checks to the bounded body readers.
    pub async fn raw(
        &self,
        method: Method,
        path: &[&str],
        query: &[(String, String)],
        body: Option<RequestBody<'_>>,
    ) -> Result<HttpResponse> {
        let safe = method == Method::GET || method == Method::HEAD;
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
    async fn request(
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
        self.search(&self.0.alerts, query.body()?).await
    }
    /// Reads one page of vulnerability state. Check [`SearchResponse::is_complete`].
    pub async fn search_vulnerabilities(
        &self,
        query: &VulnerabilityQuery,
    ) -> Result<SearchResponse<Vulnerability>> {
        self.search(&self.0.vulnerabilities, query.body()?).await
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
        self.search(self.inventory_indices(query.kind()), query.body()?)
            .await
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
        body: Value,
    ) -> Result<SearchResponse<T>> {
        let response = self
            .request(
                Method::POST,
                &[index, "_search"],
                &[
                    ("allow_no_indices".into(), "false".into()),
                    ("ignore_unavailable".into(), "false".into()),
                ],
                Some(&body),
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
    async fn scroll<T: DeserializeOwned>(
        &self,
        index: &str,
        mut body: Value,
        keep_alive: Duration,
        preserve_sort: bool,
    ) -> Result<Scroll<T>> {
        if !(1..=300).contains(&keep_alive.as_secs()) {
            return Err(Error::invalid("keep_alive", "must be 1 to 300 seconds"));
        }
        let keep_alive = format!("{}s", keep_alive.as_secs());
        if !preserve_sort {
            body["sort"] = json!(["_doc"]);
        }
        let response = self
            .request(
                Method::POST,
                &[index, "_search"],
                &[
                    ("scroll".into(), keep_alive.clone()),
                    ("allow_no_indices".into(), "false".into()),
                    ("ignore_unavailable".into(), "false".into()),
                ],
                Some(&body),
                false,
            )
            .await?;
        let id = response
            .value
            .get("_scroll_id")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
            .map(SecretString::new)
            .ok_or(Error::protocol("missing scroll identifier"))?;
        let first: SearchResponse<T> = match response.decode() {
            Ok(first) => first,
            Err(error) => {
                let _ = self.clear_scroll(&id).await;
                return Err(error);
            }
        };
        Ok(Scroll {
            client: self.clone(),
            id: Some(id),
            keep_alive,
            first: Some(first),
            finished: false,
        })
    }

    async fn clear_scroll(&self, id: &SecretString) -> Result<()> {
        let response = self
            .request(
                Method::DELETE,
                &["_search", "scroll"],
                &[],
                Some(&json!({"scroll_id": [id.expose_secret()]})),
                false,
            )
            .await?;
        if response.value.get("succeeded").and_then(Value::as_bool) != Some(true) {
            return Err(Error::protocol("indexer did not confirm scroll cleanup"));
        }
        Ok(())
    }
}

/// Snapshot pagination with a server cursor.
///
/// `keep_alive` is sent in whole seconds (1 to 300). The default sort is `_doc`
/// unless the query supplies an explicit sort. Scrolls reject aggregations,
/// nonzero offsets and `search_after`.
///
/// Call `close().await` when stopping early, including on
/// errors. Dropping a cursor leaves its server context until `keep_alive` expires.
/// A failed advance is terminal because retrying could silently skip a page.
pub struct Scroll<T> {
    client: IndexerClient,
    id: Option<SecretString>,
    keep_alive: String,
    first: Option<SearchResponse<T>>,
    finished: bool,
}

impl<T> fmt::Debug for Scroll<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scroll")
            .field("keep_alive", &self.keep_alive)
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}

impl<T: DeserializeOwned> Scroll<T> {
    /// Returns the buffered first page, then advances with `POST /_search/scroll`.
    ///
    /// A complete empty page closes the cursor and returns `None`. An incomplete
    /// page is returned once and stops iteration. Call [`Self::close`] in that case.
    pub async fn next_page(&mut self) -> Result<Option<SearchResponse<T>>> {
        if self.finished {
            return Ok(None);
        }
        let page = if let Some(first) = self.first.take() {
            first
        } else {
            let Some(id) = &self.id else {
                self.finished = true;
                return Ok(None);
            };
            let body = json!({"scroll": self.keep_alive, "scroll_id": id.expose_secret()});
            self.finished = true;
            let response = self
                .client
                .request(
                    Method::POST,
                    &["_search", "scroll"],
                    &[],
                    Some(&body),
                    false,
                )
                .await?;
            if let Some(id) = response
                .value
                .get("_scroll_id")
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty())
            {
                self.id = Some(SecretString::new(id));
            }
            let page: SearchResponse<T> = response.decode()?;
            self.finished = false;
            page
        };
        if page.hits.hits.is_empty() && page.is_complete() {
            self.close().await?;
            return Ok(None);
        }
        if !page.is_complete() {
            self.finished = true;
        }
        Ok(Some(page))
    }
    /// Discards unread hits and clears the latest cursor with `DELETE /_search/scroll`.
    /// A failed cleanup retains the ID so you can try closing again.
    pub async fn close(&mut self) -> Result<()> {
        self.finished = true;
        self.first = None;
        if let Some(id) = &self.id {
            self.client.clear_scroll(id).await?;
            self.id = None;
        }
        Ok(())
    }
}
