//! Endpoint triage across manager and indexer data, and bounded indexer hunts.

use crate::{
    AgentId, AgentRef, Batch, Error, IndexerClient, ManagerClient, Query, Result,
    agents::Agent,
    error::ErrorDiagnostics,
    fim::{FileRecord, LastScan},
    indexer::{
        Alert, AlertQuery, CveId, Indicator, InventoryDocument, InventoryQuery, SearchHit,
        SearchResponse, TimeRange, Vulnerability, VulnerabilityQuery,
    },
    inventory::{OsInventory, Package, Port, Process, Service, User},
    response::DispatchReceipt,
    sca::{Check, Policy},
    search::SearchOptions,
};
use futures_util::{StreamExt, stream};
use jiff::Timestamp;
use serde::Serialize;
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::Arc};

/// One independently retrieved part of a triage report.
#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Section<T> {
    /// Data was returned, possibly with item failures or incomplete search results.
    #[non_exhaustive]
    Available {
        retrieved_at: Timestamp,
        /// True for skipped or remaining items, partial results or incomplete nested checks.
        limited: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        pagination: Option<Pagination>,
        data: T,
    },
    /// Retrieval failed. The report retains diagnostics and omits the raw error on serialization.
    #[non_exhaustive]
    Unavailable {
        retrieved_at: Timestamp,
        error: String,
        diagnostics: ErrorDiagnostics,
        #[serde(skip)]
        source: Arc<Error>,
    },
}

impl<T> Section<T> {
    fn unavailable(error: impl Into<Arc<Error>>) -> Self {
        let source = error.into();
        Self::Unavailable {
            retrieved_at: Timestamp::now(),
            error: source.to_string(),
            diagnostics: source.diagnostics(),
            source,
        }
    }

    /// Full response details can contain credentials or event data. They are
    /// excluded from report serialization and ordinary Debug output.
    pub fn source_error(&self) -> Option<&Error> {
        match self {
            Self::Unavailable { source, .. } => Some(source),
            Self::Available { .. } => None,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize)]
#[non_exhaustive]
pub struct Pagination {
    pub offset: usize,
    pub limit: usize,
    pub has_more: bool,
}

#[derive(Debug, Clone, Copy)]
struct Page {
    offset: usize,
    limit: usize,
}

impl Page {
    fn query(self) -> Query {
        Query::new().offset(self.offset).limit(self.limit)
    }

    fn pagination(self, has_more: bool) -> Pagination {
        Pagination {
            offset: self.offset,
            limit: self.limit,
            has_more,
        }
    }

    fn validate(self, search: bool) -> Result<()> {
        self.query().params()?;
        if search && self.offset.saturating_add(self.limit) > 10_000 {
            return Err(Error::invalid("offset", "plus limit cannot exceed 10000"));
        }
        Ok(())
    }
}

/// One hunt search, before its hits are grouped by endpoint.
struct Found {
    evidence: Vec<Evidence>,
    total_hits: usize,
    complete: bool,
    truncated: bool,
    query: Value,
    aggregations: BTreeMap<String, Value>,
}

impl Found {
    fn new<T>(
        response: SearchResponse<T>,
        evidence: impl FnMut(SearchHit<T>) -> Evidence,
        query: Value,
    ) -> Self {
        Self {
            total_hits: response.hits.total.value(),
            complete: response.is_complete(),
            truncated: response.is_truncated(),
            evidence: response.hits.hits.into_iter().map(evidence).collect(),
            query,
            aggregations: response.aggregations,
        }
    }
}

async fn batch_section<T>(
    future: impl Future<Output = Result<Batch<T>>>,
    page: Option<Page>,
) -> Section<Batch<T>> {
    match future.await {
        Ok(data) => {
            let offset = page.map_or(0, |page| page.offset);
            let has_more = data.has_more(offset);
            Section::Available {
                retrieved_at: Timestamp::now(),
                limited: offset > 0 || has_more || !data.is_success(),
                pagination: page.map(|page| page.pagination(has_more)),
                data,
            }
        }
        Err(error) => Section::unavailable(error),
    }
}

async fn search_section<T>(
    future: impl Future<Output = Result<SearchResponse<T>>>,
    page: Page,
) -> Section<SearchResponse<T>> {
    match future.await {
        Ok(data) => {
            let has_more = data.has_more(page.offset);
            Section::Available {
                retrieved_at: Timestamp::now(),
                limited: page.offset > 0 || has_more || !data.is_complete(),
                pagination: Some(page.pagination(has_more)),
                data,
            }
        }
        Err(error) => Section::unavailable(error),
    }
}

/// Triage collections that support independent offset pagination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum TriageSection {
    Packages,
    Processes,
    Ports,
    Services,
    Users,
    Policies,
    Files,
    Alerts,
    FileChanges,
    Vulnerabilities,
}

/// Bounds each triage section independently rather than setting a report-wide limit.
#[derive(Debug, Clone)]
#[must_use]
#[non_exhaustive]
pub struct TriageOptions {
    /// Restricts alerts and file changes, not inventory or vulnerability state.
    pub time: TimeRange,
    pub page_size: usize,
    pub minimum_alert_level: u8,
    /// Limits failed-check lookups within the returned policy page (1 to 100, default 20).
    pub max_policies: usize,
    pages: BTreeMap<TriageSection, Page>,
    checks_pages: BTreeMap<String, Page>,
}

impl TriageOptions {
    /// Defaults to 100 items per page, alert level 10 or higher and 20 policy lookups.
    pub fn new(time: TimeRange) -> Self {
        Self {
            time,
            page_size: 100,
            minimum_alert_level: 10,
            max_policies: 20,
            pages: BTreeMap::new(),
            checks_pages: BTreeMap::new(),
        }
    }

    /// Overrides pagination for one collection. Other sections keep their own pages.
    pub fn section_page(mut self, section: TriageSection, offset: usize, limit: usize) -> Self {
        self.pages.insert(section, Page { offset, limit });
        self
    }

    /// Overrides the failed-check page for one policy, independent of the policy list.
    pub fn policy_checks_page(
        mut self,
        policy_id: impl Into<String>,
        offset: usize,
        limit: usize,
    ) -> Self {
        self.checks_pages
            .insert(policy_id.into(), Page { offset, limit });
        self
    }

    /// The indexer queries for alerts, file changes and vulnerabilities.
    fn searches(&self, agent: &AgentId) -> (AlertQuery, AlertQuery, VulnerabilityQuery) {
        let alerts = self.page(TriageSection::Alerts);
        let changes = self.page(TriageSection::FileChanges);
        let vulnerabilities = self.page(TriageSection::Vulnerabilities);
        (
            AlertQuery::new(self.time.clone())
                .agent(agent)
                .minimum_level(self.minimum_alert_level)
                .page_size(alerts.limit)
                .options(SearchOptions::new().from(alerts.offset)),
            AlertQuery::new(self.time.clone())
                .agent(agent)
                .filter(json!({"exists": {"field": "syscheck.path"}}))
                .page_size(changes.limit)
                .options(SearchOptions::new().from(changes.offset)),
            VulnerabilityQuery::new()
                .agent(agent)
                .page_size(vulnerabilities.limit)
                .priority_order()
                .options(SearchOptions::new().from(vulnerabilities.offset)),
        )
    }

    fn validate(&self) -> Result<()> {
        if !(1..=100).contains(&self.max_policies) {
            return Err(Error::invalid("max_policies", "must be 1 to 100"));
        }
        if self.minimum_alert_level > 16 {
            return Err(Error::invalid("minimum_alert_level", "must be 0 to 16"));
        }
        Page {
            offset: 0,
            limit: self.page_size,
        }
        .validate(false)?;
        for (section, page) in &self.pages {
            page.validate(matches!(
                section,
                TriageSection::Alerts | TriageSection::FileChanges | TriageSection::Vulnerabilities
            ))?;
        }
        for (policy_id, page) in &self.checks_pages {
            crate::types::segment("policy_id", policy_id)?;
            page.validate(false)?;
        }
        Ok(())
    }

    fn page(&self, section: TriageSection) -> Page {
        self.pages.get(&section).copied().unwrap_or(Page {
            offset: 0,
            limit: self.page_size,
        })
    }

    fn checks_page(&self, policy_id: &str) -> Page {
        self.checks_pages.get(policy_id).copied().unwrap_or(Page {
            offset: 0,
            limit: self.page_size,
        })
    }
}

/// One policy's failed checks, with pagination independent of the policy list.
#[derive(Debug, Serialize)]
#[non_exhaustive]
pub struct PolicyChecks {
    pub policy_id: String,
    /// Also marked limited when the total disagrees with the policy's failure count.
    pub checks: Section<Batch<Check>>,
}

/// A successful triage can contain unavailable or limited sections.
#[derive(Debug, Serialize)]
#[non_exhaustive]
pub struct TriageReport {
    pub agent: AgentRef,
    pub time: TimeRange,
    pub identity: Section<Batch<Agent>>,
    pub os: Section<Batch<OsInventory>>,
    pub packages: Section<Batch<Package>>,
    pub processes: Section<Batch<Process>>,
    pub ports: Section<Batch<Port>>,
    pub services: Section<Batch<Service>>,
    pub users: Section<Batch<User>>,
    pub policies: Section<Batch<Policy>>,
    pub failed_checks: Section<Vec<PolicyChecks>>,
    pub files: Section<Batch<FileRecord>>,
    pub last_fim_scan: Section<Batch<LastScan>>,
    pub alerts: Section<SearchResponse<Alert>>,
    pub file_changes: Section<SearchResponse<Alert>>,
    pub vulnerabilities: Section<SearchResponse<Vulnerability>>,
}

/// Indicator hunts search alert history. CVE and inventory hunts search indexed state.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum HuntQuery {
    Indicator {
        indicator: Indicator,
        time: TimeRange,
    },
    Cve(CveId),
    Inventory(InventoryQuery),
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind", content = "document", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Evidence {
    Alert(SearchHit<Alert>),
    Vulnerability(SearchHit<Vulnerability>),
    Inventory(Box<SearchHit<InventoryDocument>>),
}

#[derive(Debug, Serialize)]
#[non_exhaustive]
pub struct EndpointEvidence {
    pub agent: AgentRef,
    pub evidence: Vec<Evidence>,
}

/// One search page grouped by agent, with unmatched identities kept separately.
#[derive(Debug, Serialize)]
#[non_exhaustive]
pub struct HuntReport {
    pub deployment: String,
    pub retrieved_at: Timestamp,
    /// Indicator queries contain `indicator: {kind, value}` and `time`.
    /// Kinds are `ip`, `file_hash` and `user`; values are strings.
    /// File hash values are lowercase, matching the executed search.
    pub query: Value,
    /// Reported document count before grouping, not a count of endpoints.
    pub total_hits: usize,
    /// No server timeout or failed shards. This does not imply `truncated` is false.
    pub complete: bool,
    /// The page omits hits or the reported total is inexact.
    /// This does not indicate whether a continuation page exists. An inventory
    /// hunt with an offset can omit earlier hits even on its final page.
    pub truncated: bool,
    pub endpoints: Vec<EndpointEvidence>,
    /// Hits that lack an agent ID, even if an agent name is present.
    pub unattributed: Vec<Evidence>,
    pub aggregations: BTreeMap<String, Value>,
}

/// Pairs a manager and indexer under a caller-supplied deployment label.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct SocClient {
    deployment: String,
    pub manager: ManagerClient,
    pub indexer: IndexerClient,
}

impl SocClient {
    /// Uses `deployment` to distinguish identical agent IDs in different installations.
    pub fn new(
        deployment: impl Into<String>,
        manager: ManagerClient,
        indexer: IndexerClient,
    ) -> Result<Self> {
        let deployment = deployment.into();
        if deployment.trim().is_empty() {
            return Err(Error::invalid("deployment", "cannot be empty"));
        }
        Ok(Self {
            deployment,
            manager,
            indexer,
        })
    }

    /// Collects bounded sections concurrently. Retrieval time is not collection
    /// time: inspect each source's scan/event timestamps before treating it as fresh.
    pub async fn triage(&self, agent: &AgentId, options: &TriageOptions) -> Result<TriageReport> {
        Box::pin(self.triage_inner(agent, options)).await
    }

    async fn triage_inner(&self, agent: &AgentId, options: &TriageOptions) -> Result<TriageReport> {
        options.validate()?;
        let packages_page = options.page(TriageSection::Packages);
        let processes_page = options.page(TriageSection::Processes);
        let ports_page = options.page(TriageSection::Ports);
        let services_page = options.page(TriageSection::Services);
        let users_page = options.page(TriageSection::Users);
        let policies_page = options.page(TriageSection::Policies);
        let files_page = options.page(TriageSection::Files);
        let alerts_page = options.page(TriageSection::Alerts);
        let changes_page = options.page(TriageSection::FileChanges);
        let vulnerabilities_page = options.page(TriageSection::Vulnerabilities);
        let packages_query = packages_page.query();
        let processes_query = processes_page.query();
        let ports_query = ports_page.query();
        let services_query = services_page.query();
        let users_query = users_page.query();
        let policies_query = policies_page.query();
        let files_query = files_page.query();
        let inventory = self.manager.inventory();
        let agents = self.manager.agents();
        let sca = self.manager.sca();
        let fim = self.manager.fim();
        let (alerts_query, changes_query, vulnerabilities_query) = options.searches(agent);
        let (
            identity,
            os,
            packages,
            processes,
            ports,
            services,
            users,
            policies,
            files,
            last_fim_scan,
            alerts,
            file_changes,
            vulnerabilities,
        ) = futures_util::join!(
            batch_section(agents.identity(agent), None),
            batch_section(inventory.os(agent), None),
            batch_section(
                inventory.packages(agent, &packages_query),
                Some(packages_page)
            ),
            batch_section(
                inventory.processes(agent, &processes_query),
                Some(processes_page)
            ),
            batch_section(inventory.ports(agent, &ports_query), Some(ports_page)),
            batch_section(
                inventory.services(agent, &services_query),
                Some(services_page)
            ),
            batch_section(inventory.users(agent, &users_query), Some(users_page)),
            batch_section(sca.policies(agent, &policies_query), Some(policies_page)),
            batch_section(fim.files(agent, &files_query), Some(files_page)),
            batch_section(fim.last_scan(agent), None),
            search_section(self.indexer.search_alerts(&alerts_query), alerts_page),
            search_section(self.indexer.search_alerts(&changes_query), changes_page),
            search_section(
                self.indexer.search_vulnerabilities(&vulnerabilities_query),
                vulnerabilities_page
            )
        );
        let failed_checks = self.failed_checks(agent, &policies, options).await;
        Ok(TriageReport {
            agent: AgentRef {
                deployment: self.deployment.clone(),
                agent_id: agent.clone(),
            },
            time: options.time.clone(),
            identity,
            os,
            packages,
            processes,
            ports,
            services,
            users,
            policies,
            failed_checks,
            files,
            last_fim_scan,
            alerts,
            file_changes,
            vulnerabilities,
        })
    }

    /// Failed checks for the first `max_policies` policies, four at a time.
    async fn failed_checks(
        &self,
        agent: &AgentId,
        policies: &Section<Batch<Policy>>,
        options: &TriageOptions,
    ) -> Section<Vec<PolicyChecks>> {
        let (data, limited) = match policies {
            Section::Available { data, limited, .. } => (data, *limited),
            Section::Unavailable { source, .. } => return Section::unavailable(source.clone()),
        };
        let limited = limited || data.affected_items.len() > options.max_policies;
        let policies: Vec<_> = data
            .affected_items
            .iter()
            .take(options.max_policies)
            .map(|policy| (policy.policy_id.clone(), policy.fail))
            .collect();

        let sca = self.manager.sca();
        let mut checks: Vec<_> = stream::iter(policies)
            .map(|(policy_id, expected_failures)| {
                let sca = &sca;
                let page = options.checks_page(&policy_id);
                let checks_query = page.query().filter("result", "failed");
                async move {
                    let mut checks =
                        batch_section(sca.checks(agent, &policy_id, &checks_query), Some(page))
                            .await;

                    // The first policy summary can arrive before the check records.
                    if let Some(expected) = expected_failures
                        && let Section::Available { data, limited, .. } = &mut checks
                        && usize::try_from(expected) != Ok(data.total_affected_items)
                    {
                        *limited = true;
                    }

                    PolicyChecks { policy_id, checks }
                }
            })
            .buffer_unordered(4)
            .collect()
            .await;
        checks.sort_by(|a, b| a.policy_id.cmp(&b.policy_id));
        let limited = limited
            || checks
                .iter()
                .any(|c| !matches!(c.checks, Section::Available { limited: false, .. }));
        Section::Available {
            retrieved_at: Timestamp::now(),
            limited,
            pagination: None,
            data: checks,
        }
    }

    /// One bounded page grouped by endpoint. Indicator and CVE hunts read the
    /// first page. An inventory hunt applies the query's own search options,
    /// including `from` and `search_after`, so it can continue an earlier hunt;
    /// only the page size is replaced. Use indexer scroll methods to exhaust
    /// large result sets. Missing agent identities remain unattributed.
    pub async fn hunt(&self, query: &HuntQuery, page_size: usize) -> Result<HuntReport> {
        let found = match query {
            HuntQuery::Indicator { indicator, time } => {
                let search = AlertQuery::new(time.clone())
                    .indicator(indicator)
                    .page_size(page_size);
                let description = match indicator {
                    Indicator::Ip(ip) => json!({"kind": "ip", "value": ip.to_string()}),
                    Indicator::FileHash(hash) => {
                        json!({"kind": "file_hash", "value": hash.to_ascii_lowercase()})
                    }
                    Indicator::User(user) => json!({"kind": "user", "value": user}),
                };

                Found::new(
                    self.indexer.search_alerts(&search).await?,
                    Evidence::Alert,
                    json!({"indicator": description, "time": time}),
                )
            }
            HuntQuery::Cve(cve) => {
                let search = VulnerabilityQuery::new().cve(cve).page_size(page_size);
                Found::new(
                    self.indexer.search_vulnerabilities(&search).await?,
                    Evidence::Vulnerability,
                    json!({"cve": cve}),
                )
            }
            HuntQuery::Inventory(query) => {
                let search = query.clone().page_size(page_size);
                let description = json!({"inventory": search.kind(), "search": search.body()?});
                Found::new(
                    self.indexer.search_inventory(&search).await?,
                    |hit| Evidence::Inventory(Box::new(hit)),
                    description,
                )
            }
        };
        let mut endpoints: BTreeMap<AgentId, Vec<Evidence>> = BTreeMap::new();
        let mut unattributed = Vec::new();
        for item in found.evidence {
            let agent = match &item {
                Evidence::Alert(hit) => &hit.source.agent,
                Evidence::Vulnerability(hit) => &hit.source.agent,
                Evidence::Inventory(hit) => &hit.source.agent,
            };
            match agent.as_ref().and_then(|agent| agent.id.clone()) {
                Some(id) => endpoints.entry(id).or_default().push(item),
                None => unattributed.push(item),
            }
        }
        Ok(HuntReport {
            deployment: self.deployment.clone(),
            retrieved_at: Timestamp::now(),
            query: found.query,
            total_hits: found.total_hits,
            complete: found.complete,
            truncated: found.truncated,
            endpoints: endpoints
                .into_iter()
                .map(|(agent_id, evidence)| EndpointEvidence {
                    agent: AgentRef::new(self.deployment.clone(), agent_id),
                    evidence,
                })
                .collect(),
            unattributed,
            aggregations: found.aggregations,
        })
    }

    /// Searches candidate evidence after dispatch, using a deployment-specific
    /// filter. Matching events alone do not prove causation or command success.
    pub async fn response_evidence(
        &self,
        receipt: &DispatchReceipt,
        until: Timestamp,
        evidence_filter: Value,
    ) -> Result<SearchResponse<Alert>> {
        let query = AlertQuery::new(TimeRange::new(receipt.requested_at, until)?)
            .filter(json!({"terms": {"agent.id": receipt.requested_agents}}))
            .filter(evidence_filter);
        self.indexer.search_alerts(&query).await
    }
}
