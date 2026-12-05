//! Bounded investigations that retain partial data and evidence provenance.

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

#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Section<T> {
    #[non_exhaustive]
    Available {
        retrieved_at: Timestamp,
        limited: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        pagination: Option<Pagination>,
        data: T,
    },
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

#[derive(Debug, Clone)]
#[must_use]
#[non_exhaustive]
pub struct TriageOptions {
    pub time: TimeRange,
    pub page_size: usize,
    pub minimum_alert_level: u8,
    pub max_policies: usize,
    pages: BTreeMap<TriageSection, Page>,
    checks_pages: BTreeMap<String, Page>,
}

impl TriageOptions {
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

#[derive(Debug, Serialize)]
#[non_exhaustive]
pub struct PolicyChecks {
    pub policy_id: String,
    pub checks: Section<Batch<Check>>,
}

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

#[derive(Debug, Serialize)]
#[non_exhaustive]
pub struct HuntReport {
    pub deployment: String,
    pub retrieved_at: Timestamp,
    pub query: Value,
    pub total_hits: usize,
    pub complete: bool,
    pub truncated: bool,
    pub endpoints: Vec<EndpointEvidence>,
    pub unattributed: Vec<Evidence>,
    pub aggregations: BTreeMap<String, Value>,
}

#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct SocClient {
    deployment: String,
    pub manager: ManagerClient,
    pub indexer: IndexerClient,
}

impl SocClient {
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

    #[expect(
        clippy::too_many_lines,
        reason = "one sequential evidence collection; split by evidence source when it next changes"
    )]
    async fn triage_inner(&self, agent: &AgentId, options: &TriageOptions) -> Result<TriageReport> {
        if !(1..=100).contains(&options.max_policies) {
            return Err(Error::invalid("max_policies", "must be 1 to 100"));
        }
        if options.minimum_alert_level > 16 {
            return Err(Error::invalid("minimum_alert_level", "must be 0 to 16"));
        }
        Page {
            offset: 0,
            limit: options.page_size,
        }
        .validate(false)?;
        for (section, page) in &options.pages {
            page.validate(matches!(
                section,
                TriageSection::Alerts | TriageSection::FileChanges | TriageSection::Vulnerabilities
            ))?;
        }
        for (policy_id, page) in &options.checks_pages {
            crate::types::segment("policy_id", policy_id)?;
            page.validate(false)?;
        }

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
        let alerts_query = AlertQuery::new(options.time.clone())
            .agent(agent)
            .minimum_level(options.minimum_alert_level)
            .page_size(alerts_page.limit)
            .options(SearchOptions::new().from(alerts_page.offset));
        let changes_query = AlertQuery::new(options.time.clone())
            .agent(agent)
            .filter(json!({"exists": {"field": "syscheck.path"}}))
            .page_size(changes_page.limit)
            .options(SearchOptions::new().from(changes_page.offset));
        let vulnerabilities_query = VulnerabilityQuery::new()
            .agent(agent)
            .page_size(vulnerabilities_page.limit)
            .priority_order()
            .options(SearchOptions::new().from(vulnerabilities_page.offset));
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
        let failed_checks = match &policies {
            Section::Available { data, limited, .. } => {
                let limited = *limited || data.affected_items.len() > options.max_policies;
                let policy_ids: Vec<_> = data
                    .affected_items
                    .iter()
                    .take(options.max_policies)
                    .map(|policy| policy.policy_id.clone())
                    .collect();
                let mut checks: Vec<_> = stream::iter(policy_ids)
                    .map(|policy_id| {
                        let sca = &sca;
                        let page = options.checks_page(&policy_id);
                        let checks_query = page.query().filter("result", "failed");
                        async move {
                            let checks = batch_section(
                                sca.checks(agent, &policy_id, &checks_query),
                                Some(page),
                            )
                            .await;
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
            Section::Unavailable { source, .. } => Section::unavailable(source.clone()),
        };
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

    /// A bounded first page grouped by endpoint. Use indexer scroll methods to
    /// exhaust large result sets. Missing agent identities remain unattributed.
    #[expect(
        clippy::too_many_lines,
        reason = "one query, grouping and attribution pass"
    )]
    pub async fn hunt(&self, query: &HuntQuery, page_size: usize) -> Result<HuntReport> {
        let (evidence, total_hits, complete, truncated, description, aggregations) = match query {
            HuntQuery::Indicator { indicator, time } => {
                let query = AlertQuery::new(time.clone())
                    .indicator(indicator)
                    .page_size(page_size);
                let response = self.indexer.search_alerts(&query).await?;
                let meta = (
                    response.hits.total.value(),
                    response.is_complete(),
                    response.is_truncated(),
                );
                (
                    response
                        .hits
                        .hits
                        .into_iter()
                        .map(Evidence::Alert)
                        .collect::<Vec<_>>(),
                    meta.0,
                    meta.1,
                    meta.2,
                    json!({"indicator": format!("{indicator:?}"), "time": time}),
                    response.aggregations,
                )
            }
            HuntQuery::Cve(cve) => {
                let response = self
                    .indexer
                    .search_vulnerabilities(
                        &VulnerabilityQuery::new().cve(cve).page_size(page_size),
                    )
                    .await?;
                let meta = (
                    response.hits.total.value(),
                    response.is_complete(),
                    response.is_truncated(),
                );
                (
                    response
                        .hits
                        .hits
                        .into_iter()
                        .map(Evidence::Vulnerability)
                        .collect::<Vec<_>>(),
                    meta.0,
                    meta.1,
                    meta.2,
                    json!({"cve": cve}),
                    response.aggregations,
                )
            }
            HuntQuery::Inventory(query) => {
                let query = query.clone().page_size(page_size);
                let response = self.indexer.search_inventory(&query).await?;
                let meta = (
                    response.hits.total.value(),
                    response.is_complete(),
                    response.is_truncated(),
                );
                (
                    response
                        .hits
                        .hits
                        .into_iter()
                        .map(|hit| Evidence::Inventory(Box::new(hit)))
                        .collect::<Vec<_>>(),
                    meta.0,
                    meta.1,
                    meta.2,
                    json!({"inventory":query.kind(), "search":query.body()?}),
                    response.aggregations,
                )
            }
        };
        let mut endpoints: BTreeMap<AgentId, Vec<Evidence>> = BTreeMap::new();
        let mut unattributed = Vec::new();
        for item in evidence {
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
            query: description,
            total_hits,
            complete,
            truncated,
            endpoints: endpoints
                .into_iter()
                .map(|(agent_id, evidence)| EndpointEvidence {
                    agent: AgentRef {
                        deployment: self.deployment.clone(),
                        agent_id,
                    },
                    evidence,
                })
                .collect(),
            unattributed,
            aggregations,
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
