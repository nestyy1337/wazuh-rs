//! Bounded investigations that retain partial data and evidence provenance.

use crate::{
    AgentId, AgentRef, Batch, Error, IndexerClient, ManagerClient, Query, Result,
    agents::Agent,
    fim::{FileRecord, LastScan},
    indexer::{
        Alert, AlertQuery, CveId, Indicator, InventoryDocument, InventoryQuery, SearchHit,
        SearchResponse, TimeRange, Vulnerability, VulnerabilityQuery,
    },
    inventory::{OsInventory, Package, Port, Process, Service, User},
    response::DispatchReceipt,
    sca::{Check, Policy},
};
use chrono::{DateTime, Utc};
use futures_util::{StreamExt, stream};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Section<T> {
    Available {
        retrieved_at: DateTime<Utc>,
        limited: bool,
        data: T,
    },
    Unavailable {
        retrieved_at: DateTime<Utc>,
        error: String,
    },
}

impl<T> Section<T> {
    fn unavailable(error: impl ToString) -> Self {
        Self::Unavailable {
            retrieved_at: Utc::now(),
            error: error.to_string(),
        }
    }
}

async fn batch_section<T>(
    future: impl std::future::Future<Output = Result<Batch<T>>>,
) -> Section<Batch<T>> {
    match future.await {
        Ok(data) => Section::Available {
            retrieved_at: Utc::now(),
            limited: data.has_more(0) || !data.is_success(),
            data,
        },
        Err(error) => Section::unavailable(error),
    }
}

async fn search_section<T>(
    future: impl std::future::Future<Output = Result<SearchResponse<T>>>,
) -> Section<SearchResponse<T>> {
    match future.await {
        Ok(data) => Section::Available {
            retrieved_at: Utc::now(),
            limited: data.is_truncated() || !data.is_complete(),
            data,
        },
        Err(error) => Section::unavailable(error),
    }
}

#[derive(Debug, Clone)]
pub struct TriageOptions {
    pub time: TimeRange,
    pub page_size: usize,
    pub minimum_alert_level: u8,
    pub max_policies: usize,
}

impl TriageOptions {
    pub fn new(time: TimeRange) -> Self {
        Self {
            time,
            page_size: 100,
            minimum_alert_level: 10,
            max_policies: 20,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct PolicyChecks {
    pub policy_id: String,
    pub checks: Section<Batch<Check>>,
}

#[derive(Debug, Serialize)]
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
pub enum Evidence {
    Alert(SearchHit<Alert>),
    Vulnerability(SearchHit<Vulnerability>),
    Inventory(Box<SearchHit<InventoryDocument>>),
}

#[derive(Debug, Serialize)]
pub struct EndpointEvidence {
    pub agent: AgentRef,
    pub evidence: Vec<Evidence>,
}

#[derive(Debug, Serialize)]
pub struct HuntReport {
    pub deployment: String,
    pub retrieved_at: DateTime<Utc>,
    pub query: Value,
    pub total_hits: usize,
    pub complete: bool,
    pub truncated: bool,
    pub endpoints: Vec<EndpointEvidence>,
    pub unattributed: Vec<Evidence>,
    pub aggregations: BTreeMap<String, Value>,
}

#[derive(Clone)]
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
            return Err(Error::InvalidInput("deployment name cannot be empty"));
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
        if options.max_policies == 0
            || options.max_policies > 100
            || options.minimum_alert_level > 16
        {
            return Err(Error::InvalidInput(
                "max_policies must be 1 to 100 and alert level 0 to 16",
            ));
        }
        let query = Query::new().limit(options.page_size);
        query.params()?;
        let inventory = self.manager.inventory();
        let agents = self.manager.agents();
        let sca = self.manager.sca();
        let fim = self.manager.fim();
        let alerts_query = AlertQuery::new(options.time.clone())
            .agent(agent)
            .minimum_level(options.minimum_alert_level)
            .page_size(options.page_size);
        let changes_query = AlertQuery::new(options.time.clone())
            .agent(agent)
            .filter(json!({"exists": {"field": "syscheck.path"}}))
            .page_size(options.page_size);
        let vulnerabilities_query = VulnerabilityQuery::new()
            .agent(agent)
            .page_size(options.page_size);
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
            batch_section(agents.get(agent)),
            batch_section(inventory.os(agent)),
            batch_section(inventory.packages(agent, &query)),
            batch_section(inventory.processes(agent, &query)),
            batch_section(inventory.ports(agent, &query)),
            batch_section(inventory.services(agent, &query)),
            batch_section(inventory.users(agent, &query)),
            batch_section(sca.policies(agent, &query)),
            batch_section(fim.files(agent, &query)),
            batch_section(fim.last_scan(agent)),
            search_section(self.indexer.search_alerts(&alerts_query)),
            search_section(self.indexer.search_alerts(&changes_query)),
            search_section(self.indexer.search_vulnerabilities(&vulnerabilities_query))
        );
        let failed_checks = match &policies {
            Section::Available { data, limited, .. } => {
                let limited = *limited || data.affected_items.len() > options.max_policies;
                let checks_query = query.clone().filter("result", "failed");
                let mut checks: Vec<_> =
                    stream::iter(data.affected_items.iter().take(options.max_policies))
                        .map(|policy| async {
                            PolicyChecks {
                                policy_id: policy.policy_id.clone(),
                                checks: batch_section(sca.checks(
                                    agent,
                                    &policy.policy_id,
                                    &checks_query,
                                ))
                                .await,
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
                    retrieved_at: Utc::now(),
                    limited,
                    data: checks,
                }
            }
            Section::Unavailable { .. } => Section::unavailable("policy list unavailable"),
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
    pub async fn hunt(&self, query: &HuntQuery, page_size: usize) -> Result<HuntReport> {
        let (evidence, total_hits, complete, truncated, description, aggregations) = match query {
            HuntQuery::Indicator { indicator, time } => {
                let query = AlertQuery::new(time.clone())
                    .indicator(indicator)?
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
            retrieved_at: Utc::now(),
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
        until: DateTime<Utc>,
        evidence_filter: Value,
    ) -> Result<SearchResponse<Alert>> {
        let query = AlertQuery::new(TimeRange::new(receipt.requested_at, until)?)
            .filter(json!({"terms": {"agent.id": receipt.requested_agents}}))
            .filter(evidence_filter);
        self.indexer.search_alerts(&query).await
    }
}
