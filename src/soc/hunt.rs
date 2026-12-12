use super::SocClient;
use crate::{
    AgentId, AgentRef, Result,
    domain::{CveId, Indicator, TimeRange},
    indexer::{
        Alert, AlertQuery, InventoryDocument, InventoryQuery, SearchHit, SearchResponse,
        Vulnerability, VulnerabilityQuery,
    },
    manager::response::DispatchReceipt,
};
use jiff::Timestamp;
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;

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

impl SocClient {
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
                let kind = match indicator {
                    Indicator::Ip(_) => "ip",
                    Indicator::FileHash(_) => "file_hash",
                    Indicator::User(_) => "user",
                };
                let description = json!({"kind": kind, "value": indicator.normalized_value()?});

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
                let (response, body) = self.indexer.search_inventory_with_body(&search).await?;
                let mut description = json!({"inventory": search.kind()});
                description["search"] = body;
                Found::new(
                    response,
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
            .agents(&receipt.requested_agents)
            .filter(evidence_filter);
        self.indexer.search_alerts(&query).await
    }
}
