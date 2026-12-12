use super::{EventAgent, SearchOptions, protocol::search_body};
use crate::{AgentId, Result, domain::CveId, protocol::wazuh_time};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// Searches indexed vulnerability state, not a history of detections.
#[derive(Debug, Clone)]
#[must_use]
pub struct VulnerabilityQuery {
    filters: Vec<Value>,
    size: usize,
    pub(super) options: SearchOptions,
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

    pub(super) fn body(&self) -> Result<Value> {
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
