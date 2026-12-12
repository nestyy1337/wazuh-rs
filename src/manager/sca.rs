//! Manager `/sca` policy summaries and individual check results.

use crate::{
    AgentId, Batch, ManagerClient, Query, Result, manager::pagination::Pages, transport::segment,
};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Policy {
    pub policy_id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    /// Percentage of checks that passed.
    #[serde(default)]
    pub score: Option<f64>,
    #[serde(default)]
    pub pass: Option<u64>,
    #[serde(default)]
    pub fail: Option<u64>,
    #[serde(default)]
    pub start_scan: Option<String>,
    #[serde(default)]
    pub end_scan: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl Policy {
    pub fn start_time(&self) -> Result<Option<jiff::Timestamp>> {
        crate::protocol::wazuh_time(self.start_scan.as_deref())
    }

    pub fn end_time(&self) -> Result<Option<jiff::Timestamp>> {
        crate::protocol::wazuh_time(self.end_scan.as_deref())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Check {
    pub id: crate::NumericId,
    #[serde(default)]
    pub policy_id: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    /// Wazuh 4.14 reports `passed`, `failed` or `not applicable`.
    #[serde(default)]
    pub result: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub rationale: Option<String>,
    #[serde(default)]
    pub remediation: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Copy)]
pub struct Sca<'a>(pub(super) &'a ManagerClient);

pub(crate) fn validate_checks_page(policy_id: &str, limit: usize) -> Result<()> {
    segment("policy_id", policy_id)?;
    Query::validate_limit(limit)
}

impl Sca<'_> {
    /// Streams [`Self::policies`] from the query offset, stopping after a failed batch.
    pub fn policies_pages(self, agent: &AgentId, query: Query) -> Pages<Policy> {
        self.0.pages(vec!["sca".into(), agent.to_string()], query)
    }

    /// Streams [`Self::checks`] from the query offset, stopping after a failed batch.
    pub fn checks_pages(self, agent: &AgentId, policy: &str, query: Query) -> Pages<Check> {
        self.0.pages(
            vec![
                "sca".into(),
                agent.to_string(),
                "checks".into(),
                policy.into(),
            ],
            query,
        )
    }

    /// Reads one page of policy summaries.
    ///
    /// `GET /sca/{agent_id}`. RBAC: `sca:read`.
    /// On the first scan a summary can arrive before its checks.
    pub async fn policies(self, agent: &AgentId, query: &Query) -> Result<Batch<Policy>> {
        self.0
            .batch(
                Method::GET,
                &["sca", agent.as_str()],
                &query.params()?,
                None,
            )
            .await
    }

    pub(crate) async fn failed_checks(
        self,
        agent: &AgentId,
        policy: &str,
        query: Query,
    ) -> Result<Batch<Check>> {
        self.checks(agent, policy, &query.filter("result", "failed"))
            .await
    }

    /// Reads one page of checks for a policy on this agent.
    ///
    /// `GET /sca/{agent_id}/checks/{policy_id}`. RBAC: `sca:read`.
    pub async fn checks(
        self,
        agent: &AgentId,
        policy: &str,
        query: &Query,
    ) -> Result<Batch<Check>> {
        segment("policy", policy)?;
        self.0
            .batch(
                Method::GET,
                &["sca", agent.as_str(), "checks", policy],
                &query.params()?,
                None,
            )
            .await
    }
}
