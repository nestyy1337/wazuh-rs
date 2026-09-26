use crate::{AgentId, Batch, ManagerClient, Query, Result, types::segment};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    pub policy_id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Check {
    pub id: crate::inventory::NumericId,
    #[serde(default)]
    pub policy_id: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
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

pub struct Sca<'a>(pub(crate) &'a ManagerClient);
impl Sca<'_> {
    pub async fn policies(&self, agent: &AgentId, query: &Query) -> Result<Batch<Policy>> {
        self.0
            .batch(
                Method::GET,
                &["sca", agent.as_str()],
                &query.params()?,
                None,
            )
            .await
    }
    pub async fn checks(
        &self,
        agent: &AgentId,
        policy: &str,
        query: &Query,
    ) -> Result<Batch<Check>> {
        segment(policy)?;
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
