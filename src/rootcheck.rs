//! Native rootcheck observations and explicit scan requests.

use crate::{AgentId, AgentTargets, Batch, ManagerClient, Method, Query, Result, fim::LastScan};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Deserialize)]
#[non_exhaustive]
pub struct Finding {
    #[serde(default)]
    pub log: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub date_first: Option<String>,
    #[serde(default)]
    pub date_last: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl Finding {
    pub fn first_time(&self) -> Result<Option<jiff::Timestamp>> {
        crate::types::wazuh_time(self.date_first.as_deref())
    }

    pub fn last_time(&self) -> Result<Option<jiff::Timestamp>> {
        crate::types::wazuh_time(self.date_last.as_deref())
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Rootcheck<'a>(pub(crate) &'a ManagerClient);

impl Rootcheck<'_> {
    pub async fn findings(self, agent: &AgentId, query: &Query) -> Result<Batch<Finding>> {
        self.0
            .batch(
                Method::GET,
                &["rootcheck", agent.as_str()],
                &query.params()?,
                None,
            )
            .await
    }
    pub async fn last_scan(self, agent: &AgentId) -> Result<Batch<LastScan>> {
        self.0
            .batch(
                Method::GET,
                &["rootcheck", agent.as_str(), "last_scan"],
                &[],
                None,
            )
            .await
    }
    /// Dispatch is not evidence that the endpoint completed a scan.
    pub async fn run_scan(self, targets: &AgentTargets) -> Result<Batch<AgentId>> {
        self.0
            .batch(Method::PUT, &["rootcheck"], &targets.query()?, None)
            .await
    }
}
