//! Manager `/rootcheck` findings, scan timestamps and scan requests.

use super::protocol::target_params;
use crate::{
    AgentId, AgentTargets, Batch, ManagerClient, Method, Query, Result, manager::fim::LastScan,
};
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
        crate::protocol::wazuh_time(self.date_first.as_deref())
    }

    pub fn last_time(&self) -> Result<Option<jiff::Timestamp>> {
        crate::protocol::wazuh_time(self.date_last.as_deref())
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Rootcheck<'a>(pub(super) &'a ManagerClient);

impl Rootcheck<'_> {
    /// Reads one page of findings for an agent.
    ///
    /// `GET /rootcheck/{agent_id}`. RBAC: `rootcheck:read`.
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
    /// Reads rootcheck scan times, independent of file integrity scans.
    ///
    /// `GET /rootcheck/{agent_id}/last_scan`. RBAC: `rootcheck:read`.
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
    /// Requests a scan with `PUT /rootcheck` (`rootcheck:run`).
    /// The batch reports dispatch, not completion.
    pub async fn run_scan(self, targets: &AgentTargets) -> Result<Batch<AgentId>> {
        self.0
            .batch(Method::PUT, &["rootcheck"], &target_params(targets)?, None)
            .await
    }
}
