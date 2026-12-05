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

#[derive(Debug)]
pub struct Rootcheck<'a>(pub(crate) &'a ManagerClient);

impl Rootcheck<'_> {
    pub async fn findings(&self, agent: &AgentId, query: &Query) -> Result<Batch<Finding>> {
        self.0
            .batch(
                Method::GET,
                &["rootcheck", agent.as_str()],
                &query.params()?,
                None,
            )
            .await
    }
    pub fn findings_bounded_pages(
        &self,
        agent: &AgentId,
        query: Query,
        max_pages: usize,
    ) -> impl futures_core::Stream<Item = Result<Batch<Finding>>> + Send + 'static {
        self.0.bounded_pages(
            vec!["rootcheck".into(), agent.to_string()],
            query,
            max_pages,
        )
    }
    pub async fn last_scan(&self, agent: &AgentId) -> Result<Batch<LastScan>> {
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
    pub async fn run_scan(&self, targets: &AgentTargets) -> Result<Batch<AgentId>> {
        self.0
            .batch(Method::PUT, &["rootcheck"], &targets.query()?, None)
            .await
    }
}
