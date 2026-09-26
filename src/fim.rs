use crate::{AgentId, AgentTargets, Batch, ManagerClient, Query, Result};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileRecord {
    pub file: String,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub sha1: Option<String>,
    #[serde(default)]
    pub md5: Option<String>,
    #[serde(default)]
    pub date: Option<String>,
    #[serde(default)]
    pub mtime: Option<String>,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub changes: Option<u64>,
    #[serde(default)]
    pub perm: Option<String>,
    #[serde(default)]
    pub uname: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LastScan {
    #[serde(default)]
    pub start: Option<String>,
    #[serde(default)]
    pub end: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

pub struct Fim<'a>(pub(crate) &'a ManagerClient);
impl Fim<'_> {
    pub async fn files(&self, agent: &AgentId, query: &Query) -> Result<Batch<FileRecord>> {
        self.0
            .batch(
                Method::GET,
                &["syscheck", agent.as_str()],
                &query.params()?,
                None,
            )
            .await
    }
    pub async fn last_scan(&self, agent: &AgentId) -> Result<Batch<LastScan>> {
        self.0
            .batch(
                Method::GET,
                &["syscheck", agent.as_str(), "last_scan"],
                &[],
                None,
            )
            .await
    }
    /// Requests a scan. Poll last_scan and inspect indexed events separately.
    pub async fn run_scan(&self, targets: &AgentTargets) -> Result<Batch<AgentId>> {
        self.0
            .batch(Method::PUT, &["syscheck"], &targets.query()?, None)
            .await
    }
}
