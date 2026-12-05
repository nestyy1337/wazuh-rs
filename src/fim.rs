//! File integrity monitoring records, last-scan times, scan requests and scan waits.

use crate::{
    AgentId, AgentTargets, Batch, Error, ManagerClient, Query, Result,
    poll::{self, Observation, WaitOptions, WaitOutcome},
};
use futures_core::Stream;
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

#[derive(Debug)]
pub struct Fim<'a>(pub(crate) &'a ManagerClient);
impl Fim<'_> {
    pub fn files_pages(
        &self,
        agent: &AgentId,
        query: Query,
    ) -> impl Stream<Item = Result<Batch<FileRecord>>> + Send + 'static {
        self.0
            .pages(vec!["syscheck".into(), agent.to_string()], query)
    }

    pub fn files_bounded_pages(
        &self,
        agent: &AgentId,
        query: Query,
        max_pages: usize,
    ) -> impl Stream<Item = Result<Batch<FileRecord>>> + Send + 'static {
        self.0
            .bounded_pages(vec!["syscheck".into(), agent.to_string()], query, max_pages)
    }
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
    /// Requests a scan. Poll `last_scan` and inspect indexed events separately.
    pub async fn run_scan(&self, targets: &AgentTargets) -> Result<Batch<AgentId>> {
        self.0
            .batch(Method::PUT, &["syscheck"], &targets.query()?, None)
            .await
    }

    /// Observes a completed scan newer than a caller-supplied baseline. Capture
    /// the baseline before requesting a scan. This does not prove causality.
    pub async fn wait_for_scan(
        &self,
        agent: &AgentId,
        baseline: &LastScan,
        options: WaitOptions,
    ) -> Result<WaitOutcome<Batch<LastScan>>> {
        let baseline_start = scan_time(baseline.start.as_deref())
            .transpose()
            .map_err(|_| Error::InvalidInput("baseline start must be RFC3339"))?;
        let baseline_end = scan_time(baseline.end.as_deref())
            .transpose()
            .map_err(|_| Error::InvalidInput("baseline end must be RFC3339"))?;
        poll::poll(
            options,
            |deadline| {
                let client = self.0.with_deadline(deadline);
                async move {
                    let batch = client.fim().last_scan(agent).await?;
                    if batch.is_success()
                        && batch.total_affected_items == 0
                        && batch.affected_items.is_empty()
                    {
                        Ok(None)
                    } else {
                        Ok(Some(batch))
                    }
                }
            },
            |batch| {
                if !batch.is_success()
                    || batch.total_affected_items != 1
                    || batch.affected_items.len() != 1
                {
                    return Observation::Stop;
                }
                let scan = &batch.affected_items[0];
                let (start, end) = match (
                    scan_time(scan.start.as_deref()),
                    scan_time(scan.end.as_deref()),
                ) {
                    (Some(Ok(start)), Some(Ok(end))) => (start, end),
                    (Some(Err(_)), _) | (_, Some(Err(_))) => return Observation::Stop,
                    _ => return Observation::Pending,
                };
                if end >= start
                    && baseline_start.is_none_or(|old| start > old)
                    && baseline_end.is_none_or(|old| end > old)
                {
                    Observation::Ready
                } else {
                    Observation::Pending
                }
            },
        )
        .await
    }
}

fn scan_time(
    value: Option<&str>,
) -> Option<std::result::Result<chrono::DateTime<chrono::FixedOffset>, chrono::ParseError>> {
    value.map(chrono::DateTime::parse_from_rfc3339)
}
