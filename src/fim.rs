//! Manager `/syscheck` file inventory, scan requests and completion waits.

use crate::{
    AgentId, AgentTargets, Batch, Error, ManagerClient, Query, Result,
    pagination::Pages,
    poll::{self, Observation, WaitOptions, WaitOutcome},
    types::wazuh_time,
};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// Current file state, not a history of indexed change events.
/// The manager can return empty strings for checksums and `mtime`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct FileRecord {
    pub file: String,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub sha1: Option<String>,
    #[serde(default)]
    pub md5: Option<String>,
    /// Time of the alert, distinct from the file modification time (`mtime`).
    #[serde(default)]
    pub date: Option<String>,
    #[serde(default)]
    pub mtime: Option<String>,
    /// File size in bytes.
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

impl FileRecord {
    /// When the manager last recorded an event for the file.
    pub fn last_event_time(&self) -> Result<Option<jiff::Timestamp>> {
        wazuh_time(self.date.as_deref())
    }

    /// Parses `mtime`. An empty string is a parse error, not a missing value.
    pub fn modified_time(&self) -> Result<Option<jiff::Timestamp>> {
        wazuh_time(self.mtime.as_deref())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct LastScan {
    #[serde(default)]
    pub start: Option<String>,
    #[serde(default)]
    pub end: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl LastScan {
    pub fn start_time(&self) -> Result<Option<jiff::Timestamp>> {
        wazuh_time(self.start.as_deref())
    }

    /// `None` while a scan is running.
    pub fn end_time(&self) -> Result<Option<jiff::Timestamp>> {
        wazuh_time(self.end.as_deref())
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Fim<'a>(pub(crate) &'a ManagerClient);
impl Fim<'_> {
    /// Streams [`Self::files`] from the query offset, stopping after a failed batch.
    pub fn files_pages(self, agent: &AgentId, query: Query) -> Pages<FileRecord> {
        self.0
            .pages(vec!["syscheck".into(), agent.to_string()], query)
    }

    /// Reads one page of current file records.
    ///
    /// `GET /syscheck/{agent_id}`. RBAC: `syscheck:read`.
    pub async fn files(self, agent: &AgentId, query: &Query) -> Result<Batch<FileRecord>> {
        self.0
            .batch(
                Method::GET,
                &["syscheck", agent.as_str()],
                &query.params()?,
                None,
            )
            .await
    }
    /// Reads scan timestamps to use as a baseline for [`Self::wait_for_scan`].
    ///
    /// `GET /syscheck/{agent_id}/last_scan`. RBAC: `syscheck:read`.
    pub async fn last_scan(self, agent: &AgentId) -> Result<Batch<LastScan>> {
        self.0
            .batch(
                Method::GET,
                &["syscheck", agent.as_str(), "last_scan"],
                &[],
                None,
            )
            .await
    }
    /// Requests a scan with `PUT /syscheck` (`syscheck:run`).
    /// Poll `last_scan` and inspect indexed events separately.
    pub async fn run_scan(self, targets: &AgentTargets) -> Result<Batch<AgentId>> {
        self.0
            .batch(Method::PUT, &["syscheck"], &targets.query()?, None)
            .await
    }

    /// Observes a completed scan newer than a caller-supplied baseline. Capture
    /// the baseline before requesting a scan. This does not prove causality.
    pub async fn wait_for_scan(
        self,
        agent: &AgentId,
        baseline: &LastScan,
        options: WaitOptions,
    ) -> Result<WaitOutcome<Batch<LastScan>>> {
        let baseline_start = scan_time(baseline.start.as_deref())
            .transpose()
            .map_err(|_| Error::invalid("baseline.start", "must be an RFC 3339 timestamp"))?;
        let baseline_end = scan_time(baseline.end.as_deref())
            .transpose()
            .map_err(|_| Error::invalid("baseline.end", "must be an RFC 3339 timestamp"))?;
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

fn scan_time(value: Option<&str>) -> Option<std::result::Result<jiff::Timestamp, jiff::Error>> {
    value.map(str::parse)
}
