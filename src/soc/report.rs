use crate::{
    AgentRef, Batch, Error,
    domain::TimeRange,
    error::ErrorDiagnostics,
    indexer::{Alert, SearchResponse, Vulnerability},
    manager::{
        agents::Agent,
        fim::{FileRecord, LastScan},
        inventory::{OsInventory, Package, Port, Process, Service, User},
        sca::{Check, Policy},
    },
};
use jiff::Timestamp;
use serde::Serialize;
use std::sync::Arc;

/// One independently retrieved part of a triage report.
#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Section<T> {
    /// Data was returned, possibly with item failures or incomplete search results.
    #[non_exhaustive]
    Available {
        retrieved_at: Timestamp,
        /// True for skipped or remaining items, partial results or incomplete nested checks.
        limited: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        pagination: Option<Pagination>,
        data: T,
    },
    /// Retrieval failed. The report retains diagnostics and omits the raw error on serialization.
    #[non_exhaustive]
    Unavailable {
        retrieved_at: Timestamp,
        error: String,
        diagnostics: ErrorDiagnostics,
        #[serde(skip)]
        source: Arc<Error>,
    },
}

impl<T> Section<T> {
    pub(super) fn unavailable(error: impl Into<Arc<Error>>) -> Self {
        let source = error.into();
        Self::Unavailable {
            retrieved_at: Timestamp::now(),
            error: source.to_string(),
            diagnostics: source.diagnostics(),
            source,
        }
    }

    /// Full response details can contain credentials or event data. They are
    /// excluded from report serialization and ordinary Debug output.
    pub fn source_error(&self) -> Option<&Error> {
        match self {
            Self::Unavailable { source, .. } => Some(source),
            Self::Available { .. } => None,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize)]
#[non_exhaustive]
pub struct Pagination {
    pub offset: usize,
    pub limit: usize,
    pub has_more: bool,
}

/// One policy's failed checks, with pagination independent of the policy list.
#[derive(Debug, Serialize)]
#[non_exhaustive]
pub struct PolicyChecks {
    pub policy_id: String,
    /// Also marked limited when the total disagrees with the policy's failure count.
    pub checks: Section<Batch<Check>>,
}

/// A successful triage can contain unavailable or limited sections.
#[derive(Debug, Serialize)]
#[non_exhaustive]
pub struct TriageReport {
    pub agent: AgentRef,
    pub time: TimeRange,
    pub identity: Section<Batch<Agent>>,
    pub os: Section<Batch<OsInventory>>,
    pub packages: Section<Batch<Package>>,
    pub processes: Section<Batch<Process>>,
    pub ports: Section<Batch<Port>>,
    pub services: Section<Batch<Service>>,
    pub users: Section<Batch<User>>,
    pub policies: Section<Batch<Policy>>,
    pub failed_checks: Section<Vec<PolicyChecks>>,
    pub files: Section<Batch<FileRecord>>,
    pub last_fim_scan: Section<Batch<LastScan>>,
    pub alerts: Section<SearchResponse<Alert>>,
    pub file_changes: Section<SearchResponse<Alert>>,
    pub vulnerabilities: Section<SearchResponse<Vulnerability>>,
}
