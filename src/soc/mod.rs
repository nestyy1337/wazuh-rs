//! Endpoint triage across manager and indexer data, and bounded indexer hunts.

mod hunt;
mod report;
mod triage;

pub use hunt::{EndpointEvidence, Evidence, HuntQuery, HuntReport};
pub use report::{Pagination, PolicyChecks, Section, TriageReport};
pub use triage::{TriageOptions, TriageSection};

use crate::{Error, IndexerClient, ManagerClient, Result};

/// Pairs a manager and indexer under a caller-supplied deployment label.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct SocClient {
    deployment: String,
    pub manager: ManagerClient,
    pub indexer: IndexerClient,
}

impl SocClient {
    /// Uses `deployment` to distinguish identical agent IDs in different installations.
    pub fn new(
        deployment: impl Into<String>,
        manager: ManagerClient,
        indexer: IndexerClient,
    ) -> Result<Self> {
        let deployment = deployment.into();
        if deployment.trim().is_empty() {
            return Err(Error::invalid("deployment", "cannot be empty"));
        }
        Ok(Self {
            deployment,
            manager,
            indexer,
        })
    }
}
