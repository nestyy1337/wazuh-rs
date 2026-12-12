//! Indexer alert, vulnerability and inventory searches with explicit async scroll cleanup.

mod alerts;
mod client;
pub mod inventory;
mod protocol;
mod routes;
pub mod search;
pub mod security;
mod vulnerabilities;

pub use crate::domain::{CveId, Indicator, TimeRange};
pub use alerts::{Alert, AlertQuery};
pub use client::{IndexerAuth, IndexerBuilder, IndexerClient};
pub use inventory::{InventoryDocument, InventoryKind, InventoryQuery};
pub use protocol::{Hits, Scroll, SearchHit, SearchResponse, Shards, TotalHits};
pub(crate) use protocol::{validate_page_size, validate_window};
pub use search::{
    Aggregation, DateHistogramAggregation, SearchOptions, SortOrder, TermsAggregation,
};
pub use vulnerabilities::{
    AffectedPackage, Vulnerability, VulnerabilityDetails, VulnerabilityQuery,
};

use crate::AgentId;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// Agent identity as indexed with the document, not a live manager lookup.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct EventAgent {
    #[serde(default)]
    pub id: Option<AgentId>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub ip: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}
