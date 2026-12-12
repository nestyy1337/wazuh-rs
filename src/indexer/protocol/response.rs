use crate::{Error, Result, SecretString};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::collections::BTreeMap;

/// An indexed document with its original index and document ID.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SearchHit<T> {
    #[serde(rename = "_index")]
    pub index: String,
    #[serde(rename = "_id")]
    pub id: String,
    #[serde(rename = "_source")]
    pub source: T,
    /// Pass the last hit's values to [`SearchOptions::search_after`](crate::indexer::SearchOptions::search_after) to continue the same sort.
    #[serde(default)]
    pub sort: Vec<Value>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// The reported hit count can be a lower bound rather than an exact total.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum TotalHits {
    Object { value: usize, relation: String },
    Number(usize),
}

impl TotalHits {
    pub fn value(&self) -> usize {
        match self {
            Self::Object { value, .. } | Self::Number(value) => *value,
        }
    }

    /// Treats numeric totals and objects with `relation` equal to `eq` as exact.
    pub fn is_exact(&self) -> bool {
        match self {
            Self::Object { relation, .. } => relation == "eq",
            Self::Number(_) => true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Hits<T> {
    pub total: TotalHits,
    pub hits: Vec<SearchHit<T>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Shards {
    pub failed: usize,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// One page of hits, which can be incomplete even after HTTP success.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SearchResponse<T> {
    pub hits: Hits<T>,
    pub timed_out: bool,
    #[serde(rename = "_shards")]
    pub shards: Shards,
    #[serde(default)]
    pub took: Option<u64>,
    #[serde(default)]
    pub aggregations: BTreeMap<String, Value>,
    #[serde(default, skip_serializing)]
    _scroll_id: Option<SecretString>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl<T> SearchResponse<T> {
    /// Decodes a named result without consuming it. A missing name is a protocol error.
    pub fn aggregation<A: DeserializeOwned>(&self, name: &str) -> Result<A> {
        let value = self
            .aggregations
            .get(name)
            .ok_or(Error::protocol("requested aggregation is missing"))?;
        serde_json::from_value(value.clone()).map_err(Error::decode)
    }

    /// Checks for server timeouts and failed shards, not whether all hits fit on this page.
    pub fn is_complete(&self) -> bool {
        !self.timed_out && self.shards.failed == 0
    }

    /// Returns true if this page alone holds fewer hits than reported or the total is inexact.
    /// Use [`Self::has_more`] with the page offset to account for previous pages.
    pub fn is_truncated(&self) -> bool {
        self.has_more(0)
    }

    /// Whether the reported total permits another page after this offset.
    /// Inexact totals remain conservative. Also inspect `is_complete()`.
    pub fn has_more(&self, offset: usize) -> bool {
        !self.hits.total.is_exact()
            || offset.saturating_add(self.hits.hits.len()) < self.hits.total.value()
    }
}
