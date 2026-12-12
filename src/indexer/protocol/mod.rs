//! `OpenSearch` requests and response envelopes shared across index patterns.

mod response;
mod scroll;

pub use response::{Hits, SearchHit, SearchResponse, Shards, TotalHits};
pub use scroll::Scroll;

use crate::{Error, Result};
use serde_json::{Value, json};

pub(crate) fn validate_page_size(field: &'static str, size: usize) -> Result<()> {
    if !(1..=5000).contains(&size) {
        return Err(Error::invalid(field, "must be 1 to 5000"));
    }
    Ok(())
}

pub(crate) fn validate_window(field: &'static str, from: usize, size: usize) -> Result<()> {
    if from.saturating_add(size) > 10_000 {
        return Err(Error::invalid(
            field,
            "plus page size cannot exceed 10000; scroll deeper results",
        ));
    }
    Ok(())
}

pub(super) fn search_body(filters: &[Value], size: usize) -> Result<Value> {
    validate_page_size("page_size", size)?;
    if filters.iter().any(|filter| !filter.is_object()) {
        return Err(Error::invalid("filter", "must be a JSON object"));
    }
    Ok(json!({"size": size, "track_total_hits": true, "query": {"bool": {"filter": filters}}}))
}
