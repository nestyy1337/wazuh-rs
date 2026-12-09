//! Shared indexer sorting and aggregation options.

use crate::{Error, Result, indexer::TimeRange};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SortOrder {
    Asc,
    Desc,
}

#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Aggregation {
    #[non_exhaustive]
    Terms { field: String, size: usize },
    #[non_exhaustive]
    DateHistogram {
        field: String,
        fixed_interval: String,
        /// Emits empty buckets across this range, so gaps stay visible.
        bounds: Option<TimeRange>,
    },
    /// Indexer DSL, including nested aggregations and metrics.
    Raw(Value),
}

impl Aggregation {
    pub fn terms(field: impl Into<String>, size: usize) -> Self {
        Self::Terms {
            field: field.into(),
            size,
        }
    }

    pub fn date_histogram(field: impl Into<String>, fixed_interval: impl Into<String>) -> Self {
        Self::DateHistogram {
            field: field.into(),
            fixed_interval: fixed_interval.into(),
            bounds: None,
        }
    }

    /// A date histogram with a bucket for every interval in `range`, including
    /// empty ones. The plain histogram omits empty intervals at the edges and
    /// returns nothing for a window without documents.
    pub fn date_histogram_over(
        field: impl Into<String>,
        fixed_interval: impl Into<String>,
        range: &TimeRange,
    ) -> Self {
        Self::DateHistogram {
            field: field.into(),
            fixed_interval: fixed_interval.into(),
            bounds: Some(range.clone()),
        }
    }

    fn body(&self) -> Result<Value> {
        match self {
            Self::Terms { field, size } => {
                field_name(field)?;
                if !(1..=5000).contains(size) {
                    return Err(Error::invalid("size", "must be 1 to 5000"));
                }
                Ok(json!({"terms":{"field":field,"size":size,"show_term_doc_count_error":true}}))
            }
            Self::DateHistogram {
                field,
                fixed_interval,
                bounds,
            } => {
                field_name(field)?;
                let number_end = fixed_interval
                    .bytes()
                    .take_while(u8::is_ascii_digit)
                    .count();
                let (number, unit) = fixed_interval.split_at(number_end);
                if !number.parse::<u64>().is_ok_and(|n| n > 0)
                    || !["ms", "s", "m", "h", "d"].contains(&unit)
                {
                    return Err(Error::invalid(
                        "interval",
                        "must be positive with unit ms, s, m, h or d",
                    ));
                }
                let mut histogram = json!({"field":field,"fixed_interval":fixed_interval});
                if let Some(range) = bounds {
                    histogram["min_doc_count"] = json!(0);
                    histogram["extended_bounds"] = json!({
                        "min": range.start().as_millisecond(),
                        "max": range.end().as_millisecond(),
                    });
                }
                Ok(json!({"date_histogram":histogram}))
            }
            Self::Raw(value)
                if value.is_object() && value.as_object().is_some_and(|v| !v.is_empty()) =>
            {
                Ok(value.clone())
            }
            Self::Raw(_) => Err(Error::invalid(
                "aggregation",
                "must be a nonempty JSON object",
            )),
        }
    }
}

fn field_name(field: &str) -> Result<()> {
    if field.trim().is_empty() || field.chars().any(char::is_control) {
        return Err(Error::invalid(
            "field",
            "must be nonempty without control characters",
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Default)]
#[must_use]
pub struct SearchOptions {
    sort: Vec<(String, SortOrder)>,
    aggregations: BTreeMap<String, Aggregation>,
    aggregations_only: bool,
    from: usize,
    search_after: Vec<Value>,
}

impl SearchOptions {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a sort field. Any sort field replaces the query type's default
    /// order, such as newest-first for alerts, so add every field you need.
    /// Use a unique final field when ordering equal timestamps. Missing values
    /// sort last. Sorting does not create historical state data.
    pub fn sort(mut self, field: impl Into<String>, order: SortOrder) -> Self {
        self.sort.push((field.into(), order));
        self
    }

    pub fn aggregate(mut self, name: impl Into<String>, aggregation: Aggregation) -> Self {
        self.aggregations.insert(name.into(), aggregation);
        self
    }

    /// Skips leading hits for offset pagination. `from` plus the page size must
    /// stay within the indexer's 10,000 hit window; scroll for deeper reads.
    pub fn from(mut self, from: usize) -> Self {
        self.from = from;
        self
    }

    /// Continues after a previous page's last hit, passing that hit's `sort`
    /// values. Unlike `from`, this is not limited to the first 10,000 hits.
    /// Every page needs the same explicit sort ending in a unique field, such
    /// as `timestamp` then `id` for alerts, or equal values can repeat or skip.
    pub fn search_after(mut self, values: Vec<Value>) -> Self {
        self.search_after = values;
        self
    }

    /// Requests counts/aggregations without hits. Hit truncation is still reported.
    pub fn aggregations_only(mut self) -> Self {
        self.aggregations_only = true;
        self
    }

    pub(crate) fn apply(&self, body: &mut Value) -> Result<()> {
        if !self.sort.is_empty() {
            let sort = self
                .sort
                .iter()
                .map(|(field, order)| {
                    field_name(field)?;
                    Ok(json!({(field):{"order":order,"missing":"_last"}}))
                })
                .collect::<Result<Vec<_>>>()?;
            body["sort"] = json!(sort);
        }
        if !self.aggregations.is_empty() {
            let mut aggregations = BTreeMap::new();
            for (name, aggregation) in &self.aggregations {
                if name.trim().is_empty() {
                    return Err(Error::invalid("aggregation_name", "cannot be empty"));
                }
                aggregations.insert(name, aggregation.body()?);
            }
            body["aggs"] = json!(aggregations);
        }
        if self.aggregations_only {
            body["size"] = json!(0);
        }
        if !self.search_after.is_empty() {
            if self.sort.is_empty() {
                return Err(Error::invalid(
                    "search_after",
                    "needs an explicit sort ending in a unique field",
                ));
            }
            if self.search_after.len() != self.sort.len() {
                return Err(Error::invalid(
                    "search_after",
                    "needs one value per sort field",
                ));
            }
            if self.from > 0 {
                return Err(Error::invalid("from", "must be zero with search_after"));
            }
            body["search_after"] = json!(self.search_after);
        }
        if self.from > 0 {
            let size = body["size"]
                .as_u64()
                .map_or(0, |size| usize::try_from(size).unwrap_or(usize::MAX));
            if self.from.saturating_add(size) > 10_000 {
                return Err(Error::invalid(
                    "from",
                    "plus page size cannot exceed 10000; scroll deeper results",
                ));
            }
            body["from"] = json!(self.from);
        }
        Ok(())
    }

    pub(crate) fn scroll_sort(&self) -> Result<bool> {
        if self.from > 0 {
            return Err(Error::invalid("from", "must be zero when scrolling"));
        }
        if !self.search_after.is_empty() {
            return Err(Error::invalid(
                "search_after",
                "cannot be combined with scrolling",
            ));
        }
        if self.aggregations_only || !self.aggregations.is_empty() {
            return Err(Error::invalid(
                "aggregations",
                "run them as a separate search before scrolling",
            ));
        }
        Ok(!self.sort.is_empty())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct TermsBucket {
    pub key: Value,
    pub doc_count: u64,
    #[serde(default)]
    pub doc_count_error_upper_bound: Option<i64>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl TermsBucket {
    /// The key of a keyword or text aggregation. Numeric and boolean keys
    /// return `None`; read them from `key` directly.
    pub fn key_str(&self) -> Option<&str> {
        self.key.as_str()
    }

    /// Decodes a nested aggregation requested with [`Aggregation::Raw`], such
    /// as the top description under each rule ID bucket.
    pub fn aggregation<A: DeserializeOwned>(&self, name: &str) -> Result<A> {
        nested(&self.extra, name)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct TermsAggregation {
    pub buckets: Vec<TermsBucket>,
    #[serde(default)]
    pub doc_count_error_upper_bound: Option<i64>,
    #[serde(default)]
    pub sum_other_doc_count: Option<u64>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl TermsAggregation {
    /// More values matched than the requested bucket size; their documents
    /// are counted in `sum_other_doc_count`. Normal for a top-N. An unreported
    /// count is treated as more values.
    pub fn has_more_values(&self) -> bool {
        self.sum_other_doc_count != Some(0)
    }

    /// Every listed bucket's count is exact. Counts can be overestimated when
    /// a shard's top values differ from the global ones; an unreported error
    /// bound is treated as inexact.
    pub fn counts_exact(&self) -> bool {
        self.doc_count_error_upper_bound == Some(0)
            && self
                .buckets
                .iter()
                .all(|b| b.doc_count_error_upper_bound.is_none_or(|n| n == 0))
    }

    /// Every matching value is listed with an exact count: no more values and
    /// exact counts. Needed when a missing value matters, such as an endpoint
    /// left out of a hunt. Also check `SearchResponse::is_complete`, and note
    /// that counts are documents, not distinct endpoints.
    pub fn is_complete(&self) -> bool {
        !self.has_more_values() && self.counts_exact()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DateHistogramBucket {
    /// Unix epoch milliseconds.
    pub key: i64,
    #[serde(default)]
    pub key_as_string: Option<String>,
    pub doc_count: u64,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl DateHistogramBucket {
    /// Decodes a nested aggregation requested with [`Aggregation::Raw`].
    pub fn aggregation<A: DeserializeOwned>(&self, name: &str) -> Result<A> {
        nested(&self.extra, name)
    }
}

fn nested<A: DeserializeOwned>(extra: &BTreeMap<String, Value>, name: &str) -> Result<A> {
    let value = extra
        .get(name)
        .ok_or(Error::protocol("requested aggregation is missing"))?;
    serde_json::from_value(value.clone()).map_err(Error::decode)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DateHistogramAggregation {
    pub buckets: Vec<DateHistogramBucket>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}
