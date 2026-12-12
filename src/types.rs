//! Shared identifiers, explicit mutation targets, manager queries and batch envelopes.
//!
//! A query can select only some fields. A missing optional field does not mean
//! the request failed. Models with an `extra` map retain unrecognized fields.
//!
//! Timestamp accessors parse dates on demand into `jiff::Timestamp`. They accept
//! offsets like `+0000` and `+00:00`, treat empty strings and the manager's
//! `9999-12-31` sentinel as absent, and return errors for invalid dates.

use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, fmt};
use zeroize::Zeroizing;

/// An owned secret. Debug is redacted; serialization is deliberately absent.
#[derive(Clone)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }
    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        Ok(Self::new(String::deserialize(deserializer)?))
    }
}

/// Numeric agent identifier, retaining leading zeros.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AgentId(String);

impl AgentId {
    /// Accepts 3 to 32 ASCII digits, including `000` for the manager.
    pub fn new(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        if !(3..=32).contains(&value.len()) || !value.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::invalid(
                "agent_id",
                "must contain 3 to 32 ASCII digits",
            ));
        }
        Ok(Self(value))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
    pub(crate) fn require_endpoint(&self) -> Result<()> {
        if self.as_str() == "000" {
            return Err(Error::invalid(
                "agent_id",
                "manager agent 000 cannot be an endpoint mutation target",
            ));
        }
        Ok(())
    }
}
impl TryFrom<String> for AgentId {
    type Error = Error;
    fn try_from(value: String) -> Result<Self> {
        Self::new(value)
    }
}
impl From<AgentId> for String {
    fn from(value: AgentId) -> Self {
        value.0
    }
}
impl fmt::Display for AgentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(&self.0)
    }
}
impl std::str::FromStr for AgentId {
    type Err = Error;
    fn from_str(value: &str) -> Result<Self> {
        Self::new(value)
    }
}

/// An identifier that Wazuh returns as a string in some responses and as a
/// JSON number in others, such as rule, check and process IDs.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum NumericId {
    String(String),
    Number(u64),
}

impl NumericId {
    /// The numeric value, when the string form holds a plain number.
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::String(value) => value.parse().ok(),
            Self::Number(value) => Some(*value),
        }
    }
}

impl fmt::Display for NumericId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::String(value) => f.pad(value),
            Self::Number(value) => fmt::Display::fmt(value, f),
        }
    }
}

/// Identifies an agent across deployments where the same numeric ID can recur.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AgentRef {
    pub deployment: String,
    pub agent_id: AgentId,
}

impl AgentRef {
    pub fn new(deployment: impl Into<String>, agent_id: AgentId) -> Self {
        Self {
            deployment: deployment.into(),
            agent_id,
        }
    }
}

/// Explicit mutation targets. An empty list can never mean the entire fleet.
#[derive(Debug, Clone)]
pub struct AgentTargets(Vec<AgentId>);

impl AgentTargets {
    /// Defers the check for manager ID `000` until the request is built.
    pub fn one(id: AgentId) -> Self {
        Self(vec![id])
    }
    /// Sorts and deduplicates IDs, rejecting an empty set or manager ID `000`.
    pub fn selected(ids: impl IntoIterator<Item = AgentId>) -> Result<Self> {
        let mut ids: Vec<_> = ids.into_iter().collect();
        ids.sort();
        ids.dedup();
        if ids.is_empty() {
            return Err(Error::invalid("agents", "cannot be empty"));
        }
        for id in &ids {
            id.require_endpoint()?;
        }
        Ok(Self(ids))
    }
    pub fn ids(&self) -> &[AgentId] {
        &self.0
    }
    pub(crate) fn query(&self) -> Result<Vec<(String, String)>> {
        for id in &self.0 {
            id.require_endpoint()?;
        }
        Ok(vec![(
            "agents_list".into(),
            self.0
                .iter()
                .map(AgentId::as_str)
                .collect::<Vec<_>>()
                .join(","),
        )])
    }
}

/// Manager offset pagination and server-side filters. Streams do not provide
/// snapshot isolation: concurrent inventory changes can affect page membership.
#[derive(Debug, Clone)]
#[must_use]
pub struct Query {
    pub(crate) offset: usize,
    pub(crate) limit: usize,
    filters: BTreeMap<String, String>,
}

impl Default for Query {
    fn default() -> Self {
        Self {
            offset: 0,
            limit: 500,
            filters: BTreeMap::new(),
        }
    }
}

impl Query {
    pub fn new() -> Self {
        Self::default()
    }
    /// Sets the page size (1 to 5000, default 500), not a limit on the whole stream.
    pub fn limit(mut self, limit: usize) -> Self {
        self.limit = limit;
        self
    }
    pub fn offset(mut self, offset: usize) -> Self {
        self.offset = offset;
        self
    }
    /// Sets a query parameter, replacing any previous value with the same name.
    pub fn filter(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.filters.insert(name.into(), value.into());
        self
    }
    /// Sends the expression as the manager's `q` parameter.
    pub fn wql(self, expression: impl Into<String>) -> Self {
        self.filter("q", expression)
    }
    pub fn sort(self, fields: impl Into<String>) -> Self {
        self.filter("sort", fields)
    }
    /// Requests only these comma-separated fields. Include `id` when reading agents.
    pub fn select(self, fields: impl Into<String>) -> Self {
        self.filter("select", fields)
    }
    pub(crate) fn params(&self) -> Result<Vec<(String, String)>> {
        if !(1..=5000).contains(&self.limit) {
            return Err(Error::invalid("limit", "must be 1 to 5000"));
        }
        if self.filters.contains_key("offset") || self.filters.contains_key("limit") {
            return Err(Error::invalid(
                "filter",
                "use the offset and limit methods for pagination",
            ));
        }
        let mut params: Vec<_> = self
            .filters
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        params.push(("offset".into(), self.offset.to_string()));
        params.push(("limit".into(), self.limit.to_string()));
        Ok(params)
    }
}

/// One manager error can cover several IDs, so counting failures need not count failed items.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ItemFailure {
    #[serde(default)]
    pub id: Vec<Value>,
    pub error: ApiFailure,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ApiFailure {
    pub code: u64,
    pub message: String,
    #[serde(default)]
    pub remediation: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// A manager confirmation without item data, as returned when creating a group
/// or replacing a configuration file. The API outcome code has already been
/// checked; only a successful response produces this value.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Acknowledgement {
    #[serde(default)]
    pub message: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Includes item failures even when the HTTP status was 200.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(bound(deserialize = "T: Deserialize<'de>"))]
#[non_exhaustive]
pub struct Batch<T> {
    pub affected_items: Vec<T>,
    /// All matching items on the server, not only this page. To count without
    /// fetching everything, request `Query::new().limit(1)` and read this.
    pub total_affected_items: usize,
    #[serde(default)]
    pub failed_items: Vec<ItemFailure>,
    #[serde(default)]
    pub total_failed_items: usize,
    #[serde(default)]
    pub error: u64,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl<T> Batch<T> {
    /// Requires both a zero API code and no reported item failures.
    pub fn is_success(&self) -> bool {
        self.error == 0 && self.total_failed_items == 0 && self.failed_items.is_empty()
    }
    /// Compares this page's starting offset plus its affected count with the server total.
    pub fn has_more(&self, offset: usize) -> bool {
        offset.saturating_add(self.affected_items.len()) < self.total_affected_items
    }

    /// Returns the batch when nothing failed. Otherwise returns the failures as
    /// [`Error::PartialBatch`] and drops the affected items; inspect the batch
    /// directly when successful and failed items matter together.
    pub fn into_result(mut self) -> Result<Self> {
        match self.take_failure() {
            Some(error) => Err(error),
            None => Ok(self),
        }
    }

    /// Moves the failure details out as an error, leaving the affected items.
    pub(crate) fn take_failure(&mut self) -> Option<Error> {
        if self.is_success() {
            return None;
        }
        Some(Error::PartialBatch {
            code: self.error,
            total_failed_items: self.total_failed_items,
            failed_items: std::mem::take(&mut self.failed_items),
            message: self.message.take(),
            extra: std::mem::take(&mut self.extra),
        })
    }
}

/// The first rejected builder setting, reported when the request is sent so
/// that builder chains never need `?` part-way through.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Deferred(Option<(&'static str, &'static str)>);

impl Deferred {
    /// Keeps the value of a successful check and remembers the first failure.
    pub(crate) fn record<T>(&mut self, result: Result<T>) -> Option<T> {
        match result {
            Ok(value) => Some(value),
            Err(error) => {
                let (field, reason) = match error {
                    Error::InvalidInput { field, reason } => (field, reason),
                    _ => ("input", "was rejected"),
                };
                self.0.get_or_insert((field, reason));
                None
            }
        }
    }

    pub(crate) fn check(self) -> Result<()> {
        self.0
            .map_or(Ok(()), |(field, reason)| Err(Error::invalid(field, reason)))
    }
}

/// Serializes a request body built from caller data. Failure means the data
/// cannot be represented as JSON, such as a map with non-string keys.
pub(crate) fn to_json(value: &impl Serialize) -> Result<Value> {
    serde_json::to_value(value).map_err(|_| Error::invalid("body", "cannot be serialized as JSON"))
}

/// Parses a timestamp from a Wazuh response. Wazuh writes
/// `9999-12-31T23:59:59+00:00` where no time applies, such as the manager's
/// own keepalive, and some fields (FIM `mtime`) are allowed to be an empty
/// string. That sentinel, an empty string and a missing value are `None`. Any
/// other value that is not RFC 3339 (offsets may omit the colon) is a protocol
/// error.
pub(crate) fn wazuh_time(value: Option<&str>) -> Result<Option<jiff::Timestamp>> {
    match value {
        None => Ok(None),
        Some(text) if text.is_empty() || text.starts_with("9999-12-31") => Ok(None),
        Some(text) => text
            .parse()
            .map(Some)
            .map_err(|_| Error::protocol("timestamp is not RFC 3339")),
    }
}

pub(crate) fn segment(field: &'static str, value: &str) -> Result<()> {
    if value.is_empty()
        || value == "."
        || value == ".."
        || value.contains(['/', '\\', '%', '?', '#'])
        || value.chars().any(char::is_control)
    {
        return Err(Error::invalid(field, "is not a valid path segment"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_honour_width_and_alignment() {
        let agent = AgentId::new("001").expect("valid agent id");
        assert_eq!(format!("[{agent:<5}]"), "[001  ]");
        assert_eq!(
            format!("[{:>6}]", NumericId::String("5715".into())),
            "[  5715]"
        );
        assert_eq!(format!("[{:<6}]", NumericId::Number(5715)), "[5715  ]");
    }

    #[test]
    fn auth_accepts_held_secrets_and_plain_strings() {
        let secret = SecretString::new("from-a-vault");
        let manager = crate::ManagerAuth::credentials("wazuh-wui", secret.clone());
        let indexer = crate::IndexerAuth::basic("admin", secret);
        assert!(
            matches!(manager, crate::ManagerAuth::Credentials { password, .. } if password.expose_secret() == "from-a-vault")
        );
        assert!(
            matches!(indexer, crate::IndexerAuth::Basic { password, .. } if password.expose_secret() == "from-a-vault")
        );
        let _ = crate::ManagerAuth::bearer(String::from("token"));
    }

    #[test]
    fn wazuh_timestamps_parse_both_offset_styles_and_the_sentinel() {
        let agent: crate::agents::Agent = serde_json::from_value(serde_json::json!({
            "id": "001",
            "lastKeepAlive": "2026-12-09T18:11:17+00:00",
            "dateAdd": "garbage"
        }))
        .expect("agent fixture decodes");
        assert_eq!(
            agent
                .last_keep_alive_time()
                .expect("RFC 3339")
                .map(jiff::Timestamp::as_second),
            Some(1_796_839_877)
        );
        assert!(agent.date_added_time().is_err());

        let manager: crate::agents::Agent = serde_json::from_value(
            serde_json::json!({"id": "000", "lastKeepAlive": "9999-12-31T23:59:59+00:00"}),
        )
        .expect("manager fixture decodes");
        assert_eq!(manager.last_keep_alive_time().expect("sentinel"), None);

        // Alerts use an offset without a colon and milliseconds.
        let alert = wazuh_time(Some("2026-12-09T19:14:33.123+0000")).expect("alert format");
        assert_eq!(
            alert.map(jiff::Timestamp::as_millisecond),
            Some(1_796_843_673_123)
        );
        assert_eq!(wazuh_time(None).expect("missing"), None);

        // The 4.14.11 spec declares FIM `mtime` as `date-time_or_empty`.
        assert_eq!(wazuh_time(Some("")).expect("empty"), None);
    }

    #[test]
    fn every_model_timestamp_accessor_uses_the_shared_parser() {
        let policy: crate::sca::Policy = serde_json::from_value(serde_json::json!({
            "policy_id": "cis_ubuntu22-04", "end_scan": "2026-12-09T20:15:43+00:00"
        }))
        .expect("policy fixture decodes");
        assert!(policy.end_time().expect("RFC 3339").is_some());
        assert_eq!(policy.start_time().expect("missing"), None);

        let task: crate::tasks::Task = serde_json::from_value(serde_json::json!({
            "task_id": 1, "create_time": "2026-12-09T20:00:00Z", "update_time": "not a time"
        }))
        .expect("task fixture decodes");
        assert!(task.created_time().expect("RFC 3339").is_some());
        assert!(task.updated_time().is_err());
    }

    #[test]
    fn numeric_ids_compare_by_value_across_representations() {
        assert_eq!(NumericId::String("110001".into()).as_u64(), Some(110001));
        assert_eq!(NumericId::Number(110001).as_u64(), Some(110001));
        assert_eq!(NumericId::String("cis-1.1".into()).as_u64(), None);
    }
}
