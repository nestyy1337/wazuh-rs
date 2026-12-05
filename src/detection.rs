//! Rule and decoder reads and logtest sessions.

use crate::{Batch, Error, ManagerClient, Query, Result, SecretString, inventory::NumericId};
use futures_core::Stream;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Rule {
    pub id: NumericId,
    #[serde(default)]
    pub level: Option<u8>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub filename: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Decoder {
    pub name: String,
    #[serde(default)]
    pub filename: Option<String>,
    #[serde(default)]
    pub details: Option<Value>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Deserialize)]
#[non_exhaustive]
pub struct LogtestResult {
    #[serde(default)]
    pub token: Option<SecretString>,
    #[serde(default)]
    pub alert: Option<bool>,
    #[serde(default)]
    pub output: Option<Value>,
    #[serde(default)]
    pub messages: Vec<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl std::fmt::Debug for LogtestResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogtestResult")
            .field("alert", &self.alert)
            .finish_non_exhaustive()
    }
}

impl LogtestResult {
    /// Decodes the retained output without removing unmodeled event fields.
    pub fn typed_output(&self) -> Result<Option<LogtestOutput>> {
        self.output
            .as_ref()
            .filter(|value| !value.is_null())
            .map(|value| serde_json::from_value(value.clone()).map_err(Error::decode))
            .transpose()
    }
}

#[derive(Clone, Deserialize)]
#[non_exhaustive]
pub struct LogtestOutput {
    #[serde(default)]
    pub rule: Option<LogtestRule>,
    #[serde(default, deserialize_with = "logtest_decoder")]
    pub decoder: Option<LogtestDecoder>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Clone, Deserialize)]
#[non_exhaustive]
pub struct LogtestRule {
    pub id: NumericId,
    #[serde(default)]
    pub level: Option<u8>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub firedtimes: Option<u64>,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Clone, Deserialize)]
#[non_exhaustive]
pub struct LogtestDecoder {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub parent: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

fn logtest_decoder<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<LogtestDecoder>, D::Error> {
    let value = Value::deserialize(deserializer)?;
    if value.is_null() || value.as_str() == Some("None") {
        return Ok(None);
    }
    serde_json::from_value(value)
        .map(Some)
        .map_err(serde::de::Error::custom)
}

impl std::fmt::Debug for LogtestOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogtestOutput")
            .field("rule", &self.rule)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for LogtestRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogtestRule")
            .field("id", &self.id)
            .field("level", &self.level)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for LogtestDecoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LogtestDecoder { .. }")
    }
}

#[derive(Debug)]
pub struct Detection<'a>(pub(crate) &'a ManagerClient);

#[derive(Clone, Deserialize)]
#[non_exhaustive]
pub struct ClosedSession {
    pub codemsg: u64,
    #[serde(default)]
    pub messages: Vec<String>,
}

impl std::fmt::Debug for ClosedSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClosedSession")
            .field("codemsg", &self.codemsg)
            .finish_non_exhaustive()
    }
}

impl Detection<'_> {
    pub async fn close_logtest_session(&self, token: &SecretString) -> Result<ClosedSession> {
        crate::types::segment("session", token.expose_secret())?;
        self.0
            .data(
                Method::DELETE,
                &["logtest", "sessions", token.expose_secret()],
                &[],
                None,
            )
            .await
    }
    pub async fn rules(&self, query: &Query) -> Result<Batch<Rule>> {
        self.0
            .batch(Method::GET, &["rules"], &query.params()?, None)
            .await
    }

    pub fn rules_pages(
        &self,
        query: Query,
    ) -> impl Stream<Item = Result<Batch<Rule>>> + Send + 'static {
        self.0.pages(vec!["rules".into()], query)
    }

    pub fn rules_bounded_pages(
        &self,
        query: Query,
        max_pages: usize,
    ) -> impl Stream<Item = Result<Batch<Rule>>> + Send + 'static {
        self.0.bounded_pages(vec!["rules".into()], query, max_pages)
    }
    pub async fn decoders(&self, query: &Query) -> Result<Batch<Decoder>> {
        self.0
            .batch(Method::GET, &["decoders"], &query.params()?, None)
            .await
    }

    pub fn decoders_pages(
        &self,
        query: Query,
    ) -> impl Stream<Item = Result<Batch<Decoder>>> + Send + 'static {
        self.0.pages(vec!["decoders".into()], query)
    }

    pub fn decoders_bounded_pages(
        &self,
        query: Query,
        max_pages: usize,
    ) -> impl Stream<Item = Result<Batch<Decoder>>> + Send + 'static {
        self.0
            .bounded_pages(vec!["decoders".into()], query, max_pages)
    }
    /// Optional session tokens allow testing stateful detection rules.
    pub async fn logtest(
        &self,
        event: &str,
        location: &str,
        log_format: &str,
        session: Option<&SecretString>,
    ) -> Result<LogtestResult> {
        for (field, value) in [
            ("event", event),
            ("location", location),
            ("log_format", log_format),
        ] {
            if value.is_empty() {
                return Err(Error::invalid(field, "cannot be empty"));
            }
        }
        let mut body = json!({"event": event, "location": location, "log_format": log_format});
        if let Some(session) = session {
            body["token"] = json!(session.expose_secret());
        }
        self.0
            .data(Method::PUT, &["logtest"], &[], Some(&body))
            .await
    }
}
