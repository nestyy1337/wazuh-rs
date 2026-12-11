//! Manager `/rules` and `/decoders` catalogs and `/logtest` sessions.

use crate::{
    Batch, Error, ManagerClient, NumericId, Query, Result, SecretString, pagination::Pages,
};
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

/// Direct result of `PUT /logtest`, not a manager batch.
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
    /// Both JSON `null` and the string `"None"` mean no decoder.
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

#[derive(Debug, Clone, Copy)]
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

/// Logtest events sharing one manager session. Close it when done: Wazuh keeps
/// idle sessions until they expire, and an async close cannot run on drop.
#[must_use = "a session holds manager state until it is closed"]
pub struct LogtestSession<'a> {
    detection: Detection<'a>,
    token: Option<SecretString>,
}

impl LogtestSession<'_> {
    /// Tests one event in this session, keeping the token the manager returns.
    pub async fn send(
        &mut self,
        event: &str,
        location: &str,
        log_format: &str,
    ) -> Result<LogtestResult> {
        let result = self
            .detection
            .logtest(event, location, log_format, self.token.as_ref())
            .await?;
        if let Some(token) = &result.token {
            self.token = Some(token.clone());
        }
        Ok(result)
    }

    /// Ends the manager session. `None` when no event was sent, so no session
    /// exists to close.
    pub async fn close(self) -> Result<Option<ClosedSession>> {
        match &self.token {
            Some(token) => self.detection.close_logtest_session(token).await.map(Some),
            None => Ok(None),
        }
    }
}

impl std::fmt::Debug for LogtestSession<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogtestSession")
            .field("started", &self.token.is_some())
            .finish_non_exhaustive()
    }
}

impl<'a> Detection<'a> {
    /// Closes the manager session identified by a raw logtest token.
    ///
    /// `DELETE /logtest/sessions/{token}`. RBAC: `logtest:run`.
    pub async fn close_logtest_session(self, token: &SecretString) -> Result<ClosedSession> {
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
    /// Reads one page of rule definitions, not rule files.
    ///
    /// `GET /rules`. RBAC: `rules:read`.
    pub async fn rules(self, query: &Query) -> Result<Batch<Rule>> {
        self.0
            .batch(Method::GET, &["rules"], &query.params()?, None)
            .await
    }

    /// Streams [`Self::rules`] from the query offset, stopping after a failed batch.
    pub fn rules_pages(self, query: Query) -> Pages<Rule> {
        self.0.pages(vec!["rules".into()], query)
    }

    /// Reads one page of decoder definitions, not decoder files.
    ///
    /// `GET /decoders`. RBAC: `decoders:read`.
    pub async fn decoders(self, query: &Query) -> Result<Batch<Decoder>> {
        self.0
            .batch(Method::GET, &["decoders"], &query.params()?, None)
            .await
    }

    /// Streams [`Self::decoders`] from the query offset, stopping after a failed batch.
    pub fn decoders_pages(self, query: Query) -> Pages<Decoder> {
        self.0.pages(vec!["decoders".into()], query)
    }

    /// Starts a session that carries the session token between events, so
    /// frequency rules such as brute-force detection see earlier events.
    /// The session keeps the ruleset it loaded when its first event arrived.
    /// Nothing is sent until the first event.
    pub fn logtest_session(self) -> LogtestSession<'a> {
        LogtestSession {
            detection: self,
            token: None,
        }
    }

    /// Tests an event with `PUT /logtest` (`logtest:run`).
    /// Reuse a session token to test stateful detection rules. A new
    /// session reads the rule and decoder files from disk when it starts
    /// (`analysisd/logtest.c` in 4.14.8), so it reflects uploaded files even
    /// before `reload_analysisd`; it does not show what analysisd is running.
    pub async fn logtest(
        self,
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
