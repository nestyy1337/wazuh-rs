//! Manager `/rules`, `/decoders` and `/lists` catalogs, `/logtest` sessions and
//! event injection.

pub use crate::domain::Rule;
use crate::{
    Batch, Error, ManagerClient, NumericId, Query, Result, SecretString, manager::pagination::Pages,
};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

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

/// A CDB list with its entries. [`ContentFiles`](crate::manager::content::ContentFiles)
/// reads and writes the files themselves.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CdbList {
    pub filename: String,
    #[serde(default)]
    pub relative_dirname: Option<String>,
    #[serde(default)]
    pub items: Vec<CdbEntry>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CdbEntry {
    pub key: String,
    /// Empty for lists that only record membership.
    #[serde(default)]
    pub value: String,
}

/// A compliance or threat framework that rules are tagged with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Requirement {
    PciDss,
    Gdpr,
    Hipaa,
    Nist80053,
    Gpg13,
    Tsc,
    Mitre,
}

impl Requirement {
    /// The manager's name, which is also the [`Detection::rules`] filter for it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PciDss => "pci_dss",
            Self::Gdpr => "gdpr",
            Self::Hipaa => "hipaa",
            Self::Nist80053 => "nist-800-53",
            Self::Gpg13 => "gpg13",
            Self::Tsc => "tsc",
            Self::Mitre => "mitre",
        }
    }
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
pub struct Detection<'a>(pub(super) &'a ManagerClient);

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
        crate::transport::segment("session", token.expose_secret())?;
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

    /// Reads one page of the group names used by rules, not agent groups.
    ///
    /// `GET /rules/groups`. RBAC: `rules:read`.
    pub async fn rule_groups(self, query: &Query) -> Result<Batch<String>> {
        self.0
            .batch(Method::GET, &["rules", "groups"], &query.params()?, None)
            .await
    }

    /// Streams [`Self::rule_groups`] from the query offset, stopping after a failed batch.
    pub fn rule_groups_pages(self, query: Query) -> Pages<String> {
        self.0.pages(vec!["rules".into(), "groups".into()], query)
    }

    /// Reads one page of the requirement IDs that at least one rule is tagged
    /// with, such as `10.2.5` for [`Requirement::PciDss`]. To list the rules behind
    /// one, filter [`Self::rules`] with [`Requirement::as_str`] and the ID.
    ///
    /// The list for [`Requirement::Mitre`] also has the literal text
    /// `$(threat.software.id)` from a stock rule. Wazuh does not replace it with an
    /// ID and rejects it as a filter.
    ///
    /// `GET /rules/requirement/{requirement}`. RBAC: `rules:read`.
    pub async fn rule_requirements(
        self,
        requirement: Requirement,
        query: &Query,
    ) -> Result<Batch<String>> {
        self.0
            .batch(
                Method::GET,
                &["rules", "requirement", requirement.as_str()],
                &query.params()?,
                None,
            )
            .await
    }

    /// Streams [`Self::rule_requirements`] from the query offset, stopping after a failed batch.
    pub fn rule_requirements_pages(self, requirement: Requirement, query: Query) -> Pages<String> {
        self.0.pages(
            vec![
                "rules".into(),
                "requirement".into(),
                requirement.as_str().into(),
            ],
            query,
        )
    }

    /// Reads one page of CDB lists with their entries. Large lists can exceed the
    /// response size limit. Filter by `filename`, lower the page size or raise
    /// [`ConnectionOptions::max_response_bytes`](crate::ConnectionOptions::max_response_bytes).
    ///
    /// One list that Wazuh cannot parse, such as an empty file or one with a blank
    /// line, fails the whole request with code 1800. Filter by the `filename` of
    /// another list to read that one.
    ///
    /// `GET /lists`. RBAC: `lists:read`.
    pub async fn lists(self, query: &Query) -> Result<Batch<CdbList>> {
        self.0
            .batch(Method::GET, &["lists"], &query.params()?, None)
            .await
    }

    /// Streams [`Self::lists`] from the query offset, stopping after a failed batch.
    pub fn lists_pages(self, query: Query) -> Pages<CdbList> {
        self.0.pages(vec!["lists".into()], query)
    }

    /// Sends 1 to 100 log lines to analysisd as real events. Unlike with
    /// [`Self::logtest`], matching rules can raise alerts and trigger active
    /// responses.
    ///
    /// The alerts belong to the manager (agent 000) with location `API-Webhook`.
    /// The batch repeats the events that were queued, which does not mean they
    /// matched a rule. Its `Debug` output contains them. Events over about 65,500
    /// bytes are item failures with code 1012. Events with the same error share one
    /// failure, and identical ones share one entry in it. By default the manager
    /// allows 30 of these requests per minute.
    ///
    /// The client never repeats a request that may have queued events. After an
    /// error some can still be queued, so sending them again can duplicate alerts.
    /// Only an HTTP 401 leads to a new login and one more attempt, except for
    /// clients with a fixed [`ManagerAuth::Bearer`](crate::ManagerAuth::Bearer)
    /// token. The manager sends it before it queues any event.
    ///
    /// `POST /events`. RBAC: `event:ingest`.
    pub async fn send_events(self, events: &[impl AsRef<str>]) -> Result<Batch<String>> {
        if !(1..=100).contains(&events.len()) {
            return Err(Error::invalid("events", "must be 1 to 100 per request"));
        }
        let events: Vec<_> = events.iter().map(AsRef::as_ref).collect();
        if events.iter().any(|event| event.is_empty()) {
            return Err(Error::invalid("events", "cannot contain an empty event"));
        }
        self.0
            .batch(
                Method::POST,
                &["events"],
                // Without this the manager gives up after 10 seconds, but keeps
                // queueing. The caller would not learn what was sent.
                &[("wait_for_complete".into(), "true".into())],
                Some(&json!({"events": events})),
            )
            .await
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
