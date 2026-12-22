use super::{EventAgent, SearchOptions, protocol::search_body};
use crate::{
    AgentId, Result,
    domain::{Indicator, TimeRange},
    error::Deferred,
    protocol::wazuh_time,
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeMap, net::IpAddr};

/// Searches alert history in a fixed time range, newest first by default.
#[derive(Debug, Clone)]
#[must_use]
pub struct AlertQuery {
    time: TimeRange,
    filters: Vec<Value>,
    size: usize,
    pub(super) options: SearchOptions,
    invalid: Deferred,
}

impl AlertQuery {
    pub fn new(time: TimeRange) -> Self {
        Self {
            time,
            filters: Vec::new(),
            size: 100,
            options: SearchOptions::default(),
            invalid: Deferred::default(),
        }
    }

    pub fn agent(mut self, agent: &AgentId) -> Self {
        self.filters
            .push(json!({"term": {"agent.id": agent.as_str()}}));
        self
    }

    /// Matches the agent name recorded in each document. Names can be reused
    /// after re-enrollment; prefer `agent` when the ID is known.
    pub fn agent_name(mut self, name: impl Into<String>) -> Self {
        self.filters
            .push(json!({"term": {"agent.name": name.into()}}));
        self
    }

    pub fn minimum_level(mut self, level: u8) -> Self {
        self.filters
            .push(json!({"range": {"rule.level": {"gte": level}}}));
        self
    }

    pub fn rule(mut self, id: impl Into<String>) -> Self {
        self.filters.push(json!({"term": {"rule.id": id.into()}}));
        self
    }

    pub fn mitre_technique(mut self, id: impl Into<String>) -> Self {
        self.filters
            .push(json!({"term": {"rule.mitre.id": id.into()}}));
        self
    }

    /// Matches an exact term in any of the stock fields for the indicator.
    /// IPs and usernames use source, destination and Windows event fields,
    /// including the addresses and the `User` field of Sysmon. Usernames are
    /// case-sensitive, and Sysmon records them with the domain, such as
    /// `CORP\alice`. The value from an alert, where Wazuh stores two backslashes,
    /// works as well.
    /// Hashes use the FIM before/after fields, the `VirusTotal` integration's
    /// fields and `data`. That integration records MD5 and SHA-1 only.
    /// Use [`Self::filter`] for deployment-specific mappings.
    pub fn indicator(mut self, indicator: &Indicator) -> Self {
        if let Some(filter) = self.invalid.record(indicator_filter(indicator)) {
            self.filters.push(filter);
        }
        self
    }

    pub(crate) fn file_changes(self) -> Self {
        self.filter(json!({"exists": {"field": "syscheck.path"}}))
    }

    pub(crate) fn agents(self, ids: &[AgentId]) -> Self {
        self.filter(json!({"terms": {"agent.id": ids}}))
    }

    /// Adds one JSON query clause to `bool.filter`, not a complete search body.
    pub fn filter(mut self, query_dsl: Value) -> Self {
        self.filters.push(query_dsl);
        self
    }

    /// Requests 1 to 5000 hits per page (default 100). Validation runs at search time.
    pub fn page_size(mut self, size: usize) -> Self {
        self.size = size;
        self
    }

    pub fn time_range(&self) -> &TimeRange {
        &self.time
    }

    pub fn options(mut self, options: SearchOptions) -> Self {
        self.options = options;
        self
    }

    pub(super) fn body(&self) -> Result<Value> {
        self.invalid.check()?;
        let mut filters = self.filters.clone();
        self.time.validate()?;
        filters.push(json!({"range": {"timestamp": {
            "gte": self.time.start().to_string(),
            "lte": self.time.end().to_string(),
        }}}));
        let mut body = search_body(&filters, self.size)?;
        body["sort"] = json!([{"timestamp": "desc"}]);
        self.options.apply(&mut body)?;
        Ok(body)
    }
}

fn indicator_filter(indicator: &Indicator) -> Result<Value> {
    let value = indicator.normalized_value()?;
    let fields: &[&str] = match indicator {
        Indicator::Ip(_) => &[
            "data.srcip",
            "data.dstip",
            "data.win.eventdata.ipAddress",
            "data.win.eventdata.sourceIp",
            "data.win.eventdata.destinationIp",
        ],
        Indicator::User(_) => &[
            "data.srcuser",
            "data.dstuser",
            "data.win.eventdata.targetUserName",
            "data.win.eventdata.user",
        ],
        Indicator::FileHash(_) => match value.len() {
            32 => &[
                "syscheck.md5_after",
                "syscheck.md5_before",
                "data.virustotal.source.md5",
                "data.md5",
            ],
            // `virustotal.sha1` is only present when VirusTotal knows the file.
            40 => &[
                "syscheck.sha1_after",
                "syscheck.sha1_before",
                "data.virustotal.source.sha1",
                "data.virustotal.sha1",
                "data.sha1",
            ],
            _ => &[
                "syscheck.sha256_after",
                "syscheck.sha256_before",
                "data.sha256",
            ],
        },
    };
    let mut should: Vec<_> = fields
        .iter()
        .map(|field| json!({"term": {(*field): value}}))
        .collect();

    // Wazuh keeps the backslashes of Windows event data escaped, so the account
    // `CORP\alice` is stored with two of them. A value copied from an alert has
    // them already and matches the field list above.
    if let Indicator::User(_) = indicator {
        let stored = value.replace('\\', r"\\");
        should.push(json!({"term": {"data.win.eventdata.user": stored}}));
    }

    // Sysmon writes IPv6 without `::`, and these fields are keywords.
    if let Indicator::Ip(IpAddr::V6(ip)) = indicator {
        let groups = ip
            .segments()
            .map(|segment| format!("{segment:x}"))
            .join(":");
        for field in ["sourceIp", "destinationIp"] {
            should.push(json!({"term": {(format!("data.win.eventdata.{field}")): groups}}));
        }
    }
    Ok(json!({"bool": {"should": should, "minimum_should_match": 1}}))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Alert {
    #[serde(default)]
    pub timestamp: Option<String>,
    #[serde(default)]
    pub agent: Option<EventAgent>,
    #[serde(default)]
    pub rule: Option<crate::domain::Rule>,
    #[serde(default)]
    pub full_log: Option<String>,
    #[serde(default)]
    pub data: Option<Value>,
    #[serde(default)]
    pub syscheck: Option<Value>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl Alert {
    /// When the manager raised the alert.
    pub fn time(&self) -> Result<Option<Timestamp>> {
        wazuh_time(self.timestamp.as_deref())
    }

    /// A string the decoder extracted, such as `srcip`, `srcuser`, `dstuser`
    /// or `url`. Decoders differ, so `data` stays untyped; a missing or
    /// non-string field is `None`.
    pub fn data_str(&self, field: &str) -> Option<&str> {
        self.data.as_ref()?.get(field)?.as_str()
    }

    /// A string from the FIM event, such as `path`, `event` or `sha256_after`.
    pub fn syscheck_str(&self, field: &str) -> Option<&str> {
        self.syscheck.as_ref()?.get(field)?.as_str()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_indicators_cover_sysmon_and_its_ipv6_notation() {
        let clause = indicator_filter(&Indicator::Ip("2001:db8::7".parse().unwrap())).unwrap();
        let should = clause["bool"]["should"].as_array().unwrap();
        for (field, value) in [
            ("data.srcip", "2001:db8::7"),
            ("data.win.eventdata.destinationIp", "2001:db8::7"),
            ("data.win.eventdata.destinationIp", "2001:db8:0:0:0:0:0:7"),
            ("data.win.eventdata.sourceIp", "2001:db8:0:0:0:0:0:7"),
        ] {
            assert!(
                should.contains(&json!({"term": {(field): value}})),
                "{field}"
            );
        }
    }

    #[test]
    fn user_indicators_cover_sysmon() {
        // From `ruleset/testing/tests/sysmon_eid_3.ini`, as Wazuh indexes it.
        let event: Value =
            serde_json::from_str(r#"{"user":"EXCHANGETEST\\\\Administrator"}"#).unwrap();

        // The account name as people write it, and as copied from an alert.
        let written = r"EXCHANGETEST\Administrator";
        let copied = event["user"].as_str().unwrap();
        for user in [written, copied] {
            let clause = indicator_filter(&Indicator::User(user.into())).unwrap();
            let should = clause["bool"]["should"].as_array().unwrap();
            let expected = json!({"term": {"data.win.eventdata.user": event["user"]}});
            assert!(should.contains(&expected), "{user}");
        }
    }

    #[test]
    fn direct_hash_variants_use_the_same_normalization_as_the_constructor() {
        for (length, algorithm) in [(32, "md5"), (40, "sha1"), (64, "sha256")] {
            let hash = "AB".repeat(length / 2);
            let clause = indicator_filter(&Indicator::FileHash(hash.clone())).unwrap();
            let constructed = Indicator::file_hash(hash).unwrap();
            assert_eq!(clause, indicator_filter(&constructed).unwrap());
            assert_eq!(
                clause["bool"]["should"][0]["term"][format!("syscheck.{algorithm}_after")],
                "ab".repeat(length / 2)
            );
        }

        // `integrations/virustotal.py` nests the scanned file's hashes in `source`.
        for (length, field) in [
            (32, "data.virustotal.source.md5"),
            (40, "data.virustotal.source.sha1"),
        ] {
            let clause = indicator_filter(&Indicator::FileHash("a".repeat(length))).unwrap();
            let should = clause["bool"]["should"].as_array().unwrap();
            assert!(should.iter().any(|term| !term["term"][field].is_null()));
        }

        assert!(indicator_filter(&Indicator::FileHash("z".repeat(32))).is_err());
        assert!(indicator_filter(&Indicator::FileHash("a".repeat(31))).is_err());
        assert!(indicator_filter(&Indicator::User(String::new())).is_err());
    }
}
