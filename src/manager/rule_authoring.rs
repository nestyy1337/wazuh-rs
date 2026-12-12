//! Builders for new manager rule files, not editors for existing XML.
//!
//! Validation covers the supported XML structure, not regex compilation, decoder
//! availability, parent existence or collisions with rules already on a manager.
//! Upload, ruleset reload and logtest remain explicit operations.
//! Wazuh 4.14.8 does not decode XML entities. This builder rejects `<` and `&`
//! rather than changing pattern meaning through entity escaping.
//!
//! # Upload a new rule without overwriting an existing file
//!
//! ```no_run
//! use wazuh_rs::{
//!     ManagerClient,
//!     manager::{
//!         content::ContentKind,
//!         rule_authoring::{CustomRule, Pattern, RegexType, RuleFile},
//!     },
//! };
//!
//! async fn upload_rule(manager: &ManagerClient) -> wazuh_rs::Result<()> {
//!     let rule = CustomRule::new(110001, 5, "Known JSON event.")
//!         .decoded_as("json")
//!         .field("event.kind", Pattern::new("^known-event$", RegexType::Pcre2));
//!     let xml = RuleFile::new("custom_json").rule(rule).to_xml()?;
//!
//!     manager
//!         .content(ContentKind::Rules)
//!         .directory("etc/rules")
//!         .put("custom_json.xml", &xml, false)
//!         .await?
//!         .into_result()?;
//!     Ok(())
//! }
//! ```

use std::{collections::HashSet, fmt::Write};

use crate::{Error, Result};

/// Wazuh regex engines. Patterns are passed unchanged to the selected engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RegexType {
    OsRegex,
    OsMatch,
    Pcre2,
}

impl RegexType {
    fn xml(self) -> &'static str {
        match self {
            Self::OsRegex => "osregex",
            Self::OsMatch => "osmatch",
            Self::Pcre2 => "pcre2",
        }
    }
}

/// A pattern and its Wazuh regex engine. The client does not compile the expression.
#[derive(Clone, Debug)]
#[must_use]
pub struct Pattern {
    text: String,
    engine: RegexType,
    negate: bool,
}

impl Pattern {
    pub fn new(text: impl Into<String>, engine: RegexType) -> Self {
        Self {
            text: text.into(),
            engine,
            negate: false,
        }
    }

    pub fn negate(mut self) -> Self {
        self.negate = true;
        self
    }
}

/// An IP address or CIDR block for the `<srcip>` and `<dstip>` elements,
/// which compare against the decoded address rather than the log text.
#[derive(Clone, Debug, PartialEq, Eq)]
#[must_use]
pub struct IpMatch {
    text: String,
    negate: bool,
}

impl IpMatch {
    /// An address such as `203.0.113.7`, or a block such as `10.20.0.0/16`.
    /// The value is checked when the rule file is serialized.
    pub fn new(address: impl Into<String>) -> Self {
        Self {
            text: address.into(),
            negate: false,
        }
    }

    /// Matches any address outside this one or this block.
    pub fn negate(mut self) -> Self {
        self.negate = true;
        self
    }

    fn validate(&self, field: &'static str) -> Result<()> {
        let (address, prefix) = match self.text.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (self.text.as_str(), None),
        };
        let Ok(address) = address.parse::<std::net::IpAddr>() else {
            return Err(Error::invalid(field, "must be an IP address or CIDR block"));
        };
        let max = if address.is_ipv4() { 32 } else { 128 };
        if prefix.is_some_and(|prefix| !prefix.parse::<u8>().is_ok_and(|p| p <= max)) {
            return Err(Error::invalid(field, "has an invalid CIDR prefix"));
        }
        Ok(())
    }
}

/// Key lookups in a manager CDB list. The list must be configured separately.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ListLookup {
    MatchKey,
    NotMatchKey,
}

/// A new rule. IDs are restricted to Wazuh's recommended custom range
/// 100000..=120000. Level zero supports suppression rules.
#[derive(Clone, Debug)]
#[must_use]
pub struct CustomRule {
    id: u32,
    level: u8,
    description: String,
    decoded_as: Option<String>,
    parents: Vec<u32>,
    groups: Vec<String>,
    fields: Vec<(String, Pattern)>,
    patterns: Vec<(&'static str, Pattern)>,
    addresses: Vec<(&'static str, IpMatch)>,
    lists: Vec<(String, String, ListLookup)>,
}

impl CustomRule {
    /// Builds a rule for [`RuleFile::to_xml`], which checks IDs (100000 to 120000)
    /// and levels (0 to 16) at serialization time.
    pub fn new(id: u32, level: u8, description: impl Into<String>) -> Self {
        Self {
            id,
            level,
            description: description.into(),
            decoded_as: None,
            parents: Vec::new(),
            groups: Vec::new(),
            fields: Vec::new(),
            patterns: Vec::new(),
            addresses: Vec::new(),
            lists: Vec::new(),
        }
    }

    pub fn decoded_as(mut self, decoder: impl Into<String>) -> Self {
        self.decoded_as = Some(decoder.into());
        self
    }

    /// Add a parent rule ID. Multiple IDs are alternatives, not an AND condition.
    pub fn if_sid(mut self, id: u32) -> Self {
        self.parents.push(id);
        self
    }

    pub fn group(mut self, group: impl Into<String>) -> Self {
        self.groups.push(group.into());
        self
    }

    /// Multiple fields are AND conditions. Static fields have their own
    /// elements: use `srcip`, `dstip`, `user` or `url` for those.
    pub fn field(mut self, name: impl Into<String>, pattern: Pattern) -> Self {
        self.fields.push((name.into(), pattern));
        self
    }

    /// Searches the whole log text. Different elements are AND conditions;
    /// Wazuh concatenates a repeated element, so each may appear once.
    pub fn regex(mut self, pattern: Pattern) -> Self {
        self.patterns.push(("regex", pattern));
        self
    }

    /// The `<match>` element: like `regex`, and usually written with
    /// [`RegexType::OsMatch`] for a plain substring test. Combine it with
    /// `regex` for two independent conditions on the log text.
    pub fn matches(mut self, pattern: Pattern) -> Self {
        self.patterns.push(("match", pattern));
        self
    }

    /// Compares the decoded source address, such as an sshd client.
    pub fn srcip(mut self, address: IpMatch) -> Self {
        self.addresses.push(("srcip", address));
        self
    }

    /// Compares the decoded destination address.
    pub fn dstip(mut self, address: IpMatch) -> Self {
        self.addresses.push(("dstip", address));
        self
    }

    /// Compares the decoded `dstuser`, or `srcuser` when an event has no
    /// destination user (Wazuh 4.14.8 `analysisd/rules.c`).
    pub fn user(mut self, pattern: Pattern) -> Self {
        self.patterns.push(("user", pattern));
        self
    }

    /// Compares the decoded `url`.
    pub fn url(mut self, pattern: Pattern) -> Self {
        self.patterns.push(("url", pattern));
        self
    }

    pub fn program_name(mut self, pattern: Pattern) -> Self {
        self.patterns.push(("program_name", pattern));
        self
    }

    pub fn location(mut self, pattern: Pattern) -> Self {
        self.patterns.push(("location", pattern));
        self
    }

    /// Matches a decoded field against a CDB list at a path beneath `etc/lists/`.
    pub fn list(
        mut self,
        field: impl Into<String>,
        path: impl Into<String>,
        lookup: ListLookup,
    ) -> Self {
        self.lists.push((field.into(), path.into(), lookup));
        self
    }

    fn validate(&self) -> Result<()> {
        if !(100000..=120000).contains(&self.id) {
            return Err(Error::invalid("id", "must be between 100000 and 120000"));
        }
        if self.level > 16 {
            return Err(Error::invalid("level", "must be between 0 and 16"));
        }
        text("description", &self.description)?;
        if let Some(decoder) = &self.decoded_as {
            token("decoded_as", decoder)?;
        }
        if self
            .parents
            .iter()
            .any(|id| !(1..=999999).contains(id) || *id == self.id)
        {
            return Err(Error::invalid(
                "parent",
                "must be 1 to 999999 and differ from the rule ID",
            ));
        }
        for group in &self.groups {
            token("group", group)?;
        }
        for (name, pattern) in &self.fields {
            token("field", name)?;
            if matches!(
                name.to_ascii_lowercase().as_str(),
                "srcip"
                    | "dstip"
                    | "srcgeoip"
                    | "dstgeoip"
                    | "srcport"
                    | "dstport"
                    | "user"
                    | "dstuser"
                    | "srcuser"
                    | "protocol"
                    | "action"
                    | "id"
                    | "url"
                    | "status"
                    | "data"
                    | "extra_data"
                    | "system_name"
            ) {
                return Err(Error::invalid(
                    "field",
                    "static fields require dedicated Wazuh elements",
                ));
            }
            text("pattern", &pattern.text)?;
        }
        let mut seen = HashSet::new();
        for (name, pattern) in &self.patterns {
            if !seen.insert(name) {
                return Err(Error::invalid(
                    "pattern",
                    "repeated elements concatenate in Wazuh; use one pattern",
                ));
            }
            text("pattern", &pattern.text)?;
        }
        let mut seen = HashSet::new();
        for (name, address) in &self.addresses {
            if !seen.insert(name) {
                return Err(Error::invalid(
                    "address",
                    "repeated elements concatenate in Wazuh; use one CIDR block",
                ));
            }
            address.validate(name)?;
        }
        for (field, path, _) in &self.lists {
            token("list", field)?;
            if !path.starts_with("etc/lists/")
                || path
                    .split('/')
                    .any(|part| part.is_empty() || part == "." || part == "..")
                || path.contains('\\')
            {
                return Err(Error::invalid("list", "path must be beneath etc/lists"));
            }
            token("list", path)?;
        }
        if self.decoded_as.is_none()
            && self.parents.is_empty()
            && self.fields.is_empty()
            && self.patterns.is_empty()
            && self.addresses.is_empty()
            && self.lists.is_empty()
        {
            return Err(Error::invalid("rule", "must have a matching condition"));
        }
        Ok(())
    }

    fn write(&self, xml: &mut String) {
        let _ = writeln!(xml, "  <rule id=\"{}\" level=\"{}\">", self.id, self.level);
        if let Some(decoder) = &self.decoded_as {
            element(xml, "decoded_as", decoder);
        }
        if !self.parents.is_empty() {
            element(
                xml,
                "if_sid",
                &self
                    .parents
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
            );
        }
        for (name, pattern) in &self.patterns {
            pattern_element(xml, name, None, pattern);
        }
        for (name, address) in &self.addresses {
            let negate = if address.negate { "yes" } else { "no" };
            let _ = writeln!(
                xml,
                "    <{name} negate=\"{negate}\">{}</{name}>",
                address.text
            );
        }
        for (name, pattern) in &self.fields {
            pattern_element(xml, "field", Some(name), pattern);
        }
        for (field, path, lookup) in &self.lists {
            let lookup = match lookup {
                ListLookup::MatchKey => "match_key",
                ListLookup::NotMatchKey => "not_match_key",
            };
            let _ = writeln!(
                xml,
                "    <list field=\"{field}\" lookup=\"{lookup}\">{path}</list>"
            );
        }
        element(xml, "description", &self.description);
        if !self.groups.is_empty() {
            element(xml, "group", &(self.groups.join(",") + ","));
        }
        xml.push_str("  </rule>\n");
    }
}

/// One group containing new rules, serialized in insertion order. Put parents
/// before children. Validation detects duplicate IDs within this file only.
#[derive(Clone, Debug)]
#[must_use]
pub struct RuleFile {
    groups: Vec<String>,
    rules: Vec<CustomRule>,
}

impl RuleFile {
    pub fn new(group: impl Into<String>) -> Self {
        Self {
            groups: vec![group.into()],
            rules: Vec::new(),
        }
    }

    pub fn group(mut self, group: impl Into<String>) -> Self {
        self.groups.push(group.into());
        self
    }

    pub fn rule(mut self, rule: CustomRule) -> Self {
        self.rules.push(rule);
        self
    }

    /// Validates and serializes the file without contacting the manager.
    ///
    /// Supply at least one rule, use unique IDs and put parents before children.
    /// References to parents outside this file are not checked.
    pub fn to_xml(&self) -> Result<String> {
        text("groups", &(self.groups.join(",") + ","))?;
        for group in &self.groups {
            token("group", group)?;
        }
        if self.rules.is_empty() {
            return Err(Error::invalid("rules", "must contain at least one rule"));
        }
        let mut ids = HashSet::new();
        for rule in &self.rules {
            rule.validate()?;
            if !ids.insert(rule.id) {
                return Err(Error::invalid("rules", "contain a duplicate rule ID"));
            }
        }
        let mut preceding = HashSet::new();
        for rule in &self.rules {
            if rule
                .parents
                .iter()
                .any(|id| ids.contains(id) && !preceding.contains(id))
            {
                return Err(Error::invalid(
                    "rules",
                    "parents in this file must precede their children",
                ));
            }
            if !rule.parents.is_empty() {
                text(
                    "parent",
                    &rule
                        .parents
                        .iter()
                        .map(u32::to_string)
                        .collect::<Vec<_>>()
                        .join(","),
                )?;
            }
            if !rule.groups.is_empty() {
                text("groups", &(rule.groups.join(",") + ","))?;
            }
            preceding.insert(rule.id);
        }
        let mut xml = format!("<group name=\"{}\">\n", (self.groups.join(",") + ","));
        for rule in &self.rules {
            rule.write(&mut xml);
        }
        xml.push_str("</group>\n");
        Ok(xml)
    }
}

fn text(field: &'static str, value: &str) -> Result<()> {
    if value.len() >= 20480 {
        return Err(Error::invalid(
            field,
            "exceeds Wazuh's XML element size limit",
        ));
    }
    if value.trim().is_empty() || !value.chars().all(|c| matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..='\u{10ffff}')) {
        return Err(Error::invalid(field, "must be nonempty and contain only XML 1.0 characters"));
    }
    if value.contains(['<', '&'])
        || value.bytes().rev().take_while(|b| *b == b'\\').count() % 2 != 0
    {
        return Err(Error::invalid(
            field,
            "cannot contain < or & or end in an odd number of backslashes",
        ));
    }
    Ok(())
}

fn token(field: &'static str, value: &str) -> Result<()> {
    text(field, value)?;
    if !value
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.' | b'/'))
    {
        return Err(Error::invalid(
            field,
            "must use ASCII letters, digits, _, -, . or /",
        ));
    }
    Ok(())
}

fn element(xml: &mut String, name: &str, value: &str) {
    let _ = writeln!(xml, "    <{name}>{value}</{name}>");
}

fn pattern_element(xml: &mut String, name: &str, field: Option<&str>, pattern: &Pattern) {
    let _ = write!(xml, "    <{name}");
    if let Some(field) = field {
        let _ = write!(xml, " name=\"{field}\"");
    }
    let _ = writeln!(
        xml,
        " type=\"{}\" negate=\"{}\">{}</{name}>",
        pattern.engine.xml(),
        if pattern.negate { "yes" } else { "no" },
        pattern.text
    );
}
