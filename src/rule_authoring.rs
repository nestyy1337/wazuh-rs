//! Builders for new custom rule files, not editors for existing XML.
//!
//! Validation covers the supported XML structure, not regex compilation, decoder
//! availability, parent existence or collisions with rules already on a manager.
//! Upload, ruleset reload and logtest remain explicit operations.
//! Wazuh 4.14.8 does not decode XML entities. This builder rejects `<` and `&`
//! rather than changing pattern meaning through entity escaping.

use std::collections::HashSet;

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

#[derive(Clone, Debug)]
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
pub struct CustomRule {
    id: u32,
    level: u8,
    description: String,
    decoded_as: Option<String>,
    parents: Vec<u32>,
    groups: Vec<String>,
    fields: Vec<(String, Pattern)>,
    patterns: Vec<(&'static str, Pattern)>,
    lists: Vec<(String, String, ListLookup)>,
}

impl CustomRule {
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

    /// Multiple fields are AND conditions. Static fields such as srcip require
    /// their own Wazuh elements and are not supported by this method.
    pub fn field(mut self, name: impl Into<String>, pattern: Pattern) -> Self {
        self.fields.push((name.into(), pattern));
        self
    }

    pub fn regex(mut self, pattern: Pattern) -> Self {
        self.patterns.push(("regex", pattern));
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
            return Err(Error::InvalidInput(
                "custom rule ID must be between 100000 and 120000",
            ));
        }
        if self.level > 16 {
            return Err(Error::InvalidInput("rule level must be between 0 and 16"));
        }
        text(&self.description)?;
        if let Some(decoder) = &self.decoded_as {
            token(decoder)?;
        }
        if self
            .parents
            .iter()
            .any(|id| !(1..=999999).contains(id) || *id == self.id)
        {
            return Err(Error::InvalidInput(
                "parent rule ID must be 1..=999999 and differ from this rule",
            ));
        }
        for group in &self.groups {
            token(group)?;
        }
        for (name, pattern) in &self.fields {
            token(name)?;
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
                return Err(Error::InvalidInput(
                    "static fields require dedicated Wazuh elements",
                ));
            }
            text(&pattern.text)?;
        }
        let mut seen = HashSet::new();
        for (name, pattern) in &self.patterns {
            if !seen.insert(name) {
                return Err(Error::InvalidInput(
                    "repeated pattern elements concatenate in Wazuh; use one explicit pattern",
                ));
            }
            text(&pattern.text)?;
        }
        for (field, path, _) in &self.lists {
            token(field)?;
            if !path.starts_with("etc/lists/")
                || path
                    .split('/')
                    .any(|part| part.is_empty() || part == "." || part == "..")
                || path.contains('\\')
            {
                return Err(Error::InvalidInput(
                    "CDB list path must be beneath etc/lists",
                ));
            }
            token(path)?;
        }
        if self.decoded_as.is_none()
            && self.parents.is_empty()
            && self.fields.is_empty()
            && self.patterns.is_empty()
            && self.lists.is_empty()
        {
            return Err(Error::InvalidInput("rule must have a matching condition"));
        }
        Ok(())
    }

    fn write(&self, xml: &mut String) {
        xml.push_str(&format!(
            "  <rule id=\"{}\" level=\"{}\">\n",
            self.id, self.level
        ));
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
        for (name, pattern) in &self.fields {
            pattern_element(xml, "field", Some(name), pattern);
        }
        for (field, path, lookup) in &self.lists {
            let lookup = match lookup {
                ListLookup::MatchKey => "match_key",
                ListLookup::NotMatchKey => "not_match_key",
            };
            xml.push_str(&format!(
                "    <list field=\"{}\" lookup=\"{lookup}\">{}</list>\n",
                field, path
            ));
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

    pub fn to_xml(&self) -> Result<String> {
        text(&(self.groups.join(",") + ","))?;
        for group in &self.groups {
            token(group)?;
        }
        if self.rules.is_empty() {
            return Err(Error::InvalidInput(
                "rule file must contain at least one rule",
            ));
        }
        let mut ids = HashSet::new();
        for rule in &self.rules {
            rule.validate()?;
            if !ids.insert(rule.id) {
                return Err(Error::InvalidInput("duplicate rule ID in file"));
            }
        }
        let mut preceding = HashSet::new();
        for rule in &self.rules {
            if rule
                .parents
                .iter()
                .any(|id| ids.contains(id) && !preceding.contains(id))
            {
                return Err(Error::InvalidInput(
                    "parent rules in this file must precede their children",
                ));
            }
            if !rule.parents.is_empty() {
                text(
                    &rule
                        .parents
                        .iter()
                        .map(u32::to_string)
                        .collect::<Vec<_>>()
                        .join(","),
                )?;
            }
            if !rule.groups.is_empty() {
                text(&(rule.groups.join(",") + ","))?;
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

fn text(value: &str) -> Result<()> {
    if value.len() >= 20480 {
        return Err(Error::InvalidInput(
            "rule text exceeds Wazuh's XML element size limit",
        ));
    }
    if value.trim().is_empty() || !value.chars().all(|c| matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..='\u{10ffff}')) {
        return Err(Error::InvalidInput("rule text must be nonempty and contain only XML 1.0 characters"));
    }
    if value.contains(['<', '&'])
        || value.bytes().rev().take_while(|b| *b == b'\\').count() % 2 != 0
    {
        return Err(Error::InvalidInput(
            "rule text cannot contain < or & or end in an odd number of backslashes",
        ));
    }
    Ok(())
}

fn token(value: &str) -> Result<()> {
    text(value)?;
    if !value
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.' | b'/'))
    {
        return Err(Error::InvalidInput(
            "rule names and paths must use ASCII letters, digits, _, -, . or /",
        ));
    }
    Ok(())
}

fn element(xml: &mut String, name: &str, value: &str) {
    xml.push_str(&format!("    <{name}>{}</{name}>\n", value));
}

fn pattern_element(xml: &mut String, name: &str, field: Option<&str>, pattern: &Pattern) {
    xml.push_str(&format!("    <{name}"));
    if let Some(field) = field {
        xml.push_str(&format!(" name=\"{}\"", field));
    }
    xml.push_str(&format!(
        " type=\"{}\" negate=\"{}\">{}</{name}>\n",
        pattern.engine.xml(),
        if pattern.negate { "yes" } else { "no" },
        pattern.text
    ));
}
