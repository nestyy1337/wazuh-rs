use crate::{AgentTargets, Error, Result, transport::segment};
use std::collections::BTreeMap;

/// Query parameters for an operation on explicit agents.
///
/// The manager handles agents one at a time and by default abandons the request
/// after 10 seconds. The agents it already reached stay affected, but their
/// receipts are lost. `wait_for_complete` turns that limit off. What remains are
/// the client's own timeouts and, for requests that a cluster forwards to another
/// node, its `timeout_dapi_request` of 200 seconds. Every operation that uses
/// these parameters accepts it in 4.10.5 through 4.14.x. The manager rejects
/// unknown parameters, so check the specification before using this for another
/// route.
pub(in crate::manager) fn target_params(targets: &AgentTargets) -> Result<Vec<(String, String)>> {
    let ids = targets.checked_ids()?;
    if ids.len() > AgentTargets::MAX_PER_REQUEST {
        return Err(Error::invalid(
            "agents",
            "exceed 1000 per request; split them with AgentTargets::chunks",
        ));
    }

    let mut list = String::with_capacity(ids.len() * 4);
    for id in ids {
        if !list.is_empty() {
            list.push(',');
        }
        list.push_str(id.as_str());
    }
    Ok(vec![
        ("agents_list".into(), list),
        ("wait_for_complete".into(), "true".into()),
    ])
}

/// Checks the name of one cluster node.
///
/// Wazuh runs a request for the node `unknown` on the master instead. It also
/// reports `unknown` as the node of agents that never connected, so a caller who
/// takes node names from agents can send it by accident.
pub(in crate::manager) fn node_name(node: &str) -> Result<()> {
    segment("node", node)?;
    if node.contains(',') {
        return Err(Error::invalid("node", "cannot contain a comma"));
    }
    if node == "unknown" {
        return Err(Error::invalid(
            "node",
            "cannot be `unknown`, which would select the master",
        ));
    }
    Ok(())
}

/// Manager offset pagination and server-side filters. Streams do not provide
/// snapshot isolation: concurrent inventory changes can affect page membership.
#[derive(Debug, Clone)]
#[must_use]
pub struct Query {
    pub(in crate::manager) offset: usize,
    pub(in crate::manager) limit: usize,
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

    /// Wraps the `q` expression in parentheses, for routes where the manager puts
    /// its own condition in front without doing so. An `or` would escape it.
    pub(in crate::manager) fn parenthesized(mut self) -> Self {
        if let Some(expression) = self.filters.get_mut("q") {
            *expression = format!("({expression})");
        }
        self
    }

    pub fn sort(self, fields: impl Into<String>) -> Self {
        self.filter("sort", fields)
    }

    /// Requests only these comma-separated fields. Include the field that names an
    /// item, such as `id` for agents or `filename` for lists, because the typed
    /// models require it. With a `distinct` filter Wazuh leaves it out unless it is
    /// selected.
    pub fn select(self, fields: impl Into<String>) -> Self {
        self.filter("select", fields)
    }

    pub(crate) fn validate_limit(limit: usize) -> Result<()> {
        if !(1..=5000).contains(&limit) {
            return Err(Error::invalid("limit", "must be 1 to 5000"));
        }
        Ok(())
    }

    pub(in crate::manager) fn params(&self) -> Result<Vec<(String, String)>> {
        Self::validate_limit(self.limit)?;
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
