use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::fmt;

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
    /// The most agents one manager request can name.
    ///
    /// IDs travel in the URL. The manager's HTTP server can reject a request
    /// whose line and headers exceed 16 KiB, depending on how the network
    /// splits it. This count stays below that even for ten-digit IDs, with
    /// room for a token and the other parameters.
    pub const MAX_PER_REQUEST: usize = 1000;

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
        let targets = Self(ids);
        targets.checked_ids()?;
        Ok(targets)
    }

    pub fn ids(&self) -> &[AgentId] {
        &self.0
    }

    /// Splits the targets into sets of at most [`Self::MAX_PER_REQUEST`].
    ///
    /// Send one request per set. Earlier sets stay affected if a later request
    /// fails, so keep each receipt.
    pub fn chunks(&self) -> impl Iterator<Item = Self> + '_ {
        self.0
            .chunks(Self::MAX_PER_REQUEST)
            .map(|ids| Self(ids.to_vec()))
    }

    pub(crate) fn checked_ids(&self) -> Result<&[AgentId]> {
        for id in &self.0 {
            id.require_endpoint()?;
        }
        Ok(self.ids())
    }
}
