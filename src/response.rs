//! Active-response dispatch to explicit agents.

use crate::{AgentId, AgentTargets, Batch, Error, ManagerClient, Result};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// A configured command name. Direct `!script` execution is intentionally only
/// accessible through the raw request interface.
#[derive(Debug, Clone, Serialize)]
#[must_use]
pub struct ResponseCommand {
    command: String,
    arguments: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    alert: Option<Value>,
}

impl ResponseCommand {
    pub fn new(name: impl Into<String>) -> Result<Self> {
        let command = name.into();
        if command.is_empty()
            || command.starts_with('!')
            || command.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(Error::InvalidInput(
                "a configured active-response command name is required",
            ));
        }
        Ok(Self {
            command,
            arguments: Vec::new(),
            alert: None,
        })
    }
    pub fn arguments(mut self, args: impl IntoIterator<Item = String>) -> Self {
        self.arguments = args.into_iter().collect();
        self
    }
    pub fn alert(mut self, alert: Value) -> Result<Self> {
        if !alert.is_object() {
            return Err(Error::InvalidInput("alert must be an object"));
        }
        self.alert = Some(alert);
        Ok(self)
    }
    pub fn name(&self) -> &str {
        &self.command
    }
}

/// The manager's dispatch result. This does not certify endpoint execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DispatchReceipt {
    pub command: String,
    pub requested_agents: Vec<AgentId>,
    pub requested_at: chrono::DateTime<chrono::Utc>,
    pub dispatch: Batch<AgentId>,
}

#[derive(Debug)]
pub struct ActiveResponse<'a>(pub(crate) &'a ManagerClient);
impl ActiveResponse<'_> {
    pub async fn dispatch(
        &self,
        targets: &AgentTargets,
        command: &ResponseCommand,
    ) -> Result<DispatchReceipt> {
        let query = targets.query()?;
        let body = serde_json::to_value(command)?;
        let requested_at = chrono::Utc::now();
        let dispatch = self
            .0
            .batch(Method::PUT, &["active-response"], &query, Some(&body))
            .await?;
        Ok(DispatchReceipt {
            command: command.command.clone(),
            requested_agents: targets.ids().to_vec(),
            requested_at,
            dispatch,
        })
    }
}
