//! Manager active-response dispatch to explicit agents.

use super::protocol::target_params;
use crate::{AgentId, AgentTargets, Batch, Error, ManagerClient, Result, error::Deferred};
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
    #[serde(skip)]
    invalid: Deferred,
}

impl ResponseCommand {
    pub fn new(name: impl Into<String>) -> Result<Self> {
        let command = name.into();
        if command.is_empty()
            || command.starts_with('!')
            || command.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(Error::invalid(
                "command",
                "must name a configured active-response command",
            ));
        }
        Ok(Self {
            command,
            arguments: Vec::new(),
            alert: None,
            invalid: Deferred::default(),
        })
    }
    pub fn arguments(mut self, args: impl IntoIterator<Item = String>) -> Self {
        self.arguments = args.into_iter().collect();
        self
    }
    /// The alert context passed to the command. A non-object fails dispatch.
    pub fn alert(mut self, alert: Value) -> Self {
        if alert.is_object() {
            self.alert = Some(alert);
        } else {
            self.invalid
                .record::<()>(Err(Error::invalid("alert", "must be a JSON object")));
        }
        self
    }
    pub fn name(&self) -> &str {
        &self.command
    }
}

/// The manager's dispatch result. This does not certify endpoint execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DispatchReceipt {
    pub command: String,
    pub requested_agents: Vec<AgentId>,
    /// Client time just before dispatch, not the time the agent ran the command.
    pub requested_at: jiff::Timestamp,
    pub dispatch: Batch<AgentId>,
}

#[derive(Debug, Clone, Copy)]
pub struct ActiveResponse<'a>(pub(super) &'a ManagerClient);
impl ActiveResponse<'_> {
    /// Returns per-agent dispatch failures in [`DispatchReceipt::dispatch`].
    ///
    /// `PUT /active-response`. RBAC: `active-response:command`.
    /// An accepted command need not run, even on a connected agent during a reload.
    ///
    /// The manager queries each agent before sending, so allow for the number of
    /// targets with [`RequestOptions::request_timeout`](crate::RequestOptions::request_timeout)
    /// (30 seconds by default). A timeout leaves delivery unknown.
    pub async fn dispatch(
        self,
        targets: &AgentTargets,
        command: &ResponseCommand,
    ) -> Result<DispatchReceipt> {
        command.invalid.check()?;
        let query = target_params(targets)?;
        let body = crate::protocol::to_json(command)?;
        let requested_at = jiff::Timestamp::now();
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
