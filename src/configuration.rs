//! Full-file configuration replacement. Activation is a separate observation.

use crate::{
    AgentId, Batch, Error, ManagerClient, Method, RequestBody, Result,
    poll::{self, Observation, WaitOptions, WaitOutcome},
    types::segment,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Validation {
    pub name: String,
    pub status: String,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Synchronization {
    pub id: AgentId,
    pub synced: bool,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

pub struct Configuration<'a>(pub(crate) &'a ManagerClient);

impl Configuration<'_> {
    /// Compares the endpoint's reported shared-file checksum with the manager's
    /// current merged file. Cached group_config_status is not an upload receipt.
    /// The upstream checksum route is deprecated but present in the 4.14 target.
    pub async fn wait_for_synchronization(
        &self,
        agent: &AgentId,
        options: WaitOptions,
    ) -> Result<WaitOutcome<Batch<Synchronization>>> {
        agent.require_endpoint()?;
        poll::poll(
            options,
            |deadline| {
                let client = self.0.with_deadline(deadline);
                async move {
                    let batch: Batch<Synchronization> = client
                        .batch(
                            Method::GET,
                            &["agents", agent.as_str(), "group", "is_sync"],
                            &[],
                            None,
                        )
                        .await?;
                    if batch.affected_items.iter().any(|item| item.id != *agent) {
                        return Err(Error::Protocol("synchronization returned another endpoint"));
                    }
                    if batch.is_success()
                        && batch.total_affected_items == 0
                        && batch.affected_items.is_empty()
                    {
                        Ok(None)
                    } else {
                        Ok(Some(batch))
                    }
                }
            },
            |batch| {
                if !batch.is_success()
                    || batch.total_affected_items != 1
                    || batch.affected_items.len() != 1
                {
                    Observation::Stop
                } else if batch.affected_items[0].synced {
                    Observation::Ready
                } else {
                    Observation::Pending
                }
            },
        )
        .await
    }

    pub async fn manager(&self) -> Result<String> {
        self.0
            .raw(
                Method::GET,
                &["manager", "configuration"],
                &[("raw".into(), "true".into())],
                None,
            )
            .await?
            .text()
            .await
    }

    /// Uploads complete ossec.conf content. No automatic restart is performed.
    pub async fn replace_manager(&self, xml: &str) -> Result<Value> {
        require_content(xml)?;
        self.0
            .acknowledged_body(
                Method::PUT,
                &["manager", "configuration"],
                &[],
                Some(RequestBody::Bytes {
                    bytes: xml.as_bytes(),
                    content_type: "application/octet-stream",
                }),
            )
            .await
    }

    /// Checks the manager's stored configuration, not arbitrary supplied XML.
    pub async fn validate_manager(&self) -> Result<Batch<Validation>> {
        self.0
            .batch(
                Method::GET,
                &["manager", "configuration", "validation"],
                &[],
                None,
            )
            .await
    }

    pub async fn group(&self, group: &str) -> Result<String> {
        segment(group)?;
        self.0
            .raw(
                Method::GET,
                &["groups", group, "files", "agent.conf"],
                &[("raw".into(), "true".into())],
                None,
            )
            .await?
            .text()
            .await
    }

    /// Replaces the complete shared agent.conf. Concurrent writers can overwrite
    /// each other. Verify synchronization and active settings separately.
    pub async fn replace_group(&self, group: &str, xml: &str) -> Result<Value> {
        segment(group)?;
        require_content(xml)?;
        self.0
            .acknowledged_body(
                Method::PUT,
                &["groups", group, "configuration"],
                &[],
                Some(RequestBody::Bytes {
                    bytes: xml.as_bytes(),
                    content_type: "application/xml",
                }),
            )
            .await
    }

    /// Waits for exact active endpoint settings. This is not an ingestion check
    /// or proof that a particular configuration upload caused those settings.
    pub async fn wait_for_active(
        &self,
        agent: &AgentId,
        component: &str,
        configuration: &str,
        expected: &Value,
        options: WaitOptions,
    ) -> Result<WaitOutcome<Value>> {
        segment(component)?;
        segment(configuration)?;
        if !expected.is_object() {
            return Err(Error::InvalidInput(
                "expected active configuration must be an object",
            ));
        }
        poll::poll(
            options,
            |deadline| {
                let client = self.0.with_deadline(deadline);
                async move {
                    Ok(Some(
                        client
                            .agents()
                            .active_configuration(agent, component, configuration)
                            .await?,
                    ))
                }
            },
            |actual| {
                if actual == expected {
                    Observation::Ready
                } else {
                    Observation::Pending
                }
            },
        )
        .await
    }
}

fn require_content(content: &str) -> Result<()> {
    if content.trim().is_empty() {
        return Err(Error::InvalidInput("configuration cannot be empty"));
    }
    Ok(())
}
