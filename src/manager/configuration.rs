//! Manager, node and group configuration files, restarts, cluster synchronization
//! and analysisd reloads.

use crate::{
    Acknowledgement, AgentId, Batch, Error, ManagerClient, Method, RequestBody, Result,
    manager::{
        poll::{self, Observation, WaitOptions, WaitOutcome},
        protocol::{batch_from, node_name, text_from},
    },
    transport::{JsonResponse, segment},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Validation {
    pub name: String,
    pub status: String,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Deserialize)]
#[non_exhaustive]
pub struct Synchronization {
    pub id: AgentId,
    pub synced: bool,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Copy)]
pub struct Configuration<'a>(pub(super) &'a ManagerClient);

/// One node's response to a reload. Check [`Self::warnings`] even on success.
#[derive(Debug, Clone, Deserialize)]
#[non_exhaustive]
pub struct ReloadReceipt {
    pub name: String,
    pub msg: String,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl ReloadReceipt {
    /// Analysisd's warnings from a reload that still succeeded, such as
    /// `(7617): Signature ID '999998' was not found ...` for a rule it
    /// skipped. Wazuh joins them into `msg` with ", " and starts each with a
    /// numeric code; a plain success message yields none.
    pub fn warnings(&self) -> Vec<&str> {
        let starts: Vec<usize> = self
            .msg
            .match_indices('(')
            .map(|(index, _)| index)
            .filter(|&index| {
                (index == 0 || self.msg[..index].ends_with(", ")) && log_code(&self.msg[index..])
            })
            .collect();
        starts
            .iter()
            .enumerate()
            .map(|(position, &start)| {
                let end = starts
                    .get(position + 1)
                    .map_or(self.msg.len(), |next| next - 2);
                self.msg[start..end].trim_end()
            })
            .collect()
    }
}

/// Whether text starts with an analysisd log code such as `(7617):`.
fn log_code(text: &str) -> bool {
    text.strip_prefix('(')
        .and_then(|rest| rest.split_once("):"))
        .is_some_and(|(code, _)| !code.is_empty() && code.bytes().all(|b| b.is_ascii_digit()))
}

/// Whether a node has synchronized custom ruleset files, not whether it loaded them.
#[derive(Debug, Clone, Deserialize)]
#[non_exhaustive]
pub struct RulesetSynchronization {
    pub name: String,
    pub synced: bool,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Reviewed native routes in Wazuh 4.13.x and 4.14.x. Other versions require
/// explicit handling through the raw client until reviewed.
pub fn ruleset_workflows_available(version: &str) -> bool {
    matches!(
        super::client::stable_version(version),
        Some((4, 13 | 14, _))
    )
}

impl Configuration<'_> {
    async fn require_ruleset_support(self) -> Result<()> {
        let info = self.0.info().await?;
        if !ruleset_workflows_available(&info.api_version) {
            return Err(Error::UnsupportedOperation {
                operation: "analysisd reload and ruleset synchronization",
                version: info.api_version,
            });
        }
        Ok(())
    }

    /// Reloads the ruleset on a standalone or master manager. Wazuh 4.14.8
    /// answers after analysisd has swapped in the new ruleset, so a successful
    /// batch means the reload finished; a failed one carries analysisd's
    /// errors as item code 1914 (`framework/wazuh/core/analysis.py`,
    /// `analysisd/asyscom.c`). Success does not mean every rule loaded:
    /// analysisd skips a rule with an unknown parent and reports it only as a
    /// warning such as `(7617): Signature ID ... was not found` in the item's
    /// `msg`; check [`ReloadReceipt::warnings`] after deploying rules. On a cluster worker the API
    /// only sets a flag and the reload happens later.
    /// There is no restart fallback.
    ///
    /// `PUT /manager/analysisd/reload`. RBAC: `manager:read`, `manager:restart`, or
    /// `cluster:read`, `cluster:restart` when clustering is enabled.
    pub async fn reload_analysisd(self) -> Result<Batch<ReloadReceipt>> {
        self.require_ruleset_support().await?;
        self.0
            .batch(Method::PUT, &["manager", "analysisd", "reload"], &[], None)
            .await
    }

    /// Reloads the named cluster nodes. An empty list is rejected before any
    /// request. Use [`Self::reload_all_analysisd`] to target all visible nodes.
    /// Per-node receipts and failures are retained. The master's receipt means
    /// its reload finished; workers reload asynchronously after the request.
    ///
    /// `PUT /cluster/analysisd/reload`. RBAC: `cluster:read`, `cluster:restart`.
    pub async fn reload_cluster_analysisd(self, nodes: &[&str]) -> Result<Batch<ReloadReceipt>> {
        if nodes.is_empty() {
            return Err(Error::invalid("nodes", "cannot be empty"));
        }

        self.send_cluster_reload(&nodes_query(nodes)?).await
    }

    /// Reloads all visible cluster nodes. Receipts have the same semantics as
    /// [`Self::reload_cluster_analysisd`], including asynchronous worker reloads.
    ///
    /// `PUT /cluster/analysisd/reload`. RBAC: `cluster:read`, `cluster:restart`.
    pub async fn reload_all_analysisd(self) -> Result<Batch<ReloadReceipt>> {
        self.send_cluster_reload(&[]).await
    }

    async fn send_cluster_reload(self, query: &[(String, String)]) -> Result<Batch<ReloadReceipt>> {
        self.require_ruleset_support().await?;
        self.0
            .batch(
                Method::PUT,
                &["cluster", "analysisd", "reload"],
                query,
                None,
            )
            .await
    }

    /// Restarts the manager that answers the request. Use this to activate a
    /// configuration written with [`Self::replace_manager`].
    ///
    /// A successful batch names the node that accepted the restart, not one that
    /// finished it. The API goes down shortly afterwards, so expect transport
    /// errors until the manager is back. Validate the configuration first with
    /// [`Self::validate_manager`]. On a cluster use [`Self::restart_nodes`],
    /// because any node may answer.
    ///
    /// `PUT /manager/restart`. RBAC: `manager:read`, `manager:restart`, or
    /// `cluster:read`, `cluster:restart` when clustering is enabled.
    pub async fn restart_manager(self) -> Result<Batch<String>> {
        self.0
            .batch(Method::PUT, &["manager", "restart"], &[], None)
            .await
    }

    /// Restarts the named cluster nodes. An empty list is rejected before any
    /// request. Use [`Self::restart_all_nodes`] to target all visible nodes.
    ///
    /// Receipts have the same meaning as in [`Self::restart_manager`]. Check
    /// `failed_items` for nodes that did not accept the restart.
    ///
    /// An error does not mean that nothing restarted. An internal error on one node
    /// replaces the receipts of all others. Wazuh 4.14 also restarts the master
    /// last, so if the master refuses, the other nodes are already restarting.
    /// Earlier versions restart all nodes at the same time.
    ///
    /// `PUT /cluster/restart`. RBAC: `cluster:read`, `cluster:restart`.
    pub async fn restart_nodes(self, nodes: &[&str]) -> Result<Batch<String>> {
        if nodes.is_empty() {
            return Err(Error::invalid("nodes", "cannot be empty"));
        }

        self.send_cluster_restart(&nodes_query(nodes)?).await
    }

    /// Restarts all cluster nodes that the user may see and restart. Order and
    /// receipts are the same as in [`Self::restart_nodes`].
    ///
    /// **Success does not mean that every node restarted.** Wazuh leaves out
    /// disconnected nodes, and workers without `cluster:restart` permission, and
    /// does not report them. Compare `affected_items` with the nodes you expect, or
    /// name them in [`Self::restart_nodes`], which reports a denied node.
    ///
    /// **An error does not mean that no node restarted.** From 4.14 on, a master
    /// without that permission makes the call fail with HTTP 403 after the workers
    /// accepted the restart. Before 4.14 it is left out like a worker.
    ///
    /// `PUT /cluster/restart`. RBAC: `cluster:read`, `cluster:restart`.
    pub async fn restart_all_nodes(self) -> Result<Batch<String>> {
        self.send_cluster_restart(&[]).await
    }

    // `wait_for_complete` is left out on purpose: 4.14.11 rejects it on both
    // restart routes and always waits for the workers' answers.
    async fn send_cluster_restart(self, query: &[(String, String)]) -> Result<Batch<String>> {
        let mut batch: Batch<String> = self
            .0
            .batch(Method::PUT, &["cluster", "restart"], query, None)
            .await?;

        // 4.14 restarts the master after the workers. It then reports a master
        // named next to them as restarted and also as unknown (1730).
        let restarted = &batch.affected_items;
        let mut removed = 0;
        batch.failed_items.retain_mut(|failure| {
            if failure.error.code != 1730 {
                return true;
            }

            let before = failure.id.len();
            failure
                .id
                .retain(|id| !restarted.iter().any(|node| id == node.as_str()));
            removed += before - failure.id.len();
            !failure.id.is_empty()
        });

        batch.total_failed_items = batch.total_failed_items.saturating_sub(removed);
        if removed > 0 && batch.failed_items.is_empty() {
            batch.error = 0;
            // It still says that some nodes failed.
            batch.message = None;
        }
        Ok(batch)
    }

    /// Inspects custom ruleset synchronization, not activation. An empty list
    /// selects all visible nodes; a disabled cluster remains an error.
    pub async fn ruleset_synchronization(
        self,
        nodes: &[&str],
    ) -> Result<Batch<RulesetSynchronization>> {
        let query = nodes_query(nodes)?;
        self.require_ruleset_support().await?;
        self.0
            .batch(
                Method::GET,
                &["cluster", "ruleset", "synchronization"],
                &query,
                None,
            )
            .await
    }
    /// Compares the endpoint's reported shared-file checksum with the manager's
    /// current merged file. Cached `group_config_status` is not an upload receipt.
    /// The upstream checksum route is deprecated but present in the 4.14 target.
    pub async fn wait_for_synchronization(
        self,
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
                        return Err(Error::protocol("synchronization returned another endpoint"));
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

    /// Reads the complete `ossec.conf` as text with `raw=true`.
    ///
    /// `GET /manager/configuration`. RBAC: `manager:read`, or `cluster:read` when
    /// clustering is enabled.
    pub async fn manager(self) -> Result<String> {
        text_from(
            self.0
                .raw(
                    Method::GET,
                    &["manager", "configuration"],
                    &[("raw".into(), "true".into())],
                    None,
                )
                .await?,
        )
        .await
    }

    /// Uploads complete `ossec.conf` content without restarting the manager.
    ///
    /// The manager validates the file and restores the previous one if that
    /// fails. The rejection is an [`Error::PartialBatch`] whose item failure has
    /// the reason. For an invalid setting that is usually code 1908 with the
    /// parser's message. On success `extra["data"]` names the node that stored it.
    /// With debug logging the manager writes the uploaded content, including any
    /// credentials in it, to its log.
    ///
    /// `PUT /manager/configuration`. RBAC: `manager:update_config`, or
    /// `cluster:update_config` when clustering is enabled.
    pub async fn replace_manager(self, xml: &str) -> Result<Acknowledgement> {
        require_content(xml)?;
        let response = self
            .0
            .response_json(
                Method::PUT,
                &["manager", "configuration"],
                &[],
                Some(RequestBody::Bytes {
                    bytes: xml.as_bytes(),
                    content_type: "application/octet-stream",
                }),
            )
            .await?;
        uploaded(response)
    }

    /// Checks the manager's stored configuration, not arbitrary supplied XML.
    pub async fn validate_manager(self) -> Result<Batch<Validation>> {
        self.0
            .batch(
                Method::GET,
                &["manager", "configuration", "validation"],
                &[],
                None,
            )
            .await
    }

    /// Checks the stored configuration of cluster nodes. An empty list selects all
    /// visible nodes. A disabled cluster remains an error.
    ///
    /// `GET /cluster/configuration/validation`. RBAC: `cluster:read`.
    pub async fn validate_nodes(self, nodes: &[&str]) -> Result<Batch<Validation>> {
        self.0
            .batch(
                Method::GET,
                &["cluster", "configuration", "validation"],
                &nodes_query(nodes)?,
                None,
            )
            .await
    }

    /// Reads one node's complete `ossec.conf` as text. [`Self::manager`] reads it
    /// from whichever node answers.
    ///
    /// `GET /cluster/{node_id}/configuration`. RBAC: `cluster:read`.
    /// Recent managers mask credentials for users without
    /// `cluster:update_config`, so do not upload what such a user reads.
    pub async fn node(self, node: &str) -> Result<String> {
        node_name(node)?;
        text_from(
            self.0
                .raw(
                    Method::GET,
                    &["cluster", node, "configuration"],
                    &[("raw".into(), "true".into())],
                    None,
                )
                .await?,
        )
        .await
    }

    /// Uploads complete `ossec.conf` content to one node without restarting it.
    /// Nodes do not share this file. Rejections are reported as in
    /// [`Self::replace_manager`]. With debug logging the manager writes the
    /// uploaded content, including any credentials in it, to its log.
    ///
    /// `PUT /cluster/{node_id}/configuration`. RBAC: `cluster:read`,
    /// `cluster:update_config`.
    pub async fn replace_node(self, node: &str, xml: &str) -> Result<Acknowledgement> {
        node_name(node)?;
        require_content(xml)?;
        let response = self
            .0
            .response_json(
                Method::PUT,
                &["cluster", node, "configuration"],
                &[],
                Some(RequestBody::Bytes {
                    bytes: xml.as_bytes(),
                    content_type: "application/octet-stream",
                }),
            )
            .await?;
        uploaded(response)
    }

    /// Reads settings in use on the manager that answers, not the stored file.
    /// Compare them with the file to see whether a restart is still needed.
    ///
    /// `GET /manager/configuration/{component}/{configuration}`. RBAC:
    /// `manager:read`, or `cluster:read` when clustering is enabled.
    pub async fn active_manager(
        self,
        component: &str,
        configuration: &str,
    ) -> Result<Batch<Value>> {
        segment("component", component)?;
        segment("configuration", configuration)?;
        self.0
            .batch(
                Method::GET,
                &["manager", "configuration", component, configuration],
                &[],
                None,
            )
            .await
    }

    /// Reads settings in use on one cluster node, not its stored file.
    ///
    /// `GET /cluster/{node_id}/configuration/{component}/{configuration}`.
    /// RBAC: `cluster:read`.
    pub async fn active_node(
        self,
        node: &str,
        component: &str,
        configuration: &str,
    ) -> Result<Batch<Value>> {
        node_name(node)?;
        segment("component", component)?;
        segment("configuration", configuration)?;
        self.0
            .batch(
                Method::GET,
                &["cluster", node, "configuration", component, configuration],
                &[],
                None,
            )
            .await
    }

    /// Reads raw `agent.conf` via `GET /groups/{group_id}/files/agent.conf` (`group:read`).
    /// For parsed blocks use [`crate::manager::agents::Agents::group_configuration`].
    pub async fn group(self, group: &str) -> Result<String> {
        segment("group", group)?;
        text_from(
            self.0
                .raw(
                    Method::GET,
                    &["groups", group, "files", "agent.conf"],
                    &[("raw".into(), "true".into())],
                    None,
                )
                .await?,
        )
        .await
    }

    /// Replaces the complete shared agent.conf. Concurrent writers can overwrite
    /// each other. Verify synchronization and active settings separately.
    pub async fn replace_group(self, group: &str, xml: &str) -> Result<Acknowledgement> {
        segment("group", group)?;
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
        self,
        agent: &AgentId,
        component: &str,
        configuration: &str,
        expected: &Value,
        options: WaitOptions,
    ) -> Result<WaitOutcome<Value>> {
        segment("component", component)?;
        segment("configuration", configuration)?;
        if !expected.is_object() {
            return Err(Error::invalid("expected", "must be a JSON object"));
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

fn nodes_query(nodes: &[&str]) -> Result<Vec<(String, String)>> {
    for node in nodes {
        node_name(node)?;
    }
    Ok(if nodes.is_empty() {
        Vec::new()
    } else {
        vec![("nodes_list".into(), nodes.join(","))]
    })
}

/// One file goes to one node, so a failed item means nothing was replaced.
fn uploaded(response: JsonResponse) -> Result<Acknowledgement> {
    let data = response.value.get("data").cloned();
    let batch: Batch<String> = batch_from(response)?.into_result()?;

    Ok(Acknowledgement {
        message: batch.message,
        extra: data.map(|data| ("data".into(), data)).into_iter().collect(),
    })
}

fn require_content(content: &str) -> Result<()> {
    if content.trim().is_empty() {
        return Err(Error::invalid("configuration", "cannot be empty"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn receipt(msg: &str) -> ReloadReceipt {
        serde_json::from_value(serde_json::json!({"name": "manager", "msg": msg}))
            .expect("receipt fixture decodes")
    }

    #[test]
    fn reload_warnings_split_on_analysisd_codes() {
        // The text Wazuh 4.14.8 returned on the playground for an unknown parent.
        let warned = receipt(
            "(7617): Signature ID '999998' was not found and will be ignored in the 'if_sid' option of rule '100190'., (7619): Empty 'if_sid' value. Rule '100190' will be ignored.",
        );
        assert_eq!(
            warned.warnings(),
            [
                "(7617): Signature ID '999998' was not found and will be ignored in the 'if_sid' option of rule '100190'.",
                "(7619): Empty 'if_sid' value. Rule '100190' will be ignored.",
            ]
        );
        let none: [&str; 0] = [];
        assert_eq!(
            receipt("Ruleset reload request sent successfully.").warnings(),
            none
        );
        assert_eq!(
            receipt("text (with parentheses), (not a code)").warnings(),
            none
        );
    }
}
