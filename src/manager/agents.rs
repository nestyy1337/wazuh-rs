//! Manager `/agents` and `/groups` operations, including enrollment and active settings.

use super::protocol::target_params;
use crate::{
    Acknowledgement, AgentId, AgentTargets, Batch, Error, ManagerClient, Query, Result,
    SecretString, manager::pagination::Pages, protocol::wazuh_time, transport::segment,
};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Agent {
    pub id: AgentId,
    #[serde(default)]
    pub name: Option<String>,
    /// Wazuh 4.14 reports `active`, `pending`, `never_connected` or `disconnected`.
    /// Other values are preserved.
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub ip: Option<String>,
    #[serde(default)]
    pub group: Vec<String>,
    #[serde(default, rename = "lastKeepAlive")]
    pub last_keep_alive: Option<String>,
    #[serde(default, rename = "dateAdd")]
    pub date_added: Option<String>,
    #[serde(default)]
    pub os: Option<OperatingSystem>,
    /// Cached status can still say `synced` before a new group file arrives.
    /// Use [`Agents::configuration_sync`] to check delivery.
    #[serde(default)]
    pub group_config_status: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl Agent {
    /// When the agent last reported, or `None` for the manager (agent 000),
    /// whose keepalive Wazuh reports as year 9999, and for agents that never
    /// connected.
    pub fn last_keep_alive_time(&self) -> Result<Option<jiff::Timestamp>> {
        wazuh_time(self.last_keep_alive.as_deref())
    }

    pub fn date_added_time(&self) -> Result<Option<jiff::Timestamp>> {
        wazuh_time(self.date_added.as_deref())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct OperatingSystem {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub platform: Option<String>,
    #[serde(default)]
    pub arch: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Group {
    pub name: String,
    #[serde(default)]
    pub count: Option<usize>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// One block of a group's `agent.conf`, with the filters that select agents.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GroupConfiguration {
    /// Agent name, OS family or profile selectors. Empty applies to all agents.
    #[serde(default)]
    pub filters: BTreeMap<String, Value>,
    /// The block's settings; their shape depends on the configured modules.
    #[serde(default)]
    pub config: Value,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Whether an agent has received its groups' current shared configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ConfigurationSync {
    pub id: AgentId,
    pub synced: bool,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Enrollment ID and secret key, not confirmation that the agent connected.
#[derive(Debug, Deserialize)]
#[non_exhaustive]
pub struct Registration {
    pub id: AgentId,
    pub key: SecretString,
}

/// Controls `force_single_group` on both single and bulk assignments.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum GroupAssignment {
    /// Retain existing memberships and add the selected group.
    #[default]
    Add,
    /// Remove every previous membership, including default, and select one group.
    ReplaceAll,
}

impl GroupAssignment {
    fn force_single_group(self) -> bool {
        self == Self::ReplaceAll
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Agents<'a>(pub(super) &'a ManagerClient);

impl Agents<'_> {
    /// Retrieves the existing enrollment secret. Debug output redacts the key.
    pub async fn enrollment_key(self, agent: &AgentId) -> Result<Batch<Registration>> {
        agent.require_endpoint()?;
        self.0
            .batch(Method::GET, &["agents", agent.as_str(), "key"], &[], None)
            .await
    }
    /// Reads one page of agents, including the manager as `000` when present.
    ///
    /// `GET /agents`. RBAC: `agent:read`.
    pub async fn list(self, query: &Query) -> Result<Batch<Agent>> {
        self.0
            .batch(Method::GET, &["agents"], &query.params()?, None)
            .await
    }
    /// Streams [`Self::list`] from the query offset, stopping after a failed batch.
    pub fn pages(self, query: Query) -> Pages<Agent> {
        self.0.pages(vec!["agents".into()], query)
    }

    /// Filters [`Self::list`] by `agents_list`, retaining item failures even for a single ID.
    pub async fn get(self, id: &AgentId) -> Result<Batch<Agent>> {
        self.get_with_query(id, &Query::new()).await
    }
    /// Reads one agent with a projection or other list options. The ID overrides
    /// any `agents_list` filter in the supplied query.
    pub async fn get_with_query(self, id: &AgentId, query: &Query) -> Result<Batch<Agent>> {
        self.list(&query.clone().filter("agents_list", id.as_str()))
            .await
    }
    /// Reads enrollment identity without requesting inventory or configuration fields.
    pub async fn identity(self, id: &AgentId) -> Result<Batch<Agent>> {
        self.get_with_query(id, &Query::new().select("id,name,status").limit(1))
            .await
    }
    /// Registers an agent and returns its enrollment key directly.
    ///
    /// `POST /agents`. RBAC: `agent:create`.
    /// An immediate read can briefly report item error 1701 (agent does not exist).
    pub async fn register(self, name: &str, ip: &str) -> Result<Registration> {
        if name.is_empty() {
            return Err(Error::invalid("name", "cannot be empty"));
        }
        if ip.is_empty() {
            return Err(Error::invalid("ip", "cannot be empty"));
        }
        self.0
            .data(
                Method::POST,
                &["agents"],
                &[],
                Some(&json!({"name": name, "ip": ip})),
            )
            .await
    }
    /// Removes the selected IDs regardless of status or age (`all`, `0s`).
    ///
    /// `DELETE /agents`. RBAC: `agent:delete`.
    /// `purge` requests permanent key removal. The manager can enforce purge
    /// even when this argument is false.
    pub async fn remove(self, targets: &AgentTargets, purge: bool) -> Result<Batch<AgentId>> {
        let mut query = target_params(targets)?;
        query.extend([
            ("status".into(), "all".into()),
            ("older_than".into(), "0s".into()),
            ("purge".into(), purge.to_string()),
        ]);
        self.0
            .batch(Method::DELETE, &["agents"], &query, None)
            .await
    }
    /// Reports which restarts the manager dispatched, not which agents reconnected.
    ///
    /// `PUT /agents/restart`. RBAC: `agent:restart`.
    pub async fn restart(self, targets: &AgentTargets) -> Result<Batch<AgentId>> {
        self.0
            .batch(
                Method::PUT,
                &["agents", "restart"],
                &target_params(targets)?,
                None,
            )
            .await
    }
    /// Asks agents to drop their manager connection and connect again, without
    /// restarting. Reports dispatch like [`Self::restart`].
    ///
    /// `PUT /agents/reconnect`. RBAC: `agent:reconnect`.
    pub async fn reconnect(self, targets: &AgentTargets) -> Result<Batch<AgentId>> {
        self.0
            .batch(
                Method::PUT,
                &["agents", "reconnect"],
                &target_params(targets)?,
                None,
            )
            .await
    }

    /// Restarts the current members of a group. The manager resolves them, so
    /// this has no limit on the number of agents. Disconnected members are item
    /// failures. A group without agents gives an empty, successful batch.
    ///
    /// `PUT /agents/group/{group_id}/restart`. RBAC: `group:read`, `agent:read`,
    /// `agent:restart`.
    pub async fn restart_group(self, group: &str) -> Result<Batch<AgentId>> {
        segment("group", group)?;
        self.0
            .batch(
                Method::PUT,
                &["agents", "group", group, "restart"],
                &[("wait_for_complete".into(), "true".into())],
                None,
            )
            .await
    }

    /// Restarts the agents that report to one cluster node, not the node itself.
    /// A disabled cluster is an error.
    ///
    /// `PUT /agents/node/{node_id}/restart`. RBAC: `cluster:read`, `agent:restart`.
    pub async fn restart_node_agents(self, node: &str) -> Result<Batch<AgentId>> {
        segment("node", node)?;
        self.0
            .batch(
                Method::PUT,
                &["agents", "node", node, "restart"],
                &[("wait_for_complete".into(), "true".into())],
                None,
            )
            .await
    }

    /// Reads one page of manager groups, not local OS groups.
    ///
    /// `GET /groups`. RBAC: `group:read`.
    pub async fn groups(self, query: &Query) -> Result<Batch<Group>> {
        self.0
            .batch(Method::GET, &["groups"], &query.params()?, None)
            .await
    }

    /// Streams [`Self::groups`] from the query offset until exhaustion or failure.
    pub fn groups_pages(self, query: Query) -> Pages<Group> {
        self.0.pages(vec!["groups".into()], query)
    }

    /// Returns an acknowledgement rather than a batch of group records.
    ///
    /// `POST /groups`. RBAC: `group:create`.
    pub async fn create_group(self, group: &str) -> Result<Acknowledgement> {
        segment("group", group)?;
        self.0
            .acknowledged(
                Method::POST,
                &["groups"],
                &[],
                Some(&json!({"group_id": group})),
            )
            .await
    }

    /// Deletes one group other than `default`, retaining item failures.
    ///
    /// `DELETE /groups`. RBAC: `group:delete`.
    pub async fn delete_group(self, group: &str) -> Result<Batch<String>> {
        segment("group", group)?;
        if group == "default" || group.contains(',') {
            return Err(Error::invalid(
                "group",
                "must be one group other than default",
            ));
        }
        self.0
            .batch(
                Method::DELETE,
                &["groups"],
                &[("groups_list".into(), group.into())],
                None,
            )
            .await
    }

    /// Adds the group to each target's existing groups. An agent already in
    /// the group comes back as an item failure (code 1751 on 4.14.8), not as a
    /// success, so check `Agent::group` first when an assignment may repeat.
    pub async fn assign_group_many(
        self,
        targets: &AgentTargets,
        group: &str,
    ) -> Result<Batch<AgentId>> {
        self.assign_group_many_with_mode(targets, group, GroupAssignment::Add)
            .await
    }

    /// Changes membership with `PUT /agents/group` (`agent:modify_group`
    /// and `group:modify_assignments`). Inspect batch failures and wait
    /// for configuration synchronization separately.
    pub async fn assign_group_many_with_mode(
        self,
        targets: &AgentTargets,
        group: &str,
        mode: GroupAssignment,
    ) -> Result<Batch<AgentId>> {
        segment("group", group)?;
        let mut query = target_params(targets)?;
        query.extend([
            ("group_id".into(), group.into()),
            (
                "force_single_group".into(),
                mode.force_single_group().to_string(),
            ),
        ]);
        self.0
            .batch(Method::PUT, &["agents", "group"], &query, None)
            .await
    }

    /// Removes selected members and preserves per-agent failures.
    ///
    /// `DELETE /agents/group`. RBAC: `agent:modify_group`, `group:modify_assignments`.
    pub async fn remove_from_group_many(
        self,
        targets: &AgentTargets,
        group: &str,
    ) -> Result<Batch<AgentId>> {
        segment("group", group)?;
        let mut query = target_params(targets)?;
        query.push(("group_id".into(), group.into()));
        self.0
            .batch(Method::DELETE, &["agents", "group"], &query, None)
            .await
    }
    /// Adds one agent to a group. Repeating it fails with item code 1751; see
    /// [`Agents::assign_group_many`].
    pub async fn assign_group(self, agent: &AgentId, group: &str) -> Result<Batch<AgentId>> {
        self.assign_group_with_mode(agent, group, GroupAssignment::Add)
            .await
    }

    /// Changes one endpoint's membership without waiting for synchronization.
    ///
    /// `PUT /agents/{agent_id}/group/{group_id}`. RBAC: `agent:modify_group`,
    /// `group:modify_assignments`.
    pub async fn assign_group_with_mode(
        self,
        agent: &AgentId,
        group: &str,
        mode: GroupAssignment,
    ) -> Result<Batch<AgentId>> {
        agent.require_endpoint()?;
        segment("group", group)?;
        self.0
            .batch(
                Method::PUT,
                &["agents", agent.as_str(), "group", group],
                &[(
                    "force_single_group".into(),
                    mode.force_single_group().to_string(),
                )],
                None,
            )
            .await
    }
    /// Removes one member and returns an acknowledgement, unlike the bulk route.
    ///
    /// `DELETE /agents/{agent_id}/group/{group_id}`. RBAC: `agent:modify_group`, `group:modify_assignments`.
    pub async fn remove_from_group(self, agent: &AgentId, group: &str) -> Result<Acknowledgement> {
        agent.require_endpoint()?;
        segment("group", group)?;
        self.0
            .acknowledged(
                Method::DELETE,
                &["agents", agent.as_str(), "group", group],
                &[],
                None,
            )
            .await
    }
    /// Reads one page of parsed `agent.conf` blocks, not the raw XML.
    ///
    /// `GET /groups/{group_id}/configuration`. RBAC: `group:read`.
    pub async fn group_configuration(
        self,
        group: &str,
        query: &Query,
    ) -> Result<Batch<GroupConfiguration>> {
        segment("group", group)?;
        self.0
            .batch(
                Method::GET,
                &["groups", group, "configuration"],
                &query.params()?,
                None,
            )
            .await
    }
    /// Compares shared configuration checksums to check delivery, not activation.
    ///
    /// `GET /agents/{agent_id}/group/is_sync`. RBAC: `agent:read`.
    /// Wazuh has deprecated this route.
    pub async fn configuration_sync(self, agent: &AgentId) -> Result<Batch<ConfigurationSync>> {
        self.0
            .batch(
                Method::GET,
                &["agents", agent.as_str(), "group", "is_sync"],
                &[],
                None,
            )
            .await
    }
    /// Reads the settings in use on the agent as JSON, not a batch of stored settings.
    ///
    /// `GET /agents/{agent_id}/config/{component}/{configuration}`. RBAC: `agent:read`.
    pub async fn active_configuration(
        self,
        agent: &AgentId,
        component: &str,
        configuration: &str,
    ) -> Result<Value> {
        segment("component", component)?;
        segment("configuration", configuration)?;
        self.0
            .data(
                Method::GET,
                &["agents", agent.as_str(), "config", component, configuration],
                &[],
                None,
            )
            .await
    }
}
