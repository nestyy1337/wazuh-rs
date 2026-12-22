//! Manager `/agents` and `/groups` operations, including enrollment and active settings.

use super::protocol::target_params;
use crate::{
    Acknowledgement, AgentId, AgentTargets, Batch, Error, ManagerClient, Query, Result,
    SecretString, manager::pagination::Pages, protocol::wazuh_time, transport::segment,
};
use base64::Engine;
use futures_util::TryStreamExt;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeMap, fmt, future::ready, time::Duration};
use zeroize::Zeroizing;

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

/// How many agents are in each connection state, without the manager itself.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ConnectionCounts {
    pub active: u64,
    pub disconnected: u64,
    pub never_connected: u64,
    pub pending: u64,
    pub total: u64,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// How many agents have their groups' configuration, from the cached status. See
/// [`Agents::configuration_sync`] to check one agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ConfigurationCounts {
    pub synced: u64,
    pub not_synced: u64,
    pub total: u64,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct StatusSummary {
    pub connection: ConnectionCounts,
    pub configuration: ConfigurationCounts,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// The agents that share a node, operating system or version. Agents that never
/// reported the value are counted under `N/A` or `unknown`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AgentCount {
    pub count: u64,
    #[serde(default)]
    pub node_name: Option<String>,
    #[serde(default)]
    pub os: Option<OperatingSystem>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Fleet counts in one response. The manager itself is not counted.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Overview {
    pub agent_status: StatusSummary,
    #[serde(default)]
    pub nodes: Vec<AgentCount>,
    #[serde(default)]
    pub groups: Vec<Group>,
    #[serde(default)]
    pub agent_os: Vec<AgentCount>,
    #[serde(default)]
    pub agent_version: Vec<AgentCount>,
    /// The most recent registration, or empty without agents.
    #[serde(default)]
    pub last_registered_agent: Vec<Agent>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Enrollment ID and secret key, not confirmation that the agent connected.
#[derive(Debug, Deserialize)]
#[non_exhaustive]
pub struct Registration {
    pub id: AgentId,
    /// The line for the agent's `client.keys`, base64-encoded: ID, name, IP and
    /// key. [`AgentImport::from_enrollment_key`] reads it.
    pub key: SecretString,
}

/// When [`Agents::register_replacing`] may remove an agent with the same name or IP.
///
/// By default the old agent must be registered for at least an hour and, if it
/// ever connected, disconnected for at least an hour. The new agent gets its own
/// ID, so past alerts stay under the old one.
#[derive(Debug, Clone, Copy)]
#[must_use]
pub struct ReplaceExisting {
    disconnected_for: Option<Duration>,
    registered_for: Duration,
}

impl Default for ReplaceExisting {
    fn default() -> Self {
        let hour = Duration::from_secs(60 * 60);
        Self {
            disconnected_for: Some(hour),
            registered_for: hour,
        }
    }
}

impl ReplaceExisting {
    pub fn new() -> Self {
        Self::default()
    }

    /// Requires the old agent to be disconnected for this long, in whole seconds.
    /// The manager does not apply this to an agent that never connected. Only
    /// [`Self::registered_for`] protects one that is still being installed.
    pub fn disconnected_for(mut self, duration: Duration) -> Self {
        self.disconnected_for = Some(duration);
        self
    }

    /// Replaces the old agent even while it is connected.
    pub fn even_if_connected(mut self) -> Self {
        self.disconnected_for = None;
        self
    }

    /// Requires the old registration to be at least this old, in whole seconds.
    pub fn registered_for(mut self, duration: Duration) -> Self {
        self.registered_for = duration;
        self
    }
}

/// The `force` object. It is always sent: an insert without it follows defaults
/// that differ between versions and can replace an agent.
fn force(replace: Option<&ReplaceExisting>) -> Value {
    let Some(replace) = replace else {
        return json!({"enabled": false});
    };

    let mut disconnected = json!({"enabled": replace.disconnected_for.is_some()});
    if let Some(duration) = replace.disconnected_for {
        disconnected["value"] = json!(format!("{}s", duration.as_secs()));
    }
    json!({
        "enabled": true,
        "disconnected_time": disconnected,
        "after_registration_time": format!("{}s", replace.registered_for.as_secs()),
    })
}

/// An agent to enroll under an ID and key it already has, such as when moving it
/// to another manager. The endpoint then connects without a new enrollment.
#[derive(Clone)]
#[must_use]
pub struct AgentImport {
    id: AgentId,
    name: String,
    ip: String,
    key: SecretString,
}

/// Omits the key.
impl fmt::Debug for AgentImport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentImport")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("ip", &self.ip)
            .finish_non_exhaustive()
    }
}

impl AgentImport {
    /// `key` is the last field of the agent's `client.keys` line: 64 letters and
    /// digits. `ip` is an address, a CIDR block or `any`.
    pub fn new(id: AgentId, name: &str, ip: &str, key: SecretString) -> Result<Self> {
        // The key file keeps IDs as text, but the database as numbers. `0007` would
        // pass the check for duplicates and then collide with agent `007`.
        let canonical = id
            .as_str()
            .parse::<i32>()
            .is_ok_and(|number| number > 0 && format!("{number:03}") == id.as_str());
        if !canonical {
            return Err(Error::invalid(
                "id",
                "must be an agent number as Wazuh writes it, such as 007 or 1234",
            ));
        }
        enrollment_identity(name, ip)?;
        let secret = key.expose_secret();
        if secret.len() != 64 || !secret.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
            return Err(Error::invalid("key", "must be 64 letters and digits"));
        }
        Ok(Self {
            id,
            name: name.into(),
            ip: ip.into(),
            key,
        })
    }

    /// Reads the base64 form that [`Agents::enrollment_key`] and
    /// [`Agents::register`] return.
    pub fn from_enrollment_key(key: &SecretString) -> Result<Self> {
        let malformed = || Error::invalid("key", "is not a base64 client.keys line");
        let bytes = Zeroizing::new(
            base64::engine::general_purpose::STANDARD
                .decode(key.expose_secret())
                .map_err(|_| malformed())?,
        );
        let line = std::str::from_utf8(&bytes).map_err(|_| malformed())?;

        let fields: Vec<_> = line.split_whitespace().collect();
        let [id, name, ip, key] = fields[..] else {
            return Err(malformed());
        };
        Self::new(AgentId::new(id)?, name, ip, SecretString::new(key))
    }
}

fn enrollment_identity(name: &str, ip: &str) -> Result<()> {
    if name.is_empty() {
        return Err(Error::invalid("name", "cannot be empty"));
    }
    if ip.is_empty() {
        return Err(Error::invalid("ip", "cannot be empty"));
    }
    Ok(())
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
    /// Counts agents by connection and configuration state.
    ///
    /// `GET /agents/summary/status`. RBAC: `agent:read`.
    pub async fn status_summary(self) -> Result<StatusSummary> {
        self.0
            .data(Method::GET, &["agents", "summary", "status"], &[], None)
            .await
    }

    /// Counts agents by state, node, group, operating system and version.
    ///
    /// `GET /overview/agents`. RBAC: `agent:read`, `group:read`.
    pub async fn overview(self) -> Result<Overview> {
        self.0
            .data(Method::GET, &["overview", "agents"], &[], None)
            .await
    }

    /// Reads one page of agents whose version differs from the manager's, in
    /// either direction.
    ///
    /// `GET /agents/outdated`. RBAC: `agent:read`.
    pub async fn outdated(self, query: &Query) -> Result<Batch<Agent>> {
        self.0
            .batch(Method::GET, &["agents", "outdated"], &query.params()?, None)
            .await
    }

    /// Streams [`Self::outdated`] from the query offset, stopping after a failed batch.
    pub fn outdated_pages(self, query: Query) -> Pages<Agent> {
        self.0
            .pages(vec!["agents".into(), "outdated".into()], query)
    }

    /// Reads one page of agents that belong to no group. Most have not connected
    /// yet, because the manager assigns a group when they do.
    ///
    /// `GET /agents/no_group`. RBAC: `agent:read`.
    pub async fn ungrouped(self, query: &Query) -> Result<Batch<Agent>> {
        let query = query.clone().parenthesized();
        self.0
            .batch(Method::GET, &["agents", "no_group"], &query.params()?, None)
            .await
    }

    /// Streams [`Self::ungrouped`] from the query offset, stopping after a failed batch.
    pub fn ungrouped_pages(self, query: Query) -> Pages<Agent> {
        self.0.pages(
            vec!["agents".into(), "no_group".into()],
            query.parenthesized(),
        )
    }

    /// Reads enrollment identity without requesting inventory or configuration fields.
    pub async fn identity(self, id: &AgentId) -> Result<Batch<Agent>> {
        self.get_with_query(id, &Query::new().select("id,name,status").limit(1))
            .await
    }
    /// Registers an agent and returns its enrollment key directly. Fails when
    /// another agent has the same name or IP, except for the IP `any`.
    ///
    /// `POST /agents`. RBAC: `agent:create`.
    ///
    /// The manager answers before it has stored the agent. For a moment a read or
    /// removal can fail with item error 1701 or 1731, and a replacement as a
    /// duplicate. Wait until [`Self::get`] returns the agent before changing it.
    pub async fn register(self, name: &str, ip: &str) -> Result<Registration> {
        self.create(name, ip, None).await
    }

    /// Registers an agent like [`Self::register`], first removing agents with the
    /// same name or IP that meet the conditions.
    ///
    /// The manager handles the IP first and then the name. This can remove two
    /// agents, if one has the IP and another the name. It can also fail after
    /// removing the first, if the second does not meet the conditions.
    ///
    /// `POST /agents`. RBAC: `agent:create`.
    pub async fn register_replacing(
        self,
        name: &str,
        ip: &str,
        replace: &ReplaceExisting,
    ) -> Result<Registration> {
        self.create(name, ip, Some(replace)).await
    }

    async fn create(
        self,
        name: &str,
        ip: &str,
        replace: Option<&ReplaceExisting>,
    ) -> Result<Registration> {
        enrollment_identity(name, ip)?;
        self.0
            .data(
                Method::POST,
                &["agents"],
                &[],
                Some(&json!({"name": name, "ip": ip, "force": force(replace)})),
            )
            .await
    }

    /// Enrolls an agent under its existing ID and key. Fails when another agent has
    /// the same ID, name or IP, except for the IP `any`. Groups are not carried
    /// over.
    ///
    /// To replace such an agent, [`remove`](Self::remove) it first and wait until
    /// [`get`](Self::get) answers with item error 1701. Wazuh can replace an agent
    /// here by itself, but with a reused ID it then deletes the new agent from its
    /// database while reporting success, so this method never asks for that.
    ///
    /// The endpoint must also be pointed at this manager. The agent stays
    /// registered on the old one until you remove it there. With `debug2` logging
    /// the manager writes the key to its API log.
    ///
    /// `POST /agents/insert`. RBAC: `agent:create`.
    pub async fn insert(self, agent: &AgentImport) -> Result<Registration> {
        self.0
            .data(
                Method::POST,
                &["agents", "insert"],
                &[],
                Some(&json!({
                    "id": agent.id,
                    "name": agent.name,
                    "ip": agent.ip,
                    "key": agent.key.expose_secret(),
                    "force": force(None),
                })),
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

    /// Reads the agents that belong to exactly this group. To restart a group, pass
    /// them to [`AgentTargets::selected`] and send each of its
    /// [`chunks`](AgentTargets::chunks) to [`Self::restart`].
    ///
    /// Wazuh's own `PUT /agents/group/{group_id}/restart` is left out, because it
    /// can restart agents outside the group. It compares names with SQL `LIKE`,
    /// where `_` matches any character and case is ignored: `web_1` also selects
    /// `web-1` and `WEB_1`. This method drops such agents from the answer.
    ///
    /// The result is empty for a group without agents, which
    /// [`AgentTargets::selected`] rejects. It lacks agents that the user may not
    /// read, and can miss one if the membership changes during the call.
    ///
    /// `GET /groups/{group_id}/agents`. RBAC: `group:read`, `agent:read`.
    pub async fn group_members(self, group: &str) -> Result<Vec<AgentId>> {
        segment("group", group)?;
        self.0
            .pages(
                vec!["groups".into(), group.into(), "agents".into()],
                Query::new().select("id,group"),
            )
            .items()
            .try_filter(|agent: &Agent| ready(agent.group.iter().any(|name| name == group)))
            .map_ok(|agent| agent.id)
            .try_collect()
            .await
    }

    /// Reads the agents that report to exactly this cluster node, without the
    /// manager itself. To restart them, continue as in [`Self::group_members`].
    ///
    /// Wazuh's own `PUT /agents/node/{node_id}/restart` is left out for similar
    /// reasons. It ignores case, treats `all` as every agent, and leaves out
    /// disconnected agents without reporting them.
    ///
    /// This reads all agents, which takes several requests on a large fleet. The
    /// result lacks agents that the user may not read. Agents that never connected
    /// have the node `unknown`.
    ///
    /// `GET /agents`. RBAC: `agent:read`.
    pub async fn node_members(self, node: &str) -> Result<Vec<AgentId>> {
        segment("node", node)?;

        // Without a `node_name` filter on purpose. Wazuh parses filter values as
        // JSON and writes them back, so `10.10` becomes `10.1` and `123e4567`
        // becomes `Infinity`, and their agents would be missing without an error.
        self.0
            .pages(vec!["agents".into()], Query::new().select("id,node_name"))
            .items()
            .try_filter(|agent: &Agent| {
                let matches = agent.extra.get("node_name").and_then(Value::as_str) == Some(node);
                ready(matches && agent.id.require_endpoint().is_ok())
            })
            .map_ok(|agent| agent.id)
            .try_collect()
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
