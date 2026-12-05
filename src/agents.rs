//! Agent listing, enrollment, removal, restarts, groups and per-agent configuration.

use crate::{
    Acknowledgement, AgentId, AgentTargets, Batch, Error, ManagerClient, Query, Result,
    SecretString, types::segment,
};
use futures_core::Stream;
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
    /// Retains new statuses introduced by future servers.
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
    #[serde(default)]
    pub group_config_status: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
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

#[derive(Debug, Deserialize)]
#[non_exhaustive]
pub struct Registration {
    pub id: AgentId,
    pub key: SecretString,
}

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

#[derive(Debug)]
pub struct Agents<'a>(pub(crate) &'a ManagerClient);

impl Agents<'_> {
    /// Retrieves the existing enrollment secret. Debug output redacts the key.
    pub async fn enrollment_key(&self, agent: &AgentId) -> Result<Batch<Registration>> {
        agent.require_endpoint()?;
        self.0
            .batch(Method::GET, &["agents", agent.as_str(), "key"], &[], None)
            .await
    }
    pub async fn list(&self, query: &Query) -> Result<Batch<Agent>> {
        self.0
            .batch(Method::GET, &["agents"], &query.params()?, None)
            .await
    }
    pub fn pages(&self, query: Query) -> impl Stream<Item = Result<Batch<Agent>>> + Send + 'static {
        self.0.pages(vec!["agents".into()], query)
    }

    pub fn bounded_pages(
        &self,
        query: Query,
        max_pages: usize,
    ) -> impl Stream<Item = Result<Batch<Agent>>> + Send + 'static {
        self.0
            .bounded_pages(vec!["agents".into()], query, max_pages)
    }
    pub fn items(&self, query: Query) -> impl Stream<Item = Result<Agent>> + Send + 'static {
        crate::pagination::items(self.pages(query))
    }

    pub fn bounded_items(
        &self,
        query: Query,
        max_pages: usize,
    ) -> impl Stream<Item = Result<Agent>> + Send + 'static {
        crate::pagination::items(self.bounded_pages(query, max_pages))
    }

    pub async fn get(&self, id: &AgentId) -> Result<Batch<Agent>> {
        self.get_with_query(id, &Query::new()).await
    }
    /// Reads one agent with a projection or other list options. The ID overrides
    /// any `agents_list` filter in the supplied query.
    pub async fn get_with_query(&self, id: &AgentId, query: &Query) -> Result<Batch<Agent>> {
        self.list(&query.clone().filter("agents_list", id.as_str()))
            .await
    }
    /// Reads enrollment identity without requesting inventory or configuration fields.
    pub async fn identity(&self, id: &AgentId) -> Result<Batch<Agent>> {
        self.get_with_query(id, &Query::new().select("id,name,status").limit(1))
            .await
    }
    pub async fn register(&self, name: &str, ip: &str) -> Result<Registration> {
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
    pub async fn remove(&self, targets: &AgentTargets, purge: bool) -> Result<Batch<AgentId>> {
        let mut query = targets.query()?;
        query.extend([
            ("status".into(), "all".into()),
            ("older_than".into(), "0s".into()),
            ("purge".into(), purge.to_string()),
        ]);
        self.0
            .batch(Method::DELETE, &["agents"], &query, None)
            .await
    }
    pub async fn restart(&self, targets: &AgentTargets) -> Result<Batch<AgentId>> {
        self.0
            .batch(Method::PUT, &["agents", "restart"], &targets.query()?, None)
            .await
    }
    pub async fn groups(&self, query: &Query) -> Result<Batch<Group>> {
        self.0
            .batch(Method::GET, &["groups"], &query.params()?, None)
            .await
    }

    pub fn groups_pages(
        &self,
        query: Query,
    ) -> impl Stream<Item = Result<Batch<Group>>> + Send + 'static {
        self.0.pages(vec!["groups".into()], query)
    }

    pub fn groups_bounded_pages(
        &self,
        query: Query,
        max_pages: usize,
    ) -> impl Stream<Item = Result<Batch<Group>>> + Send + 'static {
        self.0
            .bounded_pages(vec!["groups".into()], query, max_pages)
    }
    pub async fn create_group(&self, group: &str) -> Result<Acknowledgement> {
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

    pub async fn delete_group(&self, group: &str) -> Result<Batch<String>> {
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

    pub async fn assign_group_many(
        &self,
        targets: &AgentTargets,
        group: &str,
    ) -> Result<Batch<AgentId>> {
        self.assign_group_many_with_mode(targets, group, GroupAssignment::Add)
            .await
    }

    /// Changes membership for explicit targets. Inspect batch failures and wait
    /// for configuration synchronization separately.
    pub async fn assign_group_many_with_mode(
        &self,
        targets: &AgentTargets,
        group: &str,
        mode: GroupAssignment,
    ) -> Result<Batch<AgentId>> {
        segment("group", group)?;
        let mut query = targets.query()?;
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

    pub async fn remove_from_group_many(
        &self,
        targets: &AgentTargets,
        group: &str,
    ) -> Result<Batch<AgentId>> {
        segment("group", group)?;
        let mut query = targets.query()?;
        query.push(("group_id".into(), group.into()));
        self.0
            .batch(Method::DELETE, &["agents", "group"], &query, None)
            .await
    }
    pub async fn assign_group(&self, agent: &AgentId, group: &str) -> Result<Batch<AgentId>> {
        self.assign_group_with_mode(agent, group, GroupAssignment::Add)
            .await
    }

    /// Changes one endpoint's membership without waiting for synchronization.
    pub async fn assign_group_with_mode(
        &self,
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
    pub async fn remove_from_group(&self, agent: &AgentId, group: &str) -> Result<Acknowledgement> {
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
    pub async fn group_configuration(
        &self,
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
    pub async fn configuration_sync(&self, agent: &AgentId) -> Result<Batch<ConfigurationSync>> {
        self.0
            .batch(
                Method::GET,
                &["agents", agent.as_str(), "group", "is_sync"],
                &[],
                None,
            )
            .await
    }
    pub async fn active_configuration(
        &self,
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
