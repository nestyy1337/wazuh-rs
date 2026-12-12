//! Manager agent upgrades and `/tasks/status` observations.

use super::protocol::target_params;
use crate::{
    AgentId, AgentTargets, Batch, Error, ManagerClient, Method, Query, Result,
    error::Deferred,
    manager::pagination::Pages,
    manager::poll::{self, Observation, WaitOptions, WaitOutcome},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// A positive manager task number, distinct from an agent ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u64", into = "u64")]
pub struct TaskId(u64);

impl TaskId {
    pub fn new(value: u64) -> Result<Self> {
        if value == 0 {
            return Err(Error::invalid("task_id", "must be positive"));
        }
        Ok(Self(value))
    }
    pub fn get(self) -> u64 {
        self.0
    }
}
impl TryFrom<u64> for TaskId {
    type Error = Error;
    fn try_from(value: u64) -> Result<Self> {
        Self::new(value)
    }
}
impl From<TaskId> for u64 {
    fn from(value: TaskId) -> Self {
        value.0
    }
}

/// Receipt identifying the agent and task to pass to [`Tasks::wait_for_upgrade`].
#[derive(Debug, Clone, Deserialize)]
#[non_exhaustive]
pub struct UpgradeTask {
    #[serde(deserialize_with = "deserialize_agent")]
    pub agent: AgentId,
    pub task_id: TaskId,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Deserialize)]
#[non_exhaustive]
pub struct Task {
    pub task_id: TaskId,
    #[serde(
        default,
        alias = "agent",
        deserialize_with = "deserialize_optional_agent"
    )]
    pub agent_id: Option<AgentId>,
    /// The upgrade wait keeps polling for `Pending`, `In progress`, `In queue`
    /// or `Updating`. It stops for inspection on unrecognized values.
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub node: Option<String>,
    #[serde(default)]
    pub module: Option<String>,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub error_message: Option<String>,
    #[serde(default)]
    pub create_time: Option<String>,
    /// Also accepts `update_time` from older task responses.
    #[serde(default, alias = "update_time")]
    pub last_update_time: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl Task {
    pub fn created_time(&self) -> Result<Option<jiff::Timestamp>> {
        crate::protocol::wazuh_time(self.create_time.as_deref())
    }

    pub fn updated_time(&self) -> Result<Option<jiff::Timestamp>> {
        crate::protocol::wazuh_time(self.last_update_time.as_deref())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PackageType {
    Deb,
    Rpm,
}

/// Requires an explicit stable target version. Repository overrides describe
/// URLs fetched by the manager, not the client.
#[derive(Debug, Clone)]
#[must_use]
pub struct UpgradeOptions {
    version: String,
    force: bool,
    package_type: Option<PackageType>,
    repository: Option<String>,
    use_http: bool,
    invalid: Deferred,
}

impl UpgradeOptions {
    /// Accepts `major.minor.patch` with an optional leading `v`, but no prerelease suffix.
    pub fn new(version: &str) -> Result<Self> {
        let parts: Vec<_> = version
            .strip_prefix('v')
            .unwrap_or(version)
            .split('.')
            .collect();
        if parts.len() != 3
            || parts
                .iter()
                .any(|part| part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()))
        {
            return Err(Error::invalid(
                "version",
                "must be a stable major.minor.patch",
            ));
        }
        Ok(Self {
            version: version.into(),
            force: false,
            package_type: None,
            repository: None,
            use_http: false,
            invalid: Deferred::default(),
        })
    }
    pub fn force(mut self, force: bool) -> Self {
        self.force = force;
        self
    }
    pub fn package_type(mut self, package_type: PackageType) -> Self {
        self.package_type = Some(package_type);
        self
    }

    /// HTTP requires explicit opt-in. Credentials, queries and fragments are
    /// rejected. WPK signatures remain subject to manager/agent verification.
    /// An invalid repository fails `submit`.
    pub fn repository(mut self, url: &str, allow_http: bool) -> Self {
        if let Some(url) = self.invalid.record(wpk_repository(url, allow_http)) {
            self.use_http = url.scheme() == "http";
            self.repository = Some(url.to_string());
        }
        self
    }
}

fn wpk_repository(url: &str, allow_http: bool) -> Result<url::Url> {
    let url =
        url::Url::parse(url).map_err(|_| Error::invalid("repository", "is not a valid URL"))?;
    if !matches!(url.scheme(), "https" | "http")
        || (url.scheme() == "http" && !allow_http)
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(Error::invalid(
            "repository",
            "needs HTTPS or explicit HTTP opt-in, without credentials, query or fragment",
        ));
    }
    Ok(url)
}

/// A package already on the manager, not a local file to upload.
#[derive(Debug, Clone)]
#[must_use]
pub struct CustomWpk {
    file_path: String,
    installer: Option<String>,
    invalid: Deferred,
}

impl CustomWpk {
    /// Absolute WPK path on the manager. The server enforces that it is within
    /// its installation directory; the client does not upload the package.
    #[expect(
        clippy::case_sensitive_file_extension_comparisons,
        reason = "only the lowercase .wpk suffix is accepted"
    )]
    pub fn new(file_path: &str) -> Result<Self> {
        if !file_path.starts_with('/')
            || !file_path.ends_with(".wpk")
            || file_path.split('/').any(|part| matches!(part, "." | ".."))
            || file_path.contains('\\')
            || file_path.chars().any(char::is_control)
        {
            return Err(Error::invalid(
                "file_path",
                "must be an absolute .wpk path without traversal",
            ));
        }
        Ok(Self {
            file_path: file_path.into(),
            installer: None,
            invalid: Deferred::default(),
        })
    }
    /// An invalid installer name fails `submit_custom`.
    pub fn installer(mut self, installer: &str) -> Self {
        if self
            .invalid
            .record(crate::transport::segment("installer", installer))
            .is_some()
        {
            self.installer = Some(installer.into());
        }
        self
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Upgrades<'a>(pub(super) &'a ManagerClient);

impl Upgrades<'_> {
    /// No automatic replay after uncertain delivery. Returned tasks are receipts,
    /// not proof that agents upgraded. Inspect `failed_items` as well.
    pub async fn submit(
        self,
        targets: &AgentTargets,
        options: &UpgradeOptions,
    ) -> Result<Batch<UpgradeTask>> {
        options.invalid.check()?;
        let mut query = target_params(targets)?;
        query.extend([
            ("upgrade_version".into(), options.version.clone()),
            ("force".into(), options.force.to_string()),
            ("use_http".into(), options.use_http.to_string()),
        ]);
        if let Some(repository) = &options.repository {
            query.push(("wpk_repo".into(), repository.clone()));
        }
        if let Some(package) = options.package_type {
            query.push((
                "package_type".into(),
                match package {
                    PackageType::Deb => "deb",
                    PackageType::Rpm => "rpm",
                }
                .into(),
            ));
        }
        self.0
            .batch(Method::PUT, &["agents", "upgrade"], &query, None)
            .await
    }

    /// Requests installation from a manager-local WPK.
    ///
    /// `PUT /agents/upgrade_custom`. RBAC: `agent:upgrade`.
    /// Inspect both accepted task IDs and per-agent failures before waiting.
    pub async fn submit_custom(
        self,
        targets: &AgentTargets,
        wpk: &CustomWpk,
    ) -> Result<Batch<UpgradeTask>> {
        wpk.invalid.check()?;
        let mut query = target_params(targets)?;
        query.push(("file_path".into(), wpk.file_path.clone()));
        if let Some(installer) = &wpk.installer {
            query.push(("installer".into(), installer.clone()));
        }
        self.0
            .batch(Method::PUT, &["agents", "upgrade_custom"], &query, None)
            .await
    }

    /// Latest upgrade results for the explicit agents, not a specific receipt.
    pub async fn results(self, targets: &AgentTargets) -> Result<Batch<Task>> {
        self.0
            .batch(
                Method::GET,
                &["agents", "upgrade_result"],
                &target_params(targets)?,
                None,
            )
            .await
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Tasks<'a>(pub(super) &'a ManagerClient);

impl Tasks<'_> {
    /// Reads one page of task observations, which can include failed tasks.
    ///
    /// `GET /tasks/status`. RBAC: `task:status`.
    pub async fn list(self, query: &Query) -> Result<Batch<Task>> {
        self.0
            .batch(Method::GET, &["tasks", "status"], &query.params()?, None)
            .await
    }

    /// Streams [`Self::list`] from the query offset, stopping after a failed batch.
    pub fn pages(self, query: Query) -> Pages<Task> {
        self.0.pages(vec!["tasks".into(), "status".into()], query)
    }

    /// Binds both task and endpoint identity. Unknown statuses and partial
    /// batches stop for inspection. Ready can include a failed/cancelled task.
    pub async fn wait_for_upgrade(
        self,
        receipt: &UpgradeTask,
        options: WaitOptions,
    ) -> Result<WaitOutcome<Batch<Task>>> {
        receipt.agent.require_endpoint()?;
        let query = Query::new()
            .limit(2)
            .filter("tasks_list", receipt.task_id.get().to_string())
            .filter("agents_list", receipt.agent.as_str());
        poll::poll(
            options,
            |deadline| {
                let client = self.0.with_deadline(deadline);
                let query = query.clone();
                async move {
                    let batch = client.tasks().list(&query).await?;
                    if batch.affected_items.iter().any(|task| {
                        task.task_id != receipt.task_id
                            || task
                                .agent_id
                                .as_ref()
                                .is_some_and(|agent| agent != &receipt.agent)
                    }) {
                        return Err(Error::protocol(
                            "task lookup returned another task or endpoint",
                        ));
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
                    || batch.affected_items[0].agent_id.is_none()
                {
                    return Observation::Stop;
                }
                match batch.affected_items[0].status.as_deref() {
                    Some("Pending" | "In progress" | "In queue" | "Updating") => {
                        Observation::Pending
                    }
                    Some(
                        "Done"
                        | "Failed"
                        | "Cancelled"
                        | "Timeout"
                        | "Updated"
                        | "Error"
                        | "Task cancelled since the manager was restarted",
                    ) => Observation::Ready,
                    _ => Observation::Stop,
                }
            },
        )
        .await
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum WireAgent {
    String(String),
    Number(u64),
}

fn deserialize_agent<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<AgentId, D::Error> {
    wire_agent(WireAgent::deserialize(deserializer)?)
}

fn deserialize_optional_agent<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<AgentId>, D::Error> {
    Option::<WireAgent>::deserialize(deserializer)?
        .map(wire_agent)
        .transpose()
}

fn wire_agent<E: serde::de::Error>(value: WireAgent) -> std::result::Result<AgentId, E> {
    let value = match value {
        WireAgent::String(value) => value,
        WireAgent::Number(value) => format!("{value:03}"),
    };
    AgentId::new(value).map_err(E::custom)
}
