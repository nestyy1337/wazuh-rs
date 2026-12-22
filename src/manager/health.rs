//! Manager API observations of agent, manager and cluster health.
//! Counters can reset on restart. Connectivity alone does not prove event delivery.

use crate::{AgentId, Batch, Error, ManagerClient, Query, Result, transport::segment};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

macro_rules! observation {
    ($name:ident { $($field:ident: $ty:ty),* $(,)? }) => {
        #[derive(Debug, Clone, Serialize, Deserialize)]
        #[non_exhaustive]
        pub struct $name {
            $(#[serde(default)] pub $field: Option<$ty>,)*
            #[serde(flatten)] pub extra: BTreeMap<String, Value>,
        }
    };
}

observation!(AgentStats {
    status: String,
    last_keepalive: String,
    last_ack: String,
    msg_count: u64,
    msg_sent: u64,
    msg_buffer: u64,
    buffer_enabled: bool,
});
observation!(LogcollectorStats {
    global: CollectionInterval,
    interval: CollectionInterval
});
observation!(CollectionInterval { start: String, end: String, files: Vec<CollectedFile> });
observation!(CollectedFile { location: String, events: u64, bytes: u64, targets: Vec<CollectionTarget> });
observation!(CollectionTarget {
    name: String,
    drops: u64
});

// Daemon metrics differ by daemon and Wazuh version. Agent-scoped statistics
// are measured by the manager's analysisd/remoted, not by the endpoint.
observation!(DaemonStats {
    name: String,
    uptime: String,
    timestamp: String,
    metrics: BTreeMap<String, Value>,
    agents: Vec<AgentDaemonStats>,
});
observation!(AgentDaemonStats { id: crate::NumericId, uptime: String, metrics: BTreeMap<String, Value> });

/// Daemon names and states are open strings to retain future upstream values.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DaemonStatus {
    #[serde(flatten)]
    pub daemons: BTreeMap<String, String>,
}

observation!(LogEntry {
    timestamp: String,
    tag: String,
    level: String,
    description: String
});

/// Wazuh reports both flags as `yes` or `no` strings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ClusterStatus {
    pub enabled: String,
    pub running: String,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ClusterNode {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default, rename = "type")]
    pub node_type: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub ip: Option<String>,
    #[serde(default)]
    pub n_active_agents: Option<u64>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

observation!(NodeHealth {
    info: ClusterNode,
    status: NodeSynchronization
});
observation!(NodeSynchronization {
    last_keep_alive: String,
    sync_integrity_free: bool,
    sync_agent_info_free: bool,
    last_check_integrity: Value,
    last_sync_integrity: Value,
    last_sync_agentgroup: Value,
    last_sync_full_agentgroup: Value,
    last_sync_agentinfo: Value,
});

/// Filters daemon statistics. Only manager and node queries accept [`Self::Db`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Daemon {
    Analysisd,
    Remoted,
    Db,
}

impl Daemon {
    fn as_str(self) -> &'static str {
        match self {
            Self::Analysisd => "wazuh-analysisd",
            Self::Remoted => "wazuh-remoted",
            Self::Db => "wazuh-db",
        }
    }
}

fn daemon_query(daemons: &[Daemon]) -> Vec<(String, String)> {
    if daemons.is_empty() {
        Vec::new()
    } else {
        vec![(
            "daemons_list".into(),
            daemons
                .iter()
                .map(|d| d.as_str())
                .collect::<Vec<_>>()
                .join(","),
        )]
    }
}

/// The specification caps a log page at 500 entries, although the manager keeps
/// the last 2000.
fn logs_query(query: &Query) -> Result<Vec<(String, String)>> {
    if query.limit > 500 {
        return Err(Error::invalid("limit", "must be 1 to 500 for logs"));
    }
    query.params()
}

#[derive(Debug, Clone, Copy)]
pub struct Health<'a>(pub(super) &'a ManagerClient);

impl Health<'_> {
    /// Reads endpoint send and buffer counters.
    ///
    /// `GET /agents/{agent_id}/stats/agent`. RBAC: `agent:read`.
    pub async fn agent_stats(self, agent: &AgentId) -> Result<Batch<AgentStats>> {
        self.0
            .batch(
                Method::GET,
                &["agents", agent.as_str(), "stats", "agent"],
                &[],
                None,
            )
            .await
    }

    /// Reads collection intervals, file counts and target drops.
    ///
    /// `GET /agents/{agent_id}/stats/logcollector`. RBAC: `agent:read`.
    /// Before the first snapshot the manager can return item error 1117.
    /// The client leaves this in the batch rather than retrying.
    pub async fn logcollector_stats(self, agent: &AgentId) -> Result<Batch<LogcollectorStats>> {
        self.0
            .batch(
                Method::GET,
                &["agents", agent.as_str(), "stats", "logcollector"],
                &[],
                None,
            )
            .await
    }

    /// Reads manager-side processing counters for this agent, not endpoint counters.
    /// An empty list selects both `analysisd` and `remoted`.
    pub async fn agent_daemon_stats(
        self,
        agent: &AgentId,
        daemons: &[Daemon],
    ) -> Result<Batch<DaemonStats>> {
        if daemons.contains(&Daemon::Db) {
            return Err(Error::invalid(
                "daemons",
                "agent statistics support analysisd and remoted only",
            ));
        }
        self.0
            .batch(
                Method::GET,
                &["agents", agent.as_str(), "daemons", "stats"],
                &daemon_query(daemons),
                None,
            )
            .await
    }

    /// Reads daemon states on the manager serving the request.
    ///
    /// `GET /manager/status`. RBAC: `manager:read`.
    pub async fn manager_status(self) -> Result<Batch<DaemonStatus>> {
        self.0
            .batch(Method::GET, &["manager", "status"], &[], None)
            .await
    }

    /// An empty daemon list selects all available daemons.
    pub async fn manager_daemon_stats(self, daemons: &[Daemon]) -> Result<Batch<DaemonStats>> {
        self.0
            .batch(
                Method::GET,
                &["manager", "daemons", "stats"],
                &daemon_query(daemons),
                None,
            )
            .await
    }

    /// Reads up to 500 entries per page. Wazuh exposes only its last 2000 log
    /// entries, not a historical log export.
    pub async fn manager_logs(self, query: &Query) -> Result<Batch<LogEntry>> {
        self.0
            .batch(Method::GET, &["manager", "logs"], &logs_query(query)?, None)
            .await
    }

    /// Returns cluster configuration and runtime flags directly, without a batch.
    ///
    /// `GET /cluster/status`. RBAC: `cluster:status`.
    pub async fn cluster_status(self) -> Result<ClusterStatus> {
        self.0
            .data(Method::GET, &["cluster", "status"], &[], None)
            .await
    }

    /// Reads one page of nodes, not their synchronization state.
    ///
    /// `GET /cluster/nodes`. RBAC: `cluster:read`.
    pub async fn cluster_nodes(self, query: &Query) -> Result<Batch<ClusterNode>> {
        self.0
            .batch(Method::GET, &["cluster", "nodes"], &query.params()?, None)
            .await
    }

    /// An empty node list requests all visible nodes. Disabled clusters and
    /// permission failures are returned as errors, never as healthy empty data.
    pub async fn cluster_health(self, nodes: &[&str]) -> Result<Batch<NodeHealth>> {
        for node in nodes {
            segment("node", node)?;
            if node.contains(',') {
                return Err(Error::invalid("node", "cannot contain a comma"));
            }
        }
        let query = if nodes.is_empty() {
            Vec::new()
        } else {
            vec![("nodes_list".into(), nodes.join(","))]
        };
        self.0
            .batch(Method::GET, &["cluster", "healthcheck"], &query, None)
            .await
    }

    /// Reads daemon states on a named cluster node.
    ///
    /// `GET /cluster/{node_id}/status`. RBAC: `cluster:read`.
    pub async fn node_status(self, node: &str) -> Result<Batch<DaemonStatus>> {
        segment("node", node)?;
        self.0
            .batch(Method::GET, &["cluster", node, "status"], &[], None)
            .await
    }

    /// Reads node counters for the selected daemons, or all daemons for an empty slice.
    ///
    /// `GET /cluster/{node_id}/daemons/stats`. RBAC: `cluster:read`.
    pub async fn node_daemon_stats(
        self,
        node: &str,
        daemons: &[Daemon],
    ) -> Result<Batch<DaemonStats>> {
        segment("node", node)?;
        self.0
            .batch(
                Method::GET,
                &["cluster", node, "daemons", "stats"],
                &daemon_query(daemons),
                None,
            )
            .await
    }

    /// Reads up to 500 entries per page from the node's last 2000.
    pub async fn node_logs(self, node: &str, query: &Query) -> Result<Batch<LogEntry>> {
        segment("node", node)?;
        self.0
            .batch(
                Method::GET,
                &["cluster", node, "logs"],
                &logs_query(query)?,
                None,
            )
            .await
    }
}
