//! Manager `/syscollector` inventory for one agent (`syscollector:read`).
//! Hotfixes are Windows updates. Groups are local OS groups, not agent assignments.

use crate::{AgentId, Batch, ManagerClient, NumericId, Query, Result, pagination::Pages};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Scan {
    #[serde(default)]
    pub id: Option<Value>,
    #[serde(default)]
    pub time: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl Scan {
    /// When syscollector collected this item.
    pub fn time(&self) -> Result<Option<jiff::Timestamp>> {
        crate::types::wazuh_time(self.time.as_deref())
    }
}

macro_rules! inventory_model {
    ($name:ident { $($field:ident: $ty:ty),* $(,)? }) => {
        #[derive(Debug, Clone, Serialize, Deserialize)]
        #[non_exhaustive]
        pub struct $name {
            $(#[serde(default)] pub $field: Option<$ty>,)*
            #[serde(default)] pub scan: Option<Scan>,
            #[serde(flatten)] pub extra: BTreeMap<String, Value>,
        }
    };
}

inventory_model!(Package {
    name: String,
    version: String,
    architecture: String,
    format: String,
    vendor: String,
    description: String,
    location: String
});
inventory_model!(Process {
    pid: NumericId,
    ppid: NumericId,
    name: String,
    cmd: String,
    argvs: String,
    euser: String,
    ruser: String
});
inventory_model!(Port {
    local: SocketAddress,
    remote: SocketAddress,
    protocol: String,
    state: String,
    pid: NumericId,
    process: String
});
inventory_model!(NetworkInterface {
    name: String,
    mac: String,
    state: String,
    mtu: u64
});
inventory_model!(NetworkAddress {
    iface: String,
    address: String,
    netmask: String,
    broadcast: String,
    proto: String
});
inventory_model!(NetworkProtocol {
    iface: String,
    gateway: String,
    dhcp: String,
    r#type: String
});
inventory_model!(BrowserExtension {
    browser: Value,
    package: Value,
    user: Value
});
inventory_model!(Group { group: Value });
inventory_model!(Service {
    service: ServiceDetails,
    process: ServiceProcess,
    file: Value,
    log_file: Value,
    error_log_file: Value
});
inventory_model!(User {
    user: UserAccount,
    process_pid: NumericId,
    host_ip: String,
    login: Value
});
inventory_model!(OsInventory {
    hostname: String,
    architecture: String,
    os: crate::agents::OperatingSystem,
    release: String,
    sysname: String,
    version: String
});
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Cpu {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub cores: Option<u64>,
    #[serde(default)]
    pub mhz: Option<f64>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Memory sizes in kilobytes, as syscollector reports them.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Ram {
    #[serde(default)]
    pub total: Option<u64>,
    #[serde(default)]
    pub free: Option<u64>,
    /// Percentage in use.
    #[serde(default)]
    pub usage: Option<u64>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

inventory_model!(Hardware {
    board_serial: String,
    cpu: Cpu,
    ram: Ram
});
inventory_model!(Hotfix { hotfix: String });

#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ServiceDetails {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub sub_state: Option<String>,
    /// The wire type varies across platforms, so this is not a boolean.
    #[serde(default)]
    pub enabled: Option<Value>,
    #[serde(default)]
    pub start_type: Option<String>,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ServiceProcess {
    #[serde(default)]
    pub pid: Option<NumericId>,
    #[serde(default)]
    pub executable: Option<String>,
    /// The argument format varies across platforms.
    #[serde(default)]
    pub args: Option<Value>,
    #[serde(default)]
    pub user_name: Option<String>,
    #[serde(default)]
    pub group_name: Option<String>,
    #[serde(default)]
    pub working_directory: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct UserAccount {
    #[serde(default)]
    pub id: Option<NumericId>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub full_name: Option<String>,
    #[serde(default)]
    pub group_id: Option<NumericId>,
    #[serde(default)]
    pub groups: Option<String>,
    #[serde(default)]
    pub home: Option<String>,
    #[serde(default)]
    pub shell: Option<String>,
    #[serde(default)]
    pub last_login: Option<i64>,
    #[serde(default)]
    pub password_status: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SocketAddress {
    #[serde(default)]
    pub ip: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Manager inventory for one agent. Browser extensions, local groups, services
/// and users require Wazuh 4.14. Older managers return HTTP 404 for those routes.
#[derive(Debug, Clone, Copy)]
pub struct Inventory<'a>(pub(crate) &'a ManagerClient);

macro_rules! inventory_method {
    ($method:ident, $model:ty, $pages:ident) => {
        #[doc = concat!("Reads one page from `GET /syscollector/{agent_id}/", stringify!($method), "`.")]
        pub async fn $method(self, agent: &AgentId, query: &Query) -> Result<Batch<$model>> {
            self.0
                .batch(
                    Method::GET,
                    &["syscollector", agent.as_str(), stringify!($method)],
                    &query.params()?,
                    None,
                )
                .await
        }

        #[doc = concat!("Streams [`Self::", stringify!($method), "`] from the query offset, stopping after a failed batch.")]
        pub fn $pages(self, agent: &AgentId, query: Query) -> Pages<$model> {
            self.0.pages(
                vec![
                    "syscollector".into(),
                    agent.to_string(),
                    stringify!($method).into(),
                ],
                query,
            )
        }
    };
}

impl Inventory<'_> {
    inventory_method!(netproto, NetworkProtocol, netproto_pages);
    inventory_method!(
        browser_extensions,
        BrowserExtension,
        browser_extensions_pages
    );
    inventory_method!(groups, Group, groups_pages);
    inventory_method!(packages, Package, packages_pages);
    inventory_method!(processes, Process, processes_pages);
    inventory_method!(ports, Port, ports_pages);
    inventory_method!(netiface, NetworkInterface, netiface_pages);
    inventory_method!(netaddr, NetworkAddress, netaddr_pages);
    inventory_method!(services, Service, services_pages);
    inventory_method!(users, User, users_pages);
    inventory_method!(hotfixes, Hotfix, hotfixes_pages);
    /// Reads OS inventory without pagination. The manager rejects `limit` and `offset`.
    ///
    /// `GET /syscollector/{agent_id}/os`. RBAC: `syscollector:read`.
    pub async fn os(self, agent: &AgentId) -> Result<Batch<OsInventory>> {
        self.0
            .batch(
                Method::GET,
                &["syscollector", agent.as_str(), "os"],
                &[],
                None,
            )
            .await
    }
    /// Reads hardware inventory without pagination. The manager rejects `limit` and `offset`.
    ///
    /// `GET /syscollector/{agent_id}/hardware`. RBAC: `syscollector:read`.
    pub async fn hardware(self, agent: &AgentId) -> Result<Batch<Hardware>> {
        self.0
            .batch(
                Method::GET,
                &["syscollector", agent.as_str(), "hardware"],
                &[],
                None,
            )
            .await
    }
}
