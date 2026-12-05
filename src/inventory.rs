//! Per-agent syscollector inventory reads.

use crate::{AgentId, Batch, ManagerClient, Query, Result};
use futures_core::Stream;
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

/// Wazuh returns some identifiers as strings and others as JSON numbers.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum NumericId {
    String(String),
    Number(u64),
}

macro_rules! inventory_model {
    ($name:ident { $($field:ident: $ty:ty),* $(,)? }) => {
        #[derive(Debug, Clone, Serialize, Deserialize)]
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
inventory_model!(Hardware {
    board_serial: String,
    cpu: Value,
    ram: Value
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

#[derive(Debug)]
pub struct Inventory<'a>(pub(crate) &'a ManagerClient);

macro_rules! inventory_method {
    ($method:ident, $model:ty, $pages:ident, $bounded:ident) => {
        pub async fn $method(&self, agent: &AgentId, query: &Query) -> Result<Batch<$model>> {
            self.0
                .batch(
                    Method::GET,
                    &["syscollector", agent.as_str(), stringify!($method)],
                    &query.params()?,
                    None,
                )
                .await
        }

        pub fn $pages(
            &self,
            agent: &AgentId,
            query: Query,
        ) -> impl Stream<Item = Result<Batch<$model>>> + Send + 'static {
            self.0.pages(
                vec![
                    "syscollector".into(),
                    agent.to_string(),
                    stringify!($method).into(),
                ],
                query,
            )
        }

        pub fn $bounded(
            &self,
            agent: &AgentId,
            query: Query,
            max_pages: usize,
        ) -> impl Stream<Item = Result<Batch<$model>>> + Send + 'static {
            self.0.bounded_pages(
                vec![
                    "syscollector".into(),
                    agent.to_string(),
                    stringify!($method).into(),
                ],
                query,
                max_pages,
            )
        }
    };
}

impl Inventory<'_> {
    inventory_method!(
        netproto,
        NetworkProtocol,
        netproto_pages,
        netproto_bounded_pages
    );
    inventory_method!(
        browser_extensions,
        BrowserExtension,
        browser_extensions_pages,
        browser_extensions_bounded_pages
    );
    inventory_method!(groups, Group, groups_pages, groups_bounded_pages);
    inventory_method!(packages, Package, packages_pages, packages_bounded_pages);
    inventory_method!(processes, Process, processes_pages, processes_bounded_pages);
    inventory_method!(ports, Port, ports_pages, ports_bounded_pages);
    inventory_method!(
        netiface,
        NetworkInterface,
        netiface_pages,
        netiface_bounded_pages
    );
    inventory_method!(
        netaddr,
        NetworkAddress,
        netaddr_pages,
        netaddr_bounded_pages
    );
    inventory_method!(services, Service, services_pages, services_bounded_pages);
    inventory_method!(users, User, users_pages, users_bounded_pages);
    inventory_method!(hotfixes, Hotfix, hotfixes_pages, hotfixes_bounded_pages);
    pub async fn os(&self, agent: &AgentId) -> Result<Batch<OsInventory>> {
        self.0
            .batch(
                Method::GET,
                &["syscollector", agent.as_str(), "os"],
                &[],
                None,
            )
            .await
    }
    pub async fn hardware(&self, agent: &AgentId) -> Result<Batch<Hardware>> {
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
