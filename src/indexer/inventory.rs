//! Fleet inventory state in the indexer. These documents are last collected
//! state, not a live endpoint query or an event history. The stock 4.14 mappings
//! do not include a universal collection timestamp. Installation, process start,
//! and login times must not be treated as collection times.
//!
//! Package, process, port, network, hardware, system and hotfix indices need Wazuh
//! 4.13. Services, users, groups and browser extensions need 4.14.
//!
//! There is no kind for monitored files. Wazuh ships templates for
//! `wazuh-states-fim-*`, but 4.13 and 4.14 never fill those indices. Read the
//! current files of one agent with [`Fim::files`](crate::manager::fim::Fim::files)
//! and its `hash` filter.
//!
//! # Find endpoints with a TCP connection to an address
//!
//! ```no_run
//! use serde_json::json;
//! use std::net::IpAddr;
//! use wazuh_rs::{
//!     IndexerClient,
//!     indexer::{Aggregation, InventoryKind, InventoryQuery, SearchOptions, TermsAggregation},
//! };
//!
//! async fn connected_endpoints(indexer: &IndexerClient, address: IpAddr) -> wazuh_rs::Result<TermsAggregation> {
//!     let query = InventoryQuery::new(InventoryKind::Ports)
//!         .filter(json!({"term": {"destination.ip": address}}))
//!         .filter(json!({"term": {"interface.state": "established"}}))
//!         .options(SearchOptions::new().aggregate("agents", Aggregation::terms("agent.id", 1000)));
//!     indexer.search_inventory(&query).await?.aggregation("agents")
//! }
//! ```

use super::{EventAgent, SearchOptions, protocol::search_body};
use crate::{AgentId, Error, Result, domain::Indicator, error::Deferred};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// Selects both the inventory index pattern and the keyword field for name searches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum InventoryKind {
    Packages,
    Processes,
    Services,
    Users,
    BrowserExtensions,
    /// Open sockets. `source` is always the endpoint's own side and
    /// `destination` the remote one, whoever opened the connection. An agent whose
    /// syscollector does not set `<ports all="yes">` reports only listening TCP
    /// sockets, but every UDP socket.
    Ports,
    /// Installed Windows updates.
    Hotfixes,
    /// Operating system and hostname.
    System,
    /// Addresses assigned to interfaces.
    Networks,
    Interfaces,
    /// Gateways and DHCP state per interface.
    Protocols,
    Hardware,
    /// Local groups on the endpoint, not Wazuh agent groups.
    Groups,
}

impl InventoryKind {
    pub fn default_indices(self) -> &'static str {
        match self {
            Self::Packages => "wazuh-states-inventory-packages-*",
            Self::Processes => "wazuh-states-inventory-processes-*",
            Self::Services => "wazuh-states-inventory-services-*",
            Self::Users => "wazuh-states-inventory-users-*",
            Self::BrowserExtensions => "wazuh-states-inventory-browser-extensions-*",
            Self::Ports => "wazuh-states-inventory-ports-*",
            Self::Hotfixes => "wazuh-states-inventory-hotfixes-*",
            Self::System => "wazuh-states-inventory-system-*",
            Self::Networks => "wazuh-states-inventory-networks-*",
            Self::Interfaces => "wazuh-states-inventory-interfaces-*",
            Self::Protocols => "wazuh-states-inventory-protocols-*",
            Self::Hardware => "wazuh-states-inventory-hardware-*",
            Self::Groups => "wazuh-states-inventory-groups-*",
        }
    }

    /// The field that [`InventoryQuery::name`] matches: the owning process for
    /// ports, the interface for network kinds and the board serial number for
    /// hardware.
    pub fn name_field(self) -> &'static str {
        match self {
            Self::Packages | Self::BrowserExtensions => "package.name",
            Self::Processes | Self::Ports => "process.name",
            Self::Services => "service.name",
            Self::Users => "user.name",
            Self::Hotfixes => "package.hotfix.name",
            Self::System => "host.hostname",
            Self::Networks | Self::Interfaces | Self::Protocols => "interface.name",
            Self::Hardware => "host.serial_number",
            Self::Groups => "group.name",
        }
    }
}

/// Searches one inventory kind across the fleet unless an agent filter is supplied.
#[derive(Debug, Clone)]
#[must_use]
pub struct InventoryQuery {
    kind: InventoryKind,
    filters: Vec<Value>,
    size: usize,
    pub(super) options: SearchOptions,
    invalid: Deferred,
}

impl InventoryQuery {
    pub fn new(kind: InventoryKind) -> Self {
        Self {
            kind,
            filters: Vec::new(),
            size: 100,
            options: SearchOptions::default(),
            invalid: Deferred::default(),
        }
    }

    pub fn kind(&self) -> InventoryKind {
        self.kind
    }

    pub fn agent(mut self, agent: &AgentId) -> Self {
        self.filters
            .push(json!({"term":{"agent.id":agent.as_str()}}));
        self
    }

    /// Exact name match using this inventory kind's keyword mapping.
    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.filters
            .push(json!({"term":{(self.kind.name_field()):name.into()}}));
        self
    }

    /// Matches an indicator in the current state of the endpoints:
    ///
    /// - a SHA-256 hash in browser extensions. This is the hash of the extension's
    ///   `manifest.json`, not of its package, and only Chromium-based browsers
    ///   have it.
    /// - an IP address on either side of ports, or assigned in networks. A
    ///   listening socket matches too.
    /// - a user in users, or as a member in groups. The match is case-sensitive
    ///   and needs the exact name that the endpoint reports. On Linux that can be a
    ///   directory account, with or without a domain, such as `alice@example.org`.
    ///
    /// Any other combination fails the search instead of matching nothing.
    /// Use [`AlertQuery::indicator`](super::AlertQuery::indicator) for past events.
    pub fn indicator(mut self, indicator: &Indicator) -> Self {
        if let Some(filter) = self.invalid.record(state_filter(self.kind, indicator)) {
            self.filters.push(filter);
        }
        self
    }

    /// Adds one JSON query clause to `bool.filter`, not a complete search body.
    pub fn filter(mut self, query_dsl: Value) -> Self {
        self.filters.push(query_dsl);
        self
    }

    /// Requests 1 to 5000 hits per page (default 100). Validation runs at search time.
    pub fn page_size(mut self, size: usize) -> Self {
        self.size = size;
        self
    }

    pub fn options(mut self, options: SearchOptions) -> Self {
        self.options = options;
        self
    }

    pub(super) fn body(&self) -> Result<Value> {
        self.invalid.check()?;
        let mut body = search_body(&self.filters, self.size)?;
        self.options.apply(&mut body)?;
        Ok(body)
    }
}

fn state_filter(kind: InventoryKind, indicator: &Indicator) -> Result<Value> {
    let value = indicator.normalized_value()?;
    let fields: &[&str] = match (kind, indicator) {
        (InventoryKind::BrowserExtensions, Indicator::FileHash(_)) if value.len() == 64 => {
            &["file.hash.sha256"]
        }
        (InventoryKind::Ports, Indicator::Ip(_)) => &["source.ip", "destination.ip"],
        (InventoryKind::Networks, Indicator::Ip(_)) => &["network.ip"],
        (InventoryKind::Users, Indicator::User(_)) => &["user.name"],
        (InventoryKind::Groups, Indicator::User(_)) => &["group.users"],
        _ => {
            return Err(Error::invalid(
                "indicator",
                "is not recorded for this inventory kind",
            ));
        }
    };

    let should: Vec<_> = fields
        .iter()
        .map(|field| json!({"term": {(*field): value}}))
        .collect();
    Ok(json!({"bool": {"should": should, "minimum_should_match": 1}}))
}

macro_rules! state_model {
    ($name:ident { $($field:ident: $ty:ty),* $(,)? }) => {
        #[derive(Debug, Clone, Serialize, Deserialize)]
        #[non_exhaustive]
        pub struct $name {
            $(#[serde(default)] pub $field: Option<$ty>,)*
            #[serde(flatten)] pub extra: BTreeMap<String, Value>,
        }
    };
}

state_model!(InventoryDocument {
    agent: EventAgent,
    package: InventoryPackage,
    process: InventoryProcess,
    service: crate::domain::ServiceDetails,
    user: InventoryUser,
    browser: InventoryBrowser,
    file: InventoryFile,
    source: InventorySocket,
    destination: InventorySocket,
    network: InventoryNetwork,
    interface: InventoryInterface,
    host: InventoryHost,
    group: InventoryGroup,
    wazuh: Value,
});
state_model!(InventoryFile {
    path: String,
    hash: FileHashes,
    inode: String,
});
state_model!(FileHashes { sha256: String });
state_model!(InventorySocket {
    ip: String,
    port: i64
});
state_model!(InventoryNetwork {
    ip: String,
    netmask: String,
    broadcast: String,
    gateway: String,
    metric: i64,
    dhcp: bool,
    r#type: String,
    transport: String,
});
state_model!(InventoryInterface {
    name: String,
    alias: String,
    r#type: String,
    state: String,
    mtu: i64,
});
state_model!(InventoryHost {
    hostname: String,
    architecture: String,
    os: InventoryOs,
    ip: StringOrList,
    mac: StringOrList,
    serial_number: String,
    cpu: Value,
    memory: Value,
    network: Value,
});
state_model!(InventoryOs {
    name: String,
    version: String,
    platform: String,
    build: String,
    codename: String,
    full: String,
    kernel: Value,
});
state_model!(InventoryGroup {
    name: String,
    description: String,
    users: StringOrList,
    uuid: String,
    is_hidden: bool,
});
state_model!(InventoryPackage {
    id: String,
    name: String,
    version: String,
    architecture: String,
    vendor: String,
    path: String,
    installed: String,
    enabled: bool,
    from_webstore: bool,
    permissions: StringOrList,
    hotfix: InventoryHotfix,
});
state_model!(InventoryHotfix { name: String });
state_model!(InventoryProcess {
    name: String,
    pid: i64,
    parent: ProcessParent,
    command_line: String,
    args: StringOrList,
    start: String,
    state: String,
    executable: String,
    user: Value,
    group: Value,
    working_directory: String,
});
state_model!(ProcessParent { pid: i64 });
state_model!(InventoryUser {
    id: String,
    name: String,
    full_name: String,
    home: String,
    shell: String,
    groups: StringOrList,
    roles: StringOrList,
    group: Value,
    created: String,
    last_login: String,
    password: Value,
});
state_model!(InventoryBrowser {
    name: String,
    profile: BrowserProfile
});
state_model!(BrowserProfile {
    name: String,
    path: String,
    referenced: bool
});

/// `OpenSearch` keyword fields can hold a scalar or an array of strings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum StringOrList {
    String(String),
    List(Vec<String>),
}
