//! Fleet inventory state in the indexer. These documents are last collected
//! state, not a live endpoint query or an event history. The stock 4.14 mappings
//! do not include a universal collection timestamp. Installation, process start,
//! and login times must not be treated as collection times.

use crate::{
    AgentId, Result,
    indexer::{EventAgent, search_body},
    search::SearchOptions,
};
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
}

impl InventoryKind {
    pub fn default_indices(self) -> &'static str {
        match self {
            Self::Packages => "wazuh-states-inventory-packages-*",
            Self::Processes => "wazuh-states-inventory-processes-*",
            Self::Services => "wazuh-states-inventory-services-*",
            Self::Users => "wazuh-states-inventory-users-*",
            Self::BrowserExtensions => "wazuh-states-inventory-browser-extensions-*",
        }
    }

    /// Uses `package.name` for browser extensions as well as installed packages.
    pub fn name_field(self) -> &'static str {
        match self {
            Self::Packages | Self::BrowserExtensions => "package.name",
            Self::Processes => "process.name",
            Self::Services => "service.name",
            Self::Users => "user.name",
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
    pub(crate) options: SearchOptions,
}

impl InventoryQuery {
    pub fn new(kind: InventoryKind) -> Self {
        Self {
            kind,
            filters: Vec::new(),
            size: 100,
            options: SearchOptions::default(),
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
    pub(crate) fn body(&self) -> Result<Value> {
        let mut body = search_body(&self.filters, self.size)?;
        self.options.apply(&mut body)?;
        Ok(body)
    }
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
    service: crate::inventory::ServiceDetails,
    user: InventoryUser,
    browser: InventoryBrowser,
    file: Value,
    wazuh: Value,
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
});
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
