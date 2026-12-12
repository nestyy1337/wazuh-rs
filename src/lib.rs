#![doc = include_str!("../README.md")]

pub mod domain;
pub mod error;
pub mod indexer;
pub mod manager;
mod protocol;
mod secret;
pub mod soc;
mod transport;

pub use domain::{AgentId, AgentRef, AgentTargets, NumericId};
pub use error::{Error, Result};
pub use http::{HttpResponse, RequestBody, RequestOptions, ResponseEvent};
pub use indexer::{IndexerAuth, IndexerClient};
pub use manager::{Acknowledgement, Batch, ManagerAuth, ManagerClient, Query};
pub use reqwest::{Method, StatusCode, header::HeaderMap};
pub use secret::SecretString;
pub use transport::{ConnectionOptions, http};

// Keep existing imports working without listing every endpoint twice in rustdoc.
#[doc(hidden)]
pub use indexer::{inventory as inventory_search, search, security as indexer_security};
#[doc(hidden)]
pub use manager::{
    agents, configuration, content, detection, fim, health, inventory, mitre, pagination, poll,
    response, rootcheck, rule_authoring, sca, security, tasks,
};

#[doc(hidden)]
pub mod types {
    pub use crate::{
        AgentId, AgentRef, AgentTargets, NumericId, SecretString,
        manager::{Acknowledgement, ApiFailure, Batch, ItemFailure, Query},
    };
}
