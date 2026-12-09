//! Async Wazuh manager and indexer clients for security operations.
//!
//! All network operations require a Tokio runtime. There is no blocking client.
//! Manager mutations report dispatch/acceptance, not endpoint execution.

#![doc = include_str!("../README.md")]

pub mod agents;
pub mod configuration;
pub mod content;
pub mod detection;
pub mod error;
pub mod fim;
pub mod health;
pub mod http;
pub mod indexer;
pub mod indexer_security;
pub mod inventory;
pub mod inventory_search;
pub mod manager;
pub mod mitre;
pub mod pagination;
pub mod poll;
pub mod response;
pub mod rootcheck;
pub mod rule_authoring;
pub mod sca;
pub mod search;
pub mod security;
pub mod soc;
pub mod tasks;
mod transport;
pub mod types;

pub use error::{Error, Result};
pub use http::{HttpResponse, RequestBody, RequestOptions, ResponseEvent};
pub use indexer::{IndexerAuth, IndexerClient};
pub use manager::{ManagerAuth, ManagerClient};
pub use reqwest::{Method, StatusCode, header::HeaderMap};
pub use transport::ConnectionOptions;
pub use types::{
    Acknowledgement, AgentId, AgentRef, AgentTargets, Batch, NumericId, Query, SecretString,
};
