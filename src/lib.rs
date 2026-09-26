//! Async Wazuh manager and indexer clients for security operations.
//!
//! All network operations require a Tokio runtime. There is no blocking client.
//! Manager mutations report dispatch/acceptance, not endpoint execution.

#![doc = include_str!("../README.md")]

pub mod agents;
pub mod detection;
pub mod error;
pub mod fim;
pub mod health;
pub mod indexer;
pub mod inventory;
pub mod inventory_search;
pub mod manager;
pub mod response;
pub mod sca;
pub mod search;
pub mod soc;
mod transport;
pub mod types;

pub use error::{Error, Result};
pub use indexer::{IndexerAuth, IndexerClient};
pub use manager::{ManagerAuth, ManagerClient};
pub use reqwest::Method;
pub use transport::ConnectionOptions;
pub use types::{AgentId, AgentRef, AgentTargets, Batch, Query, SecretString};
