//! Async Wazuh manager and indexer clients for security operations.
//!
//! All network operations require a Tokio runtime. There is no blocking client.
//! For actions sent to agents, manager acceptance does not prove execution.
//!
//! # Reading responses
//!
//! The manager or indexer can omit `Option` fields, for example when a query
//! selects only some fields. Absence alone does not indicate a failed request.
//! Wazuh adds fields across releases, so response models are `#[non_exhaustive]`.
//! Models with an `extra` map retain fields the client does not yet name.
//!
//! Timestamp accessors parse Wazuh's date strings into `jiff::Timestamp` on
//! demand. They accept offsets such as `+0000` and `+00:00` and treat the
//! manager's `9999-12-31` sentinel and empty strings as absent. Invalid dates
//! return an error.
//!
//! For manager methods returning a [`Batch`], `Ok` can include failed items,
//! even if every item failed. Inspect [`Batch::failed_items`] alongside the
//! affected items, or use [`Batch::into_result`] to require full success.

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
