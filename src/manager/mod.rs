//! Wazuh manager client and endpoint APIs.
//!
//! A query can select only some fields. Missing optional fields do not mean
//! the request failed. Models with an `extra` map retain unrecognized fields.
//!
//! Timestamp accessors accept offsets like `+0000` and `+00:00`. Empty strings
//! and the manager's `9999-12-31` sentinel mean no date. Invalid dates return errors.

mod client;
mod protocol;
mod routes;

pub mod agents;
pub mod configuration;
pub mod content;
pub mod detection;
pub mod fim;
pub mod health;
pub mod inventory;
pub mod mitre;
pub mod pagination;
pub mod poll;
pub mod response;
pub mod rootcheck;
pub mod rule_authoring;
pub mod sca;
pub mod security;
pub mod tasks;

pub use client::{ManagerAuth, ManagerBuilder, ManagerClient, ManagerInfo};
pub use protocol::{Acknowledgement, ApiFailure, Batch, ItemFailure, Query};
