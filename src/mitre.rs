//! Manager-provided ATT&CK metadata. Catalog contents follow the server version.

use crate::{Batch, ManagerClient, Method, Query, Result};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;

/// A manager catalog record shared by all five ATT&CK collections.
#[derive(Debug, Clone, Deserialize)]
#[non_exhaustive]
pub struct Entry {
    pub id: String,
    #[serde(default)]
    pub external_id: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Each `GET /mitre` collection requires `mitre:read` and returns one page per call.
#[derive(Debug, Clone, Copy)]
pub struct Mitre<'a>(pub(crate) &'a ManagerClient);

impl Mitre<'_> {
    /// Reads one page from `GET /mitre/techniques`.
    pub async fn techniques(self, query: &Query) -> Result<Batch<Entry>> {
        self.0
            .batch(
                Method::GET,
                &["mitre", "techniques"],
                &query.params()?,
                None,
            )
            .await
    }
    /// Reads one page from `GET /mitre/tactics`.
    pub async fn tactics(self, query: &Query) -> Result<Batch<Entry>> {
        self.0
            .batch(Method::GET, &["mitre", "tactics"], &query.params()?, None)
            .await
    }
    /// Reads adversary groups from `GET /mitre/groups`, not Wazuh agent groups.
    pub async fn groups(self, query: &Query) -> Result<Batch<Entry>> {
        self.0
            .batch(Method::GET, &["mitre", "groups"], &query.params()?, None)
            .await
    }
    /// Reads one page from `GET /mitre/mitigations`.
    pub async fn mitigations(self, query: &Query) -> Result<Batch<Entry>> {
        self.0
            .batch(
                Method::GET,
                &["mitre", "mitigations"],
                &query.params()?,
                None,
            )
            .await
    }
    /// Reads one page from `GET /mitre/software`.
    pub async fn software(self, query: &Query) -> Result<Batch<Entry>> {
        self.0
            .batch(Method::GET, &["mitre", "software"], &query.params()?, None)
            .await
    }
}
