//! Manager-provided ATT&CK metadata. Catalog contents follow the server version.

use crate::{Batch, ManagerClient, Method, Query, Result};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;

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

#[derive(Debug)]
pub struct Mitre<'a>(pub(crate) &'a ManagerClient);

impl Mitre<'_> {
    pub async fn techniques(&self, query: &Query) -> Result<Batch<Entry>> {
        self.0
            .batch(
                Method::GET,
                &["mitre", "techniques"],
                &query.params()?,
                None,
            )
            .await
    }
    pub async fn tactics(&self, query: &Query) -> Result<Batch<Entry>> {
        self.0
            .batch(Method::GET, &["mitre", "tactics"], &query.params()?, None)
            .await
    }
    pub async fn groups(&self, query: &Query) -> Result<Batch<Entry>> {
        self.0
            .batch(Method::GET, &["mitre", "groups"], &query.params()?, None)
            .await
    }
    pub async fn mitigations(&self, query: &Query) -> Result<Batch<Entry>> {
        self.0
            .batch(
                Method::GET,
                &["mitre", "mitigations"],
                &query.params()?,
                None,
            )
            .await
    }
    pub async fn software(&self, query: &Query) -> Result<Batch<Entry>> {
        self.0
            .batch(Method::GET, &["mitre", "software"], &query.params()?, None)
            .await
    }
    pub fn techniques_bounded_pages(
        &self,
        query: Query,
        max_pages: usize,
    ) -> impl futures_core::Stream<Item = Result<Batch<Entry>>> + Send + 'static {
        self.0
            .bounded_pages(vec!["mitre".into(), "techniques".into()], query, max_pages)
    }
}
