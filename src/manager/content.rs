//! Manager rule, decoder and CDB list files. Uploads do not activate a ruleset.

use crate::{
    Batch, Error, ManagerClient, Method, Query, RequestBody, Result, error::Deferred,
    manager::pagination::Pages, manager::protocol::batch_from, transport::JsonResponse,
    transport::segment,
};
use reqwest::header::CONTENT_TYPE;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ContentKind {
    Rules,
    Decoders,
    /// CDB lists, which do not accept a directory or require an XML suffix.
    Lists,
}

impl ContentKind {
    fn route(self) -> &'static str {
        match self {
            Self::Rules => "rules",
            Self::Decoders => "decoders",
            Self::Lists => "lists",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ContentFile {
    #[serde(alias = "filename")]
    pub file: String,
    #[serde(default)]
    pub relative_dirname: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// File operations under `/rules/files`, `/decoders/files` or `/lists/files`.
///
/// The manager uses the matching RBAC prefix (`rules`, `decoders` or `lists`).
/// Reads use `:read`, deletions use `:delete`, and the upload specification
/// lists both `:update` and `:delete`.
#[derive(Debug)]
pub struct ContentFiles<'a> {
    client: &'a ManagerClient,
    kind: ContentKind,
    directory: Option<String>,
    invalid: Deferred,
}

impl<'a> ContentFiles<'a> {
    pub(super) fn new(client: &'a ManagerClient, kind: ContentKind) -> Self {
        Self {
            client,
            kind,
            directory: None,
            invalid: Deferred::default(),
        }
    }

    /// Selects the rule/decoder directory for individual-file operations.
    /// Listing filters use Query. CDB file routes do not accept a directory.
    /// An invalid directory fails the individual-file operations.
    #[must_use]
    pub fn directory(mut self, directory: &str) -> Self {
        let checked = self.invalid.record(content_directory(self.kind, directory));
        if checked.is_some() {
            self.directory = Some(directory.into());
        }
        self
    }

    #[expect(
        clippy::case_sensitive_file_extension_comparisons,
        reason = "only the lowercase .xml suffix is accepted"
    )]
    fn file_query(&self, filename: &str) -> Result<Vec<(String, String)>> {
        self.invalid.check()?;
        segment("filename", filename)?;
        if self.kind != ContentKind::Lists && !filename.ends_with(".xml") {
            return Err(Error::invalid(
                "filename",
                "must end in .xml for rules and decoders",
            ));
        }
        Ok(self
            .directory
            .as_ref()
            .map(|directory| vec![("relative_dirname".into(), directory.clone())])
            .unwrap_or_default())
    }

    /// Reads one page of file metadata from `GET /{kind}/files`, not file contents.
    pub async fn list(&self, query: &Query) -> Result<Batch<ContentFile>> {
        self.client
            .batch(
                Method::GET,
                &[self.kind.route(), "files"],
                &query.params()?,
                None,
            )
            .await
    }

    /// Streams [`Self::list`] from the query offset, stopping after a failed batch.
    pub fn pages(&self, query: Query) -> Pages<ContentFile> {
        self.client
            .pages(vec![self.kind.route().into(), "files".into()], query)
    }

    /// Raw XML or CDB text, with response-size limits still enforced. A file
    /// the manager cannot read can produce HTTP 200 with a JSON batch. This becomes
    /// [`Error::PartialBatch`] with the manager's item failure (code 1415 for a
    /// missing rule file).
    pub async fn read(&self, filename: &str) -> Result<String> {
        let mut query = self.file_query(filename)?;
        query.push(("raw".into(), "true".into()));
        let response = self
            .client
            .raw(
                Method::GET,
                &[self.kind.route(), "files", filename],
                &query,
                None,
            )
            .await?;

        // With raw=true the manager still answers failures with HTTP 200 and a
        // JSON batch; only file content comes back as XML or plain text.
        let is_json = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("application/json"));
        if !is_json {
            return response.text().await;
        }
        let batch: Batch<Value> = batch_from(JsonResponse::read(response).await?)?;
        Err(batch.into_result().err().unwrap_or_else(|| {
            Error::protocol("raw file read returned a JSON batch instead of file content")
        }))
    }

    /// Uses the manager's parsed CDB response. Keys may contain colons, so this
    /// is preferable to splitting the raw text in client code.
    pub async fn read_cdb(&self, filename: &str) -> Result<Batch<BTreeMap<String, String>>> {
        if self.kind != ContentKind::Lists {
            return Err(Error::invalid(
                "kind",
                "parsed CDB reads require list content",
            ));
        }
        let query = self.file_query(filename)?;
        self.client
            .batch(Method::GET, &["lists", "files", filename], &query, None)
            .await
    }

    /// Replaces the whole file only when overwrite is explicitly enabled.
    /// Does not restart/reload the manager and supplies no concurrency guarantee.
    pub async fn put(
        &self,
        filename: &str,
        content: &str,
        overwrite: bool,
    ) -> Result<Batch<String>> {
        let mut query = self.file_query(filename)?;
        if content.is_empty() {
            return Err(Error::invalid("content", "cannot be empty"));
        }
        query.push(("overwrite".into(), overwrite.to_string()));
        self.client
            .batch_body(
                Method::PUT,
                &[self.kind.route(), "files", filename],
                &query,
                Some(RequestBody::Bytes {
                    bytes: content.as_bytes(),
                    content_type: "application/octet-stream",
                }),
            )
            .await
    }

    /// Deletes one file via `DELETE /{kind}/files/{filename}`, retaining item failures.
    pub async fn delete(&self, filename: &str) -> Result<Batch<String>> {
        let query = self.file_query(filename)?;
        self.client
            .batch(
                Method::DELETE,
                &[self.kind.route(), "files", filename],
                &query,
                None,
            )
            .await
    }
}

fn content_directory(kind: ContentKind, directory: &str) -> Result<()> {
    if kind == ContentKind::Lists || directory.starts_with('/') {
        return Err(Error::invalid(
            "directory",
            "must be a relative rule or decoder directory",
        ));
    }
    for part in directory.split('/') {
        segment("directory", part)?;
    }
    Ok(())
}
