use crate::{Error, HttpResponse, Result, transport::JsonResponse};
use reqwest::header::CONTENT_TYPE;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::collections::BTreeMap;

/// One manager error can cover several IDs, so counting failures need not count failed items.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ItemFailure {
    #[serde(default)]
    pub id: Vec<Value>,
    pub error: ApiFailure,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ApiFailure {
    pub code: u64,
    pub message: String,
    #[serde(default)]
    pub remediation: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// A manager confirmation without item data, as returned when creating a group
/// or replacing a configuration file. The API outcome code has already been
/// checked; only a successful response produces this value.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Acknowledgement {
    #[serde(default)]
    pub message: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Includes item failures even when the HTTP status was 200.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(bound(deserialize = "T: Deserialize<'de>"))]
#[non_exhaustive]
pub struct Batch<T> {
    pub affected_items: Vec<T>,
    /// All matching items on the server, not only this page. To count without
    /// fetching everything, request `Query::new().limit(1)` and read this.
    pub total_affected_items: usize,
    #[serde(default)]
    pub failed_items: Vec<ItemFailure>,
    #[serde(default)]
    pub total_failed_items: usize,
    #[serde(default)]
    pub error: u64,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl<T> Batch<T> {
    /// Requires both a zero API code and no reported item failures.
    pub fn is_success(&self) -> bool {
        self.error == 0 && self.total_failed_items == 0 && self.failed_items.is_empty()
    }

    /// Compares this page's starting offset plus its affected count with the server total.
    pub fn has_more(&self, offset: usize) -> bool {
        offset.saturating_add(self.affected_items.len()) < self.total_affected_items
    }

    /// Returns the batch when nothing failed. Otherwise returns the failures as
    /// [`Error::PartialBatch`] and drops the affected items; inspect the batch
    /// directly when successful and failed items matter together.
    pub fn into_result(mut self) -> Result<Self> {
        match self.take_failure() {
            Some(error) => Err(error),
            None => Ok(self),
        }
    }

    /// Moves the failure details out as an error, leaving the affected items.
    pub(in crate::manager) fn take_failure(&mut self) -> Option<Error> {
        if self.is_success() {
            return None;
        }
        Some(Error::PartialBatch {
            code: self.error,
            total_failed_items: self.total_failed_items,
            failed_items: std::mem::take(&mut self.failed_items),
            message: self.message.take(),
            extra: std::mem::take(&mut self.extra),
        })
    }
}

pub(in crate::manager) fn data_from<T: DeserializeOwned>(mut response: JsonResponse) -> Result<T> {
    api_code(&response.value, &response.metadata)?;
    response.value = response
        .value
        .get_mut("data")
        .map(Value::take)
        .ok_or_else(|| {
            Error::response_protocol("missing response data", response.metadata.clone())
        })?;
    response.decode()
}

pub(in crate::manager) fn acknowledgement_from(
    mut response: JsonResponse,
) -> Result<Acknowledgement> {
    api_code(&response.value, &response.metadata)?;
    if let Some(object) = response.value.as_object_mut() {
        object.remove("error");
    }
    response.decode()
}

/// Decodes a manager batch envelope. Item failures stay in the batch; an
/// outcome code without failed items, or above 2, is an API error.
pub(in crate::manager) fn batch_from<T: DeserializeOwned>(
    response: JsonResponse,
) -> Result<Batch<T>> {
    let excerpt = response.excerpt;
    let truncated = response.truncated;
    let metadata = response.metadata;
    let response = response.value;
    let code = response
        .get("error")
        .and_then(Value::as_u64)
        .ok_or_else(|| Error::response_protocol("missing API outcome code", metadata.clone()))?;
    if code > 2 || (code != 0 && response.get("data").is_none()) {
        return Err(Error::Api {
            code,
            details: response,
            response: Box::new(metadata),
        });
    }

    // Keep the original envelope for API errors without cloning the whole page.
    let data = response
        .get("data")
        .ok_or_else(|| Error::response_protocol("missing batch data", metadata.clone()))?;
    let mut batch = Batch::<T>::deserialize(data)
        .map_err(|error| Error::decode_with_body(error, metadata.clone(), excerpt, truncated))?;
    batch.error = code;
    batch.message = response
        .get("message")
        .and_then(Value::as_str)
        .map(str::to_owned);
    if code != 0 && batch.total_failed_items == 0 && batch.failed_items.is_empty() {
        return Err(Error::Api {
            code,
            details: response,
            response: Box::new(metadata),
        });
    }
    Ok(batch)
}

/// Reads a file requested with `raw=true`. The manager answers some failures with
/// HTTP 200 and a JSON batch. Only file content comes back as XML or plain text.
pub(in crate::manager) async fn text_from(response: HttpResponse) -> Result<String> {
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

pub(in crate::manager) fn api_code(
    response: &Value,
    metadata: &crate::error::ResponseMetadata,
) -> Result<()> {
    let code = response
        .get("error")
        .and_then(Value::as_u64)
        .ok_or_else(|| Error::response_protocol("missing API outcome code", metadata.clone()))?;
    if code != 0 {
        return Err(Error::Api {
            code,
            details: response.clone(),
            response: Box::new(metadata.clone()),
        });
    }
    Ok(())
}
