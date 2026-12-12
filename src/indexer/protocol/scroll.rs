use super::SearchResponse;
use crate::{Error, IndexerClient, Method, Result, SecretString};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::{fmt, time::Duration};

impl IndexerClient {
    pub(in crate::indexer) async fn scroll<T: DeserializeOwned>(
        &self,
        index: &str,
        mut body: Value,
        keep_alive: Duration,
        preserve_sort: bool,
    ) -> Result<Scroll<T>> {
        if !(1..=300).contains(&keep_alive.as_secs()) {
            return Err(Error::invalid("keep_alive", "must be 1 to 300 seconds"));
        }
        let keep_alive = format!("{}s", keep_alive.as_secs());
        if !preserve_sort {
            body["sort"] = json!(["_doc"]);
        }
        let response = self
            .request(
                Method::POST,
                &[index, "_search"],
                &[
                    ("scroll".into(), keep_alive.clone()),
                    ("allow_no_indices".into(), "false".into()),
                    ("ignore_unavailable".into(), "false".into()),
                ],
                Some(&body),
                false,
            )
            .await?;
        let id = response
            .value
            .get("_scroll_id")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
            .map(SecretString::new)
            .ok_or(Error::protocol("missing scroll identifier"))?;
        let first: SearchResponse<T> = match response.decode() {
            Ok(first) => first,
            Err(error) => {
                let _ = self.clear_scroll(&id).await;
                return Err(error);
            }
        };
        Ok(Scroll {
            client: self.clone(),
            id: Some(id),
            keep_alive,
            first: Some(first),
            finished: false,
        })
    }

    async fn clear_scroll(&self, id: &SecretString) -> Result<()> {
        let response = self
            .request(
                Method::DELETE,
                &["_search", "scroll"],
                &[],
                Some(&json!({"scroll_id": [id.expose_secret()]})),
                false,
            )
            .await?;
        if response.value.get("succeeded").and_then(Value::as_bool) != Some(true) {
            return Err(Error::protocol("indexer did not confirm scroll cleanup"));
        }
        Ok(())
    }
}

/// Snapshot pagination with a server cursor.
///
/// `keep_alive` is sent in whole seconds (1 to 300). The default sort is `_doc`
/// unless the query supplies an explicit sort. Scrolls reject aggregations,
/// nonzero offsets and `search_after`.
///
/// Call `close().await` when stopping early, including on
/// errors. Dropping a cursor leaves its server context until `keep_alive` expires.
/// A failed advance is terminal because retrying could silently skip a page.
pub struct Scroll<T> {
    client: IndexerClient,
    id: Option<SecretString>,
    keep_alive: String,
    first: Option<SearchResponse<T>>,
    finished: bool,
}

impl<T> fmt::Debug for Scroll<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scroll")
            .field("keep_alive", &self.keep_alive)
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}

impl<T: DeserializeOwned> Scroll<T> {
    /// Returns the buffered first page, then advances with `POST /_search/scroll`.
    ///
    /// A complete empty page closes the cursor and returns `None`. An incomplete
    /// page is returned once and stops iteration. Call [`Self::close`] in that case.
    pub async fn next_page(&mut self) -> Result<Option<SearchResponse<T>>> {
        if self.finished {
            return Ok(None);
        }
        let page = if let Some(first) = self.first.take() {
            first
        } else {
            let Some(id) = &self.id else {
                self.finished = true;
                return Ok(None);
            };
            let body = json!({"scroll": self.keep_alive, "scroll_id": id.expose_secret()});
            self.finished = true;
            let response = self
                .client
                .request(
                    Method::POST,
                    &["_search", "scroll"],
                    &[],
                    Some(&body),
                    false,
                )
                .await?;
            if let Some(id) = response
                .value
                .get("_scroll_id")
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty())
            {
                self.id = Some(SecretString::new(id));
            }
            let page: SearchResponse<T> = response.decode()?;
            self.finished = false;
            page
        };
        if page.hits.hits.is_empty() && page.is_complete() {
            self.close().await?;
            return Ok(None);
        }
        if !page.is_complete() {
            self.finished = true;
        }
        Ok(Some(page))
    }

    /// Discards unread hits and clears the latest cursor with `DELETE /_search/scroll`.
    /// A failed cleanup retains the ID so you can try closing again.
    pub async fn close(&mut self) -> Result<()> {
        self.finished = true;
        self.first = None;
        if let Some(id) = &self.id {
            self.client.clear_scroll(id).await?;
            self.id = None;
        }
        Ok(())
    }
}
