//! Manager page streams that keep item failures and traversal limits visible.

use crate::{Batch, Error, ManagerClient, Method, Query, Result};
use futures_core::Stream;
use futures_util::{StreamExt, pin_mut};
use serde::de::DeserializeOwned;
use std::{
    fmt,
    pin::Pin,
    task::{Context, Poll},
};

type PageStream<T> = Pin<Box<dyn Stream<Item = Result<Batch<T>>> + Send>>;

/// Lazily fetches a manager collection one offset page at a time, starting
/// from the query's offset. No request is sent until the stream is polled.
///
/// Every page keeps its partial-failure metadata. A partial or failed batch is
/// yielded once and ends the stream. Offset pagination is not a snapshot:
/// concurrent changes can move items between pages.
#[must_use = "streams do nothing unless polled"]
pub struct Pages<T> {
    client: ManagerClient,
    path: Vec<String>,
    query: Query,
    page_limit: Option<usize>,
    stream: Option<PageStream<T>>,
}

impl<T> Pages<T> {
    fn new(client: ManagerClient, path: Vec<String>, query: Query) -> Self {
        Self {
            client,
            path,
            query,
            page_limit: None,
            stream: None,
        }
    }

    /// Requests at most `max` pages. If more items remain after the last
    /// allowed page, the stream yields [`Error::PageLimit`] instead of ending
    /// silently. Zero sends nothing and reports the limit at once.
    pub fn max_pages(mut self, max: usize) -> Self {
        self.page_limit = Some(max);
        self
    }
}

impl<T: DeserializeOwned + Send + 'static> Pages<T> {
    /// Yields affected items, then reports a page's failures as
    /// [`Error::PartialBatch`] and stops. Page limits and transport errors pass
    /// through. Use the page stream when successful and failed items must be
    /// inspected together.
    pub fn items(self) -> impl Stream<Item = Result<T>> + Send + 'static {
        items(self)
    }
}

impl<T: DeserializeOwned + Send + 'static> Stream for Pages<T> {
    type Item = Result<Batch<T>>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if this.stream.is_none() {
            let stream =
                this.client
                    .page_stream(this.path.clone(), this.query.clone(), this.page_limit);
            this.stream = Some(Box::pin(stream));
        }
        this.stream
            .as_mut()
            .map_or(Poll::Ready(None), |stream| stream.as_mut().poll_next(cx))
    }
}

impl<T> fmt::Debug for Pages<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pages")
            .field("path", &self.path)
            .field("page_limit", &self.page_limit)
            .field("started", &self.stream.is_some())
            .finish_non_exhaustive()
    }
}

fn items<T, S>(pages: S) -> impl Stream<Item = Result<T>>
where
    S: Stream<Item = Result<Batch<T>>>,
{
    async_stream::try_stream! {
        pin_mut!(pages);
        while let Some(page) = pages.next().await {
            let mut batch = page?;
            let failure = batch.take_failure();

            for item in batch.affected_items {
                yield item;
            }
            if let Some(error) = failure {
                Err(error)?;
            }
        }
    }
}

impl ManagerClient {
    /// Pages through any manager collection that uses `offset` and `limit`.
    pub fn pages<T>(&self, path: Vec<String>, query: Query) -> Pages<T> {
        Pages::new(self.clone(), path, query)
    }

    fn page_stream<T: DeserializeOwned + Send + 'static>(
        &self,
        path: Vec<String>,
        mut query: Query,
        max_pages: Option<usize>,
    ) -> impl Stream<Item = Result<Batch<T>>> + Send + 'static {
        let client = self.clone();
        async_stream::try_stream! {
            let mut pages = 0usize;
            loop {
                if max_pages.is_some_and(|max| pages >= max) {
                    Err(Error::PageLimit { pages })?;
                }

                let parts: Vec<_> = path.iter().map(String::as_str).collect();
                let batch = client.batch::<T>(Method::GET, &parts, &query.params()?, None).await?;
                let count = batch.affected_items.len();
                let more = batch.is_success() && batch.has_more(query.offset);
                if more && count == 0 {
                    Err(Error::protocol("pagination made no progress"))?;
                }
                query.offset = query.offset.checked_add(count).ok_or(Error::protocol("pagination offset overflow"))?;
                pages += 1;
                yield batch;
                if !more {
                    break;
                }
            }
        }
    }
}
