//! Flatten manager page streams without hiding item failures or traversal limits.

use crate::{Batch, Error, Result};
use futures_core::Stream;
use futures_util::{StreamExt, pin_mut};

/// Yields affected items, then reports any page's failure metadata and stops.
/// Page limits and transport errors pass through. Dropping stops future requests.
/// Use page streams when successful and failed items must be inspected together.
pub fn items<T, S>(pages: S) -> impl Stream<Item = Result<T>>
where
    S: Stream<Item = Result<Batch<T>>>,
{
    async_stream::try_stream! {
        pin_mut!(pages);
        while let Some(page) = pages.next().await {
            let batch = page?;
            let failure = (!batch.is_success()).then(|| Error::PartialBatch {
                code: batch.error,
                total_failed_items: batch.total_failed_items,
                failed_items: batch.failed_items,
                message: batch.message,
                extra: batch.extra,
            });

            for item in batch.affected_items {
                yield item;
            }
            if let Some(error) = failure {
                Err(error)?;
            }
        }
    }
}
