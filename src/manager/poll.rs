//! Polling manager operations until a deadline or a terminal observation.

use crate::{Error, Result};
use std::{future::Future, time::Duration};
use tokio::time::{Instant, sleep_until, timeout_at};

/// One timeout covers all observations and the delays between them.
#[derive(Debug, Clone, Copy)]
#[must_use]
#[non_exhaustive]
pub struct WaitOptions {
    pub timeout: Duration,
    pub interval: Duration,
}

impl WaitOptions {
    /// Polls immediately, then waits one second between observations by default.
    pub fn new(timeout: Duration) -> Self {
        Self {
            timeout,
            interval: Duration::from_secs(1),
        }
    }
    pub fn interval(mut self, interval: Duration) -> Self {
        self.interval = interval;
        self
    }
}

/// The last observation and the reason polling ended.
#[derive(Debug)]
pub enum WaitOutcome<T> {
    /// The workflow's completion condition holds. Inspect per-item outcomes.
    Ready(T),
    /// The polling deadline elapsed.
    TimedOut {
        /// `None` if the deadline preceded the first result.
        last: Option<T>,
    },
    /// A previously observed result disappeared.
    Vanished {
        /// The observation immediately before the result disappeared.
        last: T,
    },
    /// Unknown statuses, partial failures or incomplete observations need inspection.
    Stopped(T),
}

pub(super) enum Observation {
    Pending,
    Ready,
    Stop,
}

pub(super) async fn poll<T, F, Fut>(
    options: WaitOptions,
    mut observe: F,
    classify: impl Fn(&T) -> Observation,
) -> Result<WaitOutcome<T>>
where
    F: FnMut(Instant) -> Fut,
    Fut: Future<Output = Result<Option<T>>>,
{
    if options.interval.is_zero() {
        return Err(Error::invalid("interval", "must be positive"));
    }
    let deadline = Instant::now()
        .checked_add(options.timeout)
        .ok_or(Error::invalid("timeout", "is too large"))?;
    let mut last = None;
    loop {
        if Instant::now() >= deadline {
            return Ok(WaitOutcome::TimedOut { last });
        }
        let result = match timeout_at(deadline, observe(deadline)).await {
            Ok(result) if Instant::now() < deadline => result,
            _ => return Ok(WaitOutcome::TimedOut { last }),
        };
        let observation = match result {
            Err(Error::Deadline { .. }) if Instant::now() >= deadline => {
                return Ok(WaitOutcome::TimedOut { last });
            }
            result => result?,
        };
        match observation {
            Some(value) => match classify(&value) {
                Observation::Ready => return Ok(WaitOutcome::Ready(value)),
                Observation::Stop => return Ok(WaitOutcome::Stopped(value)),
                Observation::Pending => last = Some(value),
            },
            None => {
                if let Some(last) = last {
                    return Ok(WaitOutcome::Vanished { last });
                }
            }
        }
        let next = Instant::now()
            .checked_add(options.interval)
            .unwrap_or(deadline)
            .min(deadline);
        sleep_until(next).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    #[tokio::test(start_paused = true)]
    async fn zero_budget_and_stalled_observations_are_bounded() {
        let result = poll::<usize, _, _>(
            WaitOptions::new(Duration::ZERO),
            |_| async { panic!("observation started") },
            |_| Observation::Ready,
        )
        .await
        .unwrap();
        assert!(matches!(result, WaitOutcome::TimedOut { last: None }));
        let result = poll::<usize, _, _>(
            WaitOptions::new(Duration::from_secs(3)),
            |_| async { std::future::pending().await },
            |_| Observation::Ready,
        )
        .await
        .unwrap();
        assert!(matches!(result, WaitOutcome::TimedOut { last: None }));
    }

    #[tokio::test(start_paused = true)]
    async fn last_state_unknown_state_and_disappearance_remain_visible() {
        let result = poll(
            WaitOptions::new(Duration::from_secs(2)),
            |_| async { Ok(Some(7)) },
            |_| Observation::Pending,
        )
        .await
        .unwrap();
        assert!(matches!(result, WaitOutcome::TimedOut { last: Some(7) }));
        let mut seen = false;
        let result = poll(
            WaitOptions::new(Duration::from_secs(3)),
            |_| {
                let value = if seen { None } else { Some(9) };
                seen = true;
                async move { Ok(value) }
            },
            |_| Observation::Pending,
        )
        .await
        .unwrap();
        assert!(matches!(result, WaitOutcome::Vanished { last: 9 }));
        let result = poll(
            WaitOptions::new(Duration::from_secs(3)),
            |_| async { Ok(Some("unknown")) },
            |_| Observation::Stop,
        )
        .await
        .unwrap();
        assert!(matches!(result, WaitOutcome::Stopped("unknown")));
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_a_wait_cancels_its_observation() {
        let count = Arc::new(AtomicUsize::new(0));
        let observed = count.clone();
        let mut future = Box::pin(poll::<usize, _, _>(
            WaitOptions::new(Duration::from_secs(30)),
            move |_| {
                let observed = observed.clone();
                async move {
                    observed.fetch_add(1, Ordering::SeqCst);
                    std::future::pending().await
                }
            },
            |_| Observation::Pending,
        ));
        assert!(futures_util::poll!(&mut future).is_pending());
        drop(future);
        tokio::time::advance(Duration::from_secs(60)).await;
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }
}
