use crate::{Error, Result};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

/// A fixed interval, so paginated investigations do not move with `now`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimeRange {
    start: Timestamp,
    end: Timestamp,
}

impl TimeRange {
    /// Includes both endpoints and rejects a start after the end.
    pub fn new(start: Timestamp, end: Timestamp) -> Result<Self> {
        let range = Self { start, end };
        range.validate()?;
        Ok(range)
    }

    pub fn start(&self) -> Timestamp {
        self.start
    }

    pub fn end(&self) -> Timestamp {
        self.end
    }

    // Deserialization can bypass `new`.
    pub(crate) fn validate(&self) -> Result<()> {
        if self.start > self.end {
            return Err(Error::invalid("time_range", "starts after it ends"));
        }
        Ok(())
    }
}
