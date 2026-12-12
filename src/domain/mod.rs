//! Identifiers, targets, search values and records shared by the clients and SOC workflows.

mod agent;
mod indicator;
mod records;
mod time;
mod vulnerability;

pub use agent::{AgentId, AgentRef, AgentTargets};
pub use indicator::Indicator;
pub use records::{Rule, ServiceDetails};
pub use time::TimeRange;
pub use vulnerability::CveId;

use serde::{Deserialize, Serialize};
use std::fmt;

/// An identifier that Wazuh returns as a string in some responses and as a
/// JSON number in others, such as rule, check and process IDs.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum NumericId {
    String(String),
    Number(u64),
}

impl NumericId {
    /// The numeric value, when the string form holds a plain number.
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::String(value) => value.parse().ok(),
            Self::Number(value) => Some(*value),
        }
    }
}

impl fmt::Display for NumericId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::String(value) => f.pad(value),
            Self::Number(value) => fmt::Display::fmt(value, f),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_honour_width_and_alignment() {
        let agent = AgentId::new("001").expect("valid agent id");
        assert_eq!(format!("[{agent:<5}]"), "[001  ]");
        assert_eq!(
            format!("[{:>6}]", NumericId::String("5715".into())),
            "[  5715]"
        );
        assert_eq!(format!("[{:<6}]", NumericId::Number(5715)), "[5715  ]");
    }

    #[test]
    fn numeric_ids_compare_by_value_across_representations() {
        assert_eq!(NumericId::String("110001".into()).as_u64(), Some(110001));
        assert_eq!(NumericId::Number(110001).as_u64(), Some(110001));
        assert_eq!(NumericId::String("cis-1.1".into()).as_u64(), None);
    }
}
