//! JSON and timestamp conventions shared by both Wazuh APIs.

use crate::{Error, Result};
use serde::Serialize;
use serde_json::Value;

/// Serializes a request body built from caller data. Failure means the data
/// cannot be represented as JSON, such as a map with non-string keys.
pub(crate) fn to_json(value: &impl Serialize) -> Result<Value> {
    serde_json::to_value(value).map_err(|_| Error::invalid("body", "cannot be serialized as JSON"))
}

/// Parses a timestamp from a Wazuh response. Wazuh writes
/// `9999-12-31T23:59:59+00:00` where no time applies, such as the manager's
/// own keepalive, and some fields (FIM `mtime`) are allowed to be an empty
/// string. That sentinel, an empty string and a missing value are `None`. Any
/// other value that is not RFC 3339 (offsets may omit the colon) is a protocol
/// error.
pub(crate) fn wazuh_time(value: Option<&str>) -> Result<Option<jiff::Timestamp>> {
    match value {
        None => Ok(None),
        Some(text) if text.is_empty() || text.starts_with("9999-12-31") => Ok(None),
        Some(text) => text
            .parse()
            .map(Some)
            .map_err(|_| Error::protocol("timestamp is not RFC 3339")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wazuh_timestamps_parse_both_offset_styles_and_the_sentinel() {
        let agent: crate::manager::agents::Agent = serde_json::from_value(serde_json::json!({
            "id": "001",
            "lastKeepAlive": "2026-12-09T18:11:17+00:00",
            "dateAdd": "garbage"
        }))
        .expect("agent fixture decodes");
        assert_eq!(
            agent
                .last_keep_alive_time()
                .expect("RFC 3339")
                .map(jiff::Timestamp::as_second),
            Some(1_796_839_877)
        );
        assert!(agent.date_added_time().is_err());

        let manager: crate::manager::agents::Agent = serde_json::from_value(
            serde_json::json!({"id": "000", "lastKeepAlive": "9999-12-31T23:59:59+00:00"}),
        )
        .expect("manager fixture decodes");
        assert_eq!(manager.last_keep_alive_time().expect("sentinel"), None);

        // Alerts use an offset without a colon and milliseconds.
        let alert = wazuh_time(Some("2026-12-09T19:14:33.123+0000")).expect("alert format");
        assert_eq!(
            alert.map(jiff::Timestamp::as_millisecond),
            Some(1_796_843_673_123)
        );
        assert_eq!(wazuh_time(None).expect("missing"), None);

        // The 4.14.11 spec declares FIM `mtime` as `date-time_or_empty`.
        assert_eq!(wazuh_time(Some("")).expect("empty"), None);
    }

    #[test]
    fn every_model_timestamp_accessor_uses_the_shared_parser() {
        let policy: crate::manager::sca::Policy = serde_json::from_value(serde_json::json!({
            "policy_id": "cis_ubuntu22-04", "end_scan": "2026-12-09T20:15:43+00:00"
        }))
        .expect("policy fixture decodes");
        assert!(policy.end_time().expect("RFC 3339").is_some());
        assert_eq!(policy.start_time().expect("missing"), None);

        let task: crate::manager::tasks::Task = serde_json::from_value(serde_json::json!({
            "task_id": 1, "create_time": "2026-12-09T20:00:00Z", "update_time": "not a time"
        }))
        .expect("task fixture decodes");
        assert!(task.created_time().expect("RFC 3339").is_some());
        assert!(task.updated_time().is_err());
    }
}
