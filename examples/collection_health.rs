mod common;
use serde_json::json;
use wazuh_rs::{AgentId, Query};

#[tokio::main]
async fn main() -> common::Result<()> {
    let agent = AgentId::new(
        std::env::args()
            .nth(1)
            .ok_or("usage: collection_health AGENT_ID")?,
    )?;
    let manager = common::manager().await?;
    let health = manager.health();
    // One unavailable component must not hide the other observations.
    macro_rules! observation {
        ($result:expr) => {
            match $result {
                Ok(data) => json!({"data": data}),
                Err(error) => json!({"error": error.to_string()}),
            }
        };
    }
    let report = json!({
        "retrieved_at": jiff::Timestamp::now(),
        "agent": agent,
        "endpoint": observation!(health.agent_stats(&agent).await),
        "logcollector": observation!(health.logcollector_stats(&agent).await),
        "agent_processing": observation!(health.agent_daemon_stats(&agent, &[]).await),
        "manager": observation!(health.manager_status().await),
        "manager_metrics": observation!(health.manager_daemon_stats(&[]).await),
        "manager_logs": observation!(health.manager_logs(&Query::new().limit(20).sort("-timestamp")).await),
        "cluster": observation!(health.cluster_status().await),
    });
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}
