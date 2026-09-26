mod common;
use wazuh_rs::{AgentId, soc::TriageOptions};

#[tokio::main]
async fn main() -> common::Result<()> {
    let agent = AgentId::new(
        std::env::args()
            .nth(1)
            .ok_or("usage: triage_agent AGENT_ID")?,
    )?;
    let client = common::client().await?;
    let report = client
        .triage(&agent, &TriageOptions::new(common::last_day()?))
        .await?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}
