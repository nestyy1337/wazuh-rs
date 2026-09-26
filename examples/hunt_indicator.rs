mod common;
use wazuh_rs::{
    indexer::{CveId, Indicator},
    soc::{HuntQuery, TriageOptions},
};

#[tokio::main]
async fn main() -> common::Result<()> {
    let mut args = std::env::args().skip(1);
    let usage = "usage: hunt_indicator <ip|hash|user|cve> VALUE";
    let kind = args.next().ok_or(usage)?;
    let value = args.next().ok_or(usage)?;
    let time = common::last_day()?;
    let query = match kind.as_str() {
        "cve" => HuntQuery::Cve(CveId::new(value)?),
        "ip" => HuntQuery::Indicator {
            indicator: Indicator::Ip(value.parse()?),
            time: time.clone(),
        },
        "hash" => HuntQuery::Indicator {
            indicator: Indicator::file_hash(value)?,
            time: time.clone(),
        },
        "user" => HuntQuery::Indicator {
            indicator: Indicator::User(value),
            time: time.clone(),
        },
        _ => return Err(usage.into()),
    };
    let client = common::client().await?;
    let report = client.hunt(&query, 100).await?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    eprintln!("Hunt is bounded to 100 documents; adding context for up to three matching agents.");
    for endpoint in report.endpoints.iter().take(3) {
        let triage = client
            .triage(&endpoint.agent.agent_id, &TriageOptions::new(time.clone()))
            .await?;
        println!("{}", serde_json::to_string_pretty(&triage)?);
    }
    Ok(())
}
