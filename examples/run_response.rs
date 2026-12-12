mod common;
use std::time::Duration;
use wazuh_rs::{AgentId, AgentTargets, manager::response::ResponseCommand};

#[tokio::main]
async fn main() -> common::Result<()> {
    let mut args = std::env::args().skip(1);
    let usage = "usage: run_response AGENT_ID CONFIGURED_COMMAND EVIDENCE_FILTER_JSON [COMMAND_ARGUMENT ...]";
    let targets = AgentTargets::selected([AgentId::new(args.next().ok_or(usage)?)?])?;
    let command = args.next().ok_or(usage)?;
    let filter: serde_json::Value = serde_json::from_str(&args.next().ok_or(usage)?)?;
    if !filter.is_object() {
        return Err("evidence filter must be a JSON query object".into());
    }
    let command = ResponseCommand::new(command)?.arguments(args);
    let client = common::client().await?;
    let receipt = client
        .manager
        .response()
        .dispatch(&targets, &command)
        .await?;
    println!("{}", serde_json::to_string_pretty(&receipt)?);
    if !receipt.dispatch.is_success() {
        return Err("manager reported dispatch failures; inspect the receipt".into());
    }
    eprintln!(
        "Dispatch accepted. Checking candidate evidence for about 30 seconds; matches do not prove execution."
    );
    for _ in 0..6 {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let evidence = client
            .response_evidence(&receipt, jiff::Timestamp::now(), filter.clone())
            .await?;
        if !evidence.hits.hits.is_empty() || !evidence.is_complete() {
            println!("{}", serde_json::to_string_pretty(&evidence)?);
            return Ok(());
        }
    }
    eprintln!("No matching evidence in the observation window. Endpoint outcome remains unknown.");
    Ok(())
}
