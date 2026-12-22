mod common;
use wazuh_rs::indexer::{
    Aggregation, InventoryKind, InventoryQuery, SearchOptions, TermsAggregation,
};

#[tokio::main]
async fn main() -> common::Result<()> {
    let mut args = std::env::args().skip(1);
    let usage = "usage: hunt_inventory <packages|processes|services|users|browser-extensions|ports|hotfixes> EXACT_NAME";
    let kind = match args.next().as_deref() {
        Some("packages") => InventoryKind::Packages,
        Some("processes") => InventoryKind::Processes,
        Some("services") => InventoryKind::Services,
        Some("users") => InventoryKind::Users,
        Some("browser-extensions") => InventoryKind::BrowserExtensions,
        Some("ports") => InventoryKind::Ports,
        Some("hotfixes") => InventoryKind::Hotfixes,
        _ => return Err(usage.into()),
    };
    let name = args.next().ok_or(usage)?;
    let client = common::indexer().await?;
    let query = InventoryQuery::new(kind)
        .name(name)
        .page_size(100)
        .options(SearchOptions::new().aggregate("agents", Aggregation::terms("agent.id", 100)));
    let result = client.search_inventory(&query).await?;
    let agents: TermsAggregation = result.aggregation("agents")?;
    eprintln!(
        "Complete search: {}; truncated hit page: {}; every agent listed: {}",
        result.is_complete(),
        result.is_truncated(),
        agents.is_complete()
    );
    println!("{}", serde_json::to_string_pretty(&result)?);
    Ok(())
}
