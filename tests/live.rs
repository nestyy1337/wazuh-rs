#[path = "../examples/common/mod.rs"]
mod configuration;
use wazuh_rs::{
    AgentId, Query,
    indexer::{AlertQuery, VulnerabilityQuery},
};

#[tokio::test]
#[ignore = "requires WAZUH_API_*, WAZUH_INDEXER_* and WAZUH_TEST_AGENT; read-only"]
async fn live_manager_inventory_and_indexer() -> configuration::Result<()> {
    let client = configuration::client().await?;
    let agent = AgentId::new(std::env::var("WAZUH_TEST_AGENT")?)?;
    let agents = client.manager.agents().list(&Query::new().limit(5)).await?;
    assert!(agents.is_success());
    let identity = client.manager.agents().get(&agent).await?;
    assert!(identity.is_success());
    assert_eq!(identity.affected_items.len(), 1);
    assert_eq!(identity.affected_items[0].id, agent);
    assert!(client.manager.inventory().os(&agent).await?.is_success());
    assert!(
        client
            .manager
            .inventory()
            .packages(&agent, &Query::new().limit(5))
            .await?
            .is_success()
    );
    let alerts = client
        .indexer
        .search_alerts(
            &AlertQuery::new(configuration::last_day()?)
                .agent(&agent)
                .page_size(5),
        )
        .await?;
    assert!(alerts.is_complete());
    let vulnerabilities = client
        .indexer
        .search_vulnerabilities(&VulnerabilityQuery::new().agent(&agent).page_size(5))
        .await?;
    assert!(vulnerabilities.is_complete());
    Ok(())
}
