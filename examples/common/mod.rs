use chrono::{Duration, Utc};
use std::env;
use wazuh_rs::{
    ConnectionOptions, IndexerAuth, IndexerClient, ManagerAuth, ManagerClient, indexer::TimeRange,
    soc::SocClient,
};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

async fn connection(ca_variable: &str) -> Result<ConnectionOptions> {
    let mut options = ConnectionOptions::default();
    if let Ok(path) = env::var(ca_variable) {
        options = options.root_certificate_pem(tokio::fs::read(path).await?);
    }
    Ok(options)
}

pub async fn client() -> Result<SocClient> {
    let manager_auth = match env::var("WAZUH_API_TOKEN") {
        Ok(token) => ManagerAuth::bearer(token),
        Err(_) => {
            ManagerAuth::credentials(env::var("WAZUH_API_USER")?, env::var("WAZUH_API_PASSWORD")?)
        }
    };
    let manager = ManagerClient::builder(env::var("WAZUH_API_URL")?, manager_auth)
        .connection(connection("WAZUH_API_CA").await?)
        .build()?;
    manager.check_compatibility().await?;
    let indexer_auth = match env::var("WAZUH_INDEXER_TOKEN") {
        Ok(token) => IndexerAuth::bearer(token),
        Err(_) => IndexerAuth::basic(
            env::var("WAZUH_INDEXER_USER")?,
            env::var("WAZUH_INDEXER_PASSWORD")?,
        ),
    };
    let indexer = IndexerClient::builder(env::var("WAZUH_INDEXER_URL")?, indexer_auth)
        .connection(connection("WAZUH_INDEXER_CA").await?)
        .alert_indices(env::var("WAZUH_ALERT_INDICES").unwrap_or_else(|_| "wazuh-alerts-*".into()))
        .vulnerability_indices(
            env::var("WAZUH_VULNERABILITY_INDICES")
                .unwrap_or_else(|_| "wazuh-states-vulnerabilities-*".into()),
        )
        .build()?;
    Ok(SocClient::new(
        env::var("WAZUH_DEPLOYMENT").unwrap_or_else(|_| "default".into()),
        manager,
        indexer,
    )?)
}

#[allow(dead_code)]
pub fn last_day() -> Result<TimeRange> {
    let end = Utc::now();
    Ok(TimeRange::new(end - Duration::hours(24), end)?)
}
