use jiff::{SignedDuration, Timestamp};
use std::env;
use wazuh_rs::{
    ConnectionOptions, IndexerAuth, IndexerClient, ManagerAuth, ManagerClient, indexer::TimeRange,
    soc::SocClient,
};

pub(crate) type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

async fn connection(ca_variable: &str) -> Result<ConnectionOptions> {
    let mut options = ConnectionOptions::default();
    if let Ok(path) = env::var(ca_variable) {
        options = options.root_certificate_pem(tokio::fs::read(path).await?);
    }
    Ok(options)
}

#[allow(dead_code)]
pub(crate) async fn manager() -> Result<ManagerClient> {
    manager_with_prefix("WAZUH").await
}

#[allow(dead_code)]
pub(crate) async fn manager_with_prefix(prefix: &str) -> Result<ManagerClient> {
    let manager_auth = match env::var(format!("{prefix}_API_TOKEN")) {
        Ok(token) => ManagerAuth::bearer(token),
        Err(_) => ManagerAuth::credentials(
            env::var(format!("{prefix}_API_USER"))?,
            env::var(format!("{prefix}_API_PASSWORD"))?,
        ),
    };
    let manager = ManagerClient::builder(env::var(format!("{prefix}_API_URL"))?, manager_auth)
        .connection(connection(&format!("{prefix}_API_CA")).await?)
        .build()?;
    manager.check_compatibility().await?;
    Ok(manager)
}

#[allow(dead_code)]
pub(crate) async fn indexer() -> Result<IndexerClient> {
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
    Ok(indexer)
}

#[allow(dead_code)]
pub(crate) async fn client() -> Result<SocClient> {
    Ok(SocClient::new(
        env::var("WAZUH_DEPLOYMENT").unwrap_or_else(|_| "default".into()),
        manager().await?,
        indexer().await?,
    )?)
}

#[allow(dead_code)]
pub(crate) fn last_day() -> Result<TimeRange> {
    let end = Timestamp::now();
    Ok(TimeRange::new(end - SignedDuration::from_hours(24), end)?)
}
