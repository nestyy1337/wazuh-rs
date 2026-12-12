# wazuh-rs

Async Rust client for the Wazuh 4.14.x manager API and Wazuh indexer. Requires Rust 1.88 or later and Tokio. The API can change between 0.x minor releases.

- `ManagerClient` manages agents, reads endpoint inventory and updates configuration and rules.
- `IndexerClient` searches alerts, vulnerabilities and fleet inventory.
- `soc::SocClient` combines both clients for endpoint triage and indicator hunts.

The manager and indexer use separate URLs and credentials. Both clients verify HTTPS certificates by default.

## List active agents

Add these dependencies to `Cargo.toml`. Before the first release, use `wazuh-rs = { path = "../wazuh-rs" }` for a checkout next to your project.

```toml
[dependencies]
wazuh-rs = "0.1"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

Set `WAZUH_API_URL` to the manager URL, for example `https://manager.example.org:55000`. Set `WAZUH_API_USER` and `WAZUH_API_PASSWORD` for an account with `agent:read` permission. This example prints the total and the first 20 matches.

```rust,no_run
use std::env;
use wazuh_rs::{ManagerAuth, ManagerClient, Query};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let auth = ManagerAuth::credentials(
        env::var("WAZUH_API_USER")?,
        env::var("WAZUH_API_PASSWORD")?,
    );
    let manager = ManagerClient::new(env::var("WAZUH_API_URL")?, auth)?;
    manager.check_compatibility().await?;

    let query = Query::new().filter("status", "active").limit(20);
    let page = manager.agents().list(&query).await?.into_result()?;

    println!("Active agents: {}", page.total_affected_items);
    for agent in page.affected_items {
        let name = agent.name.as_deref().unwrap_or("(unnamed)");
        println!("{} {name}", agent.id);
    }
    Ok(())
}
```

Wazuh can return HTTP 200 even when individual items fail. `into_result()` rejects the whole batch on any failure. To keep partial results, inspect `affected_items` and `failed_items` instead. To read all pages, use `manager.agents().pages(query)`.

For a private CA, pass `ConnectionOptions::default().root_certificate_pem(pem_bytes)` to the client builder's `connection` method.

## Interpreting results

- An indexer search can return hits despite a timeout or failed shards. Check `is_complete()` for those failures and `has_more(offset)` for another page.
- A manager receipt confirms dispatch, not execution on the endpoint. After a timeout, check the target state before repeating a write.
- Reports, raw responses and error details can contain sensitive data. Log only the fields you need.

[Runnable examples and credentials](https://github.com/nestyy1337/wazuh-rs/tree/main/examples) · [Compatibility notes](https://github.com/nestyy1337/wazuh-rs/blob/main/docs/compatibility.md) · [Testing](https://github.com/nestyy1337/wazuh-rs/blob/main/docs/testing.md)
