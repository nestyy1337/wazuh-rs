# Running the examples

Run these commands from the repository root with `cargo`, or prefix them with `nix develop -c` on NixOS. The examples read the process environment, not a `.env` file. They print JSON that can contain event and endpoint data.

## Credentials

Set the URL and either a username and password or a bearer token for each service the example uses. A token takes precedence. For a private CA, set the corresponding CA variable to the path of a PEM bundle.

| Setting | Manager | Indexer |
| --- | --- | --- |
| HTTPS URL | `WAZUH_API_URL` (port 55000) | `WAZUH_INDEXER_URL` (port 9200) |
| Username | `WAZUH_API_USER` | `WAZUH_INDEXER_USER` |
| Password | `WAZUH_API_PASSWORD` | `WAZUH_INDEXER_PASSWORD` |
| Token | `WAZUH_API_TOKEN` | `WAZUH_INDEXER_TOKEN` |
| CA bundle | `WAZUH_API_CA` | `WAZUH_INDEXER_CA` |

`WAZUH_ALERT_INDICES` and `WAZUH_VULNERABILITY_INDICES` override the default patterns `wazuh-alerts-*` and `wazuh-states-vulnerabilities-*`. `WAZUH_DEPLOYMENT` labels reports and defaults to `default`. It does not restrict which documents the indexer returns.

## Read-only examples

| Command | Access | Result |
| --- | --- | --- |
| `cargo run --example collection_health -- 001` | Manager | Agent counters, log collection, manager logs and cluster status |
| `cargo run --example hunt_inventory -- packages openssl` | Indexer | Exact package name matches and counts by agent |
| `cargo run --example triage_agent -- 001` | Both | Inventory, failed checks, vulnerabilities, recent alerts and file changes |
| `cargo run --example hunt_indicator -- ip 192.0.2.10` | Both | Matching alerts for an IP, `user` or `hash` |
| `cargo run --example hunt_indicator -- cve CVE-2026-12345` | Both | Matching vulnerabilities |

Replace `001` with your agent ID, including leading zeros. Alert searches cover the last 24 hours. Inventory and vulnerabilities reflect indexed or collected state, which may be older. `hunt_indicator` returns up to 100 documents and adds triage for up to three agents. Check each triage section for `unavailable` or `limited` results.

## Examples that change a deployment

`transfer_content` reads a file from the manager above and writes it to a second manager. Set `WAZUH_TARGET_API_URL` and use the same `WAZUH_TARGET_API_` prefix for the destination credentials and CA. The directory applies to both managers. Overwriting requires `--overwrite`.

```sh
cargo run --example transfer_content -- rules custom.xml --directory etc/rules
```

The example reads the file back even if the upload receipt was lost. Matching bytes confirm the stored content, not whether this upload produced it. The example does not reload or restart either manager.

`run_response` dispatches a configured command to an agent, then searches the indexer for about 30 seconds. It requires both services. Replace the command and filter with ones that match your deployment.

```sh
cargo run --example run_response -- \
  001 CONFIGURED_COMMAND '{"term":{"rule.groups":"active_response"}}'
```

A matching alert does not prove that this dispatch caused it. No matching alert leaves the outcome unknown.
