# Archived compatibility observations for Wazuh 4.14.8 and earlier

Recorded on 2026-09-26 for crate 0.1.0, suite revision 1, at commit [ef0517a](https://github.com/nestyy1337/wazuh-rs/commit/ef0517a60d020355dfb8f7d17556af6eb9fa377d). [CI run and artifacts](https://github.com/nestyy1337/wazuh-rs/actions/runs/36246599784).

All five environments completed: 131 case passes, 8 declared unavailable endpoints and 1 historical regression. All nine new collection-health and inventory-search cases passed on every version, 45 passing observations. The required target at the time, 4.14.8, passed all 28 cases. The deterministic checks, including 35 local HTTP/TLS tests, one doctest, Clippy, dependency audit and Rust 1.88, passed.

The 4.11.2 regression is the existing active-response execution test. Its dispatch succeeded, but the marker did not appear within 80 seconds. At startup the agent logged:

```text
2026/09/26 13:56:40 wazuh-agentd: INFO: Unable to connect to the active response queue (disabled).
```

In 4.11.2, agentd attempts that queue connection once during startup and leaves a failed connection disabled. Its receiver then skips response execution when the connection is disabled. This explains why later API dispatch can succeed without execution even though the executor socket subsequently exists. No client retry or historical workaround was added. The regression remains visible. [Agent startup source](https://github.com/wazuh/wazuh/blob/v4.11.2/src/client-agent/agentd.c#L119-L128), [receiver source](https://github.com/wazuh/wazuh/blob/v4.11.2/src/client-agent/receiver.c#L105-L122).

These results measure one patch release per minor line on Linux amd64. Inventory indexer cases use seeded documents and do not establish native inventory collection on historical releases. Cluster status is exercised on a standalone manager; node synchronization uses local HTTP fixtures. See the [testing guide](testing.md) for the current target.

The reports for this run are in [compatibility-results.json](compatibility-results.json). `ci/baseline.json` remains the previous reviewed passing baseline from [run 36240020589](https://github.com/nestyy1337/wazuh-rs/actions/runs/36240020589), so this observed failure continues to be marked as a regression. New cases have observations here but have not yet been promoted into that baseline.

Each column is one pinned manager/indexer/agent tuple. Historical observations do not promise fixes or backports.

| Result | 4.10.5 (observe) | 4.11.2 (observe) | 4.12.0 (observe) | 4.13.1 (observe) | 4.14.8 (required) |
|---|---|---|---|---|---|
| Overall | passed | failed | passed | passed | passed |
| agents.read_and_pagination | passed | passed | passed | passed | passed |
| agents.registration_and_removal | passed | passed | passed | passed | passed |
| groups.lifecycle_and_configuration | passed | passed | passed | passed | passed |
| agents.active_configuration | passed | passed | passed | passed | passed |
| inventory.os_hardware | passed | passed | passed | passed | passed |
| inventory.packages | passed | passed | passed | passed | passed |
| inventory.processes | passed | passed | passed | passed | passed |
| inventory.network | passed | passed | passed | passed | passed |
| inventory.users | unavailable | unavailable | unavailable | unavailable | passed |
| inventory.services | unavailable | unavailable | unavailable | unavailable | passed |
| sca.known_pass_and_failure | passed | passed | passed | passed | passed |
| fim.scan_and_changed_hash | passed | passed | passed | passed | passed |
| detection.rules_decoders_logtest | passed | passed | passed | passed | passed |
| response.dispatch_and_execution | passed | REGRESSION | passed | passed | passed |
| indexer.seeded_alert_queries_and_scroll | passed | passed | passed | passed | passed |
| indexer.seeded_vulnerability_queries | passed | passed | passed | passed | passed |
| soc.triage_and_hunt | passed | passed | passed | passed | passed |
| ingestion.fim_alert | passed | passed | passed | passed | passed |
| agents.restart_dispatch | passed | passed | passed | passed | passed |
| health.agent_collection | passed | passed | passed | passed | passed |
| health.manager | passed | passed | passed | passed | passed |
| health.cluster_status | passed | passed | passed | passed | passed |
| indexer.inventory_packages | passed | passed | passed | passed | passed |
| indexer.inventory_processes | passed | passed | passed | passed | passed |
| indexer.inventory_services | passed | passed | passed | passed | passed |
| indexer.inventory_users | passed | passed | passed | passed | passed |
| indexer.inventory_browser_extensions | passed | passed | passed | passed | passed |
| indexer.aggregations_and_timeline | passed | passed | passed | passed | passed |

unavailable means a declared older endpoint returned HTTP 404. It is not a passing feature test. Seeded indexer cases test query contracts; ingestion.fim_alert tests actual ingestion.

- 4.10.5 / inventory.users: HTTP 404: {"detail":"404: Not Found","title":"Not Found"}
- 4.10.5 / inventory.services: HTTP 404: {"detail":"404: Not Found","title":"Not Found"}
- 4.11.2 / inventory.users: HTTP 404: {"detail":"404: Not Found","title":"Not Found"}
- 4.11.2 / inventory.services: HTTP 404: {"detail":"404: Not Found","title":"Not Found"}
- 4.11.2 / response.dispatch_and_execution: expected fixture state was not observed within 80 seconds
- 4.12.0 / inventory.users: HTTP 404: {"detail":"404: Not Found","title":"Not Found"}
- 4.12.0 / inventory.services: HTTP 404: {"detail":"404: Not Found","title":"Not Found"}
- 4.13.1 / inventory.users: HTTP 404: {"detail":"404: Not Found","title":"Not Found"}
- 4.13.1 / inventory.services: HTTP 404: {"detail":"404: Not Found","title":"Not Found"}
