# Recorded compatibility observations

Recorded on 2026-09-26 for crate 0.1.0, suite revision 1, at commit [9ea17d7](https://github.com/nestyy1337/wazuh-rs/commit/9ea17d7b94e2bf116d5f4b656c29fb25dba31316). [CI run and artifacts](https://github.com/nestyy1337/wazuh-rs/actions/runs/36240020589).

All five environments completed: 87 case passes, 8 declared unavailable endpoints and no failed cases. This measures one patch release per listed minor line on Linux amd64. It does not establish compatibility for every patch or operating system. See the [suite audit and limits](testing.md), including the older manager cipher-reload defect and exclusion of automatic agent reloads.

The reviewed machine-readable observations are retained in `ci/baseline.json`. Later runs compare against them. This file records this run; consult CI for newer code revisions.

Each column is one pinned manager/indexer/agent tuple. Historical observations do not promise fixes or backports.

| Result | 4.10.5 (observe) | 4.11.2 (observe) | 4.12.0 (observe) | 4.13.1 (observe) | 4.14.8 (required) |
|---|---|---|---|---|---|
| Overall | passed | passed | passed | passed | passed |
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
| response.dispatch_and_execution | passed | passed | passed | passed | passed |
| indexer.seeded_alert_queries_and_scroll | passed | passed | passed | passed | passed |
| indexer.seeded_vulnerability_queries | passed | passed | passed | passed | passed |
| soc.triage_and_hunt | passed | passed | passed | passed | passed |
| ingestion.fim_alert | passed | passed | passed | passed | passed |
| agents.restart_dispatch | passed | passed | passed | passed | passed |

unavailable means a declared older endpoint returned HTTP 404. It is not a passing feature test. Seeded indexer cases test query contracts; ingestion.fim_alert tests actual ingestion.

- 4.10.5 / inventory.users: HTTP 404: {"detail":"404: Not Found","title":"Not Found"}
- 4.10.5 / inventory.services: HTTP 404: {"detail":"404: Not Found","title":"Not Found"}
- 4.11.2 / inventory.users: HTTP 404: {"detail":"404: Not Found","title":"Not Found"}
- 4.11.2 / inventory.services: HTTP 404: {"detail":"404: Not Found","title":"Not Found"}
- 4.12.0 / inventory.users: HTTP 404: {"detail":"404: Not Found","title":"Not Found"}
- 4.12.0 / inventory.services: HTTP 404: {"detail":"404: Not Found","title":"Not Found"}
- 4.13.1 / inventory.users: HTTP 404: {"detail":"404: Not Found","title":"Not Found"}
- 4.13.1 / inventory.services: HTTP 404: {"detail":"404: Not Found","title":"Not Found"}
