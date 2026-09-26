# Compatibility notes

The typed manager methods target Wazuh 4.14.x. Their reference is the [4.14.8 OpenAPI specification](https://github.com/wazuh/wazuh/blob/v4.14.8/api/api/spec/spec.yaml), inspected on 2026-09-26. `check_compatibility()` reads the API root and rejects other version lines. It is explicit rather than an extra network call before every operation; the examples call it at startup. Raw requests remain available for callers handling other contracts themselves.

## Manager contracts

| Module | Routes | Response handling |
| --- | --- | --- |
| Authentication | `POST /security/user/authenticate` | JWT under `data.token`; concurrent callers share refresh |
| Agents | `/agents`, `/agents/restart` | Lists and mutations preserve affected/failed items; registration returns a secret key |
| Groups | `/groups`, `/agents/{id}/group/{group}` | Create/remove-membership acknowledgments differ from assignment batches |
| Configuration | `/groups/{group}/configuration`, `/agents/{id}/config/{component}/{configuration}` | Group configuration is a batch; active configuration is a direct object under `data` |
| Sync status | `/agents/{id}/group/is_sync` | Present but deprecated upstream; prefer the agent's `group_config_status` when available |
| Inventory | `/syscollector/{id}/{collection}` | Paged batches except OS/hardware, which reject pagination parameters |
| File integrity | `/syscheck/{id}`, `/syscheck/{id}/last_scan`, `PUT /syscheck` | Inventory and scan-request results; completion requires later observation |
| Assessment | `/sca/{id}`, `/sca/{id}/checks/{policy}` | Preserve assessment results, scores, remediation and extra metadata |
| Detection | `/rules`, `/decoders`, `PUT /logtest` | Logtest returns a direct result and optional session token |
| Response | `PUT /active-response` | Explicit targets, configured command and arguments; batch is dispatch evidence |

API envelope error codes 1 and 2 can carry total/partial item failures. They remain inspectable batches rather than becoming either successful empty results or errors that discard successful items. Other nonzero codes become `Error::Api`; `raw_json` leaves envelope interpretation to the caller. HTTP errors remain `Error::Http` with an explicitly accessible body.

Manager IDs retain leading zeros. Agent status and assessment result strings are open values so new values remain visible. Known fields use typed models while unknown fields are retained. Service and user inventory uses the nested `service`/`process` and `user` objects in the 4.14.8 contract. Some optional values have inconsistent schema/examples across platforms, such as service `enabled` and process `args`; these remain JSON values rather than pretending the wire format is uniform.

## Indexer contracts

Alert history and vulnerability state come from the indexer, with independent authentication and RBAC. Defaults are `wazuh-alerts-*` and `wazuh-states-vulnerabilities-*`; callers may choose narrower patterns. See Wazuh's [indexer API guide](https://documentation.wazuh.com/current/user-manual/indexer-api/index.html) and [vulnerability detection documentation](https://documentation.wazuh.com/current/user-manual/capabilities/vulnerability-detection/how-it-works.html).

Searches retain `_index`, `_id`, source extension fields, total-hit relation and shard metadata. An incomplete response is returned as evidence with its limitations rather than discarded. `is_complete` means no server timeout or failed shards; it does not mean all matching documents fit in the returned page. `is_truncated` describes an individual search page, not progress across a scroll.

Bulk iteration follows the [OpenSearch scroll contract](https://docs.opensearch.org/latest/api-reference/search-apis/scroll/). It uses a snapshot with `_doc` sorting, adopts rotated cursor IDs and explicitly clears the cursor on exhaustion or `close`. Scroll advances are stateful and cannot be retried safely after an ambiguous failure. Malformed first pages trigger best-effort cleanup; malformed later pages retain the latest identifier for explicit cleanup. If cancellation or transport failure loses a cursor, server expiry is the fallback.

The SDK does not assert a complete mapping for arbitrary Wazuh integrations. Built-in IP/user/hash filters cover common fields, and `filter` accepts a JSON query clause for deployment-specific mappings. There is no generic “successful response command” event guaranteed across all active-response scripts. `response_evidence` therefore requires the caller's evidence filter and reports matches without certifying execution or causality.

## Validation boundary

Local HTTP/TLS tests exercise the client's actual transport and public methods, including concurrent authentication, partial data and mutation failure paths. The separate container matrix runs 19 cases against pinned official manager/indexer images and an enrolled Linux agent. It tests known SCA results, FIM scan results and actual ingestion, response execution, agent/group operations, seeded indexer queries and SOC workflows. See the [testing policy and limitations](testing.md) and [CI reports](https://github.com/nestyy1337/wazuh-rs/actions/workflows/test.yml).

These observations do not establish Windows/macOS compatibility, arbitrary index mappings, production RBAC, CTI detection or cluster behavior. Historical rows do not broaden the explicit 4.14-only compatibility guard or promise fixes for older servers. The original ignored live test remains a read-only smoke test for an operator's existing deployment.
