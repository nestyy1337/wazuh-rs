# Compatibility notes

The typed manager methods target Wazuh 4.14.x. Their reference is the [4.14.8 OpenAPI specification](https://github.com/wazuh/wazuh/blob/v4.14.8/api/api/spec/spec.yaml), inspected on 2026-09-26. `check_compatibility()` reads the API root and rejects other version lines. It is explicit rather than an extra network call before every operation; the examples call it at startup. Raw requests remain available for callers handling other contracts themselves.

## Manager contracts

| Module | Routes | Response handling |
| --- | --- | --- |
| Authentication | `POST /security/user/authenticate` | JWT under `data.token`; concurrent callers share refresh |
| Agents | `/agents`, `/agents/restart` | Lists and mutations preserve affected/failed items; registration returns a secret key |
| Groups | `/groups`, `/agents/group`, `/agents/{id}/group/{group}` | Explicit group deletion and bulk membership targets; acknowledgment and batch responses differ |
| Configuration | `/manager/configuration`, `/manager/configuration/validation`, `/groups/{group}/configuration`, `/groups/{group}/files/agent.conf`, `/agents/{id}/config/{component}/{configuration}` | Raw full-file reads/writes, stored-manager validation, separate active-setting observation |
| Sync status | `/agents/{id}/group/is_sync` | Present but deprecated upstream; checksum comparison is stronger than cached group status after a write |
| Inventory | `/syscollector/{id}/{collection}` | Paged batches except OS/hardware, which reject pagination parameters |
| Collection health | `/agents/{id}/stats/{component}`, `/agents/{id}/daemons/stats`, `/manager/status`, `/manager/daemons/stats`, `/manager/logs` | Endpoint counters and collection intervals differ from manager per-agent metrics; failures and source timestamps are preserved |
| Cluster health | `/cluster/status`, `/cluster/nodes`, `/cluster/healthcheck`, `/cluster/{node}/status`, `/cluster/{node}/daemons/stats`, `/cluster/{node}/logs` | Cluster status is direct data; other operations retain batches and node synchronization details |
| File integrity | `/syscheck/{id}`, `/syscheck/{id}/last_scan`, `PUT /syscheck` | Inventory and scan-request results; completion requires later observation |
| Assessment | `/sca/{id}`, `/sca/{id}/checks/{policy}` | Preserve assessment results, scores, remediation and extra metadata |
| Detection | `/rules`, `/decoders`, `PUT /logtest` | Logtest returns a direct result and optional session token |
| Response | `PUT /active-response` | Explicit targets, configured command and arguments; batch is dispatch evidence |
| Content files | `/rules/files`, `/decoders/files`, `/lists/files` and individual-file routes | XML/CDB text, explicit overwrite, affected/failed items retained |
| Upgrades/tasks | `PUT /agents/upgrade`, `/agents/upgrade_result`, `/tasks/status` | Receipts and latest results are distinct; waits bind task and agent identity |
| Manager RBAC | `/security/users`, `/security/roles`, `/security/policies`, `/security/rules` and association routes | Separate writable bodies and read models; explicit nonempty ID lists |

API envelope error codes 1 and 2 can carry total/partial item failures. They remain inspectable batches rather than becoming either successful empty results or errors that discard successful items. Other nonzero codes become `Error::Api`; `raw_json` leaves envelope interpretation to the caller. HTTP errors remain `Error::Http` with an explicitly accessible body.

Manager IDs retain leading zeros. Agent status and assessment result strings are open values so new values remain visible. Known fields use typed models while unknown fields are retained. Service and user inventory uses the nested `service`/`process` and `user` objects in the 4.14.8 contract. Some optional values have inconsistent schema/examples across platforms, such as service `enabled` and process `args`; these remain JSON values rather than pretending the wire format is uniform.

## Management and transport limits

Group assignment defaults to additive membership. `assign_group_with_mode` and `assign_group_many_with_mode` accept `GroupAssignment::ReplaceAll`, which sends `force_single_group=true` and replaces all prior groups with the selected group. `GroupAssignment::Add` sends `false`. Both return the server's affected and failed items without waiting for delivery or activating configuration. The [4.14.8 assignment contract](https://github.com/wazuh/wazuh/blob/v4.14.8/api/api/spec/spec.yaml) defines the same flag for both routes.

Configuration replacements are whole-file writes, with no concurrency token or implicit restart. Raw manager configuration reads request `raw=true`; group reads use the `agent.conf` file route, not the parsed configuration route. Manager/content uploads use `application/octet-stream`, while shared-group XML uses `application/xml`. The SDK transmits the supplied bytes unchanged. Wazuh validates content and may normalize it before storage. Rule/decoder uploads can also validate against the current ruleset, so dependencies must exist before dependent rules are submitted.

`wait_for_synchronization` compares the endpoint-reported shared-file checksum with the current manager merged file. The fixture exposed that cached `group_config_status` can still say synced immediately after a new assignment, before its file arrives. A checksum match proves delivery of the current merged file, not activation. Use a separate active-settings observation after the explicit restart. The [4.14.8 checksum implementation](https://github.com/wazuh/wazuh/blob/v4.14.8/framework/wazuh/agent.py) remains available despite upstream deprecation.

Content directory selection applies only to individual rule/decoder operations; listing filters stay in `Query`. CDB file routes do not accept a directory. There is no invented generic import bundle, Elastic saved-object ID, optimistic-concurrency field or case/space model.

Upgrades require an explicit stable target version and explicit endpoint IDs. Custom WPK repositories and development versions use raw requests. Acceptance does not establish completion. `/agents/upgrade_result` returns latest results, whereas `wait_for_upgrade` looks up the submitted task ID and agent. Unknown statuses, missing identity and partial failures stop for inspection. Failed, cancelled and timed-out tasks are terminal `Ready` observations, not successful upgrades. The [task database implementation](https://github.com/wazuh/wazuh/blob/v4.14.8/src/wazuh_modules/wm_task_general.h) uses `agent_id` and `last_update_time`; the specification's older examples use `agent` and `update_time`. Both forms are retained by aliases. Task payload schemas in the published specification are weak; a schema-valid fixture alone cannot establish their semantics.

Manager RBAC does not configure indexer/OpenSearch security. Policy reads retain unmodeled fields, while writes submit only actions, resources and effect. Association changes are separate requests. Deleting built-in or referenced security objects is subject to server policy, not a client-side success assumption.

`IndexerClient::security()` administers native OpenSearch internal users, roles and role mappings separately. PUT methods replace writable configuration; read-only reserved/hidden flags and password hashes are excluded from write types. Index privileges support index patterns, actions, document filters, field filters and masked fields. The [OpenSearch 2.19 Security API](https://docs.opensearch.org/2.19/security/access-control/api/) defines these routes; its access control and reserved-resource errors remain visible. A separate route catalogue checks all 13 implemented indexer security methods and their offline test calls. This catalogue does not have manager-style schema fingerprints.

`configuration().reload_analysisd()`, `reload_cluster_analysisd(nodes)` and `ruleset_synchronization(nodes)` check the reported version before using the reviewed 4.13.x/4.14.x routes. Reload retains per-node receipts and failures and never falls back to restart. Uploads remain non-activating. A worker receipt can precede reload completion; synchronization covers custom ruleset files, not activation. Verify behavior through logtest or ingestion. Native hot reload drains intermediate analysis queues while switching rulesets. See the [pinned source research](native-workflows-research.md) for version availability and completion semantics.

Scoped request options share the JWT cache and pool, but not mutable option state. A raw response holds its in-flight permit through body consumption or drop. Overall deadlines include authentication locks, login/refresh, queueing, retries and lazy body reads. They do not preempt synchronous decoding. A page stream's relative operation timeout resets per page; use an absolute deadline to bound the whole stream.

HTTP errors retain status, headers, a bounded body excerpt and truncation/interruption flags. Successful-response size, body and decode failures retain HTTP metadata too. `Error::Decode` now wraps a redacted `DecodeError`; full serde diagnostics require explicit `details()` access. `Error::ResponseTooLarge` is now a structured variant. Exhaustive patterns written against the earlier experimental interface need updating. Explicit error bodies, headers and decode details may contain secrets even though ordinary formatting does not.

## Indexer contracts

Alert history and vulnerability state come from the indexer, with independent authentication and RBAC. Defaults are `wazuh-alerts-*` and `wazuh-states-vulnerabilities-*`; callers may choose narrower patterns. See Wazuh's [indexer API guide](https://documentation.wazuh.com/current/user-manual/indexer-api/index.html) and [vulnerability detection documentation](https://documentation.wazuh.com/current/user-manual/capabilities/vulnerability-detection/how-it-works.html).

Searches retain `_index`, `_id`, source extension fields, total-hit relation and shard metadata. An incomplete response is returned as evidence with its limitations rather than discarded. `is_complete` means no server timeout or failed shards; it does not mean all matching documents fit in the returned page. `is_truncated` describes an individual search page, not progress across a scroll.

Bulk iteration follows the [OpenSearch scroll contract](https://docs.opensearch.org/latest/api-reference/search-apis/scroll/). It uses a snapshot, defaults to `_doc` sorting, honors explicit sort options, adopts rotated cursor IDs and explicitly clears the cursor on exhaustion or `close`. Scroll advances are stateful and cannot be retried safely after an ambiguous failure. Malformed first pages trigger best-effort cleanup; malformed later pages retain the latest identifier for explicit cleanup. If cancellation or transport failure loses a cursor, server expiry is the fallback.

Fleet inventory uses five independently configurable patterns for packages, processes, services, users and browser extensions. Its nested indexer models are separate from manager syscollector models, whose field names and timestamps differ. The reference is Wazuh's pinned [4.14.8 inventory templates](https://github.com/wazuh/wazuh/tree/v4.14.8/src/wazuh_modules/inventory_harvester/indexer/template) and [harvester fixtures](https://github.com/wazuh/wazuh/tree/v4.14.8/src/wazuh_modules/inventory_harvester/qa/test_data/inventory). Those templates do not expose a universal collection timestamp. The SDK retains native dates and unknown fields without inventing freshness or event history. Deployments need inventory indexing enabled and suitable indexer permissions.

`SearchOptions` works across alerts, vulnerabilities and inventory. It provides field sorting, terms aggregations, fixed-interval date histograms and a DSL escape hatch for other aggregations. Responses preserve raw aggregations and offer typed decoding of named terms/histogram results. Terms results retain omitted-document counts and count error bounds; `is_exact()` is independent of search timeout/shard completeness. Aggregations and scroll exports are separate requests. Typed searches set `allow_no_indices=false` and `ignore_unavailable=false`, so absent data sources do not look like successful empty investigations. See the [OpenSearch terms contract](https://docs.opensearch.org/latest/aggregations/bucket/terms/).

The SDK does not assert a complete mapping for arbitrary Wazuh integrations. Built-in IP/user/hash filters cover common fields, and `filter` accepts a JSON query clause for deployment-specific mappings. There is no generic “successful response command” event guaranteed across all active-response scripts. `response_evidence` therefore requires the caller's evidence filter and reports matches without certifying execution or causality.

## Validation boundary

Local HTTP/TLS tests exercise the client's actual transport and public methods, including concurrent authentication, partial data and mutation failure paths. The separate container matrix runs 28 cases against pinned official manager/indexer images and an enrolled Linux agent. It tests known SCA results, FIM scan results and actual ingestion, response execution, agent/group operations, collection health, seeded indexer queries and SOC workflows. See the [testing policy and limitations](testing.md) and [CI reports](https://github.com/nestyy1337/wazuh-rs/actions/workflows/test.yml).

These observations do not establish Windows/macOS compatibility, arbitrary index mappings, production RBAC, CTI detection or cluster behavior. Historical rows do not broaden the explicit 4.14-only compatibility guard or promise fixes for older servers. The original ignored live test remains a read-only smoke test for an operator's existing deployment.
