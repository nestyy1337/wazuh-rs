# Wazuh compatibility

`ManagerClient::check_compatibility()` reads the API root and accepts stable versions from **4.10.5 through 4.14.x**. It checks the reported version, not every endpoint. Use `info()` to inspect other versions. Wazuh 5 and prereleases are outside the supported range.

| Manager versions | Tested versions on Linux | Version-specific operations |
| --- | --- | --- |
| 4.10.5 through 4.12.x | 4.10.5, 4.11.2, 4.12.0 | Core workflows. No native ruleset reload or extended manager inventory. |
| 4.13.x | 4.13.1 | Adds native `analysisd` reload. |
| 4.14.x | 4.14.11 | Adds manager inventory for local groups, users, services and browser extensions. |

Older managers return HTTP 404 for missing inventory routes. The client checks the version before native ruleset reload and synchronization. For endpoints without a typed method, `raw_json` leaves the manager's JSON `error` code for you to check. See [testing](testing.md) for coverage and limitations.

## Requests and failures

Manager and indexer clients have separate credentials and connection pools. Clones share their client's pool and, for manager credentials, its JWT cache. `ManagerAuth::run_as` logs in on behalf of someone else, so use one client per represented user. If you provide a bearer token, you must replace it when it expires.

Both clients use rustls. The tested AWS-LC defaults prefer hybrid `X25519MLKEM768` key exchange with TLS 1.3, but allow classical key exchange and TLS 1.2. The server and any rustls crypto provider installed by your application affect what gets negotiated. Hybrid key exchange does not imply post-quantum certificate authentication.

- Both clients require HTTPS by default, reject credentials in URLs and disable redirects. Add a private CA with `ConnectionOptions::root_certificate_pem` rather than disabling verification.
- Defaults per client are 16 concurrent attempts, 8 MiB per response, a 5-second connect timeout and a 30-second request timeout. Consume or drop raw responses to release their permits. `RequestOptions::operation_timeout` also covers queueing, authentication, retries and body reads. Use an absolute `deadline` to bound multiple pages.
- Operations on `AgentTargets` ask the manager to wait for completion, so a large dispatch is limited by the client's timeouts and not by the manager's 10 seconds. A cluster still ends requests that it forwards to another node after 200 seconds. Raise `RequestOptions::request_timeout` for many agents.
- Retryable reads get up to two retries by default. Advancing an indexer scroll is not retryable, not even as a raw GET. Writes are never retried on transport errors, timeouts or transient server errors. With manager credentials, an explicit HTTP 401 can trigger one replay with a fresh JWT, including for writes.
- `Error::Transport` distinguishes a request known not to have been sent from uncertain delivery. For uncertain writes, read back the state before deciding whether to retry. Error bodies, headers and decode details may contain secrets even when the displayed error does not.

Enable the optional `tracing` feature to record route templates, request IDs, attempts, status and timing without credentials, headers or bodies.

## Manager results

A successful HTTP request can still return a `Batch` with failed items. Check `is_success()` or use `into_result()` if you can discard partial successes. `pages()` yields a failed batch once and stops. `items()` yields its successful items first, then `Error::PartialBatch`. Read the stream to the end to detect errors, including `Error::PageLimit` when a page cap cuts the traversal short.

| Operation | What to verify |
| --- | --- |
| Group assignment | `assign_group` and `assign_group_many` keep existing memberships. `GroupAssignment::ReplaceAll` removes them, including `default`. Check delivery with `wait_for_synchronization`, which compares shared-file checksums. Cached `group_config_status` can lag. |
| Configuration and content | Uploads replace whole files without a concurrency check. The manager may normalize XML. Validate stored configuration, then check activation and ingestion separately. |
| Ruleset reload | `reload_cluster_analysisd` requires named nodes. Use `reload_all_analysisd` for all visible nodes. Check per-node failures and `ReloadReceipt::warnings` for skipped rules. Workers reload asynchronously. File synchronization alone does not prove activation. |
| Restart | `restart_manager` reaches the node that answers. On a cluster, name the nodes with `restart_nodes`. A receipt means the restart was accepted. The API then goes down, so poll `info` and compare `active_manager` or `active_node` with the stored file. |
| Scan or active response | A receipt confirms acceptance. Compare scan times with a pre-dispatch baseline. For responses, choose an evidence filter specific to your deployment. A matching alert alone cannot establish causation. |
| Upgrade | `upgrades().results()` reports the latest result. Use `tasks().wait_for_upgrade` to track the submitted task and agent. `WaitOutcome::Ready` includes terminal failures, so inspect the status. |
| Permissions | Manager RBAC and native indexer security are independent. Role and mapping edits replace their definitions and can overwrite concurrent updates. |

## Indexer results

Alerts are event history. Inventory and vulnerabilities are stored state. A package installation date, process start time or last login does not tell you when the agent collected the record. Check source timestamps before treating a triage report as current.

- `is_complete()` checks for timeouts and failed shards. `has_more(offset)` accounts for earlier pages. Missing indices and permission errors are errors, not empty results.
- Offset plus page size cannot exceed 10,000. For deeper searches, use a stable sort with a unique tie-breaker and pass the last hit's `sort` values to `SearchOptions::search_after`. Neither method gives a snapshot.
- For a snapshot, use a scroll. Exhaustion closes the cursor. Call `close().await` on early exit or error. Dropping it leaves the server context until expiry. A failed advance ends iteration because replay could skip a page.
- Run aggregations separately from scrolls. A complete search can still omit terms or report approximate counts. Check `TermsAggregation::is_complete()` before relying on every bucket and count.

Alert hunts find past events. To find endpoints that have an address or user now, use `InventoryQuery::indicator`. Wazuh does not index the current state of monitored files, so look up a file hash per agent with `Fim::files`. In port documents `source` is always the endpoint's own side.

For deployment-specific fields, pass a query clause to `filter`. Built-in indicator filters cover common mappings only. Inventory requires native indexing and permission to read the corresponding indices.
