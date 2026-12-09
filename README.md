# wazuh-rs

Async Rust client for Wazuh agent management and SOC investigations. All network operations use Tokio; there is no blocking client or sync feature.

The first implementation targets the Wazuh **4.14.x** manager API, using the **4.14.11** specification, and Wazuh indexer alert/vulnerability searches. It has local HTTP/TLS tests and a compatibility suite against real manager, indexer and Linux agent containers. The public interface is still experimental: 0.x minor releases can contain breaking changes.

[Compatibility CI](https://github.com/nestyy1337/wazuh-rs/actions/workflows/test.yml) runs the same suite against pinned 4.10.5, 4.11.2, 4.12.0, 4.13.1 and 4.14.11 environments. Historical results are observations, with no maintenance or backport promise. See the [recorded matrix](https://github.com/nestyy1337/wazuh-rs/blob/main/docs/compatibility-matrix.md) and [testing policy and suite audit](https://github.com/nestyy1337/wazuh-rs/blob/main/docs/testing.md).

## Implemented scope

| Area | Operations |
| --- | --- |
| Agent management | List/filter/page agents, inspect status, register, retrieve enrollment keys, remove, restart, list/create groups, delete groups, add or replace memberships, inspect group/active configuration and synchronization |
| Endpoint inventory | OS, hardware, packages, processes, ports, network interfaces/addresses/protocols, services, users, groups, browser extensions, Windows hotfixes |
| Collection health | Endpoint send/buffer counters, logcollector events/drops, manager and per-agent daemon metrics, manager/node status and logs, cluster nodes and synchronization health |
| File integrity | Query current file records and last scan, request a scan, search indexed change events |
| Configuration assessment | Policies, scores, checks, failed findings and remediation |
| Detection | Rules, decoders, logtest session reuse and closure; custom rule builders; rule/decoder/CDB file list, raw or parsed reads, upload and delete |
| Configuration | Full manager/shared-group configuration reads and replacement, manager validation, explicit analysisd reload, cluster ruleset synchronization and active-setting waits |
| Upgrades and tasks | Explicit-version upgrades, custom repositories and manager-local WPK sources, latest results, task lists and receipt-bound completion waits |
| Manager RBAC | Users, roles, policies, mapping rules, current identity and privilege discovery |
| Indexer security | Native users, roles, index privileges and role mappings |
| Rootcheck and ATT&CK | Findings, scan receipts, timestamps and typed MITRE catalog reads |
| Security searches | Alerts by agent, time, level, rule, MITRE technique or indicator; vulnerability state by agent, CVE, severity or package |
| Fleet inventory searches | Packages, processes, services, users and browser extensions by agent/name or query DSL; shared sorting, terms/date aggregations and snapshot scrolls |
| Response | Dispatch an existing configured active-response command to explicit agents and search subsequent candidate evidence |
| SOC workflows | Bounded endpoint triage and indicator/CVE hunts with evidence grouped by deployment and agent |

`ManagerClient` and `IndexerClient` have independent URLs, credentials, TLS settings and connection limits. `SocClient` composes them. Unknown response fields are retained in `extra` maps, and both clients expose `raw_json` and bounded raw response readers for endpoints without typed methods. Adding coverage does not require redesigning authentication or introducing a second client stack.

`manager.health()` reads collection health. `agent_stats(&agent)` reports endpoint send/buffer counters; `logcollector_stats(&agent)` includes per-file events and target drops. `agent_daemon_stats(&agent, &[])` reports the manager's processing of that agent's traffic. Manager/node daemon metrics retain nested counters and queues without assuming that all versions expose the same fields. Counters may reset on restart; a connected agent or running daemon does not prove that expected events reached the indexer. Cluster errors and batch failures remain visible. Manager/node log queries cover only Wazuh's last 2000 log entries.

## Use it

```toml
[dependencies]
wazuh-rs = "0.1"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

```rust,no_run
use wazuh_rs::{AgentId, ManagerAuth, ManagerClient, Query};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let manager = ManagerClient::new(
        std::env::var("WAZUH_API_URL")?,
        ManagerAuth::credentials(
            std::env::var("WAZUH_API_USER")?,
            std::env::var("WAZUH_API_PASSWORD")?,
        ),
    )?;
    manager.check_compatibility().await?;

    let agents = manager.agents().list(&Query::new().filter("status", "active")).await?;
    if !agents.is_success() {
        return Err("manager reported item failures".into());
    }
    for agent in agents.affected_items {
        println!("{} {:?}", agent.id, agent.name);
    }

    let packages = manager.inventory()
        .packages(&AgentId::new("001")?, &Query::new().limit(100)).await?;
    println!("{} packages returned; more: {}", packages.affected_items.len(), packages.has_more(0));
    Ok(())
}
```

For a private CA, construct with `ManagerClient::builder(url, auth).connection(ConnectionOptions::default().root_certificate_pem(pem_bytes)).build()?`. PEM bundles are accepted. Indexer construction uses the same connection options and `IndexerAuth::basic` or `IndexerAuth::bearer`.

Agent, group, inventory, FIM, SCA, detection-content, task and RBAC lists return `pagination::Pages` streams from their `pages` or `*_pages` methods. Call `.max_pages(n)` to cap page requests. If more results remain, the stream yields `Error::PageLimit` rather than silently truncating. Partial batches are yielded once and stop iteration. `Batch::has_more(offset)` also supports manual pagination. Offset pagination is not a snapshot if the underlying inventory changes.

`Pages::items()` flattens any page stream, keeping its filters and page bound: `agents().pages(query).max_pages(10).items()`. It yields affected items from a partial batch, then returns `Error::PartialBatch` with the API code, failed items and message before stopping. Consume the stream through its end to establish a complete traversal; use pages to inspect successful and failed items together.

`agents().get(id)` still reads the full agent record. For a lightweight identity check, use `agents().identity(id)`, which selects `id,name,status`. Use `agents().get_with_query(id, &Query::new().select("id,name,status").limit(1))` for a custom projection. Agent projections must include `id`.

Indexer searches return a bounded page. Check both `SearchResponse::is_complete()` (no timeout or failed shards) and `is_truncated()` (more hits or an inexact total). For exports, use `scroll_alerts`, `scroll_vulnerabilities` or `scroll_inventory`, then `next_page().await`. Scrolls default to `_doc` order and honor explicit sorting in `SearchOptions`. Exhaustion closes the cursor; call `close().await` when stopping early or after an error. Dropping a cursor cannot perform async cleanup, so its server context remains until its configured lifetime expires, at most five minutes. A failed advance stops the cursor and is never automatically replayed. Missing index patterns and permission errors remain errors.

For offset pages, use `SearchOptions::new().from(offset)` and `response.has_more(offset)`. Offset plus page size must stay within 10,000 hits. To page further, or to follow new alerts, sort on `timestamp` then the unique `id` and pass the last hit's `sort` values to `SearchOptions::search_after`; scrolls also read deeper but hold a server context. These pages are not a snapshot: alerts can be indexed a few seconds after their timestamp, so a follower should re-read a short overlap and skip document IDs it has seen.

Fleet searches use `InventoryQuery::new(InventoryKind::Packages).name("openssl")` with `indexer.search_inventory(&query).await`. Defaults select each kind's `wazuh-states-inventory-…-*` indices; `IndexerBuilder::inventory_indices(kind, pattern)` selects a deployment-specific pattern. These are stored state documents. Stock 4.14 mappings have no universal collection timestamp. Package installation, process start and last login times retain their original meaning, and extension fields retain any custom collection metadata.

All three query types accept `.options(SearchOptions::new().sort("FIELD", SortOrder::Desc).aggregate("agents", Aggregation::terms("agent.id", 100)))`. Use a mapped keyword/date/numeric field for sorting or aggregation. `Aggregation::date_histogram("timestamp", "1h")` builds an alert timeline, and `Aggregation::date_histogram_over("timestamp", "1h", &range)` keeps empty intervals so gaps show. A sort replaces the query's default order (alerts are newest first); `Aggregation::terms("rule.id", 10).with("description", Aggregation::terms("rule.description", 1))` nests an aggregation in each bucket, decoded with `bucket.aggregation::<TermsAggregation>("description")`; `Aggregation::Raw` covers other indexer DSL. Decode named results using `response.aggregation::<TermsAggregation>("agents")`. `TermsAggregation::has_more_values()` reports a top-N that left values out, `counts_exact()` reports count error bounds, and `is_complete()` requires both; check it as well as response completeness when an omitted agent matters. Bucket counts describe documents, not distinct hosts. `aggregations_only()` requests no hits; aggregations must run separately from scroll exports. `HuntQuery::Inventory(query)` groups bounded inventory evidence by deployment and endpoint.

## Raw requests and management workflows

`with_request_options` creates a scoped clone that shares authentication and connection limits, without changing other clones. `RequestOptions::operation_timeout` covers queueing, login, refresh, retry sleeps and body reads for each request. An absolute `deadline` also bounds multiple requests. `request_timeout` controls individual attempts. Neither can preempt synchronous JSON decoding. `ConnectionOptions::proxy` and `no_proxy` select explicit routing; the default follows the HTTP client's system proxy settings.

```rust,no_run
use std::time::Duration;
use wazuh_rs::{ManagerClient, Method, RequestOptions, content::ContentKind};

async fn read_rule(manager: &ManagerClient) -> wazuh_rs::Result<String> {
    let bounded = manager.with_request_options(
        RequestOptions::new().operation_timeout(Duration::from_secs(10))
    );
    bounded.content(ContentKind::Rules).read("local_rules.xml").await
}

async fn read_raw(manager: &ManagerClient) -> wazuh_rs::Result<Vec<u8>> {
    let response = manager.raw(Method::GET, &["rules", "files", "local_rules.xml"],
        &[("raw".into(), "true".into())], None).await?;
    response.bytes().await
}
```

`raw` exposes headers before reading. `bytes`, `text`, `json` and `bytes_stream` enforce response limits and return errors for unsuccessful HTTP status codes. Consume or drop the response to release its connection permit. `RequestBody::Bytes` supports XML/text uploads with an explicit content type. `raw_json` reads the whole body as JSON.

Configuration and content uploads submit complete files. Overwrite is explicit for content files; there is no atomic read-modify-write protection or automatic restart. The SDK preserves outgoing bytes, but the server may normalize stored XML. Validate, activate and check ingestion separately. `WaitOutcome::Ready` means an observation met its completion condition, not that an upgrade succeeded. Inspect task status and batch failures. Scan waits require a baseline captured before dispatch; active-configuration waits compare the complete returned object. Neither proves causality. See [management contracts](https://github.com/nestyy1337/wazuh-rs/blob/main/docs/compatibility.md).

`assign_group` and `assign_group_many` retain existing memberships. Their `*_with_mode` variants accept `agents::GroupAssignment::Add` or `ReplaceAll`. Replacement removes every previous group, including `default`. Inspect batch failures, then call `configuration().wait_for_synchronization` to observe delivery of the new shared configuration. Assignment does not wait or restart the endpoint.

`RequestOptions::observe_responses` exposes status and headers from successful named calls, authentication and retries on a scoped client. Each event carries an operation ID, request ID, method, attempt and a constant route template. The callback controls retention and should return promptly. `Error::Http::body_error` retains the cause of an interrupted error-body read, including deadline or network errors.

The optional `tracing` feature records route templates, operation/request IDs, methods, attempts, status, timing and body-failure metadata. Dispatch and body events share these IDs. URLs, dynamic path identifiers, queries, headers, bodies and credentials remain absent from ordinary traces.

Manager policies and mapping rules have `edit()` helpers that bind their IDs and retain the submitted policy/rule object. Change selected policy fields or replace its definition, then call `security().edit_policy(&edit)` or `edit_mapping_rule(&edit)`. Indexer roles, mappings and internal users retrieved through named or collection reads also bind their names; mutate the edit's `definition` and submit with `edit_role`, `edit_role_mapping` or `edit_user`. A user edit keeps the stored password unless `UserEdit::password` replaces it. Indexer edits keep descriptions and permission extensions and exclude read-only flags such as `reserved`. Extension fields cannot repeat modeled permission fields. These are full replacements without atomic concurrency checks; concurrent writers can overwrite one another.

`LogtestResult::typed_output()` decodes matched rule IDs, levels, firing counts and decoder names while retaining unmodeled fields and the original output. Numeric and string rule IDs are accepted. Missing/null decoders and the documented `"None"` value mean no decoder. Typed output Debug omits event data.

`rule_authoring` builds new custom rule files with explicit regex engines, negation, decoder selection, parent IDs, dynamic fields, program/location patterns, groups and CDB key lookups. It restricts new IDs to the recommended 100000..=120000 range, accepts levels 0..=16, detects duplicate IDs within the file and requires local parents before children. Existing XML editing and correlation rules are outside this builder's scope.

```rust,no_run
use wazuh_rs::{ManagerClient, content::ContentKind,
    rule_authoring::{CustomRule, Pattern, RegexType, RuleFile}};

async fn upload_rule(manager: &ManagerClient) -> Result<(), Box<dyn std::error::Error>> {
    let xml = RuleFile::new("custom_json")
        .rule(CustomRule::new(110001, 5, "Known JSON event.")
            .decoded_as("json")
            .field("event.kind", Pattern::new("^known-event$", RegexType::Pcre2)))
        .to_xml()?;
    let receipt = manager.content(ContentKind::Rules)
        .directory("etc/rules")
        .put("custom_json.xml", &xml, false).await?;
    if !receipt.is_success() {
        return Err("rule upload had item failures".into());
    }
    Ok(())
}
```

Validation follows the pinned [Wazuh rule loader](https://github.com/wazuh/wazuh/blob/v4.14.8/src/analysisd/rules.c) and [XML parser](https://github.com/wazuh/wazuh/blob/v4.14.8/src/os_xml/os_xml.c). That parser leaves XML entities unchanged, so the builder rejects `<` and `&` rather than silently changing patterns. It also rejects invalid XML characters, text of 20480 bytes or more, trailing odd backslashes and unsafe names/list paths. Regex syntax, installed decoder/list/parent references and ID collisions with other files require server validation. Upload does not activate rules. Validate the manager configuration, explicitly reload where supported, then use logtest and ingestion evidence to check the result.

Decode errors retain up to 16 KiB of original response bytes through `DecodeError::body_excerpt()` and report truncation. Explicit access can expose secrets or event data; ordinary diagnostics and error chains omit these bytes. Wazuh envelope errors also retain HTTP status and headers. Malformed HTTP response envelopes use `Error::ResponseProtocol`. Error struct variants are non-exhaustive, so patterns need `..`.

## Runnable examples

The examples use these environment variables. Supply secrets through your own environment/secret manager; no configuration file is loaded automatically.

| Variable | Purpose |
| --- | --- |
| `WAZUH_API_URL` | Manager HTTPS URL, usually port 55000 |
| `WAZUH_API_USER`, `WAZUH_API_PASSWORD` | Manager credentials; alternatively set `WAZUH_API_TOKEN` |
| `WAZUH_INDEXER_URL` | Indexer HTTPS URL, usually port 9200 |
| `WAZUH_INDEXER_USER`, `WAZUH_INDEXER_PASSWORD` | Indexer credentials; alternatively set `WAZUH_INDEXER_TOKEN` |
| `WAZUH_API_CA`, `WAZUH_INDEXER_CA` | Optional paths to PEM CA bundles |
| `WAZUH_DEPLOYMENT` | Report label, defaults to `default` |
| `WAZUH_ALERT_INDICES` | Optional alert pattern, defaults to `wazuh-alerts-*` |
| `WAZUH_VULNERABILITY_INDICES` | Optional vulnerability pattern, defaults to `wazuh-states-vulnerabilities-*` |

```sh
nix develop -c cargo run --example triage_agent -- 001
nix develop -c cargo run --example hunt_indicator -- ip 192.0.2.10
nix develop -c cargo run --example hunt_indicator -- cve CVE-2026-12345
nix develop -c cargo run --example collection_health -- 001
nix develop -c cargo run --example hunt_inventory -- packages openssl
```

`collection_health` needs only manager credentials; `hunt_inventory` needs only indexer credentials. Both are read-only.

`transfer_content` uploads one explicit custom file to another manager and reads it back, including after a lost receipt. The source uses `WAZUH_API_*`; the target uses `WAZUH_TARGET_API_URL` and corresponding `USER`, `PASSWORD`, `TOKEN` and `CA` variables. Overwrite requires `--overwrite`; optional `--directory etc/rules` or `etc/decoders` applies to both managers. The example sends one upload and never reloads or restarts either manager:

```sh
nix develop -c cargo run --example transfer_content -- rules custom.xml --directory etc/rules
```

It reports the upload and read-back outcomes separately. Matching stored bytes establish current state, not causality or activation. Different XML bytes may reflect server normalization and require inspection. Missing receipts, item failures and failed read-back remain failures even when stored bytes match; the upload is never replayed to conceal them.

Triage collects inventory, failed SCA checks, recent high-level alerts, FIM state/events and current vulnerabilities. It retains successful sections when another source fails. Each section records retrieval time and whether it was limited; source scan timestamps are retained. The default reads up to 100 items per section and checks at most 20 policies. A successful retrieval does not make stale inventory current. The report's time range applies to alert searches; inventory and vulnerabilities describe the available current state.

Triage requests agent identity with only `id,name,status`. Vulnerabilities sort Critical, High, Medium and Low before unknown severities, then by descending `vulnerability.score.base`, with missing scores last within each severity. CVE and package fields break ties. Severity weights use the indexer's [function score query](https://docs.opensearch.org/latest/query-dsl/compound/function-score/); field names follow the [pinned Wazuh mapping](https://github.com/wazuh/wazuh/blob/v4.14.8/src/wazuh_modules/vulnerability_scanner/indexer/template/index-template.json). `VulnerabilityQuery::priority_order()` also exposes this order for direct searches.

Use `TriageOptions::new(time).section_page(TriageSection::Vulnerabilities, 100, 100)` to select a different page of one collection. `policy_checks_page("POLICY_ID", 100, 100)` pages a policy's failed checks separately. Other collections keep their existing pages; each triage call retrieves all sections again. Available collection sections include `pagination.offset`, `limit` and `has_more`. Advance by `offset + limit` while `has_more` is true. The policy must be present in the selected policy-list page and within `max_policies` for its checks to be requested. `limited` remains true when earlier items were skipped, later items remain, or the source is incomplete. Indexer sections obey the same 10,000-hit window as direct searches.

Unavailable sections retain the original error through `section.source_error()`. Serialized `diagnostics` include error kind, HTTP status, Wazuh code, known timeout indicators, delivery uncertainty, retry delay, body completeness and nested body-read causes when available. Response bodies, headers and arbitrary server messages stay out of report diagnostics and ordinary Debug output. Inspect the original error explicitly to read those values. Construct triage options with `TriageOptions::new`.

The hunt example reads up to 100 matching documents and adds triage for up to three matched agents. Hits retain their index, document ID and additional source fields. Built-in indicator fields cover common Wazuh mappings; custom decoders may require a query DSL filter. The deployment label is provenance, not a server-side access filter: use credentials and index patterns scoped to the corresponding deployment.

The response example **executes a manager mutation**. `CONFIGURED_COMMAND` must already exist in your manager/agent configuration. The evidence filter must match events your deployment actually emits:

```sh
nix develop -c cargo run --example run_response -- \
  001 CONFIGURED_COMMAND '{"term":{"rule.groups":"active_response"}}'
```

It prints the dispatch receipt, then checks for candidate alerts for about 30 seconds plus request time. Matching alerts do not prove causation or successful execution; no matching alert leaves the outcome unknown. Command arguments are passed as separate strings. The typed interface accepts configured response names, not arbitrary shell scripts. Remote execution also depends on Wazuh configuration and the authenticated user's permissions.

## Failure and security behavior

- HTTPS and certificate/hostname verification are required by default. Private CAs are supported. Redirects are disabled, and URLs cannot embed credentials. Plain HTTP requires explicit `allow_http(true)` for local test environments.
- Cloned manager clients share a JWT cache. Credential authentication refreshes near expiry or once after an explicit 401. A supplied bearer token is caller-managed. Manager and indexer credentials are never exchanged.
- Read requests retry transient connect/timeout failures and HTTP 429/502/503/504, by default twice. Bounded backoff honors `Retry-After` values up to five seconds; longer or invalid values return the response to the caller. Each HTTP attempt has a 30-second timeout and a five-second connect timeout by default.
- Mutations are not replayed after timeouts, connection errors or transient HTTP errors. Manager credential refresh may replay once after an explicit 401. `Error::Transport` distinguishes requests known not to have been sent from unknown delivery. Cancellation or any error after dispatch is not proof that an operation did not run.
- Each client allows at most 16 in-flight HTTP attempts and eight MiB per response by default. Limits are configurable; large investigations should page results. There is no hidden background task or runtime.
- Wazuh HTTP 200 responses can contain partial or total item failures. Typed batch methods preserve these and callers must inspect `Batch::is_success()` and `failed_items`. Auth/transport errors do not become empty successful results. Indexer timeout and shard-failure metadata remain visible.
- Mutation target lists must be explicit and nonempty. Endpoint mutations reject manager ID `000`. Scan and response receipts report requests accepted by Wazuh, not completion on the endpoint.
- Passwords, tokens and registration keys have redacted debug output. Error formatting and ordinary decode-error source chains omit server bodies, and logtest debug output omits data that can repeat the session token. Raw responses, explicit error details and event reports can contain sensitive data; callers control their storage and logging. `SecretString` zeroizes its owned allocation on drop; cached headers and HTTP/JSON buffers are not guaranteed to be zeroized.

## Verification and remaining work

```sh
nix develop -c cargo fmt --all -- --check
nix develop -c cargo clippy --locked --all-targets --all-features -- -D warnings
nix develop -c cargo test --locked --all-targets --all-features
nix develop -c cargo test --doc
RUSTDOCFLAGS='-D warnings' nix develop -c cargo doc --no-deps --all-features
nix develop -c cargo deny check
nix develop -c cargo package --locked
nix develop -c uv run ci/check-contracts.py --self-test
```

Tests run real async HTTP requests against local fixture servers and verify authentication, retries, mutation ambiguity, response limits, path handling, partial batches, pagination, cursor cleanup, nested inventory, evidence provenance and degraded triage. A local TLS server exercises CA trust and hostname verification. Retained JSON contract fixtures are schema-validated against the [pinned Wazuh specification](https://github.com/wazuh/wazuh/blob/v4.14.8/api/api/spec/spec.yaml); these tests do not establish deployed interoperability.

With a disposable Wazuh deployment configured through the variables above, select a known agent and run the opt-in read-only smoke test:

```sh
WAZUH_TEST_AGENT=001 nix develop -c cargo test --test live -- --ignored
```

The container matrix exercises enrollment, group changes, restricted manager/indexer identities, typed ruleset activation, native package and synthetic-feed vulnerability ingestion, SCA results, FIM scan results and ingestion, endpoint command execution, seeded searches and SOC workflows. Its observations apply to the pinned Linux environments and stated assertions. Windows/macOS inventory, production RBAC and mappings, multi-node cluster behavior, the public CTI service, automatic agent reloads and large datasets still need validation. The standalone examples compile but are not executed by the matrix.

Remaining typed coverage includes additional inventory sources and the rest of the manager administration API. The [contract inventory](https://github.com/nestyy1337/wazuh-rs/blob/main/ci/contracts.json) maps 109 of 182 manager operations to Rust methods and named offline tests. The checker verifies routes and test calls; this measures endpoint breadth, not complete contracts. Only the Linux 4.13.1 to current-target agent upgrade is validated; other upgrade paths and platforms still need deployed validation. Wazuh 5 requires a separate compatibility assessment. No plugin architecture, blocking client, endpoint daemon or copied upstream implementation is included.

See [compatibility notes](https://github.com/nestyy1337/wazuh-rs/blob/main/docs/compatibility.md) for contract decisions. The earlier [endpoint-agent feasibility study](https://github.com/nestyy1337/wazuh-rs/blob/main/docs/feasibility.md) is retained as historical research; it describes a different implementation from this API client.
