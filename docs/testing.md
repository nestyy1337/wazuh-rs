# Testing and compatibility observations

Maintain one async crate with Rust API versioning independent of Wazuh versions. The current required target is 4.14.8. Historical rows measure which operations work; they are not supported release branches or promises to fix old Wazuh versions. The [recorded matrix](compatibility-matrix.md) contains the reviewed baseline and its CI provenance.

The expanded suite passed on 2026-10-02 at code commit `621d8800fd12946aa51911d0c159a2a196eb9e35`, suite revision 2. [Run 36991296945 and retained reports](https://github.com/nestyy1337/wazuh-rs/actions/runs/36991296945) contain 28 passing compatibility cases and seven passing native workflows on 4.14.8. Each historical row has 26 passes and two declared unavailable endpoints; all five reports confirm cleanup. The 77 offline tests, all-feature Rust 1.88 check, updated/direct-minimum dependency tests and macOS/Windows client jobs passed. The earlier baseline remains unchanged.

## Suite audit

The original 27 local tests cover transport and workflow behavior: coordinated JWT refresh, partial failures, mutation retry restrictions, pagination, response limits, TLS trust/hostname verification, scroll handling and degraded SOC reports. They use real HTTP sockets, but the responses are synthetic. Client code and fixtures can agree on an incorrect upstream contract. They cannot establish compatibility with any deployed version.

The local suite also covers health, inventory searches, raw readers, bounded error bodies, redacted decode source chains, queue/login/refresh/body deadlines, explicit proxies, tracing redaction, file/configuration writes, task identity, completion waits, bounded pages and RBAC request bodies. External-environment tests remain ignored by default and are invoked separately.

The original ignored live test is a read-only smoke test. It depends on external credentials and inventory, and accepts empty search results. It establishes reachability and some parsing, not the correctness of searches, scan completion or command execution. It remains available for an operator's existing deployment; it is not the matrix suite.

The matrix suite adds known data and observable outcomes. Its 28 cases run against a real manager, indexer and enrolled Linux agent. They cover pagination/filtering, registration/removal, groups/configuration, inventory, known SCA pass/fail results, a changed FIM hash after requesting a scan, logtest matching a fixture rule, and execution of a harmless response script. It also queries seeded alert/vulnerability documents, exhausts a scroll, exercises SOC workflows, and checks that an actual FIM modification reaches the ordinary alert index through Filebeat. Agent restart is tested as dispatch only.

Collection health tests verify that logcollector counts a newly written probe event, the endpoint reports sent messages, and the manager reports daemon metrics and logs. Wazuh publishes its first logcollector snapshot after the configured interval, 60 seconds by default. Before that, the API can return item error 1117. The fixture waits for this initial snapshot; the SDK does not retry or conceal that error. Cluster status is exercised against the standalone fixture; enabled-node synchronization responses and partial node failures use local HTTP fixtures. Real multi-node synchronization and failover remain untested.

Five inventory search cases seed known package/process/service/user/browser-extension documents into separate indexer indices. Each verifies name filtering, endpoint attribution, field/date ordering, terms results, scroll ordering and absence of unrelated hits. A sixth case verifies alert histograms, aggregation-only searches, vulnerability buckets and SOC inventory hunts. These seeded cases test the indexer query contract on every row. They do not prove that historical managers collect or ingest those inventory kinds; historical fixtures keep the inventory indexer connector disabled. The required 4.14.8 row separately exercises native package ingestion. The local suite also covers aggregate limits, unknown fields, invalid options, missing-index errors and index-pattern overrides.

Services may be empty in a container without systemd. Network port results may also be empty. Windows hotfixes, Windows/macOS collection, production RBAC layouts, cluster failover, version-changing upgrades, the public CTI service, large datasets and sustained load are not validated by this Linux fixture. Seeded vulnerability documents prove the query contract. The separate synthetic-feed case exercises the native scanner.

The fixture disables automatic agent reloads and waits for the shared command definition, executor socket and active-response configuration before testing one-shot dispatch. Wazuh 4.14 can keep an agent connected while replacing its executor during a reload; an accepted command in that interval need not execute. The first matrix run exposed this race. Automatic reload reliability is outside this suite, and the client must not retry an accepted action to conceal it. SCA readiness waits for the checks themselves because Wazuh sends a policy summary before its first check dump. [Agent reload sequence](https://github.com/wazuh/wazuh/blob/v4.14.8/src/client-agent/agentd.c), [command map refresh](https://github.com/wazuh/wazuh/blob/v4.14.8/src/os_execd/execd.c), [SCA first-scan delivery](https://github.com/wazuh/wazuh/blob/v4.14.8/src/wazuh_modules/wm_sca.c).

Registration/removal runs last because changing `client.keys` can reset a manager's cached agent cipher on older Wazuh versions. A [recorded run](https://github.com/nestyy1337/wazuh-rs/actions/runs/36239482603) reproduced authentication warnings and control-request timeouts on 4.10.5 and 4.12.0. Wazuh fixed the cipher preservation bug in 4.14.8. Separating these mutations gives repeatable endpoint observations; a historical passing row does not establish reliability when enrollment changes overlap endpoint operations. [Upstream fix and reproduction](https://github.com/wazuh/wazuh/pull/37524).

The expanded suite also observed a 4.11.2 active-response failure after its agent logged an unavailable response queue during startup. The queue's later existence did not repair agentd's failed initial connection. The SDK dispatch contract remains acceptance only, and the historical failure is retained in the [recorded matrix](compatibility-matrix.md). This startup observation is separate from the automatic reload and cipher-reload defects above; it is not hidden by retries or a refreshed passing baseline.

## Contract tracking and management validation

`ci/contracts.json` pins the 4.14.8 specification by URL and SHA256. It inventories all 182 published manager method/path pairs and maps 109 to Rust methods and named offline wire tests. `ci/api_coverage.py` parses Rust syntax, expands the local inventory/security method macros, follows single-method delegates and checks dispatch methods and path segments. It checks content-kind route selectors and constrained path values such as stats components. Each named, unignored wire test must await the mapped method through its accessor or a local alias; calls that only assert errors do not count. Authentication maps the internal token method to a credential-login test. Unknown source shapes fail for review. These checks establish route mappings and call presence; they do not audit every parameter combination or prove that every test branch executes. Raw escape hatches do not count. A separate reviewed catalogue, `ci/indexer-security-contracts.json`, verifies 13 native security routes and their offline test calls; it does not claim OpenAPI schema coverage.

```sh
nix develop -c uv run ci/check-contracts.py --self-test
nix develop -c uv run ci/check-contracts.py --spec /path/to/spec.yaml
nix develop -c uv run ci/check-contracts.py --list-missing
nix develop -c uv run ci/check-contracts.py --compare /path/to/candidate-spec.yaml
```

The checker resolves local references and fingerprints parameters, defaults, enums, nullability, request/response schemas and authentication definitions. It removes documentation, examples and vendor extensions from OpenAPI objects while preserving names in schema properties, headers and security maps, and preserving literal defaults and enum values. Regression tests cover collisions such as a response property named `description`, route changes and removed test calls. The default check verifies the exact pin; `--compare` reports added, removed and changed operations without changing it. Updating the pin requires explicit review and fingerprint regeneration. Correcting normalization changed 13 recorded fingerprints without changing the specification pin or operation inventory; earlier live observations remain valid.

Both validators discover every `tests/fixtures/contracts/*.json` file in sorted order. Rust rejects unhandled method/path pairs and checks the exact request body and query before decoding the response; adding a fixture cannot silently skip its wire test. The six retained fixtures include additive and replacing bulk group assignments. OpenAPI 3.0 validation checks eight request/response bodies and twelve query fields. Other synthetic fixtures are not all automatically schema-validated. Published task payload schemas are permissive, so identity/status tests and deployed observations remain necessary. XML/CDB uploads use content-type/controller contracts and deployed tests, not a fabricated JSON schema. The shared-group upload schema's temporary-file representation is not the actual client XML body.

The 4.14.8 container row also runs seven native workflows after the original 28 cases. The group workflow uploads distinct group configurations, verifies that additive single/bulk assignment retains prior memberships, checks that single/bulk replacement leaves exactly one group, waits for shared-file checksum synchronization after each change, and restores the original memberships. Other workflows exercise restricted manager and indexer identities, native inventory and synthetic-feed vulnerability ingestion, unforced same-version upgrade rejection/task reads, and custom decoder/rule/CDB plus manager/group configuration lifecycle. The content workflow validates stored configuration, waits for a shared-file checksum match rather than cached synchronization status, explicitly reloads analysisd, checks unchanged daemon startup time, verifies endpoint logcollector settings, checks parsed CDB data and suppression with logtest, closes its sessions and observes a real custom-rule alert in the ordinary index. Stored-file acceptance alone is not a passing ingestion result.

The fixture accounts for explicit restart/reconnect observations rather than replaying mutations. Fresh restricted credentials are acquired after a short delay following RBAC grant/revocation changes, because same-second tokens can still be rejected. The SDK retains its single explicit-401 refresh policy. These tests do not prove a successful version-changing upgrade, arbitrary production RBAC, automatic reload reliability or multi-node configuration propagation.

Management results are retained in `catchup-result.json` and merged into the current-target report. Missing, incomplete or failed management results cannot pass the current-target gate. Historical reports keep their recorded scope and do not establish the new group-replacement assertions.

## Pinned environments

`ci/matrix.json` is the inventory of exact manager/indexer digests, matching upstream configuration commits, agent package checksums, architecture and expected cases. The rows are 4.10.5, 4.11.2, 4.12.0, 4.13.1 and 4.14.8. Images were verified against the Docker Registry v2 manifests. Matching agent packages were downloaded and their SHA256 hashes verified. [Official container repository](https://github.com/wazuh/wazuh-docker), [Wazuh package repository](https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/).

All rows build the same Ubuntu 22.04 agent fixture with the matching Wazuh package. The OS image is pinned by digest, dependencies use Ubuntu snapshot `20260901T000000Z`, and the initial CA package is checksummed. Official agent images are unavailable for some older rows. Snapshot retention is finite, so an unavailable image/package/snapshot must be reported as an infrastructure error, never replaced silently. [Ubuntu snapshots](https://snapshot.ubuntu.com/).

Every environment has a fresh private network and storage, with API ports bound only to host loopback. Generated certificates include the tested hostnames and are trusted explicitly by the Rust clients. Certificate verification stays enabled. The suite checks the running manager and agent versions against the selected row before mutations. Indexer-reported build metadata and the derived agent image ID are recorded alongside the pinned references.

`ManagerClient::info()` reads the actual server identity without a support decision. The matrix uses it so the 4.14-only `check_compatibility()` guard does not prevent observations of older versions. That existing explicit guard is unchanged; a historical passing row does not broaden its promise.

Users and services inventory routes are absent through 4.13.1 and present in 4.14.8. Only these declared cases may turn an HTTP 404 into `unavailable`. Other errors fail. A configured response uses its registered API identifier; the fixture's zero-timeout command becomes `wazuh-rs-marker0`. These are examples of contracts that generic HTTP mocks missed. [4.13.1 specification](https://github.com/wazuh/wazuh/blob/v4.13.1/api/api/spec/spec.yaml), [4.14.8 specification](https://github.com/wazuh/wazuh/blob/v4.14.8/api/api/spec/spec.yaml), [response identifier construction](https://github.com/wazuh/wazuh/blob/v4.14.8/src/config/active-response.c).

## Run and inspect

On a machine with working Docker, Docker Compose and sufficient memory:

```sh
results=$(mktemp -d /tmp/wazuh-rs-results.XXXXXXXX)
nix develop -c bash ci/run-matrix.sh 4.14.8 "$results/matrix-4.14.8"
nix develop -c bash ci/report-matrix.sh "$results"
```

The fixture needs `vm.max_map_count` of at least 262144; CI sets it on its disposable runner. Rootless Docker uses the available file-descriptor limit and disables fixture memory locking, recording that distinction in the environment. The harness does not change host limits or daemon settings. Local users should set it through their normal host configuration. No production service is required. The harness uses test-only credentials, runs mutations solely against its newly created environment, and removes that environment on exit. It never runs a global Docker prune. Logs and JSON results are copied outside the temporary environment before cleanup. Do not run this ignored integration test manually against an existing deployment.

Each report records the crate commit/version, suite revision, timestamp, CI run, exact image/package tuple, observed versions and each case's result. A running test saves its progress atomically. A timeout or setup failure cannot become a successful empty test run.

CI retains local HTTP/TLS tests and adds formatting, Clippy, dependency audit, script/workflow validation, report-generator checks and tests on the declared Rust 1.88 minimum. Each image row runs independently with fail-fast disabled. The final job publishes a Markdown capability matrix and machine-readable reports as artifacts and in the job summary. Follow the [workflow runs](https://github.com/nestyy1337/wazuh-rs/actions/workflows/test.yml) for the current commit; an older green run is not evidence for a new revision.

## Result and regression policy

The current required fixture enables native indexer collection and imports the checked-in synthetic vulnerability feed. Two harmless dpkg package records exercise affected version 1.0.0 and safe version 3.0.0 for `CVE-2099-0001`, an artificial identifier used only by this fixture. Native cases compare manager-collected package versions with default inventory-index queries, then inspect the scanner-produced vulnerability document and absence of the safe version. These tests do not write the asserted native documents directly and do not validate the public CTI service. Feed SHA256 is pinned in `ci/matrix.json` and retained in every environment report. Its global maps follow the [pinned upstream reduced feed](https://github.com/wazuh/wazuh/blob/v4.14.8/src/wazuh_modules/vulnerability_scanner/testtool/scanner/vd_reduced_feed.json); the CVE record is synthetic.

The native security workflow uses a real ingested alert for the allowed read and an existing fixture vulnerability index for the denied read. A missing wildcard index cannot establish denial. Content activation uses typed analysisd reload and checks unchanged daemon startup time, CDB-dependent logtest behavior and ingested alerts. Cluster-disabled synchronization remains an error; per-node partial cluster responses are covered offline. This single-node fixture does not validate worker synchronization or activation.

Cleanup removes and then checks project containers, volumes and networks. Cleanup failure changes the fixture exit status and the JSON report; the report gate rejects it. CI additionally runs weekly, tests updated and direct-minimal dependency resolution, exercises all features on the declared MSRV, and runs native client tests on macOS and Windows. Those platform tests cover the client transport and models, not Wazuh agents on those systems.

- `passed`: the case's assertions ran successfully.
- `failed`: an operation or assertion failed after setup.
- `unavailable`: a specifically declared historical endpoint returned HTTP 404. This capability is not counted as working.
- `infrastructure_error`: setup, image retrieval, an interrupted suite or a missing expected case prevented a complete observation.
- `not_run`: no report exists for that version and requested commit.

The 4.14.8 row and deterministic checks gate the workflow. Historical failures remain visible but do not force compatibility fixes. `ci/baseline.json` holds reviewed observations from a previous tested revision. A previously passing case that fails or becomes unavailable on the same declared environment and suite revision is marked `REGRESSION`. Changing images or the meaning of a case requires a new baseline or suite revision; adding a new case is new coverage, not evidence of a regression.

Before publishing a crate release, run the complete matrix for the release commit, review historical regressions, and retain its reports with the release. To establish a reviewed baseline, copy that run's `reports.json` into the `results` field of `ci/baseline.json`, retaining the suite revision. Never refresh the baseline automatically just to make failures disappear. Publishing the crate and choosing a distribution license are separate steps.

The upstream approach and the distinctions from Elasticsearch's support policy are documented in [testing research](testing-research.md).
