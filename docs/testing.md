# Testing wazuh-rs

The release gate is the **4.14.11** Linux environment plus the required client and CI checks. Older Wazuh rows record behavior without extending support. Check the [workflow run](https://github.com/nestyy1337/wazuh-rs/actions/workflows/test.yml) for the commit you plan to release. The [archived matrix](compatibility-matrix.md) covers 4.14.8, not the current target.

## Local checks

```sh
nix develop -c cargo fmt --all -- --check
nix develop -c cargo clippy --locked --all-targets --all-features -- -D warnings
nix develop -c cargo test --locked --all-targets --all-features
nix develop -c cargo test --locked --doc
RUSTDOCFLAGS='-D warnings' nix develop -c cargo doc --locked --no-deps --all-features
```

The local tests use HTTP and TLS fixture servers. They check client behavior, including authentication, retries, pagination and partial failures. They do not require a Wazuh deployment.

For a **read-only smoke test** against an existing deployment, set [both sets of credentials](../examples/README.md#credentials) and choose an enrolled agent:

```sh
WAZUH_TEST_AGENT=001 nix develop -c cargo test --locked --test live -- --ignored
```

This test accepts empty search results. It checks access and decoding, not ingestion. Do not run the other ignored integration tests against an existing deployment. They modify configuration, run commands and upgrade agents.

## Check API coverage

```sh
nix develop -c uv run ci/check-contracts.py --self-test
nix develop -c uv run ci/check-contracts.py --list-missing
nix develop -c uv run ci/check-contracts.py --compare /path/to/candidate.yaml --compare-report /tmp/wazuh-drift.md
```

The checker downloads the manager specification pinned in [contracts.json](../ci/contracts.json). Use `--spec /path/to/spec.yaml` for a local copy with the same SHA256. It checks route mappings, named test calls and the applicable [contract fixtures](../tests/fixtures/contracts). The [indexer security catalogue](../ci/indexer-security-contracts.json) checks routes and test calls only.

`--compare` reports changes without updating the pin. Add `--compare-fixtures 4.13.1` when comparing the reviewed 4.13.1 specification. The [daily watcher](../.github/workflows/upstream.yml) flags new stable releases for review. Check release notes and behavior as well as schema changes before updating a pin.

## Run the disposable matrix

Use a Linux amd64 host with Docker, Docker Compose and `vm.max_map_count` of at least 262144. The runner creates a private network and storage, binds API ports to loopback and removes its resources on exit. It leaves reports and logs in the results directory.

```sh
results=$(mktemp -d /tmp/wazuh-rs-results.XXXXXXXX)
nix develop -c bash ci/run-matrix.sh 4.14.11 "$results/matrix-4.14.11"
nix develop -c bash ci/report-matrix.sh "$results"
```

[The matrix configuration](../ci/matrix.json) pins images, package checksums, fixture dependencies and expected cases. To test another row, use its version in both arguments to `run-matrix.sh`. The report command fails unless the required row passed.

Every row exercises a real manager, indexer and enrolled Linux agent. The suite checks known SCA findings, file changes and alert ingestion, command execution and seeded searches. Seeded documents test queries, not whether an older manager produces those documents.

The required row also tests restricted identities, group replacement, ruleset activation, native package indexing and vulnerability detection with a [synthetic feed](native-workflows-research.md#synthetic-feed-review). It upgrades a separate agent from 4.13.1 and verifies the task, running agent, binary and package versions. The suite does not cover other upgrade paths, public CTI, automatic agent reloads, multi-node failover or non-Linux agents. macOS and Windows CI jobs test the Rust client only.

### Diagnosing failures

- If a download fails, check the pinned image, Wazuh package and Ubuntu snapshot. Do not substitute an unreviewed dependency to make a row pass.
- The first logcollector snapshot can take a minute. Until then the manager can return item error 1117. SCA policy summaries can also arrive before their checks. Wait for the data the test needs.
- The fixture disables automatic reloads and waits for the response executor before dispatch. An agent can stay connected while its executor is unavailable. Do not retry an accepted command to hide a missing result. See the [4.11.2 incident](compatibility-matrix.md).
- Registration and removal run last. On older versions, changing `client.keys` can [invalidate the cached agent cipher](https://github.com/wazuh/wazuh/pull/37524) and disrupt subsequent requests.

## Review a release run

Run the full matrix on a clean release commit. Keep the `compatibility-matrix` artifact with the release. It contains `matrix.md`, `summary.json` and `reports.json`. Individual `matrix-VERSION` artifacts include logs.

| Result | Meaning |
| --- | --- |
| `passed` | The assertions passed. |
| `failed` | An operation or assertion failed after setup. |
| `unavailable` | A declared users or services inventory endpoint returned HTTP 404 on an older manager. This is not a pass. |
| `infrastructure_error` | The environment, expected cases, verification or cleanup was incomplete. |
| `not_run` | No matching report exists for the requested commit and version. |

Review historical failures even though they do not block release. `REGRESSION` marks a previously passing case that failed or became unavailable under the same environment and suite revision. To adopt a reviewed baseline, copy `reports.json` into the `results` field of [baseline.json](../ci/baseline.json) and retain the corresponding suite revision. Never refresh the baseline just to clear a failure.
