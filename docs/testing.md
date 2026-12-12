# Testing wazuh-rs

All five pinned Linux deployments in the [compatibility table](compatibility.md) must pass their applicable tests, along with the required client and CI checks. Check the [workflow run](https://github.com/nestyy1337/wazuh-rs/actions/workflows/test.yml) for the commit you plan to release. The [recorded results](compatibility-matrix.md) describe only the commit tested in that run.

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
nix develop -c uv run ci/check-contracts.py --self-test --compare-pins /tmp/wazuh-drift
nix develop -c uv run ci/check-contracts.py --list-missing
nix develop -c uv run ci/check-contracts.py --compare /path/to/candidate.yaml --compare-report /tmp/wazuh-drift.md
```

The checker downloads the manager specification pinned in [contracts.json](../ci/contracts.json). Use `--spec /path/to/spec.yaml` for a local copy with the same SHA256. It checks route mappings, named test calls and the applicable [contract fixtures](../tests/fixtures/contracts). The [indexer security catalogue](../ci/indexer-security-contracts.json) checks routes and test calls only.

`--compare` reports changes without updating the pin. Add `--compare-fixtures VERSION` for a pinned comparison. CI checks the shared fixtures against all five specifications.

The [daily watcher](../.github/workflows/upstream.yml) tracks stable releases and prereleases in separate issues. It compares each active alpha, beta or RC with the reviewed stable release on that line, or the current contract pin for a new line. Check release notes and deployed behavior before changing any pin.

The [prerelease workflow](../.github/workflows/prerelease.yml) runs the core tests separately on Wazuh 4.x candidates. It pins images, Docker configuration and the agent package for that run. An unverifiable candidate, including an agent without an exact stage, is reported as not run. It never substitutes a stable package. Each artifact includes the resolution log and, when available, the profile, reports and container logs. Wazuh 5 gets contract checks only. These jobs do not gate releases.

## Run the disposable matrix

Use a Linux amd64 host with Docker, Docker Compose and `vm.max_map_count` of at least 262144. The runner creates a private network and storage, binds API ports to loopback and removes its resources on exit. It leaves reports and logs in the results directory.

```sh
results=$(mktemp -d /tmp/wazuh-rs-results.XXXXXXXX)
for version in $(nix develop -c jq -r '.include[].version' ci/matrix.json); do
  nix develop -c bash ci/run-matrix.sh "$version" "$results/matrix-$version" || break
done
nix develop -c bash ci/report-matrix.sh "$results"
```

[The matrix configuration](../ci/matrix.json) pins images, package checksums, fixture dependencies and expected cases. For a single row, run only `run-matrix.sh` with that version. The report command requires all five rows.

Every row exercises a real manager, indexer and enrolled Linux agent. The suite checks known SCA findings, file changes and alert ingestion, command execution and seeded searches. Seeded documents test queries, not whether an older manager produces those documents.

The 4.14.11 row also tests restricted identities, group replacement, ruleset activation, native package indexing and vulnerability detection with a [synthetic feed](native-workflows-research.md#synthetic-feed-review). It upgrades a separate agent from 4.13.1 and verifies the task, running agent, binary and package versions. The suite does not cover other upgrade paths, public CTI, automatic agent reloads, multi-node failover or non-Linux agents. macOS and Windows CI jobs test the Rust client only.

### Diagnosing failures

- If a download fails, check the pinned image, Wazuh package and Ubuntu snapshot. Do not substitute an unreviewed dependency to make a row pass.
- The first logcollector snapshot can take a minute. Until then the manager can return item error 1117. SCA policy summaries can also arrive before their checks. Wait for the data the test needs.
- The fixture disables automatic reloads and waits for the response executor before dispatch. An agent can stay connected while its executor is unavailable. Do not retry an accepted command to hide a missing result. See the [4.11.2 incident](https://github.com/nestyy1337/wazuh-rs/blob/3c7c4456892818cd967b75f5c5a07f7453f20aae/docs/compatibility-matrix.md).
- Registration and removal run last. On older versions, changing `client.keys` can [invalidate the cached agent cipher](https://github.com/wazuh/wazuh/pull/37524) and disrupt subsequent requests.

## Review a release run

Run the full matrix on a clean release commit. Keep the `compatibility-matrix` artifact with the release. It contains `capabilities.md` grouped by workflow, `matrix.md` by test, `summary.json` and `reports.json`. Individual `matrix-VERSION` artifacts include logs.

| Result | Meaning |
| --- | --- |
| `passed` | The assertions passed. |
| `failed` | An operation or assertion failed after setup. |
| `unavailable` | A declared users or services inventory endpoint returned HTTP 404 on an older manager. This is not a pass. |
| `infrastructure_error` | The environment, expected cases, verification or cleanup was incomplete. |
| `not_run` | No matching report exists for the requested commit and version. |

`REGRESSION` marks a previously passing case that failed or became unavailable under the same environment and suite revision. To adopt a reviewed baseline, copy `reports.json` into the `results` field of [baseline.json](../ci/baseline.json) and retain the corresponding suite revision. Never refresh the baseline just to clear a failure.
