# Version-matrix testing research

Reviewed on 2026-09-26. This note distinguishes the upstream approach from the proposed policy for wazuh-rs.

## What Elasticsearch's Rust client does

The reusable idea is a test suite parameterized by the running server version. The current client accepts `STACK_VERSION`, starts the corresponding official Docker image, waits for readiness, and runs the client tests. Its repository test runner also records the stack version and Rust toolchain. Local contributors can select a version through `cargo make test --env STACK_VERSION=...`. [Contribution guide](https://github.com/elastic/elasticsearch-rs/blob/48271f3f66406f23121e34c7fd5e174bffe8f4ba/CONTRIBUTING.md), [container startup](https://github.com/elastic/elasticsearch-rs/blob/48271f3f66406f23121e34c7fd5e174bffe8f4ba/.buildkite/run-elasticsearch.sh), [test runner](https://github.com/elastic/elasticsearch-rs/blob/48271f3f66406f23121e34c7fd5e174bffe8f4ba/.buildkite/run-repository.sh).

Do not describe its current CI as a broad historical compatibility matrix. The inspected main branch declares one stack version, `9.5.0-SNAPSHOT`, and the `latest` Rust toolchain. It has the mechanism to select versions, but that configuration does not establish testing against every historical release. [Buildkite matrix](https://github.com/elastic/elasticsearch-rs/blob/48271f3f66406f23121e34c7fd5e174bffe8f4ba/.buildkite/pipeline.yml).

An older implementation on the `8.5` branch is useful for the test-design principles. Its `yaml_test_runner` reads the actual server version and rejects a mismatch with `STACK_VERSION`. It generates asynchronous Rust tests from Elasticsearch's REST YAML tests and handles version-dependent skips, unsupported test-runner features, named exclusions, setup, and teardown. CI runs these tests serially and converts the output to JUnit. That runner is absent from the inspected main tree. [Version verification](https://github.com/elastic/elasticsearch-rs/blob/a0c84e4232ad408f7744c3c474447fbe6fca650e/yaml_test_runner/src/main.rs), [test generation and skips](https://github.com/elastic/elasticsearch-rs/blob/a0c84e4232ad408f7744c3c474447fbe6fca650e/yaml_test_runner/src/generator.rs), [test tasks](https://github.com/elastic/elasticsearch-rs/blob/a0c84e4232ad408f7744c3c474447fbe6fca650e/Makefile.toml).

Elasticsearch also has local HTTP tests for transport behavior such as authentication headers, separate from tests against a running cluster. This remains useful because a real server is a poor way to reproduce timeouts, malformed responses, or precise retry sequences. [Authentication tests](https://github.com/elastic/elasticsearch-rs/blob/48271f3f66406f23121e34c7fd5e174bffe8f4ba/elasticsearch/tests/auth.rs).

Elasticsearch's README makes an explicit forward/backward compatibility statement within supported minor versions. That is its support policy. It does not follow automatically from using its test-runner design. [Compatibility statement](https://github.com/elastic/elasticsearch-rs/blob/48271f3f66406f23121e34c7fd5e174bffe8f4ba/README.md#compatibility).

## Proposed policy for wazuh-rs

Maintain one async crate. Give it ordinary Rust API versioning, independent of Wazuh version numbers. Publish measured compatibility for each tested server tuple without promising fixes or backports for older Wazuh versions. These are project recommendations, not claims about Elasticsearch's policy.

Each matrix row should identify the crate commit or release, manager version, indexer version, agent version when present, image digests, architecture, suite revision, timestamp, and CI artifact link. A manager/indexer tuple is one test environment. Do not silently combine independently passing component results into a claim about an untested tuple.

Pin predefined images by digest and verify the running API version before tests. Keep one suite for every row and give test cases stable names. Use fixtures with known nonempty data, including agent inventory and seeded indexed documents. An empty successful response proves endpoint reachability, but little about typed deserialization or SOC results. Report fixture-seeded search tests separately from actual agent-to-indexer ingestion tests.

Use explicit result states:

| State | Meaning |
|---|---|
| Passed | The stated assertions ran and passed. |
| Failed | The service was ready and an assertion or operation failed. |
| Skipped | A declared condition prevented this test from running, with a reason. |
| Infrastructure error | Image pull, startup, readiness, fixture setup, or runner failure prevented a result. |
| Not run | There is no result for this crate revision and environment. |

Skipped and infrastructure-error cells must never count as passed. An endpoint absent from an older release should remain visible as an unavailable capability. Tests for available features may skip with an explicit version condition and source. An expected rejection can pass its own negative test without making the unavailable feature look supported.

Gate releases on the current target's full required suite and deterministic local transport tests. Run historical rows independently with fail-fast disabled, so one failure does not erase the remaining results. Historical failures are observations rather than automatic obligations to restore compatibility. Flag a transition from passed to failed against the previous release on the same image digest and test case. Review and explain that regression before release, whether the decision is to fix it or publish the changed result. Infrastructure failures cannot establish a compatibility regression.

Keep historical results attached to the release that produced them. A table generated for a new commit must not inherit old green cells. Adding a new image or test is new evidence rather than a regression until a comparable baseline exists.

## What to borrow first

Implement image selection, isolated lifecycle, readiness checks, actual version checks, fixture setup, always-run cleanup, and machine-readable results. Retain local fault-injection tests alongside the container suite. A custom YAML language or test generator is unnecessary for the current endpoint count; ordinary asynchronous Rust integration tests can exercise every matrix row.
