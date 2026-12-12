# Wazuh compatibility results for wazuh-rs 0.1.0

All five required Linux amd64 deployments passed on December 12, 2026. [CI run 48987830536](https://github.com/nestyy1337/wazuh-rs/actions/runs/48987830536) tested [3c7c445](https://github.com/nestyy1337/wazuh-rs/commit/3c7c4456892818cd967b75f5c5a07f7453f20aae) with [suite revision 3](../ci/matrix.json). The [raw reports](compatibility-results.json) include the environment pins, individual results and cleanup status.

| Manager, indexer and agent | Core cases passed | Unavailable manager routes | Native workflows passed |
| --- | ---: | --- | ---: |
| 4.10.5 | 26 | Users and services | Not tested |
| 4.11.2 | 26 | Users and services | Not tested |
| 4.12.0 | 26 | Users and services | Not tested |
| 4.13.1 | 26 | Users and services | Not tested |
| 4.14.11 | 28 | None | 8 |

The older managers returned HTTP 404 for user and service inventory. Those eight results do not count as passes. Indexer searches used seeded documents on every version. They verify queries, not native collection.

On 4.14.11, the [native workflows](testing.md#run-the-disposable-matrix) also verified package indexing, vulnerability detection with a synthetic feed, restricted access, group synchronization, ruleset activation and an agent upgrade from 4.13.1. The upgraded agent reconnected and reported binary `v4.14.11` and package `4.14.11-1`.
