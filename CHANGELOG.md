# Changelog

This project follows [Semantic Versioning](https://semver.org/). Before 1.0, minor releases can contain breaking changes.

## 0.1.0 (unreleased)

First public release.

- Async `ManagerClient` for the Wazuh 4.14.x manager API: agents, groups, inventory, collection health, FIM, SCA, rules, decoders, logtest, configuration, content files, upgrades and tasks, RBAC, rootcheck, MITRE and active response.
- Async `IndexerClient` for alert, vulnerability and inventory searches with aggregations and scroll exports, plus indexer security users, roles and role mappings.
- `SocClient` triage and hunt workflows that keep partial results and per-section errors.
- `rule_authoring` builders for new custom rule files.
- Raw request escape hatches for operations without typed methods. Typed coverage of the manager API is incomplete; see the README.
- Optional `tracing` feature.
