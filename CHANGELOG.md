# Changelog

This project follows [Semantic Versioning](https://semver.org/). Before 1.0, minor releases can contain breaking changes.

## 0.2.0 (unreleased)

- Fixed: requests sent after about five idle seconds no longer fail with "connection closed before message completed". The client drops idle connections before the manager does, and retries reads whose connection closed before an answer. Raw GET requests to `_search/scroll` are no longer retried at all, because a repeat could skip a page.
- Fixed: `diagnostics().timed_out` is true when the manager times out a request (API code 3021). It matched a body field Wazuh does not send.
- Fixed: operations on `AgentTargets` send `wait_for_complete=true`. The manager's 10-second limit could drop the receipts of a dispatch it had partly carried out. The client's own timeouts still apply.
- Changed (breaking): one request accepts at most 1000 agents. Longer lists could exceed the manager's 16 KiB request limit and fail with HTTP 400. Split them with `AgentTargets::chunks`.
- Fixed: log pages are limited to 500 entries, as in the manager specification. Limits from 501 to 2000 passed validation and then failed with HTTP 400.
- Fixed (breaking): `CurrentUser` roles carry their mapping rules in `EffectiveRole::rules`. The previous `rule` field was always `None`. Both types now keep unrecognized fields in `extra`.
- Fixed (breaking): `Configuration::replace_manager` reports a rejected `ossec.conf` as `Error::PartialBatch` with the item error, such as code 1908 and the parser's message. It was API error 1 with the reason only in the raw details.
- Fixed: file hash hunts match the VirusTotal integration's `data.virustotal.source.md5` and `.source.sha1`. The MD5 and SHA-256 fields used before do not exist.
- Fixed: `Configuration::manager` and `group` return an error when the manager answers a raw file read with a JSON batch. They returned the JSON as if it were the file.
- Changed (breaking): requests that name a cluster node reject `unknown`. Wazuh runs most of them on the master, and reports `unknown` as the node of agents that never connected.
- Added: `Configuration::restart_manager`, `restart_nodes` and `restart_all_nodes`.
- Added: per-node configuration with `Configuration::node`, `replace_node` and `validate_nodes`, and settings in use with `active_manager` and `active_node`.
- Added: token revocation with `Security::log_out` and `revoke_all_tokens`, and login settings with `configuration`, `replace_configuration` and `reset_configuration`.
- Added: `ManagerAuth::run_as` logs in with an authorization context, and `Security::set_run_as` allows it for a user.
- Added: `Agents::reconnect`, and `group_members` and `node_members`, which read the agents of exactly one group or cluster node to restart them with `restart`.
- Added: `Agents::insert` enrolls an agent under its existing ID and key, for moves between managers. It never replaces an agent. `AgentImport::from_enrollment_key` reads the key as the manager returns it.
- Added: `Agents::register_replacing` removes a stale agent with the same name or IP. `register` now always tells the manager not to replace one.
- Added: fleet counts with `Agents::status_summary` and `overview`, and `outdated` and `ungrouped` agent lists.
- Added: `Detection::send_events` injects events, `lists` reads CDB lists with their entries, and `rule_groups` and `rule_requirements` list the tags rules use.
- Added: `InventoryKind` covers ports, hotfixes, system, networks, interfaces, protocols, hardware and groups. `InventoryQuery::indicator` finds endpoints that currently have an IP address, local user or browser extension `manifest.json` hash.
- Changed (breaking): `InventoryDocument::file` is an `InventoryFile` instead of a JSON value. `host`, `group`, `source`, `destination`, `network` and `interface` moved from `extra` to typed fields.
- Fixed: IP and user hunts match Sysmon events, including the uncompressed form in which Sysmon writes IPv6 addresses.

## 0.1.0 (2026-12-12)

First public release.

- Async `ManagerClient` for stable Wazuh 4.10.5 through 4.14.x, with version-specific endpoints: agents, groups, inventory, collection health, FIM, SCA, rules, decoders, logtest, configuration, content files, upgrades and tasks, RBAC, rootcheck, MITRE and active response.
- Async `IndexerClient` for alert, vulnerability and inventory searches with aggregations and scroll exports, plus indexer security users, roles and role mappings.
- `SocClient` triage and hunt workflows that keep partial results and per-section errors.
- `rule_authoring` builders for new custom rule files.
- `raw` and `raw_json` for endpoints without typed methods.
- Optional `tracing` feature.
