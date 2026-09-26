# Endpoint-agent feasibility study

Feasibility study for a Rust endpoint agent compatible with Wazuh.
Researched on 2026-09-26, before implementation scope changed to an async API client.
This historical study describes an endpoint daemon; the current crate is documented in the [README](../README.md).

## Recommendation

Proceed with a bounded compatibility experiment before committing to a replacement agent. A useful Linux agent is technically feasible in Rust. A dependable replacement requires substantial work on Wazuh compatibility, persistent state, operating-system behavior, and release testing. Rewriting the collectors is only part of the job.

My proposed product is a Linux endpoint agent for an unmodified Wazuh manager, with an explicit supported feature set. Start with enrollment, logs, central configuration, controlled command execution, package inventory, and basic file integrity monitoring. Add a tested subset of security configuration assessment after the core works. Keep server analysis, vulnerability matching, indexing, and the dashboard in Wazuh.

Assumptions for this proposal are one experienced Rust/systems engineer, Debian/Ubuntu as the first inventory target, NixOS as a desired deployment target, and no initial Windows/macOS commitment. These are scope choices, not claims that the omitted features are unpopular.

Source inspection supports feasibility. No agent was implemented, no upstream agent was built, and no live manager interoperability, performance, or failure-recovery test was run. Those remain the decisive next checks.

## The version decision comes first

The GitHub release API identifies **4.14.8**, published 2026-09-25, as the latest stable release checked. Its tag resolves to commit `f470ad7db717b18db7feeed568949643698f0f34`. The latest prerelease checked is **5.0.0-beta5**, published 2026-09-01, at `49b96be8927f611119f609874abd0841488de8da`. Search results still showed the 4.14.8 release candidate, so the release API and tagged source take precedence. [Stable release](https://github.com/wazuh/wazuh/releases/tag/v4.14.8), [beta release](https://github.com/wazuh/wazuh/releases/tag/v5.0.0-beta5).

| Contract | Wazuh 4.14.8 | Wazuh 5.0.0-beta5 |
| --- | --- | --- |
| Agent connection | Proprietary encrypted protocol on TCP 1514 by default | HTTPS with TLS 1.3 on 1517 by default |
| Enrollment | Separate enrollment service, normally TLS on 1515 | HTTPS enrollment endpoint |
| Authentication | Agent key and Wazuh message construction | Per-request HS256 JWT signed with the agent's pre-shared key |
| Inventory synchronization | Legacy inventory/dbsync messages | Whole synchronization sessions over `/stateful`, using FlatBuffers |
| Compatibility implication | Viable stable baseline | Separate adapter and synchronization work |

The 5.0 beta manager has an optional legacy listener, but its source explicitly discards legacy `5:` dbsync and `s:` inventory synchronization messages. Connecting a 4.x agent to that listener does not establish inventory compatibility. This is already implemented in beta source, not merely a roadmap item. [4.x architecture](https://documentation.wazuh.com/current/getting-started/architecture.html), [5.0 beta transport architecture](https://github.com/wazuh/wazuh/blob/49b96be8927f611119f609874abd0841488de8da/docs/ref/modules/remoted/architecture.md), [legacy message handling](https://github.com/wazuh/wazuh/blob/49b96be8927f611119f609874abd0841488de8da/src/remoted/src/secure.c).

Use 4.14.8 for the first reproducible experiment because it is released. Before building the full agent, choose the deployment target explicitly. If deployment will start on Wazuh 5, build against that protocol once its target release is fixed. Supporting both generations from day one would materially increase the estimate. Keep protocol-specific messages out of the collectors so that this choice does not require rewriting inventory and scan logic.

## Existing implementations worth studying

| Project | What it actually provides | Relevance and limitation |
| --- | --- | --- |
| [wazuh/wazuh](https://github.com/wazuh/wazuh/tree/v4.14.8/src) | Released C/C++ endpoint agent and manager | Primary behavioral reference. Use matching agent and manager versions as the comparison baseline. |
| [wazuh/wazuh-agent](https://github.com/wazuh/wazuh-agent/blob/ca211324af5c88caf77fcd57cab0e98475f8e4ce/README.md) | Separate C++ agent development project | Its README says it is not functional and not compatible with official manager releases. Do not confuse it with the released agent or assume it is the implementation behind 5.0 beta. |
| [autonubil/go-wazuh](https://github.com/autonubil/go-wazuh/tree/52a4472cf366abd2408ca6f146e8578d54780a05/ossec) | Go REST client plus a real `ossec` wire-client package | Implements enrollment, encrypted transport, heartbeat, configuration download, queueing, and inventory support. Useful evidence that an independent protocol subset is achievable. General request/active-response handling is incomplete. |
| [souzomain/wazoo](https://github.com/souzomain/wazoo/tree/a75954364cd4502b42bc60405766a4af662fb675) | Python protocol library and receiver | Useful independent reference for enrollment and encrypted messages. Its author explicitly distinguishes it from a Wazuh replacement. It is not a complete endpoint agent. |
| [Achiefs/fim](https://github.com/Achiefs/fim/tree/6ef6ebeaa7901a5f67b508f1d8467ec63f442959) | Rust file integrity monitoring tool with indexer integrations | Useful collector and packaging reference. Sending documents to a Wazuh indexer does not provide agent enrollment, manager commands, or Wazuh inventory synchronization. |
| [ossec/ossec-hids](https://github.com/ossec/ossec-hids) | Related C host intrusion detection agent and server | Useful protocol ancestry and operating-system experience. Shared ancestry is not evidence of compatibility with current Wazuh features. |
| [osquery](https://github.com/osquery/osquery) and [Velociraptor](https://github.com/Velocidex/velociraptor) | Endpoint inventory/querying and remote collection/response systems | Useful references for collectors, task limits, packaging, and operations. They use their own management contracts and do not replace a Wazuh agent directly. |

The public repository and web searches in this study did not identify a maintained Rust endpoint agent offering the requested Wazuh compatibility. In particular, [wazuh-client-rs](https://github.com/gbrigandi/wazuh-client-rs/tree/c7b769f05b3a1f35c04ddbbcd5deed3429366910) wraps the REST/indexer APIs. Rust API wrappers, MCP servers, active-response scripts, and direct indexer integrations are different products. This is a qualified search finding, not proof that no implementation exists.

These references are not all abandoned experiments. The Go client released [v1.4.0 on 2026-09-08](https://github.com/autonubil/go-wazuh/releases/tag/v1.4.0), OSSEC released [4.3.0 on 2026-08-25](https://github.com/ossec/ossec-hids/releases/tag/4.3.0), and the Rust FIM project released [v0.6.3 on 2026-03-24](https://github.com/Achiefs/fim/releases/tag/v0.6.3). Recent releases establish activity, not production reliability. The Go client is Apache-2.0, Wazoo is MIT, and the Rust FIM project is GPL-3.0 according to their pinned repository license files.

The Go implementation is particularly useful, but I would treat it as corroborating evidence and test material rather than a specification. The official manager decides whether messages and state transitions are correct. The 5.0 beta also contains an official benchmark agent simulator and authentication test vectors, which are useful references for a future 5.x adapter. [Simulator sources](https://github.com/wazuh/wazuh/tree/49b96be8927f611119f609874abd0841488de8da/tools/manager_benchmark/tool_simulator).

## What commands and scans mean here

| Capability | Work done on the endpoint | Work retained on the manager |
| --- | --- | --- |
| Log collection | Tail files/journal, handle rotation, checkpoint position, queue messages | Decode events and match detection rules |
| Command monitoring | Run configured local commands on a schedule, bound execution and output | Configure schedules and analyze output |
| Active response | Run a selected installed response, implement its input/control contract, undo timed actions | Select responses from rules or operator requests |
| Package/vulnerability inventory | Enumerate OS and software accurately, send additions/changes/removals | Match inventory against vulnerability intelligence |
| File integrity monitoring | Scan/watch paths, compare hashes and metadata, synchronize state | Store inventory and generate/use alerts |
| Security configuration assessment | Evaluate policy checks and synchronize results | Store assessment results and present findings |

These responsibilities follow the official [agent module overview](https://documentation.wazuh.com/current/getting-started/components/wazuh-agent.html), [command monitoring flow](https://documentation.wazuh.com/current/user-manual/capabilities/command-monitoring/how-it-works.html), and [vulnerability detection flow](https://documentation.wazuh.com/current/user-manual/capabilities/vulnerability-detection/how-it-works.html).

Command monitoring and active response are separate behaviors. Centrally configured command execution is disabled by default in the official agent and requires local opt-in. Active-response programs receive newline-terminated JSON on standard input. Stateful responses also use `check_keys`, `continue`/`abort`, and eventual `delete` actions. A correct replacement must preserve those distinctions. [Command configuration](https://documentation.wazuh.com/current/user-manual/capabilities/command-monitoring/configuration.html), [custom active-response contract](https://documentation.wazuh.com/current/user-manual/capabilities/active-response/custom-active-response-scripts.html).

For the first version, "execute commands" should mean configured, locally permitted jobs and preinstalled response programs. An interactive remote shell, arbitrary executable delivery, and a general fleet automation API would expand the product considerably. An external scanner can be invoked through the command mechanism, but its output is not automatically native SCA or vulnerability inventory.

## Proposed support boundary

| Capability | First useful version | What remains outside that promise |
| --- | --- | --- |
| Connection and identity | TCP/AES for one 4.x target, enrollment with manager verification, persistent identity, heartbeat, reconnect | UDP, Blowfish, automatic support for all historical manager versions |
| Configuration | Explicit subset of local and group configuration; validate before activation; preserve last working config | Full `ossec.conf` parity and silent acceptance of unsupported options |
| Logs | File tailing and journald, rotation/truncation handling, bounded queue, visible loss counters | Every upstream format and Windows event channels |
| Commands | Scheduling, explicit local permission, time/output/concurrency limits, reported outcome | Interactive shell and automatic execution of downloaded tools |
| Active response | Stateless installed commands first; timed undo after dedicated recovery tests | Claiming stateful support before duplicate/timeout/restart behavior works |
| Inventory | OS, packages, hardware, processes, network and listening ports; deletion and resync behavior | Every ecosystem, browser extension, and enterprise inventory source |
| File integrity | Scheduled scans, basic realtime changes, metadata and hash changes, manager synchronization | Linux audit/eBPF attribution, Windows Registry, automatic content diffs |
| Configuration assessment | Later milestone: selected Linux policies with tested evaluation semantics | Full policy compatibility or compliance claims based on a partial interpreter |
| Deployment | Linux service, ordinary package/Nix deployment, externally managed updates | Wazuh's remote WPK upgrade mechanism initially |

Defer cloud/SaaS collectors, Docker-specific integrations, rootcheck heuristics, legacy Unix platforms, Windows, and macOS. Some are valuable; none are needed to prove this narrower agent. Windows and macOS are separate substantial work packages, not minor portability fixes.

An unsupported feature must be visible in documentation and agent diagnostics. If a shared configuration requests unsupported behavior, reject that configuration with a clear reason and keep the working configuration. Report synchronization honestly; a matching downloaded checksum does not prove the requested behavior was applied.

Wazuh central configuration includes more than XML parsing: group configuration and shared files must reach the agent and become active consistently. [Central configuration reference](https://documentation.wazuh.com/current/user-manual/reference/centralized-configuration.html).

## Where the effort will go

The 4.x data channel is not ordinary TLS. Its implementation includes little-endian TCP framing, compression, counters, Wazuh-specific key derivation, and AES-CBC message construction. Rust can implement it, but substituting a modern transport would break compatibility with an unmodified 4.x manager. Derive fixtures from pinned source and the official agent, not prose alone. Keep this compatibility code isolated. [Message construction](https://github.com/wazuh/wazuh/blob/f470ad7db717b18db7feeed568949643698f0f34/src/os_crypto/shared/msgs.c), [crypto sources](https://github.com/wazuh/wazuh/tree/f470ad7db717b18db7feeed568949643698f0f34/src/os_crypto).

One concrete documentation mismatch illustrates why: the protocol page describes an eight-byte hexadecimal AES IV, while the implementation uses a 16-byte ASCII string. A literal implementation of that prose would fail interoperability. [Protocol page](https://documentation.wazuh.com/current/development/message-format.html), [AES implementation](https://github.com/wazuh/wazuh/blob/f470ad7db717b18db7feeed568949643698f0f34/src/os_crypto/aes/aes_op.c).

Inventory and FIM are replicated state, not just JSON events. Emitting a package addition is the easy case. Deletion, interrupted scans, reconnects, checksums, manager requests, and resynchronization determine whether the dashboard tells the truth. Upstream explicitly maintains endpoint and manager databases for these capabilities. [Inventory flow](https://documentation.wazuh.com/current/user-manual/capabilities/system-inventory/how-it-works.html), [FIM synchronization](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/advanced-settings.html).

SCA requires a policy evaluator as well as YAML parsing. Its language includes variables, file/process/command checks, numeric comparisons, different regex engines, and Passed/Failed/Not applicable semantics. Its synchronization also detects differences between manager and endpoint state. Limit the initial supported policy set and compare every supported check against the official agent. [Policy language](https://documentation.wazuh.com/current/user-manual/capabilities/sec-config-assessment/creating-custom-policies.html), [SCA state synchronization](https://documentation.wazuh.com/current/user-manual/capabilities/sec-config-assessment/how-it-works.html).

Rust is a good fit for parsers, explicit state transitions, concurrency, and bounded resource use. Existing libraries cover [filesystem notifications](https://github.com/notify-rs/notify) and [general system information](https://github.com/GuillaumeGomez/sysinfo). They do not supply Wazuh's schemas or package semantics. File watcher overflow still needs rescan recovery; process execution still needs cancellation and privilege control. Rust does not fix a wrong command authorization decision or a stale inventory record.

Use one main service, ordinary internal modules, and persistent local state. Keep a narrow boundary around privileged command execution. Avoid designing a plugin system before there is a demonstrated need. A small internal collector model and version-specific manager adapters are enough initially. This is a proposed direction, not an implemented architecture.

## NixOS deserves separate treatment

NixOS service packaging is a reasonable early goal. Accurate Nix software inventory and vulnerability results are another problem. The inspected Linux package factory has dpkg, pacman, RPM, APK, and Snap paths, with no Nix branch. Matching those collectors does not give a Rust agent meaningful Nix package coverage. [Pinned package factory](https://github.com/wazuh/wazuh/blob/f470ad7db717b18db7feeed568949643698f0f34/src/data_provider/src/packages/packageLinuxDataRetriever.h).

A Nix collector would need a definition of installed software that accounts for active system/user profiles and store closures. Enumerating every store directory would mix active software with retained versions and build inputs. Nix exposes closure queries, but package identity and Wazuh vulnerability matching still require separate validation. Start the inventory compatibility test on Debian/Ubuntu. Label Nix vulnerability coverage unverified until tested with known affected and fixed packages. [Nix store query semantics](https://releases.nixos.org/nix/nix-2.32.7/manual/command-ref/nix-store/query.html).

## Effort and maintenance estimate

These are planning estimates, not measured implementation results or upstream promises. They assume full-time work by one experienced engineer, one manager protocol generation, and access to disposable integration environments.

| Milestone | Additional engineering time | Evidence needed to finish |
| --- | --- | --- |
| Compatibility experiment | 2 to 4 weeks | Enrollment, accepted events, one command, and a package add/remove/resync cycle against the real manager |
| Useful Linux pilot | 8 to 12 weeks | Reliable connection/config/logs, controlled jobs, basic inventory and scheduled FIM on a fixed distro set |
| Dependable scoped Linux release | Another 3 to 6 months | Realtime FIM recovery, selected SCA policies, durable state, packaging, fault tests, upgrade testing, and field soak |

Allow roughly **6 to 10 engineer-months total** for the scoped dependable Linux product. A pilot could be useful much earlier. If "solid" includes broad Windows/macOS support and close upstream feature parity, plan a multi-person-year effort. These estimates have high uncertainty until the compatibility experiment resolves the state synchronization and version questions.

For a stabilized Linux subset on one manager generation, reserve roughly **2 to 5 engineering days per month** for releases, dependencies, compatibility regressions, and operating-system changes. This excludes major migrations. Supporting Wazuh 5 alongside 4.x should get its own estimate after its protocol and required feature set are fixed; it could take multiple months rather than an ordinary maintenance cycle.

Even recent patch releases alter relevant behavior. Version 4.14.8 fixes remote-command configuration validation, SCA policy source checks, and malformed legacy agent message handling. Maintenance therefore includes monitoring correctness and security changes, not only adding collector features. [4.14.8 release notes](https://github.com/wazuh/wazuh/releases/tag/v4.14.8).

## The next experiment, if approved later

No implementation of this experiment is included in the repository.

1. Freeze the target manager, matching official agent, and test distro. Use a disposable manager and endpoint; include an indexer for vulnerability and indexed-state checks. Keep the production fleet out of the experiment.
2. Record the official agent's enrollment, identity, startup, heartbeat, configuration update, command, and inventory exchange. Establish expected manager state, not merely successful socket writes.
3. Reproduce enrollment and one normal log event. Verify agent identity/status and an expected decoded event or alert on the manager.
4. Run a benign installed command through the supported manager workflow. Check denial without local permission, timeout, output limit, duplicate handling, and audit/result reporting. A network retry must not silently repeat an action whose outcome is unknown.
5. Add, change, and remove a known package fixture. Verify manager inventory and a known vulnerability result, then interrupt the connection and confirm state converges after reconnect/restart and after resetting the disposable manager's inventory state.
6. Test a shared configuration change and a basic FIM create/modify/delete sequence. Compare the final manager state with the official agent under the same inputs.
7. Exercise malformed and oversized input, log rotation, queue saturation, disk exhaustion, watcher overflow, restart during scans, and manager unavailability. Record memory/CPU/disk usage against the official agent under the same workload. Do not promise exactly-once event delivery without a protocol-supported acknowledgment contract.

Proceed to the pilot only if the supported behavior works with an unmodified manager and failures are observable. Re-scope or stop if the useful subset requires maintaining manager patches, pretending to be a fully compatible official agent, or implementing most of the omitted modules anyway. Test how product/version identity affects manager dispatch and remote upgrades before choosing what the Rust agent reports.

A lower-cost fallback is a Rust collector or command helper behind the official agent. That lets us test collection and execution behavior while the official agent owns enrollment and synchronization. It would not meet the eventual replacement goal, but it could establish whether Rust-specific improvements justify the larger compatibility project.

## Source reuse and licensing

The released Wazuh tree states GPL version 2 and explicitly includes rules and data files unless otherwise specified. The separate agent repository states AGPL-3.0. Those are materially different sources for reuse. Track provenance of copied code, fixtures, policies, scripts, and data before selecting the project's distribution license; a translation into Rust is not a reason to discard the original terms. This study does not choose a license or import upstream code. [Released-tree license](https://github.com/wazuh/wazuh/blob/v4.14.8/LICENSE), [separate-agent license](https://github.com/wazuh/wazuh-agent/blob/main/LICENSE).

## What this study establishes

There is enough public source and independent protocol work to justify a small experiment. There is no identified Rust-language blocker. The main uncertainty is the cost of preserving useful Wazuh behavior across state synchronization, operating systems, and the 4.x/5.x transition.

The proposition is to build a smaller, explicitly supported Linux agent if that experiment succeeds. It is not yet a claim of interoperability, lower resource use, better detection, or lower total maintenance cost than the official agent.
