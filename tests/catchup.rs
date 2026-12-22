#![allow(clippy::too_many_lines, reason = "scenario tests read top to bottom")]

use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use std::{env, path::PathBuf};
use tokio::time::{Duration, sleep};
use wazuh_rs::{
    AgentId, AgentTargets, Batch, ConnectionOptions, Error, IndexerAuth, IndexerClient,
    ManagerAuth, ManagerClient, Query, SecretString, StatusCode,
    agents::GroupAssignment,
    content::ContentKind,
    health::Daemon,
    indexer::{
        AlertQuery, CveId, Indicator, InventoryDocument, InventoryKind, InventoryQuery, TimeRange,
        VulnerabilityQuery,
    },
    indexer_security::{IndexPermission, RoleDefinition, RoleMappingDefinition, UserDefinition},
    poll::{WaitOptions, WaitOutcome},
    rule_authoring::{CustomRule, ListLookup, RuleFile},
    security::{Effect, PolicyDefinition},
    tasks::{PackageType, UpgradeOptions},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

struct Fixture {
    manager: ManagerClient,
    indexer: IndexerClient,
    agent: AgentId,
    version: String,
    /// A second agent enrolled at an older version, with that version.
    upgrade: Option<(AgentId, String)>,
    files: PathBuf,
    options: ConnectionOptions,
    manager_url: String,
    indexer_url: String,
}

fn successful<T>(batch: Batch<T>) -> Result<Batch<T>> {
    if !batch.is_success() {
        return Err(format!("item failures: {:?}", batch.failed_items).into());
    }
    Ok(batch)
}

async fn eventually(mut observe: impl AsyncFnMut() -> Result<bool>) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(80), async {
        loop {
            if observe().await? {
                return Ok(());
            }
            sleep(Duration::from_secs(2)).await;
        }
    })
    .await
    .map_err(|_| "fixture observation timed out after 80 seconds")?
}

fn restarting(error: &Error) -> bool {
    match error {
        Error::Transport { .. }
        | Error::Http {
            status: StatusCode::SERVICE_UNAVAILABLE,
            ..
        }
        | Error::Api { code: 1017, .. } => true,
        Error::Http {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            body,
            ..
        } => body["error"] == 1017,
        _ => false,
    }
}

impl Fixture {
    async fn new() -> Result<Self> {
        if env::var("WAZUH_MATRIX_DISPOSABLE").as_deref() != Ok("1") {
            return Err("disposable matrix fixture required".into());
        }
        let environment: Value = serde_json::from_str(&env::var("WAZUH_MATRIX_ENV")?)?;
        if environment["row"]["native_workflows"] != true {
            return Err("this row does not enable native workflows".into());
        }
        let version = environment["row"]["version"]
            .as_str()
            .ok_or("matrix row has no version")?
            .to_owned();
        let upgrade = match environment["row"]["upgrade"]["from"].as_str() {
            Some(from) => Some((
                AgentId::new(env::var("WAZUH_UPGRADE_AGENT")?)?,
                from.to_owned(),
            )),
            None => None,
        };
        let manager_url = env::var("WAZUH_API_URL")?;
        let indexer_url = env::var("WAZUH_INDEXER_URL")?;
        for url in [&manager_url, &indexer_url] {
            if !matches!(
                url::Url::parse(url)?.host_str(),
                Some("localhost" | "127.0.0.1")
            ) {
                return Err("fixture writes require loopback URLs".into());
            }
        }
        let options = ConnectionOptions::default()
            .root_certificate_pem(tokio::fs::read(env::var("WAZUH_API_CA")?).await?)
            .timeout(Duration::from_secs(10));
        let manager = ManagerClient::builder(
            &manager_url,
            ManagerAuth::credentials(env::var("WAZUH_API_USER")?, env::var("WAZUH_API_PASSWORD")?),
        )
        .connection(options.clone())
        .build()?;
        manager.check_compatibility().await?;
        let indexer = IndexerClient::builder(
            &indexer_url,
            IndexerAuth::basic(
                env::var("WAZUH_INDEXER_USER")?,
                env::var("WAZUH_INDEXER_PASSWORD")?,
            ),
        )
        .connection(options.clone())
        .build()?;
        Ok(Self {
            manager,
            indexer,
            agent: AgentId::new(env::var("WAZUH_TEST_AGENT")?)?,
            version,
            upgrade,
            files: env::var("WAZUH_MATRIX_FIXTURES")?.into(),
            options,
            manager_url,
            indexer_url,
        })
    }

    async fn groups_synchronized(&self, expected: &[String]) -> Result<()> {
        eventually(async || {
            let agents = successful(self.manager.agents().get(&self.agent).await?)?;
            let mut actual = agents.affected_items[0].group.clone();
            let mut expected = expected.to_vec();
            actual.sort();
            expected.sort();
            Ok(actual == expected)
        })
        .await?;
        match self
            .manager
            .configuration()
            .wait_for_synchronization(&self.agent, WaitOptions::new(Duration::from_secs(80)))
            .await?
        {
            WaitOutcome::Ready(batch) => {
                successful(batch)?;
                Ok(())
            }
            outcome => Err(format!("group configuration did not synchronize: {outcome:?}").into()),
        }
    }

    async fn group_reassignment(&self) -> Result<()> {
        let original = successful(self.manager.agents().get(&self.agent).await?)?
            .affected_items
            .remove(0)
            .group;
        let first_original = original
            .first()
            .ok_or("fixture agent has no original groups")?;
        let first = "catchup-first";
        let second = "catchup-second";
        let targets = AgentTargets::one(self.agent.clone());
        let agents = self.manager.agents();
        agents.create_group(first).await?;
        agents.create_group(second).await?;
        let result = async {
            for group in [first, second] {
                let path = format!("/fixtures/{group}.log");
                tokio::fs::write(self.files.join(format!("{group}.log")), "").await?;
                self.manager.configuration().replace_group(group, &format!(
                    "<agent_config><localfile><location>{path}</location><log_format>syslog</log_format></localfile></agent_config>"
                )).await?;
            }
            successful(agents.assign_group(&self.agent, first).await?)?;
            let mut expected = original.clone();
            expected.push(first.into());
            self.groups_synchronized(&expected).await?;

            successful(agents.assign_group_many(&targets, second).await?)?;
            expected.push(second.into());
            self.groups_synchronized(&expected).await?;

            successful(agents.assign_group_with_mode(&self.agent, first, GroupAssignment::ReplaceAll).await?)?;
            self.groups_synchronized(&[first.into()]).await?;

            successful(agents.assign_group_many_with_mode(&targets, second, GroupAssignment::Add).await?)?;
            self.groups_synchronized(&[first.into(), second.into()]).await?;

            successful(agents.assign_group_many_with_mode(&targets, second, GroupAssignment::ReplaceAll).await?)?;
            self.groups_synchronized(&[second.into()]).await?;
            Ok::<_, Box<dyn std::error::Error>>(())
        }.await;
        let cleanup = async {
            successful(
                agents
                    .assign_group_with_mode(
                        &self.agent,
                        first_original,
                        GroupAssignment::ReplaceAll,
                    )
                    .await?,
            )?;
            for group in original.iter().skip(1) {
                successful(agents.assign_group(&self.agent, group).await?)?;
            }
            self.groups_synchronized(&original).await?;
            successful(agents.delete_group(first).await?)?;
            successful(agents.delete_group(second).await?)?;
            Ok::<_, Box<dyn std::error::Error>>(())
        }
        .await;
        result?;
        cleanup
    }

    async fn security(&self) -> Result<()> {
        let security = self.manager.security();
        let password = SecretString::new("Catchup!1234Stable");
        let user = successful(security.create_user("catchup-user", &password).await?)?
            .affected_items
            .remove(0);
        let role = successful(security.create_role("catchup-role").await?)?
            .affected_items
            .remove(0);
        let definition = PolicyDefinition::new(
            Effect::Allow,
            ["agent:read"],
            [format!("agent:id:{}", self.agent)],
        )?;
        let policy = successful(
            security
                .create_policy("catchup-policy", &definition)
                .await?,
        )?
        .affected_items
        .remove(0);
        let mapping = successful(
            security
                .create_mapping_rule(
                    "catchup-mapping",
                    &json!({"MATCH":{"username":"catchup-user"}}),
                )
                .await?,
        )?
        .affected_items
        .remove(0);
        let result: Result<()> = async {
            let restricted = || {
                ManagerClient::builder(
                    &self.manager_url,
                    ManagerAuth::credentials("catchup-user", password.expose_secret()),
                )
                .connection(self.options.clone())
                .build()
            };
            let client = restricted()?;
            client.info().await?;
            let me = successful(client.security().current_user().await?)?;
            if me.affected_items[0].username != "catchup-user" {
                return Err("current manager identity mismatched".into());
            }
            client.security().effective_policies().await?;
            if !matches!(
                client.security().create_role("catchup-denied").await,
                Err(Error::Http {
                    status: StatusCode::FORBIDDEN,
                    ..
                } | Error::Api { code: 4000, .. })
            ) {
                return Err("unprivileged role administration was not denied".into());
            }
            successful(security.assign_policies(role.id, &[policy.id]).await?)?;
            successful(security.assign_roles(user.id, &[role.id]).await?)?;
            sleep(Duration::from_secs(2)).await;
            let privileges = restricted()?.security().effective_policies().await?;
            if !matches!(
                privileges
                    .actions
                    .get("agent:read")
                    .and_then(|resources| resources.get(&format!("agent:id:{}", self.agent))),
                Some(Effect::Allow)
            ) {
                return Err("effective manager grant missing".into());
            }
            if !security
                .actions(Some("GET /agents"))
                .await?
                .contains_key("agent:read")
                || !security
                    .resources(Some("agent:id"))
                    .await?
                    .contains_key("agent:id")
            {
                return Err("manager privilege catalog missing".into());
            }
            let agents = successful(restricted()?.agents().get(&self.agent).await?)?;
            if !agents
                .affected_items
                .iter()
                .any(|agent| agent.id == self.agent)
            {
                return Err("granted agent is not visible".into());
            }
            if !matches!(
                restricted()?.security().create_role("catchup-denied").await,
                Err(Error::Http {
                    status: StatusCode::FORBIDDEN,
                    ..
                } | Error::Api { code: 4000, .. })
            ) {
                return Err("agent-only identity can administer roles".into());
            }
            successful(security.rename_role(role.id, "catchup-renamed").await?)?;
            successful(
                security
                    .replace_policy(policy.id, "catchup-policy", &definition)
                    .await?,
            )?;
            successful(
                security
                    .replace_mapping_rule(
                        mapping.id,
                        "catchup-mapping",
                        &json!({"MATCH":{"username":"catchup-user"}}),
                    )
                    .await?,
            )?;
            successful(
                security
                    .assign_mapping_rules(role.id, &[mapping.id])
                    .await?,
            )?;
            successful(
                security
                    .remove_mapping_rules(role.id, &[mapping.id])
                    .await?,
            )?;
            successful(security.remove_roles(user.id, &[role.id]).await?)?;
            sleep(Duration::from_secs(2)).await;
            match restricted()?.agents().get(&self.agent).await {
                Ok(batch) if batch.is_success() && !batch.affected_items.is_empty() => {
                    return Err("removed grant still exposes the agent".into());
                }
                Ok(batch) if batch.is_success() && batch.affected_items.is_empty() => {}
                Err(
                    Error::Http {
                        status: StatusCode::FORBIDDEN,
                        ..
                    }
                    | Error::Api { code: 4000, .. },
                ) => {}
                result => return Err(format!("unexpected revocation result: {result:?}").into()),
            }
            successful(security.change_password(user.id, &password).await?)?;
            successful(security.remove_policies(role.id, &[policy.id]).await?)?;
            Ok(())
        }
        .await;
        let cleanup = async {
            successful(security.delete_users(&[user.id]).await?)?;
            successful(security.delete_roles(&[role.id]).await?)?;
            successful(security.delete_mapping_rules(&[mapping.id]).await?)?;
            successful(security.delete_policies(&[policy.id]).await?)?;
            Ok::<_, Box<dyn std::error::Error>>(())
        }
        .await;
        result?;
        cleanup
    }

    async fn indexer_security(&self) -> Result<()> {
        let security = self.indexer.security();
        let user = "catchup-indexer-user";
        let role = "catchup-indexer-role";
        let password = SecretString::new("Catchup!1234Stable");
        security
            .put_user(user, &UserDefinition::new(password.clone())?)
            .await?;
        let result = async {
            security
                .put_role(
                    role,
                    &RoleDefinition::default()
                        .index_permission(IndexPermission::new(["wazuh-alerts-*"], ["read"])),
                )
                .await?;
            security
                .put_role_mapping(role, &RoleMappingDefinition::default().user(user))
                .await?;
            if security.user(user).await?.reserved
                || security
                    .role(role)
                    .await?
                    .definition
                    .index_permissions
                    .is_empty()
                || security.role_mapping(role).await?.definition.users != [user]
            {
                return Err("indexer security readback mismatch".into());
            }
            let restricted = IndexerClient::builder(
                &self.indexer_url,
                IndexerAuth::basic(user, password.expose_secret()),
            )
            .vulnerability_indices("wazuh-rs-fixture-vulnerabilities")
            .connection(self.options.clone())
            .build()?;
            eventually(async || {
                Ok(restricted
                    .security()
                    .account()
                    .await?
                    .roles
                    .iter()
                    .any(|name| name == role))
            })
            .await?;
            if restricted.security().account().await?.user_name != user {
                return Err("indexer identity mismatch".into());
            }
            let alerts = restricted
                .search_alerts(&AlertQuery::new(TimeRange::new(
                    Timestamp::now() - SignedDuration::from_hours(1),
                    Timestamp::now(),
                )?))
                .await?;
            if !alerts.is_complete() || alerts.hits.hits.is_empty() {
                return Err("indexer read grant did not expose native alerts".into());
            }
            if !matches!(
                restricted
                    .search_vulnerabilities(&VulnerabilityQuery::new())
                    .await,
                Err(Error::Http {
                    status: StatusCode::FORBIDDEN,
                    ..
                })
            ) {
                return Err("existing vulnerability fixture index was not denied".into());
            }
            if !matches!(
                restricted.security().users().await,
                Err(Error::Http {
                    status: StatusCode::FORBIDDEN,
                    ..
                })
            ) {
                return Err("alert-only indexer identity can administer users".into());
            }
            security
                .put_role_mapping(role, &RoleMappingDefinition::default())
                .await?;
            eventually(async || {
                Ok(matches!(
                    restricted
                        .search_alerts(&AlertQuery::new(TimeRange::new(
                            Timestamp::now() - SignedDuration::from_hours(1),
                            Timestamp::now()
                        )?))
                        .await,
                    Err(Error::Http {
                        status: StatusCode::FORBIDDEN,
                        ..
                    })
                ))
            })
            .await?;
            Ok::<_, Box<dyn std::error::Error>>(())
        }
        .await;
        let cleanup = async {
            security.delete_user(user).await?;
            security.delete_role_mapping(role).await?;
            security.delete_role(role).await?;
            Ok::<_, Box<dyn std::error::Error>>(())
        }
        .await;
        result?;
        cleanup
    }

    async fn native_inventory(&self) -> Result<()> {
        let collected = successful(
            self.manager
                .inventory()
                .packages(&self.agent, &Query::new().filter("name", "dpkg"))
                .await?,
        )?;
        let package = collected
            .affected_items
            .first()
            .ok_or("dpkg was not collected from the agent")?;
        let expected = package
            .version
            .as_deref()
            .ok_or("collected dpkg version missing")?;
        eventually(async || {
            match self
                .indexer
                .search_inventory(
                    &InventoryQuery::new(InventoryKind::Packages)
                        .agent(&self.agent)
                        .name("dpkg"),
                )
                .await
            {
                Ok(response) => Ok(response.is_complete()
                    && response.hits.hits.iter().any(|hit| {
                        hit.index.starts_with("wazuh-states-inventory-packages-")
                            && hit
                                .source
                                .agent
                                .as_ref()
                                .and_then(|agent| agent.id.as_ref())
                                == Some(&self.agent)
                            && hit
                                .source
                                .package
                                .as_ref()
                                .and_then(|package| package.version.as_deref())
                                == Some(expected)
                            && hit.source.wazuh.is_some()
                    })),
                Err(Error::Http {
                    status: StatusCode::NOT_FOUND,
                    body,
                    ..
                }) if body["error"]["type"] == "index_not_found_exception" => Ok(false),
                Err(error) => Err(error.into()),
            }
        })
        .await?;
        // Every index the agent container fills, with a field that proves the
        // document decoded into its typed form. Services are missing, because
        // syscollector reads them over D-Bus and the container has none.
        for kind in [
            InventoryKind::Processes,
            InventoryKind::Users,
            InventoryKind::Groups,
            InventoryKind::System,
            InventoryKind::Hardware,
            InventoryKind::Networks,
            InventoryKind::Interfaces,
            InventoryKind::Protocols,
            InventoryKind::Ports,
        ] {
            let query = InventoryQuery::new(kind).agent(&self.agent);
            let prefix = kind.default_indices().trim_end_matches('*');
            eventually(async || match self.indexer.search_inventory(&query).await {
                Ok(response) => Ok(response.hits.hits.iter().any(|hit| {
                    let document = &hit.source;
                    let host = document.host.as_ref();
                    let network = document.network.as_ref();
                    // The compatibility suite left its own documents for this agent.
                    hit.index.starts_with(prefix)
                        && !hit.index.ends_with("wazuh-rs-fixture")
                        && document.agent.as_ref().and_then(|agent| agent.id.as_ref())
                            == Some(&self.agent)
                        && match kind {
                            InventoryKind::Processes => document
                                .process
                                .as_ref()
                                .is_some_and(|process| process.name.is_some()),
                            InventoryKind::Ports => document
                                .source
                                .as_ref()
                                .is_some_and(|source| source.port.is_some()),
                            InventoryKind::Users => document
                                .user
                                .as_ref()
                                .is_some_and(|user| user.name.is_some()),
                            InventoryKind::Groups => document
                                .group
                                .as_ref()
                                .is_some_and(|group| group.name.is_some()),
                            InventoryKind::System => host.is_some_and(|host| {
                                host.hostname.is_some()
                                    && host.os.as_ref().is_some_and(|os| os.platform.is_some())
                            }),
                            InventoryKind::Hardware => host.is_some_and(|host| host.cpu.is_some()),
                            InventoryKind::Networks => network.is_some_and(|net| net.ip.is_some()),
                            InventoryKind::Protocols => {
                                network.is_some_and(|net| net.r#type.is_some())
                            }
                            InventoryKind::Interfaces => document
                                .interface
                                .as_ref()
                                .is_some_and(|interface| interface.name.is_some()),
                            _ => false,
                        }
                })),
                Err(Error::Http {
                    status: StatusCode::NOT_FOUND,
                    body,
                    ..
                }) if body["error"]["type"] == "index_not_found_exception" => Ok(false),
                Err(error) => Err(error.into()),
            })
            .await
            .map_err(|error| format!("{kind:?}: {error}"))?;
        }

        // The state index must answer "who has this address now".
        let networks = self
            .indexer
            .search_inventory(&InventoryQuery::new(InventoryKind::Networks).agent(&self.agent))
            .await?;
        let address = networks
            .hits
            .hits
            .iter()
            .find_map(|hit| hit.source.network.as_ref()?.ip.clone())
            .ok_or("indexed network has no address")?;
        let holders = self
            .indexer
            .search_inventory(
                &InventoryQuery::new(InventoryKind::Networks)
                    .indicator(&Indicator::Ip(address.parse()?)),
            )
            .await?;
        let holds_address = |document: &InventoryDocument| {
            let network = document.network.as_ref();
            network.is_some_and(|network| network.ip.as_ref() == Some(&address))
        };
        let is_agent = |document: &InventoryDocument| {
            let agent = document.agent.as_ref();
            agent.and_then(|agent| agent.id.as_ref()) == Some(&self.agent)
        };
        let found = &holders.hits.hits;
        if !found.iter().any(|hit| is_agent(&hit.source))
            || !found.iter().all(|hit| holds_address(&hit.source))
        {
            return Err("address lookup did not return exactly its holders".into());
        }
        println!(
            "native dpkg inventory: agent={}, version={expected}",
            self.agent
        );
        Ok(())
    }

    async fn native_vulnerability_feed(&self) -> Result<()> {
        for (name, version) in [("wazuh-rs-vulnerable", "1.0.0"), ("wazuh-rs-safe", "3.0.0")] {
            let collected = successful(
                self.manager
                    .inventory()
                    .packages(&self.agent, &Query::new().filter("name", name))
                    .await?,
            )?;
            if collected.affected_items.len() != 1
                || collected.affected_items[0].version.as_deref() != Some(version)
            {
                return Err(
                    format!("native scanner package was not collected: {name}/{version}").into(),
                );
            }
            let state = self
                .indexer
                .search_inventory(
                    &InventoryQuery::new(InventoryKind::Packages)
                        .agent(&self.agent)
                        .name(name),
                )
                .await?;
            if !state.is_complete()
                || !state.hits.hits.iter().any(|hit| {
                    hit.source
                        .package
                        .as_ref()
                        .and_then(|package| package.version.as_deref())
                        == Some(version)
                })
            {
                return Err(
                    format!("native scanner package was not indexed: {name}/{version}").into(),
                );
            }
        }
        let cve = CveId::new("CVE-2099-0001")?;
        let positive = VulnerabilityQuery::new()
            .agent(&self.agent)
            .cve(&cve)
            .package("wazuh-rs-vulnerable");
        eventually(
            async || match self.indexer.search_vulnerabilities(&positive).await {
                Ok(response) => Ok(response.is_complete()
                    && response.hits.hits.iter().any(|hit| {
                        hit.index.starts_with("wazuh-states-vulnerabilities-")
                            && hit
                                .source
                                .agent
                                .as_ref()
                                .and_then(|agent| agent.id.as_ref())
                                == Some(&self.agent)
                            && hit
                                .source
                                .package
                                .as_ref()
                                .and_then(|package| package.version.as_deref())
                                == Some("1.0.0")
                            && hit
                                .source
                                .vulnerability
                                .as_ref()
                                .is_some_and(|vulnerability| {
                                    vulnerability.id.as_deref() == Some("CVE-2099-0001")
                                        && vulnerability.severity.as_deref() == Some("Critical")
                                        && vulnerability.score.as_ref().is_some_and(|score| {
                                            score["base"] == 9.8 && score["version"] == "3.1"
                                        })
                                        && vulnerability.extra.get("under_evaluation")
                                            == Some(&json!(false))
                                        && vulnerability.extra.get("scanner").is_some_and(
                                            |scanner| {
                                                scanner["vendor"] == "Wazuh"
                                                    && scanner["source"]
                                                        == "Canonical Security Tracker"
                                            },
                                        )
                                })
                    })),
                Err(Error::Http {
                    status: StatusCode::NOT_FOUND,
                    body,
                    ..
                }) if body["error"]["type"] == "index_not_found_exception" => Ok(false),
                Err(error) => Err(error.into()),
            },
        )
        .await?;
        let negative = self
            .indexer
            .search_vulnerabilities(
                &VulnerabilityQuery::new()
                    .agent(&self.agent)
                    .cve(&cve)
                    .package("wazuh-rs-safe"),
            )
            .await?;
        if !negative.is_complete() || negative.hits.total.value() != 0 {
            return Err("safe version produced a native vulnerability".into());
        }
        println!("native synthetic vulnerability feed: CVE-2099-0001, affected 1.0.0, safe 3.0.0");
        Ok(())
    }

    async fn content_and_configuration(&self) -> Result<()> {
        eventually(async || {
            Ok(
                successful(self.manager.agents().get(&self.agent).await?)?.affected_items[0]
                    .status
                    .as_deref()
                    == Some("active"),
            )
        })
        .await?;
        let rule = RuleFile::new("wazuh_rs_catchup")
            .rule(
                CustomRule::new(110010, 7, "Catch-up fixture marker.")
                    .decoded_as("wazuh-rs-catchup"),
            )
            .rule(
                CustomRule::new(110011, 0, "Catch-up fixture allowlist.")
                    .if_sid(110010)
                    .list(
                        "catchup.user",
                        "etc/lists/wazuh-rs-catchup",
                        ListLookup::MatchKey,
                    ),
            )
            .to_xml()?;
        let decoder = "<decoder name=\"wazuh-rs-catchup\"><prematch>^wazuh-rs-catchup </prematch><regex>^wazuh-rs-catchup (\\S+)</regex><order>catchup.user</order></decoder>";
        let configuration = "<agent_config><localfile><location>/fixtures/catchup.log</location><log_format>syslog</log_format></localfile></agent_config>";
        let original = self.manager.configuration().manager().await?;
        if !original.contains("</ruleset>") {
            return Err("manager ruleset section missing".into());
        }
        self.manager.agents().create_group("catchup-group").await?;
        tokio::fs::write(self.files.join("catchup.log"), "").await?;
        self.manager
            .configuration()
            .replace_group("catchup-group", configuration)
            .await?;
        let stored = self.manager.configuration().group("catchup-group").await?;
        if !stored.contains("/fixtures/catchup.log") {
            return Err("group configuration did not round-trip".into());
        }
        if self
            .manager
            .configuration()
            .replace_group("catchup-group", "<agent_config>")
            .await
            .is_ok()
        {
            return Err("invalid shared XML was accepted".into());
        }
        if self.manager.configuration().group("catchup-group").await? != stored {
            return Err("invalid XML replaced working configuration".into());
        }
        successful(
            self.manager
                .content(ContentKind::Decoders)
                .put("wazuh-rs-catchup.xml", decoder, false)
                .await?,
        )?;
        successful(
            self.manager
                .content(ContentKind::Lists)
                .put("wazuh-rs-catchup", "allowed:\n", false)
                .await?,
        )?;
        successful(
            self.manager
                .content(ContentKind::Rules)
                .put("wazuh-rs-catchup.xml", &rule, false)
                .await?,
        )?;
        for kind in [
            ContentKind::Rules,
            ContentKind::Decoders,
            ContentKind::Lists,
        ] {
            let filename = if kind == ContentKind::Lists {
                "wazuh-rs-catchup"
            } else {
                "wazuh-rs-catchup.xml"
            };
            let listed = successful(
                self.manager
                    .content(kind)
                    .list(&Query::new().filter("filename", filename))
                    .await?,
            )?;
            if !listed
                .affected_items
                .iter()
                .any(|file| file.file == filename)
            {
                return Err("uploaded file absent from listing".into());
            }
            if self.manager.content(kind).read(filename).await?.is_empty() {
                return Err("uploaded file read returned no content".into());
            }
        }
        let updated = original.replacen(
            "</ruleset>",
            "<list>etc/lists/wazuh-rs-catchup</list></ruleset>",
            1,
        );
        self.manager
            .configuration()
            .replace_manager(&updated)
            .await?;
        let validation = successful(self.manager.configuration().validate_manager().await?)?;
        if !validation
            .affected_items
            .iter()
            .all(|node| node.status == "OK")
        {
            return Err("new manager configuration did not validate".into());
        }
        successful(
            self.manager
                .agents()
                .assign_group_many(&AgentTargets::one(self.agent.clone()), "catchup-group")
                .await?,
        )?;
        if !matches!(
            self.manager
                .configuration()
                .wait_for_synchronization(&self.agent, WaitOptions::new(Duration::from_secs(80)))
                .await?,
            WaitOutcome::Ready(_)
        ) {
            return Err("shared-file checksum did not synchronize".into());
        }
        successful(
            self.manager
                .agents()
                .restart(&AgentTargets::one(self.agent.clone()))
                .await?,
        )?;
        let before = successful(
            self.manager
                .health()
                .manager_daemon_stats(&[Daemon::Analysisd])
                .await?,
        )?
        .affected_items
        .remove(0)
        .uptime
        .ok_or("analysisd startup time missing")?;
        let receipt = successful(self.manager.configuration().reload_analysisd().await?)?;
        if receipt.affected_items.is_empty() {
            return Err("analysisd reload receipt missing".into());
        }
        let after = successful(
            self.manager
                .health()
                .manager_daemon_stats(&[Daemon::Analysisd])
                .await?,
        )?;
        if after.affected_items[0].uptime.as_ref() != Some(&before) {
            return Err("analysisd reload restarted the daemon".into());
        }
        if !matches!(self.manager.configuration().ruleset_synchronization(&[]).await,Err(Error::Http {body,..}) if body["error"]==3013)
        {
            return Err("disabled cluster ruleset synchronization was not an error".into());
        }
        eventually(async || {
            match self
                .manager
                .agents()
                .active_configuration(&self.agent, "logcollector", "localfile")
                .await
            {
                Ok(value) => Ok(value.to_string().contains("/fixtures/catchup.log")),
                Err(Error::Http {
                    status: StatusCode::BAD_REQUEST,
                    body,
                    ..
                }) if body["error"] == 1740 => Ok(false),
                Err(error) if restarting(&error) => Ok(false),
                Err(error) => Err(error.into()),
            }
        })
        .await?;
        let blocked = self
            .manager
            .detection()
            .logtest("wazuh-rs-catchup blocked", "catchup", "syslog", None)
            .await?;
        if blocked.alert != Some(true) {
            return Err(format!("custom rule did not alert: {:?}", blocked.output).into());
        }
        let allowed = self
            .manager
            .detection()
            .logtest("wazuh-rs-catchup allowed", "catchup", "syslog", None)
            .await?;
        if allowed.alert != Some(false) {
            return Err(format!("CDB allowlist did not suppress: {:?}", allowed.output).into());
        }
        let cdb = successful(
            self.manager
                .content(ContentKind::Lists)
                .read_cdb("wazuh-rs-catchup")
                .await?,
        )?;
        if cdb
            .affected_items
            .first()
            .and_then(|entries| entries.get("allowed"))
            .map(String::as_str)
            != Some("")
        {
            return Err("parsed CDB allowlist mismatch".into());
        }
        for result in [&blocked, &allowed] {
            let token = result
                .token
                .as_ref()
                .ok_or("logtest session token missing")?;
            let closed = self
                .manager
                .detection()
                .close_logtest_session(token)
                .await?;
            if closed.codemsg != 0 {
                return Err("logtest session close failed".into());
            }
        }
        let start = Timestamp::now();
        tokio::fs::write(self.files.join("catchup.log"), "wazuh-rs-catchup blocked\n").await?;
        eventually(async || {
            let query = AlertQuery::new(TimeRange::new(start, Timestamp::now())?)
                .agent(&self.agent)
                .rule("110010");
            match self.indexer.search_alerts(&query).await {
                Ok(response) => Ok(response.is_complete() && !response.hits.hits.is_empty()),
                Err(Error::Http {
                    status: StatusCode::NOT_FOUND,
                    ..
                }) => Ok(false),
                Err(error) => Err(error.into()),
            }
        })
        .await?;
        self.manager
            .configuration()
            .replace_manager(&original)
            .await?;
        successful(
            self.manager
                .agents()
                .remove_from_group_many(&AgentTargets::one(self.agent.clone()), "catchup-group")
                .await?,
        )?;
        successful(self.manager.agents().delete_group("catchup-group").await?)?;
        for kind in [
            ContentKind::Rules,
            ContentKind::Decoders,
            ContentKind::Lists,
        ] {
            let filename = if kind == ContentKind::Lists {
                "wazuh-rs-catchup"
            } else {
                "wazuh-rs-catchup.xml"
            };
            successful(self.manager.content(kind).delete(filename).await?)?;
        }
        Ok(())
    }

    async fn upgrade_rejection(&self) -> Result<()> {
        eventually(async || {
            Ok(
                successful(self.manager.agents().get(&self.agent).await?)?.affected_items[0]
                    .status
                    .as_deref()
                    == Some("active"),
            )
        })
        .await?;
        let targets = AgentTargets::one(self.agent.clone());
        let rejected = self
            .manager
            .upgrades()
            .submit(&targets, &UpgradeOptions::new(self.version.as_str())?)
            .await?;
        if rejected.is_success()
            || !rejected.affected_items.is_empty()
            || rejected.failed_items.is_empty()
            || rejected
                .failed_items
                .iter()
                .any(|item| item.error.code != 1822)
        {
            return Err(format!(
                "same-version upgrade did not return version rejection 1822: {:?}",
                rejected.failed_items
            )
            .into());
        }
        successful(self.manager.tasks().list(&Query::new()).await?)?;
        let _results = self.manager.upgrades().results(&targets).await?;
        Ok(())
    }

    /// Upgrades the older agent to the target version. The WPK is staged in
    /// the manager's cache by `run-matrix.sh`; the script also reads back the
    /// agent's binary and package versions afterwards.
    async fn upgrade_version(&self, agent: &AgentId, from: &str) -> Result<()> {
        let initial = successful(self.manager.agents().get(agent).await?)?;
        if initial.affected_items.len() != 1
            || initial.affected_items[0].version.as_deref()
                != Some(format!("Wazuh v{from}").as_str())
            || initial.affected_items[0].status.as_deref() != Some("active")
        {
            return Err("upgrade agent does not match the enrolled source version".into());
        }
        let outdated = successful(self.manager.agents().outdated(&Query::new()).await?)?;
        if !outdated.affected_items.iter().any(|item| item.id == *agent)
            || outdated
                .affected_items
                .iter()
                .any(|item| item.id == self.agent)
        {
            return Err("outdated agents do not match the enrolled versions".into());
        }

        let accepted = successful(
            self.manager
                .upgrades()
                .submit(
                    &AgentTargets::one(agent.clone()),
                    &UpgradeOptions::new(self.version.as_str())?.package_type(PackageType::Deb),
                )
                .await?,
        )?;
        if accepted.affected_items.len() != 1 || accepted.affected_items[0].agent != *agent {
            return Err("upgrade did not return exactly one matching receipt".into());
        }

        let outcome = self
            .manager
            .tasks()
            .wait_for_upgrade(
                &accepted.affected_items[0],
                WaitOptions::new(Duration::from_secs(180)).interval(Duration::from_secs(2)),
            )
            .await?;
        match outcome {
            WaitOutcome::Ready(batch)
                if batch.is_success()
                    && batch.affected_items.len() == 1
                    && matches!(
                        batch.affected_items[0].status.as_deref(),
                        Some("Done" | "Updated")
                    )
                    && batch.affected_items[0].error_message.is_none() => {}
            outcome => {
                return Err(format!("upgrade did not finish successfully: {outcome:?}").into());
            }
        }

        eventually(async || {
            let batch = successful(self.manager.agents().get(agent).await?)?;
            Ok(batch.affected_items.len() == 1
                && batch.affected_items[0].status.as_deref() == Some("active")
                && batch.affected_items[0].version.as_deref()
                    == Some(format!("Wazuh v{}", self.version).as_str()))
        })
        .await
    }
}

#[tokio::test]
#[ignore = "mutates the disposable current-target fixture; invoke through ci/run-matrix.sh"]
async fn native_configuration_content_rbac_and_upgrade_contracts() -> Result<()> {
    let fixture = Fixture::new().await?;
    let mut cases = Vec::new();
    macro_rules! case {
        ($name:literal, $future:expr) => {{
            let result=$future.await;
            let detail=result.as_ref().err().map(|error| match error.downcast_ref::<Error>() {
                Some(Error::Http {status,body,..}) => format!("HTTP {status}: {body}"),
                Some(Error::Api {code,details,..}) => format!("API {code}: {details}"),
                _=>error.to_string(),
            });
            println!("{}: {} {}",$name,if result.is_ok() {"passed"} else {"failed"},detail.as_deref().unwrap_or_default());
            cases.push(json!({"name":$name,"passed":result.is_ok(),"detail":detail}));
        }};
    }
    case!(
        "groups.add_replace_and_checksum_synchronization",
        fixture.group_reassignment()
    );
    case!(
        "security.restricted_identity_and_lifecycle",
        fixture.security()
    );
    case!(
        "security.indexer_restricted_identity_and_lifecycle",
        fixture.indexer_security()
    );
    case!(
        "ingestion.native_indexed_inventory",
        fixture.native_inventory()
    );
    case!(
        "ingestion.native_indexed_vulnerability_feed",
        fixture.native_vulnerability_feed()
    );
    case!(
        "upgrades.same_version_rejection_and_task_reads",
        fixture.upgrade_rejection()
    );
    if let Some((agent, from)) = &fixture.upgrade {
        case!(
            "upgrades.version_change_and_reconnect",
            fixture.upgrade_version(agent, from)
        );
    }
    case!(
        "content.configuration_activation_ingestion_and_cdb",
        fixture.content_and_configuration()
    );
    let environment: Value = serde_json::from_str(&env::var("WAZUH_MATRIX_ENV")?)?;
    let report = json!({"environment":environment,"completed":true,"cases":cases});
    tokio::fs::write(
        env::var("WAZUH_CATCHUP_REPORT")?,
        serde_json::to_vec_pretty(&report)?,
    )
    .await?;
    if cases.iter().any(|case| case["passed"] != true) {
        return Err("native catch-up workflows failed".into());
    }
    Ok(())
}
