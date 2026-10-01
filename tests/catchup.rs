use chrono::Utc;
use serde_json::{Value, json};
use std::{env, path::PathBuf};
use tokio::time::{Duration, sleep};
use wazuh_rs::{
    AgentId, AgentTargets, Batch, ConnectionOptions, Error, IndexerAuth, IndexerClient,
    ManagerAuth, ManagerClient, Method, Query, SecretString,
    agents::GroupAssignment,
    content::ContentKind,
    health::Daemon,
    indexer::{AlertQuery, TimeRange},
    poll::{WaitOptions, WaitOutcome},
    security::{Effect, PolicyDefinition},
    tasks::UpgradeOptions,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

struct Fixture {
    manager: ManagerClient,
    indexer: IndexerClient,
    agent: AgentId,
    files: PathBuf,
    options: ConnectionOptions,
    manager_url: String,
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
        Error::Transport { .. } | Error::Http { status: 503, .. } => true,
        Error::Http {
            status: 500, body, ..
        } => body["error"] == 1017,
        Error::Api { code: 1017, .. } => true,
        _ => false,
    }
}

impl Fixture {
    async fn new() -> Result<Self> {
        if env::var("WAZUH_MATRIX_DISPOSABLE").as_deref() != Ok("1") {
            return Err("disposable matrix fixture required".into());
        }
        let environment: Value = serde_json::from_str(&env::var("WAZUH_MATRIX_ENV")?)?;
        if environment["row"]["version"] != "4.14.8" {
            return Err("catch-up workflows require the pinned 4.14.8 target".into());
        }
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
            files: env::var("WAZUH_MATRIX_FIXTURES")?.into(),
            options,
            manager_url,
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
            if !matches!(
                client.security().create_role("catchup-denied").await,
                Err(Error::Http { status: 403, .. }) | Err(Error::Api { code: 4000, .. })
            ) {
                return Err("unprivileged role administration was not denied".into());
            }
            successful(security.assign_policies(role.id, &[policy.id]).await?)?;
            successful(security.assign_roles(user.id, &[role.id]).await?)?;
            sleep(Duration::from_secs(2)).await;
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
                Err(Error::Http { status: 403, .. }) | Err(Error::Api { code: 4000, .. })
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
                Err(Error::Http { status: 403, .. } | Error::Api { code: 4000, .. }) => {}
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
        let rule = "<group name=\"wazuh_rs_catchup,\"><rule id=\"110010\" level=\"7\"><decoded_as>wazuh-rs-catchup</decoded_as><description>Catch-up fixture marker.</description></rule><rule id=\"110011\" level=\"0\"><if_sid>110010</if_sid><list field=\"catchup.user\" lookup=\"match_key\">etc/lists/wazuh-rs-catchup</list><description>Catch-up fixture allowlist.</description></rule></group>";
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
                .put("wazuh-rs-catchup.xml", rule, false)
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
        match self
            .manager
            .raw_json(Method::PUT, &["manager", "restart"], &[], None)
            .await
        {
            Ok(reply) if reply["error"] == 0 => {}
            Err(
                Error::Transport {
                    delivery: wazuh_rs::error::Delivery::Unknown,
                    ..
                }
                | Error::Body { .. }
                | Error::Deadline {
                    delivery: wazuh_rs::error::Delivery::Unknown,
                    ..
                },
            ) => println!(
                "manager restart reply was unavailable; observing activation without replay"
            ),
            result => return Err(format!("manager restart was not accepted: {result:?}").into()),
        }
        eventually(async || {
            match self
                .manager
                .health()
                .manager_daemon_stats(&[Daemon::Analysisd])
                .await
            {
                Ok(batch) => Ok(successful(batch)?.affected_items.iter().any(|daemon| {
                    daemon
                        .uptime
                        .as_ref()
                        .is_some_and(|uptime| uptime != &before)
                })),
                Err(error) if restarting(&error) => Ok(false),
                Err(error) => Err(error.into()),
            }
        })
        .await?;
        eventually(async || {
            match self
                .manager
                .agents()
                .active_configuration(&self.agent, "logcollector", "localfile")
                .await
            {
                Ok(value) => Ok(value.to_string().contains("/fixtures/catchup.log")),
                Err(Error::Http {
                    status: 400, body, ..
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
        let start = Utc::now();
        tokio::fs::write(self.files.join("catchup.log"), "wazuh-rs-catchup blocked\n").await?;
        eventually(async || {
            let query = AlertQuery::new(TimeRange::new(start, Utc::now())?)
                .agent(&self.agent)
                .rule("110010");
            match self.indexer.search_alerts(&query).await {
                Ok(response) => Ok(response.is_complete() && !response.hits.hits.is_empty()),
                Err(Error::Http { status: 404, .. }) => Ok(false),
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
            .submit(&targets, &UpgradeOptions::new("4.14.8")?)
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
}

#[tokio::test]
#[ignore = "mutates the disposable 4.14.8 fixture; invoke through ci/run-matrix.sh"]
async fn native_configuration_content_rbac_and_upgrade_contracts() -> Result<()> {
    let fixture = Fixture::new().await?;
    let mut cases = Vec::new();
    macro_rules! case {
        ($name:literal, $future:expr) => {{
            let result=$future.await;
            let detail=result.as_ref().err().map(|error| match error.downcast_ref::<Error>() {
                Some(Error::Http {status,body,..}) => format!("HTTP {status}: {body}"),
                Some(Error::Api {code,details}) => format!("API {code}: {details}"),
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
        "upgrades.same_version_rejection_and_task_reads",
        fixture.upgrade_rejection()
    );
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
