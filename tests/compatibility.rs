#![allow(clippy::too_many_lines, reason = "scenario tests read top to bottom")]

use std::{
    collections::BTreeSet,
    env,
    future::Future,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Instant,
};

use futures_util::{StreamExt, pin_mut};
use jiff::{SignedDuration, Timestamp};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::time::{Duration, sleep, timeout};
use wazuh_rs::{
    AgentId, AgentTargets, Batch, ConnectionOptions, Error, IndexerAuth, IndexerClient,
    ManagerAuth, ManagerClient, Method, Query, RequestOptions, StatusCode,
    agents::{AgentImport, ReplaceExisting},
    detection::Requirement,
    health::Daemon,
    indexer::{
        Aggregation, AlertQuery, CveId, DateHistogramAggregation, Indicator, InventoryKind,
        InventoryQuery, SearchOptions, SortOrder, TermsAggregation, TimeRange, VulnerabilityQuery,
    },
    response::ResponseCommand,
    security::{Effect, PolicyDefinition, SecurityConfiguration},
    soc::{HuntQuery, Section, SocClient, TriageOptions},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// A manager restart alone took up to 48 seconds in CI.
const CASE_LIMIT: Duration = Duration::from_secs(180);

#[derive(Serialize)]
struct Case {
    name: &'static str,
    status: &'static str,
    seconds: f64,
    detail: Option<String>,
}

#[derive(Serialize)]
struct Report {
    environment: Value,
    started_at: Timestamp,
    completed: bool,
    cases: Vec<Case>,
    #[serde(skip)]
    path: PathBuf,
}

impl Report {
    async fn save(&self) -> Result<()> {
        let temporary = self.path.with_extension("tmp");
        tokio::fs::write(&temporary, serde_json::to_vec_pretty(self)?).await?;
        tokio::fs::rename(temporary, &self.path).await?;
        Ok(())
    }

    async fn run(
        &mut self,
        name: &'static str,
        absent_on_this_version: bool,
        test: impl Future<Output = Result<()>>,
    ) -> Result<()> {
        let started = Instant::now();
        let (status, detail) = match timeout(CASE_LIMIT, test).await {
            Ok(Ok(())) => ("passed", None),
            Ok(Err(error)) => {
                let unavailable = absent_on_this_version
                    && matches!(
                        error.downcast_ref::<Error>(),
                        Some(Error::Http {
                            status: StatusCode::NOT_FOUND,
                            ..
                        })
                    );
                (
                    if unavailable { "unavailable" } else { "failed" },
                    Some(match error.downcast_ref::<Error>() {
                        Some(Error::Decode(source)) => format!("invalid response JSON: {source}"),
                        Some(Error::Http { status, body, .. }) => format!("HTTP {status}: {body}"),
                        Some(Error::Api { code, details, .. }) => {
                            format!("API error {code}: {details}")
                        }
                        _ => error.to_string(),
                    }),
                )
            }
            Err(_) => ("failed", Some("case exceeded its time limit".into())),
        };
        println!("{name}: {status} {}", detail.as_deref().unwrap_or_default());
        self.cases.push(Case {
            name,
            status,
            seconds: started.elapsed().as_secs_f64(),
            detail,
        });
        self.save().await
    }
}

fn require(condition: bool, message: &str) -> Result<()> {
    if !condition {
        return Err(message.to_owned().into());
    }
    Ok(())
}

fn successful<T>(batch: Batch<T>) -> Result<Batch<T>> {
    require(
        batch.is_success(),
        &format!(
            "batch error {}, {} item failures: {:?}",
            batch.error, batch.total_failed_items, batch.failed_items
        ),
    )?;
    Ok(batch)
}

async fn eventually<F, Fut>(mut check: F) -> Result<()>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<bool>>,
{
    for _ in 0..40 {
        if check().await? {
            return Ok(());
        }
        sleep(Duration::from_secs(2)).await;
    }
    Err("expected fixture state was not observed within 80 seconds".into())
}

/// Waits until the manager can read an agent that was registered a moment ago.
///
/// The key file and the agent database can get a new agent after the response.
/// Until then a removal fails with 1701 or 1731 and a replacement with a duplicate
/// name. For reads only 1701 means "not yet"; anything else fails.
async fn registered(manager: &ManagerClient, id: &AgentId) -> Result<()> {
    eventually(|| async {
        let agent = manager.agents().get(id).await?;
        if !agent.failed_items.is_empty()
            && agent
                .failed_items
                .iter()
                .all(|failure| failure.error.code == 1701)
        {
            return Ok(false);
        }

        Ok(successful(agent)?.affected_items.len() == 1)
    })
    .await
}

/// Waits until a removed agent is gone. The manager works through additions before
/// removals, so an ID that is reused too early can lose its new database record.
async fn unregistered(manager: &ManagerClient, id: &AgentId) -> Result<()> {
    eventually(|| async {
        let agent = manager.agents().get(id).await?;
        Ok(agent
            .failed_items
            .iter()
            .any(|failure| failure.error.code == 1701))
    })
    .await
}

fn rejected<T>(result: std::result::Result<T, Error>) -> bool {
    result.is_err_and(|error| error.status() == Some(StatusCode::BAD_REQUEST))
}

fn denied<T>(result: std::result::Result<T, Error>) -> bool {
    result.is_err_and(|error| error.status() == Some(StatusCode::FORBIDDEN))
}

/// Whether an error is expected while the manager restarts or its API comes back.
fn restarting(error: &Error) -> bool {
    matches!(
        error,
        Error::Transport { .. } | Error::Api { code: 1017, .. }
    ) || error
        .status()
        .is_some_and(|status| status.is_server_error())
}

fn loopback(variable: &str) -> Result<String> {
    let value = env::var(variable)?;
    let url = url::Url::parse(&value)?;
    require(
        matches!(url.host_str(), Some("127.0.0.1" | "localhost")),
        "matrix writes require a loopback fixture URL",
    )?;
    Ok(value)
}

async fn inventory_search_case(indexer: &IndexerClient, kind: InventoryKind) -> Result<()> {
    let index = kind.default_indices().replace('*', "wazuh-rs-fixture");
    let (section, time_field) = match kind {
        InventoryKind::Packages | InventoryKind::BrowserExtensions => {
            ("package", Some("installed"))
        }
        InventoryKind::Processes => ("process", Some("start")),
        InventoryKind::Users => ("user", Some("last_login")),
        InventoryKind::Services => ("service", None),
        _ => return Err("unhandled inventory fixture".into()),
    };
    let mut properties = json!({"name":{"type":"keyword"}});
    if let Some(field) = time_field {
        properties[field] = json!({"type":"date"});
    }
    indexer.raw_json(Method::PUT, &[&index], &[], Some(&json!({"settings":{"number_of_shards":1,"number_of_replicas":0},"mappings":{"properties":{
        "agent":{"properties":{"id":{"type":"keyword"}}},
        (section):{"properties":properties}
    }}}))).await?;
    for (id, agent, name, date) in [
        ("older", "001", "needle", "2025-01-01T00:00:00Z"),
        ("newer", "002", "needle", "2026-01-01T00:00:00Z"),
        ("unrelated", "003", "other", "2026-02-01T00:00:00Z"),
    ] {
        let mut source = json!({"agent":{"id":agent},(section):{"name":name},"wazuh":{"cluster":{"name":"matrix"}}});
        if let Some(field) = time_field {
            source[section][field] = json!(date);
        }
        if kind == InventoryKind::BrowserExtensions {
            source["browser"] = json!({"name":"chrome","profile":{"name":"Default"}});
            source["package"]["enabled"] = json!(true);
            source["package"]["permissions"] = json!(["tabs", "storage"]);
        }
        indexer
            .raw_json(
                Method::PUT,
                &[&index, "_doc", id],
                &[("refresh".into(), "true".into())],
                Some(&source),
            )
            .await?;
    }
    let sort_field =
        time_field.map_or_else(|| "agent.id".into(), |field| format!("{section}.{field}"));
    let options = SearchOptions::new().sort(&sort_field, SortOrder::Desc);
    let query = InventoryQuery::new(kind)
        .name("needle")
        .page_size(1)
        .options(
            options
                .clone()
                .aggregate("agents", Aggregation::terms("agent.id", 10)),
        );
    let result = indexer.search_inventory(&query).await?;
    require(
        result.is_complete() && result.is_truncated() && result.hits.total.value() == 2,
        "fleet inventory query count incorrect",
    )?;
    require(
        result.hits.hits[0].id == "newer"
            && result.hits.hits[0]
                .source
                .agent
                .as_ref()
                .and_then(|a| a.id.as_ref())
                .map(AgentId::as_str)
                == Some("002"),
        "inventory sort or agent attribution incorrect",
    )?;
    if kind == InventoryKind::BrowserExtensions {
        require(
            result.hits.hits[0]
                .source
                .browser
                .as_ref()
                .and_then(|b| b.name.as_deref())
                == Some("chrome"),
            "browser context missing",
        )?;
    }
    let terms: TermsAggregation = result.aggregation("agents")?;
    require(
        terms.is_complete()
            && terms.buckets.len() == 2
            && terms.buckets.iter().all(|b| b.doc_count == 1),
        "inventory aggregation incorrect",
    )?;
    let query = query.options(options);
    let mut cursor = indexer
        .scroll_inventory(&query, Duration::from_secs(30))
        .await?;
    let mut ids = Vec::new();
    while let Some(page) = cursor.next_page().await? {
        require(page.is_complete(), "inventory scroll incomplete")?;
        ids.extend(page.hits.hits.into_iter().map(|hit| hit.id));
    }
    cursor.close().await?;
    require(
        ids == ["newer", "older"],
        "inventory scroll lost order or documents",
    )?;
    let absent = indexer
        .search_inventory(&InventoryQuery::new(kind).name("absent-fixture"))
        .await?;
    require(
        absent.is_complete() && absent.hits.total.value() == 0,
        "inventory name filter did not exclude documents",
    )?;
    Ok(())
}

#[tokio::test]
#[ignore = "creates and mutates disposable fixtures; invoke through ci/run-matrix.sh"]
async fn image_compatibility() -> Result<()> {
    require(
        env::var("WAZUH_MATRIX_DISPOSABLE").as_deref() == Ok("1"),
        "disposable matrix environment required",
    )?;
    let environment: Value = serde_json::from_str(&env::var("WAZUH_MATRIX_ENV")?)?;
    let expected = environment["row"]["version"]
        .as_str()
        .ok_or("missing matrix version")?
        .to_owned();
    let extended = environment["row"]["extended_inventory"]
        .as_bool()
        .ok_or("missing capability declaration")?;
    let mut report = Report {
        environment,
        started_at: Timestamp::now(),
        completed: false,
        cases: Vec::new(),
        path: env::var("WAZUH_MATRIX_REPORT")?.into(),
    };
    report.environment["crate_version"] = json!(env!("CARGO_PKG_VERSION"));
    report.save().await?;
    let ca = tokio::fs::read(env::var("WAZUH_API_CA")?).await?;
    // Creating seeded indices can take over 10s while native templates are
    // being installed. Keep the normal indexer timeout, without replaying PUTs.
    let options = ConnectionOptions::default().root_certificate_pem(ca);
    let manager = ManagerClient::builder(
        loopback("WAZUH_API_URL")?,
        ManagerAuth::credentials(env::var("WAZUH_API_USER")?, env::var("WAZUH_API_PASSWORD")?),
    )
    .connection(options.clone().timeout(Duration::from_secs(10)))
    .build()?;
    let indexer = IndexerClient::builder(
        loopback("WAZUH_INDEXER_URL")?,
        IndexerAuth::basic(
            env::var("WAZUH_INDEXER_USER")?,
            env::var("WAZUH_INDEXER_PASSWORD")?,
        ),
    )
    .connection(options.clone())
    .alert_indices("wazuh-rs-fixture-alerts")
    .vulnerability_indices("wazuh-rs-fixture-vulnerabilities")
    .build()?;
    let agent = AgentId::new(env::var("WAZUH_TEST_AGENT")?)?;
    let targets = AgentTargets::one(agent.clone());
    let fixtures = PathBuf::from(env::var("WAZUH_MATRIX_FIXTURES")?);
    // Prerelease binaries can report just the numeric version. The resolver
    // verifies the stage separately before pinning the images and agent.
    let (info, base) = if let Some((base, _)) = expected.split_once('-') {
        (manager.info().await?, base)
    } else {
        (manager.check_compatibility().await?, expected.as_str())
    };
    let matches_version = |version: &str| version == expected || version == base;
    require(
        matches_version(
            info.api_version
                .strip_prefix('v')
                .unwrap_or(&info.api_version),
        ),
        "running API version differs from pinned matrix row",
    )?;
    let identity = successful(manager.agents().get(&agent).await?)?;
    require(
        identity.affected_items.len() == 1,
        "fixture agent was not found",
    )?;
    require(
        identity.affected_items[0]
            .version
            .as_deref()
            .and_then(|version| version.strip_prefix("Wazuh v"))
            .is_some_and(matches_version),
        "fixture agent version differs from matrix row",
    )?;
    report.environment["reported_manager_version"] = json!(info.api_version);
    report.environment["reported_agent_version"] = json!(identity.affected_items[0].version);
    report.environment["reported_indexer"] = indexer.raw_json(Method::GET, &[], &[], None).await?;
    report.save().await?;
    let query = Query::new().limit(20);

    macro_rules! case {
        ($name:literal, $body:expr) => {
            report
                .run($name, false, async {
                    $body;
                    Ok(())
                })
                .await?;
        };
    }

    case!("agents.read_and_pagination", {
        let pages = manager.agents().pages(Query::new().limit(1));
        pin_mut!(pages);
        let mut ids = BTreeSet::new();
        while let Some(page) = pages.next().await {
            for item in successful(page?)?.affected_items {
                require(ids.insert(item.id), "pagination duplicated an agent")?;
            }
        }
        require(
            ids.contains(&agent) && ids.len() >= 2,
            "pagination did not retrieve the fixture and manager",
        )?;
        let filtered = successful(
            manager
                .agents()
                .list(&Query::new().wql("name=matrix-agent;status=active"))
                .await?,
        )?;
        require(
            filtered.affected_items.len() == 1 && filtered.affected_items[0].id == agent,
            "agent filter returned the wrong identity",
        )?;
    });
    case!("health.agent_collection", {
        tokio::fs::write(
            fixtures.join("collected.log"),
            b"wazuh-rs collection health probe\n",
        )
        .await?;
        eventually(|| async {
            let stats = manager.health().logcollector_stats(&agent).await?;
            if !stats.failed_items.is_empty()
                && stats
                    .failed_items
                    .iter()
                    .all(|failure| failure.error.code == 1117)
            {
                return Ok(false);
            }
            let stats = successful(stats)?;
            Ok(stats.affected_items.iter().any(|stats| {
                stats
                    .global
                    .as_ref()
                    .and_then(|global| global.files.as_ref())
                    .is_some_and(|files| {
                        files.iter().any(|file| {
                            file.location.as_deref() == Some("/fixtures/collected.log")
                                && file.events.unwrap_or(0) > 0
                        })
                    })
            }))
        })
        .await?;
        let stats = successful(manager.health().agent_stats(&agent).await?)?;
        require(
            stats
                .affected_items
                .iter()
                .any(|stats| stats.msg_sent.unwrap_or(0) > 0 && stats.last_ack.is_some()),
            "endpoint send counters missing",
        )?;
        let daemons = successful(
            manager
                .health()
                .agent_daemon_stats(&agent, &[Daemon::Remoted, Daemon::Analysisd])
                .await?,
        )?;
        require(
            daemons.affected_items.len() == 2
                && daemons.affected_items.iter().all(|daemon| {
                    daemon.timestamp.is_some()
                        && daemon
                            .agents
                            .as_ref()
                            .is_some_and(|agents| !agents.is_empty())
                }),
            "manager per-agent statistics missing",
        )?;
    });
    case!("health.manager", {
        let health = manager.health();
        let status = successful(health.manager_status().await?)?;
        require(
            status
                .affected_items
                .iter()
                .any(|s| s.daemons.get("wazuh-analysisd").map(String::as_str) == Some("running")),
            "analysisd is not running",
        )?;
        let daemon_stats = successful(
            health
                .manager_daemon_stats(&[Daemon::Analysisd, Daemon::Remoted, Daemon::Db])
                .await?,
        )?;
        require(
            daemon_stats.affected_items.len() == 3
                && daemon_stats.affected_items.iter().all(|s| {
                    s.timestamp.is_some() && s.metrics.as_ref().is_some_and(|m| !m.is_empty())
                }),
            "manager daemon metrics missing",
        )?;
        let logs = successful(
            health
                .manager_logs(&Query::new().limit(1).sort("-timestamp"))
                .await?,
        )?;
        require(
            logs.affected_items.len() == 1
                && logs.affected_items[0].timestamp.is_some()
                && logs.affected_items[0].description.is_some(),
            "manager log missing",
        )?;
    });
    case!("health.cluster_status", {
        let status = manager.health().cluster_status().await?;
        require(
            ["yes", "no"].contains(&status.enabled.as_str())
                && ["yes", "no"].contains(&status.running.as_str()),
            "cluster status missing",
        )?;
        if status.enabled == "no" {
            require(
                manager.health().cluster_health(&[]).await.is_err(),
                "disabled cluster returned a health report",
            )?;
        } else {
            let nodes = successful(manager.health().cluster_nodes(&query).await?)?;
            require(
                !nodes.affected_items.is_empty(),
                "enabled cluster has no visible nodes",
            )?;
            let health = successful(manager.health().cluster_health(&[]).await?)?;
            require(
                !health.affected_items.is_empty(),
                "cluster health has no nodes",
            )?;
            for node in nodes.affected_items {
                let name = node.name.ok_or("cluster node has no name")?;
                successful(manager.health().node_status(&name).await?)?;
                successful(
                    manager
                        .health()
                        .node_daemon_stats(&name, &[Daemon::Remoted])
                        .await?,
                )?;
                successful(
                    manager
                        .health()
                        .node_logs(&name, &Query::new().limit(1))
                        .await?,
                )?;
            }
        }
    });

    case!("agents.active_configuration", {
        let config = manager
            .agents()
            .active_configuration(&agent, "logcollector", "localfile")
            .await?;
        require(config.is_object(), "active configuration is not an object")?;
    });
    case!("inventory.os_hardware", {
        let os = successful(manager.inventory().os(&agent).await?)?;
        require(
            os.affected_items
                .iter()
                .any(|o| o.hostname.as_deref() == Some("matrix-agent")),
            "OS hostname missing",
        )?;
        require(
            !successful(manager.inventory().hardware(&agent).await?)?
                .affected_items
                .is_empty(),
            "hardware inventory empty",
        )?;
    });
    case!("inventory.packages", {
        let packages = successful(manager.inventory().packages(&agent, &query).await?)?;
        require(
            packages
                .affected_items
                .iter()
                .any(|p| p.name.is_some() && p.version.is_some()),
            "package names/versions missing",
        )?;
    });
    case!("inventory.processes", {
        let processes = successful(manager.inventory().processes(&agent, &query).await?)?;
        require(
            processes
                .affected_items
                .iter()
                .any(|p| p.pid.is_some() && p.name.is_some()),
            "process inventory missing",
        )?;
    });
    case!("inventory.network", {
        require(
            !successful(manager.inventory().netiface(&agent, &query).await?)?
                .affected_items
                .is_empty(),
            "network interfaces empty",
        )?;
        require(
            !successful(manager.inventory().netaddr(&agent, &query).await?)?
                .affected_items
                .is_empty(),
            "network addresses empty",
        )?;
        successful(manager.inventory().ports(&agent, &query).await?)?;
    });
    report
        .run("inventory.users", !extended, async {
            eventually(|| async {
                let users = successful(manager.inventory().users(&agent, &query).await?)?;
                Ok(users.affected_items.iter().any(|u| {
                    u.user
                        .as_ref()
                        .is_some_and(|u| u.name.as_deref() == Some("root"))
                }))
            })
            .await
        })
        .await?;
    report
        .run("inventory.services", !extended, async {
            successful(manager.inventory().services(&agent, &query).await?)?;
            Ok(())
        })
        .await?;
    case!("sca.known_pass_and_failure", {
        eventually(|| async {
            let policies = successful(manager.sca().policies(&agent, &query).await?)?;
            Ok(policies.affected_items.iter().any(|p| {
                p.policy_id == "wazuh_rs_fixture" && p.pass == Some(1) && p.fail == Some(1)
            }))
        })
        .await?;
        eventually(|| async {
            let checks = successful(
                manager
                    .sca()
                    .checks(&agent, "wazuh_rs_fixture", &Query::new())
                    .await?,
            )?;
            Ok(checks.affected_items.len() == 2
                && checks.affected_items.iter().all(|c| c.result.is_some()))
        })
        .await?;
        let checks = successful(
            manager
                .sca()
                .checks(&agent, "wazuh_rs_fixture", &Query::new())
                .await?,
        )?;
        require(
            checks.affected_items.iter().any(|c| {
                c.title.as_deref() == Some("Fixture file exists")
                    && c.result.as_deref() == Some("passed")
            }),
            &format!(
                "known passing SCA check absent: {:?}",
                checks.affected_items
            ),
        )?;
        let failed = successful(
            manager
                .sca()
                .checks(
                    &agent,
                    "wazuh_rs_fixture",
                    &Query::new().filter("result", "failed"),
                )
                .await?,
        )?;
        require(
            failed.affected_items.len() == 1
                && failed.affected_items[0].title.as_deref() == Some("Absent fixture file")
                && failed.affected_items[0].remediation.is_some(),
            "known SCA failure/remediation absent",
        )?;
    });
    case!("fim.scan_and_changed_hash", {
        let filter = Query::new().filter("file", "/fixtures/fim/known-file");
        eventually(|| async {
            Ok(!successful(manager.fim().files(&agent, &filter).await?)?
                .affected_items
                .is_empty())
        })
        .await?;
        let original = successful(manager.fim().files(&agent, &filter).await?)?.affected_items[0]
            .sha256
            .clone();
        require(original.is_some(), "original FIM hash absent")?;
        tokio::fs::write(
            fixtures.join("fim/known-file"),
            b"changed by compatibility test\n",
        )
        .await?;
        successful(manager.fim().run_scan(&targets).await?)?;
        eventually(|| async {
            let result = successful(manager.fim().files(&agent, &filter).await?)?;
            Ok(result
                .affected_items
                .iter()
                .any(|f| f.sha256.is_some() && f.sha256 != original))
        })
        .await?;
        require(
            !successful(manager.fim().last_scan(&agent).await?)?
                .affected_items
                .is_empty(),
            "last scan metadata absent",
        )?;
    });
    case!("detection.rules_decoders_logtest", {
        require(
            !successful(
                manager
                    .detection()
                    .rules(&Query::new().filter("rule_ids", "110001"))
                    .await?,
            )?
            .affected_items
            .is_empty(),
            "fixture rule absent",
        )?;
        require(
            !successful(manager.detection().decoders(&query).await?)?
                .affected_items
                .is_empty(),
            "decoders empty",
        )?;
        let result = manager
            .detection()
            .logtest(
                r#"{"wazuh_rs_fixture":"known-event"}"#,
                "matrix",
                "syslog",
                None,
            )
            .await?;
        let id = result
            .typed_output()?
            .and_then(|output| output.rule)
            .ok_or("logtest did not match a rule")?
            .id;
        require(
            id.as_u64() == Some(110001),
            "logtest matched the wrong rule",
        )?;
    });
    case!("response.dispatch_and_execution", {
        let receipt = manager
            .response()
            .dispatch(&targets, &ResponseCommand::new("wazuh-rs-marker0")?)
            .await?;
        successful(receipt.dispatch)?;
        eventually(|| async {
            Ok(tokio::fs::read_to_string(fixtures.join("response/marker"))
                .await
                .ok()
                .as_deref()
                == Some("executed\n"))
        })
        .await?;
    });

    let time = TimeRange::new(
        Timestamp::now() - SignedDuration::from_hours(1),
        Timestamp::now() + SignedDuration::from_mins(1),
    )?;
    case!("indexer.seeded_alert_queries_and_scroll", {
        indexer
            .raw_json(
                Method::PUT,
                &["wazuh-rs-fixture-alerts"],
                &[],
                Some(&json!({"mappings":{"properties":{
                    "timestamp":{"type":"date"},"agent":{"properties":{"id":{"type":"keyword"}}},
                    "rule":{"properties":{"id":{"type":"keyword"},"level":{"type":"integer"}}},
                    "data":{"properties":{"srcip":{"type":"ip"}}}
                }}})),
            )
            .await?;
        for id in ["one", "two", "three"] {
            indexer.raw_json(Method::PUT, &["wazuh-rs-fixture-alerts", "_doc", id], &[("refresh".into(), "true".into())],
                Some(&json!({"timestamp":Timestamp::now(),"agent":{"id":agent},"rule":{"id":"110001","level":10},"data":{"srcip":"192.0.2.10"},"fixture":{"id":id}}))).await?;
        }
        let alert_query = AlertQuery::new(time.clone())
            .agent(&agent)
            .minimum_level(10)
            .indicator(&Indicator::Ip("192.0.2.10".parse()?))
            .page_size(1);
        let hits = indexer.search_alerts(&alert_query).await?;
        require(
            hits.is_complete()
                && hits.is_truncated()
                && hits.hits.total.value() == 3
                && hits.hits.hits.len() == 1,
            "alert query/pagination metadata incorrect",
        )?;
        let mut scroll = indexer
            .scroll_alerts(&alert_query, Duration::from_secs(60))
            .await?;
        let mut ids = BTreeSet::new();
        while let Some(page) = scroll.next_page().await? {
            require(page.is_complete(), "incomplete scroll page")?;
            for hit in page.hits.hits {
                require(ids.insert(hit.id), "scroll duplicated a hit")?;
            }
        }
        require(ids.len() == 3, "scroll lost fixture documents")?;
        scroll.close().await?;
    });
    case!("indexer.seeded_vulnerability_queries", {
        indexer.raw_json(Method::PUT, &["wazuh-rs-fixture-vulnerabilities"], &[], Some(&json!({"mappings":{"properties":{
            "agent":{"properties":{"id":{"type":"keyword"}}},"vulnerability":{"properties":{"id":{"type":"keyword"},"severity":{"type":"keyword"}}},
            "package":{"properties":{"name":{"type":"keyword"},"version":{"type":"keyword"}}}
        }}}))).await?;
        indexer.raw_json(Method::PUT, &["wazuh-rs-fixture-vulnerabilities", "_doc", "known"], &[("refresh".into(), "true".into())],
            Some(&json!({"agent":{"id":agent},"package":{"name":"fixture-package","version":"1.0"},"vulnerability":{"id":"CVE-2026-12345","severity":"High"}}))).await?;
        let query = VulnerabilityQuery::new()
            .agent(&agent)
            .cve(&CveId::new("CVE-2026-12345")?)
            .severity("High")
            .package("fixture-package");
        let result = indexer.search_vulnerabilities(&query).await?;
        require(
            result.is_complete()
                && result.hits.total.value() == 1
                && result.hits.hits[0]
                    .source
                    .package
                    .as_ref()
                    .and_then(|p| p.name.as_deref())
                    == Some("fixture-package"),
            "known vulnerability fixture missing",
        )?;
        let prioritized = indexer
            .search_vulnerabilities(&query.priority_order())
            .await?;
        require(
            prioritized.is_complete()
                && prioritized.hits.total.value() == 1
                && prioritized.hits.hits[0].id == "known",
            "prioritized vulnerability fixture missing",
        )?;
    });
    for (name, kind) in [
        ("indexer.inventory_packages", InventoryKind::Packages),
        ("indexer.inventory_processes", InventoryKind::Processes),
        ("indexer.inventory_services", InventoryKind::Services),
        ("indexer.inventory_users", InventoryKind::Users),
        (
            "indexer.inventory_browser_extensions",
            InventoryKind::BrowserExtensions,
        ),
    ] {
        report
            .run(name, false, inventory_search_case(&indexer, kind))
            .await?;
    }
    case!("indexer.aggregations_and_timeline", {
        let options = SearchOptions::new()
            .sort("timestamp", SortOrder::Asc)
            .aggregate("agents", Aggregation::terms("agent.id", 10))
            .aggregate("timeline", Aggregation::date_histogram("timestamp", "1h"))
            .aggregations_only();
        let result = indexer
            .search_alerts(&AlertQuery::new(time.clone()).options(options))
            .await?;
        require(
            result.is_complete() && result.hits.hits.is_empty() && result.hits.total.value() == 3,
            "aggregation-only response incorrect",
        )?;
        let terms: TermsAggregation = result.aggregation("agents")?;
        require(
            terms.is_complete() && terms.buckets.len() == 1 && terms.buckets[0].doc_count == 3,
            "alert aggregation incorrect",
        )?;
        let timeline: DateHistogramAggregation = result.aggregation("timeline")?;
        require(
            timeline.buckets.iter().map(|b| b.doc_count).sum::<u64>() == 3,
            "timeline lost events",
        )?;
        let result = indexer
            .search_vulnerabilities(
                &VulnerabilityQuery::new().options(
                    SearchOptions::new()
                        .aggregate("packages", Aggregation::terms("package.name", 10))
                        .aggregations_only(),
                ),
            )
            .await?;
        let packages: TermsAggregation = result.aggregation("packages")?;
        require(
            result.is_complete()
                && packages.is_complete()
                && packages.buckets.len() == 1
                && packages.buckets[0].key == "fixture-package",
            "vulnerability aggregation incorrect",
        )?;
        let soc = SocClient::new("matrix", manager.clone(), indexer.clone())?;
        let report = soc
            .hunt(
                &HuntQuery::Inventory(InventoryQuery::new(InventoryKind::Packages).name("needle")),
                10,
            )
            .await?;
        require(
            report.complete && !report.truncated && report.endpoints.len() == 2,
            "inventory hunt attribution incorrect",
        )?;
    });
    case!("soc.triage_and_hunt", {
        let soc = SocClient::new("matrix", manager.clone(), indexer.clone())?;
        let hunt = soc
            .hunt(&HuntQuery::Cve(CveId::new("CVE-2026-12345")?), 10)
            .await?;
        require(
            hunt.complete
                && !hunt.truncated
                && hunt.endpoints.len() == 1
                && hunt.endpoints[0].agent.agent_id == agent,
            "hunt attribution incorrect",
        )?;
        let triage = soc
            .triage(&agent, &TriageOptions::new(time.clone()))
            .await?;
        require(
            matches!(triage.identity, Section::Available { limited: false, .. }),
            "triage identity unavailable",
        )?;
        require(
            matches!(
                triage.vulnerabilities,
                Section::Available { limited: false, .. }
            ),
            "triage vulnerability fixture unavailable",
        )?;
        require(
            matches!(triage.users, Section::Available { .. }) == extended,
            "triage did not retain expected inventory availability",
        )?;
    });
    // Reads the alerts that the manager indexes itself, not the seeded fixtures.
    let ingestion = IndexerClient::builder(
        loopback("WAZUH_INDEXER_URL")?,
        IndexerAuth::basic(
            env::var("WAZUH_INDEXER_USER")?,
            env::var("WAZUH_INDEXER_PASSWORD")?,
        ),
    )
    .connection(options.clone())
    .build()?;
    case!("ingestion.fim_alert", {
        let query = AlertQuery::new(time)
            .agent(&agent)
            .filter(json!({"term":{"syscheck.path":"/fixtures/fim/known-file"}}));
        eventually(|| async {
            let hits = match ingestion.search_alerts(&query).await {
                Ok(hits) => hits,
                Err(Error::Http {
                    status: StatusCode::NOT_FOUND,
                    ..
                }) => return Ok(false),
                Err(error) => return Err(error.into()),
            };
            Ok(hits.is_complete()
                && hits.hits.hits.iter().any(|hit| {
                    hit.source
                        .syscheck
                        .as_ref()
                        .is_some_and(|s| s["event"] == "modified" && s["sha256_after"].is_string())
                }))
        })
        .await?;
    });
    case!("detection.catalogs_and_event_injection", {
        let detection = manager.detection();
        let groups = successful(
            detection
                .rule_groups(&Query::new().filter("search", "wazuh_rs"))
                .await?,
        )?;
        require(
            groups
                .affected_items
                .iter()
                .any(|group| group == "wazuh_rs"),
            "fixture rule group missing",
        )?;
        for (requirement, filter) in [
            (Requirement::PciDss, "pci_dss"),
            (Requirement::Nist80053, "nist-800-53"),
            (Requirement::Mitre, "mitre"),
        ] {
            let covered = successful(detection.rule_requirements(requirement, &query).await?)?;
            let id = covered
                .affected_items
                .iter()
                .find(|id| !id.starts_with('$'))
                .ok_or("stock rules cover no requirement of this framework")?;

            // An ID from another framework would match no rule.
            let tagged = Query::new().filter(filter, id).limit(1);
            require(
                !successful(detection.rules(&tagged).await?)?
                    .affected_items
                    .is_empty(),
                "a listed requirement belongs to another framework",
            )?;
        }
        let lists = successful(
            detection
                .lists(&Query::new().filter("filename", "audit-keys"))
                .await?,
        )?;
        require(
            lists.affected_items[0]
                .items
                .iter()
                .any(|entry| entry.key == "audit-wazuh-w" && entry.value == "write"),
            "CDB list entries missing",
        )?;

        let started = Timestamp::now() - SignedDuration::from_secs(5);
        let sent = successful(
            detection
                .send_events(&[r#"{"wazuh_rs_fixture":"known-event"}"#])
                .await?,
        )?;
        require(sent.affected_items.len() == 1, "event was not queued")?;
        let window = TimeRange::new(started, started + SignedDuration::from_mins(5))?;
        let alerts = AlertQuery::new(window)
            .agent(&AgentId::new("000")?)
            .rule("110001")
            .filter(json!({"term":{"location":"API-Webhook"}}));
        eventually(|| async { Ok(!ingestion.search_alerts(&alerts).await?.hits.hits.is_empty()) })
            .await?;
    });
    case!("groups.lifecycle_and_configuration", {
        manager.agents().create_group("matrix-group").await?;
        successful(
            manager
                .agents()
                .assign_group(&agent, "matrix-group")
                .await?,
        )?;
        eventually(|| async {
            let result = successful(manager.agents().get(&agent).await?)?;
            Ok(result.affected_items[0]
                .group
                .iter()
                .any(|g| g == "matrix-group"))
        })
        .await?;
        let groups = successful(manager.agents().groups(&query).await?)?;
        require(
            groups
                .affected_items
                .iter()
                .any(|g| g.name == "matrix-group"),
            "created group is absent",
        )?;

        // Wazuh lists the member of `matrix-group` for `matrix_group` as well.
        manager.agents().create_group("matrix_group").await?;
        let listed = manager
            .raw_json(
                Method::GET,
                &["groups", "matrix_group", "agents"],
                &[],
                None,
            )
            .await?;
        require(
            listed["data"]["affected_items"][0]["id"] == agent.as_str(),
            "Wazuh no longer matches group names by pattern",
        )?;
        require(
            manager
                .agents()
                .group_members("matrix_group")
                .await?
                .is_empty()
                && manager.agents().group_members("matrix-group").await? == [agent.clone()],
            "group members do not match the group exactly",
        )?;
        successful(
            manager
                .agents()
                .group_configuration("matrix-group", &query)
                .await?,
        )?;
        successful(manager.agents().configuration_sync(&agent).await?)?;
        manager
            .agents()
            .remove_from_group(&agent, "matrix-group")
            .await?;
        let deleted = manager
            .raw_json(
                Method::DELETE,
                &["groups"],
                &[("groups_list".into(), "matrix-group,matrix_group".into())],
                None,
            )
            .await?;
        require(deleted["error"] == 0, "fixture group cleanup failed")?;
    });
    case!("agents.fleet_summaries", {
        let status = manager.agents().status_summary().await?;
        require(
            status.connection.active >= 1 && status.connection.total >= status.connection.active,
            "status summary does not count the fixture agent",
        )?;
        let overview = manager.agents().overview().await?;
        require(
            overview.agent_status.connection.total == status.connection.total
                && overview.agent_os.iter().any(|os| os.count > 0)
                && overview.groups.iter().any(|group| group.name == "default")
                && overview.last_registered_agent.len() == 1,
            "fleet overview is incomplete",
        )?;
        let outdated = successful(manager.agents().outdated(&query).await?)?;
        require(
            outdated.affected_items.iter().all(|item| item.id != agent),
            "an agent on the manager's version is listed as outdated",
        )?;
        let ungrouped = successful(manager.agents().ungrouped(&query).await?)?;
        require(
            ungrouped.affected_items.iter().all(|item| item.id != agent),
            "an agent with a group is listed as ungrouped",
        )?;

        let node = overview
            .nodes
            .iter()
            .find_map(|node| node.node_name.as_deref().filter(|name| *name != "unknown"))
            .ok_or("fleet overview has no node")?;
        let all = successful(manager.agents().list(&Query::new()).await?)?;
        let expected: BTreeSet<_> = all
            .affected_items
            .into_iter()
            .filter(|item| {
                let own_node = item.extra.get("node_name").is_some_and(|name| name == node);
                own_node && item.id.as_str() != "000"
            })
            .map(|item| item.id)
            .collect();
        let members = manager.agents().node_members(node).await?;
        require(
            expected.contains(&agent) && BTreeSet::from_iter(members) == expected,
            "node members do not match the node",
        )?;
        require(
            manager.agents().node_members("all").await?.is_empty()
                && manager
                    .agents()
                    .node_members(&node.to_uppercase())
                    .await?
                    .is_empty(),
            "node members include agents of another node",
        )?;
    });
    case!("agents.import_and_replacement", {
        let created = manager.agents().register("matrix-import", "any").await?;
        let import = AgentImport::from_enrollment_key(&created.key)?;
        require(
            rejected(manager.agents().register("matrix-import", "any").await),
            "a duplicate name replaced the registered agent",
        )?;
        require(
            rejected(manager.agents().insert(&import).await),
            "a duplicate ID replaced the registered agent",
        )?;

        registered(&manager, &created.id).await?;
        successful(
            manager
                .agents()
                .remove(&AgentTargets::one(created.id.clone()), true)
                .await?,
        )?;
        unregistered(&manager, &created.id).await?;
        let inserted = manager.agents().insert(&import).await?;
        require(
            inserted.id == created.id
                && inserted.key.expose_secret() == created.key.expose_secret(),
            "import changed the agent's ID or key",
        )?;

        registered(&manager, &inserted.id).await?;
        let replace = ReplaceExisting::new().registered_for(Duration::ZERO);
        let replacement = manager
            .agents()
            .register_replacing("matrix-import", "any", &replace)
            .await?;
        require(
            replacement.id != created.id,
            "replacement kept the old identity",
        )?;
        registered(&manager, &replacement.id).await?;
        successful(
            manager
                .agents()
                .remove(&AgentTargets::one(replacement.id), true)
                .await?,
        )?;
    });
    case!("security.tokens_run_as_and_settings", {
        let security = manager.security();
        // A token issued in the second of a revocation is rejected as well.
        let usable = || {
            eventually(|| async {
                match manager.agents().get(&agent).await {
                    Ok(_) => Ok(true),
                    Err(error) if error.status() == Some(StatusCode::UNAUTHORIZED) => Ok(false),
                    Err(error) => Err(error.into()),
                }
            })
        };

        // A client that kept its token must see it rejected when all are revoked.
        let rejections = Arc::new(AtomicUsize::new(0));
        let count = rejections.clone();
        let bystander = ManagerClient::builder(
            loopback("WAZUH_API_URL")?,
            ManagerAuth::credentials(env::var("WAZUH_API_USER")?, env::var("WAZUH_API_PASSWORD")?),
        )
        .connection(options.clone())
        .build()?
        .with_request_options(RequestOptions::new().observe_responses(move |event| {
            if event.response.status == StatusCode::UNAUTHORIZED {
                count.fetch_add(1, Ordering::SeqCst);
            }
        }));
        let revoked = || {
            let before = rejections.load(Ordering::SeqCst);
            let (bystander, rejections, agent) = (&bystander, &rejections, &agent);
            async move {
                eventually(|| async {
                    match bystander.agents().get(agent).await {
                        Ok(_) => Ok(rejections.load(Ordering::SeqCst) > before),
                        Err(error) if error.status() == Some(StatusCode::UNAUTHORIZED) => Ok(false),
                        Err(error) => Err(error.into()),
                    }
                })
                .await
            }
        };
        bystander.agents().get(&agent).await?;

        let before = security.configuration().await?;
        let changed = SecurityConfiguration::new(1200, before.rbac_mode);
        security.replace_configuration(&changed).await?;
        usable().await?;
        require(
            security.configuration().await? == changed,
            "security configuration did not round-trip",
        )?;
        revoked().await?;
        security.reset_configuration().await?;
        usable().await?;
        require(
            security.configuration().await? == before,
            "reset did not restore the default configuration",
        )?;
        revoked().await?;
        security.revoke_all_tokens().await?;
        usable().await?;
        revoked().await?;

        // Last, because it can revoke the token that the checks above watch. It
        // does not have to: up to 4.14.12 one of the two authentication processes
        // can miss a logout. In CI on 4.14.11 an old token still worked after 80
        // seconds.
        security.log_out().await?;
        usable().await?;

        let password = "MatrixRunAs!1234";
        let user = successful(
            security
                .create_user("matrix-gateway", &password.into())
                .await?,
        )?
        .affected_items
        .remove(0);
        let role = successful(security.create_role("matrix-run-as").await?)?
            .affected_items
            .remove(0);
        let definition =
            PolicyDefinition::new(Effect::Allow, ["agent:read"], [format!("agent:id:{agent}")])?;
        let policy = successful(security.create_policy("matrix-run-as", &definition).await?)?
            .affected_items
            .remove(0);
        let mapping = successful(
            security
                .create_mapping_rule("matrix-run-as", &json!({"MATCH":{"team":"matrix"}}))
                .await?,
        )?
        .affected_items
        .remove(0);
        successful(security.assign_policies(role.id, &[policy.id]).await?)?;
        successful(
            security
                .assign_mapping_rules(role.id, &[mapping.id])
                .await?,
        )?;

        let acting_as = |team: &str| {
            ManagerClient::builder(
                loopback("WAZUH_API_URL")?,
                ManagerAuth::run_as("matrix-gateway", password, json!({"team": team})),
            )
            .connection(options.clone())
            .build()
            .map_err(Into::into)
        };
        let member: Result<ManagerClient> = acting_as("matrix");
        let member = member?;
        require(
            denied(member.agents().get(&agent).await),
            "run-as worked before it was allowed",
        )?;
        let allowed = successful(security.set_run_as(user.id, true).await?)?;
        require(
            allowed.affected_items[0].allow_run_as == Some(true),
            "run-as was not enabled",
        )?;
        eventually(|| async {
            match member.agents().get(&agent).await {
                Ok(batch) => Ok(successful(batch)?.affected_items.len() == 1),
                Err(error) if error.status() == Some(StatusCode::UNAUTHORIZED) => Ok(false),
                Err(error) => Err(error.into()),
            }
        })
        .await?;
        let me = successful(member.security().current_user().await?)?;
        require(
            me.affected_items[0].roles[0].rules[0].id == mapping.id,
            "current user lacks the mapping rule of its role",
        )?;
        let stranger: Result<ManagerClient> = acting_as("other");
        require(
            denied(stranger?.agents().get(&agent).await),
            "a context without a matching rule received permissions",
        )?;

        successful(security.delete_users(&[user.id]).await?)?;
        successful(security.delete_roles(&[role.id]).await?)?;
        successful(security.delete_policies(&[policy.id]).await?)?;
        successful(security.delete_mapping_rules(&[mapping.id]).await?)?;
    });
    case!("agents.restart_dispatch", {
        let restarted = successful(manager.agents().restart(&targets).await?)?;
        require(
            restarted.affected_items.contains(&agent),
            "restart dispatch omitted the fixture agent",
        )?;
        eventually(|| async {
            let reconnected = manager.agents().reconnect(&targets).await?;
            Ok(reconnected.affected_items.contains(&agent))
        })
        .await?;
    });
    case!("agents.registration_and_removal", {
        let created = manager
            .agents()
            .register("matrix-registration", "any")
            .await?;
        require(
            !created.key.expose_secret().is_empty(),
            "registration key missing",
        )?;
        registered(&manager, &created.id).await?;
        let removed = successful(
            manager
                .agents()
                .remove(&AgentTargets::one(created.id.clone()), true)
                .await?,
        )?;
        require(
            removed.affected_items.contains(&created.id),
            "removal did not include the created agent",
        )?;
    });

    case!("manager.restart_and_active_configuration", {
        let configuration = manager.configuration();
        let original = configuration.manager().await?;
        let changed = original.replacen("<logall>no</logall>", "<logall>yes</logall>", 1);
        require(changed != original, "fixture has no logall setting")?;
        require(
            matches!(
                configuration.replace_manager("<ossec_config><global><logall>maybe</logall></global></ossec_config>").await,
                Err(Error::PartialBatch { failed_items, .. }) if failed_items[0].error.code == 1908
            ),
            "an invalid configuration was not rejected with its reason",
        )?;
        require(
            configuration.manager().await? == original,
            "a rejected configuration changed the stored file",
        )?;

        let active = || async {
            let settings = configuration.active_manager("analysis", "global").await?;
            Ok::<_, Error>(settings.into_result()?.affected_items[0]["global"]["logall"].clone())
        };
        configuration.replace_manager(&changed).await?;
        require(
            active().await? == "no",
            "an upload changed the active settings without a restart",
        )?;
        let restarted = successful(configuration.restart_manager().await?)?;
        require(
            restarted.affected_items.len() == 1,
            "restart receipt does not name the manager",
        )?;
        eventually(|| async {
            match active().await {
                Ok(logall) => Ok(logall == "yes"),
                Err(Error::PartialBatch { .. }) => Ok(false),
                Err(error) if restarting(&error) => Ok(false),
                Err(error) => Err(error.into()),
            }
        })
        .await?;
        configuration.replace_manager(&original).await?;

        // Later suites need the agent back.
        eventually(|| async {
            let current = successful(manager.agents().get(&agent).await?)?;
            Ok(current.affected_items[0].status.as_deref() == Some("active"))
        })
        .await?;
    });

    report.completed = true;
    report.save().await?;
    require(
        report.cases.iter().all(|case| case.status != "failed"),
        "compatibility failures recorded in result.json",
    )
}
