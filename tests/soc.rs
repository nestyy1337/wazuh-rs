#![allow(clippy::too_many_lines, reason = "scenario tests read top to bottom")]

mod common;
use common::{Reply, Server, batch, interval, search};
use serde_json::json;
use wazuh_rs::{
    AgentId, AgentTargets, Error, Query, RequestOptions,
    indexer::{CveId, Indicator},
    response::ResponseCommand,
    soc::{HuntQuery, Section, SocClient, TriageOptions, TriageSection},
};

fn require_send<T: Send>(future: T) -> T {
    future
}

#[tokio::test]
async fn triage_prioritizes_critical_vulnerabilities_before_limiting_hits() {
    let manager = Server::start(|_| Reply::json(200, batch(json!([]), 0))).await;
    let indexer = Server::start(|request| {
        if request.path.contains("vulnerabilities") {
            let prioritized = request.body["sort"].as_array().is_some_and(|sort| {
                sort.iter()
                    .any(|field| field["vulnerability.score.base"]["order"] == "desc")
            });
            if prioritized {
                assert_eq!(request.body["sort"][0]["_score"]["order"], "desc");
                let score = &request.body["query"]["function_score"];
                assert_eq!(score["score_mode"], "max");
                assert_eq!(score["boost_mode"], "replace");
                assert_eq!(score["functions"][0], json!({"filter":{"terms":{"vulnerability.severity":["Critical","critical","CRITICAL"]}},"weight":4}));
                assert_eq!(score["functions"][1]["weight"], 3);
                assert_eq!(score["functions"][2]["weight"], 2);
                assert_eq!(score["functions"][3]["weight"], 1);
                assert_eq!(score["functions"][4], json!({"filter":{"match_all":{}},"weight":0}));
                assert_eq!(score["query"]["bool"]["filter"][0], json!({"term":{"agent.id":"001"}}));
                assert_eq!(request.body["sort"][1]["vulnerability.score.base"]["missing"], "_last");
            }
            let hits: Vec<_> = (0..100)
                .map(|id| {
                    let severity = if prioritized && id < 44 { "Critical" } else { "Medium" };
                    json!({
                        "_index":"vulnerabilities", "_id":id.to_string(),
                        "_source":{"vulnerability":{"severity":severity,"score":{"base":if id == 43 { None } else { Some(9.8) }}}}
                    })
                })
                .collect();
            Reply::json(200, search(json!(hits), 725))
        } else {
            Reply::json(200, search(json!([]), 0))
        }
    })
    .await;
    let client = SocClient::new("fixture", manager.manager(), indexer.indexer()).unwrap();
    let report = client
        .triage(
            &AgentId::new("001").unwrap(),
            &TriageOptions::new(interval()),
        )
        .await
        .unwrap();
    let Section::Available { data, limited, .. } = report.vulnerabilities else {
        panic!("vulnerabilities unavailable")
    };
    assert!(limited);
    assert_eq!(data.hits.total.value(), 725);
    assert_eq!(
        data.hits
            .hits
            .iter()
            .filter(|hit| hit
                .source
                .vulnerability
                .as_ref()
                .unwrap()
                .severity
                .as_deref()
                == Some("Critical"))
            .count(),
        44
    );
    assert_eq!(
        data.hits.hits[0]
            .source
            .vulnerability
            .as_ref()
            .unwrap()
            .severity
            .as_deref(),
        Some("Critical")
    );
}

#[tokio::test]
async fn triage_retains_structured_diagnostics_without_logging_response_values() {
    let manager = Server::start(|request| {
        if request.path == "/sca/001" {
            Reply::json(500, json!({"title":"Wazuh Internal Error","detail":"Timeout executing API request","error":3021,"token":"echoed-secret"}))
        } else {
            Reply::json(200, batch(json!([]), 0))
        }
    }).await;
    let indexer = Server::start(|_| Reply::json(200, search(json!([]), 0))).await;
    let client = SocClient::new("fixture", manager.manager(), indexer.indexer()).unwrap();
    let report = client
        .triage(
            &AgentId::new("001").unwrap(),
            &TriageOptions::new(interval()),
        )
        .await
        .unwrap();
    let serialized = serde_json::to_value(&report).unwrap();
    assert_eq!(serialized["policies"]["diagnostics"]["http_status"], 500);
    assert_eq!(serialized["policies"]["diagnostics"]["api_code"], 3021);
    assert_eq!(serialized["policies"]["diagnostics"]["timed_out"], true);
    assert_eq!(
        serialized["failed_checks"]["diagnostics"],
        serialized["policies"]["diagnostics"]
    );
    assert!(!serialized.to_string().contains("echoed-secret"));
    assert!(!format!("{report:?}").contains("echoed-secret"));
    assert!(
        matches!(report.policies.source_error(), Some(Error::Http { body, .. }) if body["detail"] == "Timeout executing API request" && body["token"] == "echoed-secret")
    );
    let Section::Unavailable { error, .. } = &report.policies else {
        panic!("policies should be unavailable")
    };
    assert!(!error.contains("echoed-secret"));
}

#[tokio::test]
async fn triage_flags_failed_checks_that_disagree_with_the_policy_summary() {
    let manager = Server::start(|request| {
        let body = match request.path.as_str() {
            "/sca/001" => batch(
                json!([
                    {"policy_id":"delayed", "fail":1},
                    {"policy_id":"empty", "fail":0},
                    {"policy_id":"unknown"},
                ]),
                3,
            ),
            _ => batch(json!([]), 0),
        };
        Reply::json(200, body)
    })
    .await;
    let indexer = Server::start(|_| Reply::json(200, search(json!([]), 0))).await;
    let client = SocClient::new("fixture", manager.manager(), indexer.indexer()).unwrap();
    let report = client
        .triage(
            &AgentId::new("001").unwrap(),
            &TriageOptions::new(interval()),
        )
        .await
        .unwrap();

    let Section::Available { data, limited, .. } = report.failed_checks else {
        panic!("expected per-policy results")
    };
    assert!(limited);
    assert_eq!(data.len(), 3);
    for policy in data {
        let Section::Available {
            limited,
            pagination,
            ..
        } = policy.checks
        else {
            panic!("expected a successful checks response")
        };
        assert_eq!(limited, policy.policy_id == "delayed");
        assert!(!pagination.unwrap().has_more);
    }
}

#[tokio::test]
async fn triage_pages_every_collection_and_each_policy_independently() {
    let collections = [
        (
            TriageSection::Packages,
            "packages",
            "/syscollector/001/packages",
        ),
        (
            TriageSection::Processes,
            "processes",
            "/syscollector/001/processes",
        ),
        (TriageSection::Ports, "ports", "/syscollector/001/ports"),
        (
            TriageSection::Services,
            "services",
            "/syscollector/001/services",
        ),
        (TriageSection::Users, "users", "/syscollector/001/users"),
        (TriageSection::Policies, "policies", "/sca/001"),
        (TriageSection::Files, "files", "/syscheck/001"),
        (TriageSection::Alerts, "alerts", ""),
        (TriageSection::FileChanges, "file_changes", ""),
        (TriageSection::Vulnerabilities, "vulnerabilities", ""),
    ];
    let manager = Server::start(move |request| {
        if let Some((index, _)) = collections
            .iter()
            .enumerate()
            .find(|(_, (_, _, path))| *path == request.path)
        {
            let offset = index + 10;
            assert_eq!(request.query["offset"], offset.to_string());
            assert_eq!(request.query["limit"], (index + 1).to_string());
            if request.path == "/sca/001" {
                return Reply::json(
                    200,
                    batch(
                        json!([{"policy_id":"cis_a"},{"policy_id":"cis_b"}]),
                        offset + 2,
                    ),
                );
            }
            return Reply::json(200, batch(json!([]), offset));
        }
        match request.path.as_str() {
            "/sca/001/checks/cis_a" => {
                assert_eq!(request.query["offset"], "5");
                assert_eq!(request.query["limit"], "2");
                assert_eq!(request.query["result"], "failed");
                Reply::json(200, batch(json!([{"id":6,"result":"failed"}]), 6))
            }
            "/sca/001/checks/cis_b" => {
                assert_eq!(request.query["offset"], "0");
                assert_eq!(request.query["limit"], "100");
                Reply::json(200, batch(json!([{"id":1,"result":"failed"}]), 2))
            }
            _ => Reply::json(200, batch(json!([]), 0)),
        }
    })
    .await;
    let indexer = Server::start(|request| {
        let index = if request.path.contains("vulnerabilities") {
            9
        } else if request.body.to_string().contains("syscheck.path") {
            8
        } else {
            7
        };
        assert_eq!(request.body["from"], index + 10);
        assert_eq!(request.body["size"], index + 1);
        Reply::json(200, search(json!([]), index + 10))
    })
    .await;
    let client = SocClient::new("fixture", manager.manager(), indexer.indexer()).unwrap();
    let mut options = TriageOptions::new(interval()).policy_checks_page("cis_a", 5, 2);
    for (index, (section, _, _)) in collections.iter().enumerate() {
        options = options.section_page(*section, index + 10, index + 1);
    }
    let report = client
        .triage(&AgentId::new("001").unwrap(), &options)
        .await
        .unwrap();
    let serialized = serde_json::to_value(report).unwrap();
    for (index, (_, name, _)) in collections.iter().enumerate() {
        assert_eq!(
            serialized[name]["pagination"],
            json!({"offset":index + 10,"limit":index + 1,"has_more":false}),
            "{name}"
        );
        assert_eq!(
            serialized[name]["limited"], true,
            "earlier {name} items were omitted"
        );
    }
    assert!(serialized["identity"].get("pagination").is_none());
    assert_eq!(
        serialized["failed_checks"]["data"][0]["checks"]["pagination"],
        json!({"offset":5,"limit":2,"has_more":false})
    );
    assert_eq!(
        serialized["failed_checks"]["data"][1]["checks"]["pagination"],
        json!({"offset":0,"limit":100,"has_more":true})
    );
}

#[tokio::test]
async fn triage_can_advance_a_section_without_advancing_other_sections() {
    let manager = Server::start(|request| {
        if request.path == "/syscollector/001/packages" {
            assert_eq!(request.query["limit"], "2");
            let items = if request.query["offset"] == "0" {
                json!([{"name":"a"},{"name":"b"}])
            } else {
                json!([{"name":"c"}])
            };
            Reply::json(200, batch(items, 3))
        } else {
            if request.path == "/syscollector/001/processes" {
                assert_eq!(request.query["offset"], "0");
                assert_eq!(request.query["limit"], "100");
            }
            Reply::json(200, batch(json!([]), 0))
        }
    })
    .await;
    let indexer = Server::start(|_| Reply::json(200, search(json!([]), 0))).await;
    let client = SocClient::new("fixture", manager.manager(), indexer.indexer()).unwrap();
    let agent = AgentId::new("001").unwrap();
    let options = TriageOptions::new(interval()).section_page(TriageSection::Packages, 0, 2);
    let first = client.triage(&agent, &options).await.unwrap();
    let Section::Available {
        pagination: Some(page),
        ..
    } = first.packages
    else {
        panic!("missing package page")
    };
    assert!(page.has_more);
    let next = options.section_page(
        TriageSection::Packages,
        page.offset + page.limit,
        page.limit,
    );
    let second = client.triage(&agent, &next).await.unwrap();
    let Section::Available {
        pagination: Some(page),
        data,
        ..
    } = second.packages
    else {
        panic!("missing package page")
    };
    assert!(!page.has_more);
    assert_eq!(data.affected_items[0].name.as_deref(), Some("c"));
}

#[tokio::test]
async fn invalid_triage_pages_fail_before_any_network_request() {
    let manager = Server::start(|_| Reply::json(200, batch(json!([]), 0))).await;
    let indexer = Server::start(|_| Reply::json(200, search(json!([]), 0))).await;
    let client = SocClient::new("fixture", manager.manager(), indexer.indexer()).unwrap();
    let options = TriageOptions::new(interval());
    let invalid = [
        (
            options.clone().section_page(TriageSection::Packages, 0, 0),
            "limit",
        ),
        (
            options.clone().section_page(TriageSection::Alerts, 0, 5001),
            "limit",
        ),
        (
            options
                .clone()
                .section_page(TriageSection::Vulnerabilities, 9901, 100),
            "offset",
        ),
        (
            options
                .clone()
                .section_page(TriageSection::FileChanges, usize::MAX, 1),
            "offset",
        ),
        (options.clone().policy_checks_page("cis", 0, 0), "limit"),
        (options.policy_checks_page("../cis", 0, 1), "policy_id"),
    ];
    for (options, expected) in invalid {
        let error = client
            .triage(&AgentId::new("001").unwrap(), &options)
            .await
            .unwrap_err();
        assert!(
            matches!(error, Error::InvalidInput { field, .. } if field == expected),
            "{error}"
        );
    }
    assert!(manager.requests().is_empty());
    assert!(indexer.requests().is_empty());
}

#[tokio::test]
async fn triage_preserves_timeout_delivery_uncertainty() {
    use std::time::Duration;
    let manager = Server::start(|request| {
        let reply = Reply::json(200, batch(json!([]), 0));
        if request.path == "/agents" {
            reply.delay(Duration::from_millis(200))
        } else {
            reply
        }
    })
    .await;
    let indexer = Server::start(|_| Reply::json(200, search(json!([]), 0))).await;
    let bounded = manager
        .manager()
        .with_request_options(RequestOptions::new().operation_timeout(Duration::from_millis(50)));
    let client = SocClient::new("fixture", bounded, indexer.indexer()).unwrap();
    let report = client
        .triage(
            &AgentId::new("001").unwrap(),
            &TriageOptions::new(interval()),
        )
        .await
        .unwrap();
    let Section::Unavailable { diagnostics, .. } = report.identity else {
        panic!("identity should time out")
    };
    assert_eq!(diagnostics.kind, "deadline");
    assert!(diagnostics.timed_out);
    assert_eq!(
        diagnostics.delivery,
        Some(wazuh_rs::error::Delivery::Unknown)
    );
}

#[tokio::test]
async fn triage_uses_a_lightweight_agent_identity_projection() {
    let manager = Server::start(|request| {
        if request.path == "/agents" {
            if request.query.get("select").map(String::as_str) == Some("id,name,status") {
                Reply::json(
                    200,
                    batch(json!([{"id":"001","name":"host","status":"active"}]), 1),
                )
            } else {
                Reply::json(
                    500,
                    json!({"title":"Wazuh Internal Error","detail":"Timeout executing API request","error":3021}),
                )
            }
        } else {
            Reply::json(200, batch(json!([]), 0))
        }
    })
    .await;
    let indexer = Server::start(|_| Reply::json(200, search(json!([]), 0))).await;
    let client = SocClient::new("fixture", manager.manager(), indexer.indexer()).unwrap();
    let report = client
        .triage(
            &AgentId::new("001").unwrap(),
            &TriageOptions::new(interval()),
        )
        .await
        .unwrap();
    assert!(matches!(
        report.identity,
        Section::Available { limited: false, .. }
    ));
}

#[tokio::test]
async fn triage_retains_manager_data_when_indexer_is_unavailable() {
    let manager = Server::start(|request| {
        let body = match request.path.as_str() {
            "/agents" => batch(json!([{"id":"001","status":"disconnected","lastKeepAlive":"2020-01-01T00:00:00Z"}]),1),
            "/syscollector/001/os" => { assert!(request.query.is_empty()); batch(json!([{"hostname":"host","scan":{"id":1,"time":"2020-01-01T00:00:00Z"}}]),1) }
            "/syscollector/001/packages" => batch(json!([{"name":"openssl","version":"old"}]),200),
            "/sca/001" => batch(json!([{"policy_id":"cis_linux","fail":1,"score":75}]),1),
            "/sca/001/checks/cis_linux" => {
                assert_eq!(request.query["result"],"failed");
                batch(json!([{"id":1001,"result":"failed","remediation":"disable unused service"}]),1)
            }
            _ => batch(json!([]),0),
        };
        Reply::json(200,body)
    }).await;
    let indexer = Server::start(|_| {
        Reply::json(503, json!({"error":"unavailable"})).header("retry-after", "120")
    })
    .await;
    let client = SocClient::new("deployment-a", manager.manager(), indexer.indexer()).unwrap();
    let report = require_send(client.triage(
        &AgentId::new("001").unwrap(),
        &TriageOptions::new(interval()),
    ))
    .await
    .unwrap();
    assert!(matches!(report.alerts, Section::Unavailable { .. }));
    assert!(matches!(
        report.vulnerabilities,
        Section::Unavailable { .. }
    ));
    assert!(matches!(
        report.packages,
        Section::Available { limited: true, .. }
    ));
    let Section::Available {
        data: checks,
        limited: false,
        ..
    } = &report.failed_checks
    else {
        panic!("expected a complete set of failed checks")
    };
    let Section::Available { data, .. } = &checks[0].checks else {
        panic!("missing check results")
    };
    assert_eq!(
        data.affected_items[0].remediation.as_deref(),
        Some("disable unused service")
    );
    assert!(
        serde_json::to_string(&report)
            .unwrap()
            .contains("2020-01-01T00:00:00Z")
    );
    assert_eq!(report.agent.deployment, "deployment-a");
}

#[tokio::test]
async fn hunt_serializes_each_indicator_as_a_kind_and_value() {
    let manager = Server::start(|_| Reply::json(200, batch(json!([]), 0))).await;
    let indexer = Server::start(|_| Reply::json(200, search(json!([]), 0))).await;
    let client = SocClient::new("fixture", manager.manager(), indexer.indexer()).unwrap();
    let time = interval();
    let cases = [
        (
            Indicator::Ip("192.0.2.1".parse().unwrap()),
            json!({"kind": "ip", "value": "192.0.2.1"}),
        ),
        (
            Indicator::Ip("2001:db8::1".parse().unwrap()),
            json!({"kind": "ip", "value": "2001:db8::1"}),
        ),
        (
            Indicator::FileHash("AB".repeat(32)),
            json!({"kind": "file_hash", "value": "ab".repeat(32)}),
        ),
        (
            Indicator::User("DOMAIN\\alice\"".into()),
            json!({"kind": "user", "value": "DOMAIN\\alice\""}),
        ),
    ];

    for (indicator, expected) in cases {
        let report = client
            .hunt(
                &HuntQuery::Indicator {
                    indicator,
                    time: time.clone(),
                },
                10,
            )
            .await
            .unwrap();
        let serialized = serde_json::to_value(report).unwrap();
        assert_eq!(
            serialized["query"],
            json!({"indicator": expected, "time": time}),
        );
    }
}

#[tokio::test]
async fn hunt_groups_evidence_and_keeps_unattributed_documents() {
    let manager = Server::start(|_| Reply::json(200, batch(json!([]), 0))).await;
    let indexer = Server::start(|_| Reply::json(200,search(json!([
        {"_index":"vulns","_id":"v1","_source":{"agent":{"id":"001"},"vulnerability":{"id":"CVE-2026-12345"}}},
        {"_index":"vulns","_id":"v2","_source":{"agent":{"id":"001"}}},
        {"_index":"vulns","_id":"v3","_source":{"unexpected":true}}
    ]),20))).await;
    let client = SocClient::new("deployment-a", manager.manager(), indexer.indexer()).unwrap();
    let report = client
        .hunt(&HuntQuery::Cve(CveId::new("CVE-2026-12345").unwrap()), 3)
        .await
        .unwrap();
    assert_eq!(report.endpoints.len(), 1);
    assert_eq!(report.endpoints[0].evidence.len(), 2);
    assert_eq!(report.unattributed.len(), 1);
    assert!(report.truncated);
    assert!(report.complete);
    assert_eq!(report.total_hits, 20);
}

#[tokio::test]
async fn response_workflow_keeps_dispatch_and_candidate_evidence_separate() {
    let manager = Server::start(|request| {
        assert_eq!(request.path, "/active-response");
        assert_eq!(request.body["command"], "firewall-drop");
        assert_eq!(request.body["arguments"], json!(["192.0.2.1"]));
        assert_eq!(request.query["agents_list"], "001");
        Reply::json(200, batch(json!(["001"]), 1))
    })
    .await;
    let indexer = Server::start(|request| {
        assert!(request.body.to_string().contains("active_response"));
        assert!(request.body.to_string().contains("001"));
        Reply::json(200, search(json!([]), 0))
    })
    .await;
    let client = SocClient::new("deployment-a", manager.manager(), indexer.indexer()).unwrap();
    let receipt = client
        .manager
        .response()
        .dispatch(
            &AgentTargets::one(AgentId::new("001").unwrap()),
            &ResponseCommand::new("firewall-drop")
                .unwrap()
                .arguments(["192.0.2.1".into()]),
        )
        .await
        .unwrap();
    assert!(receipt.dispatch.is_success());
    let evidence = client
        .response_evidence(
            &receipt,
            jiff::Timestamp::now(),
            json!({"term":{"rule.groups":"active_response"}}),
        )
        .await
        .unwrap();
    assert_eq!(evidence.hits.total.value(), 0);
    assert_eq!(manager.requests().len(), 1);
}

#[tokio::test]
async fn agent_management_and_detection_workflows_match_the_contract() {
    let server = Server::start(|request| match (request.method.as_str(),request.path.as_str()) {
        ("GET","/") => Reply::json(200,json!({"error":0,"data":{"api_version":"4.14.8","hostname":"manager"}})),
        ("GET","/groups") => Reply::json(200,batch(json!([{"name":"soc","count":1}]),1)),
        ("POST","/groups") => { assert_eq!(request.body,json!({"group_id":"soc"})); Reply::json(200,json!({"error":0,"message":"created"})) }
        ("PUT","/agents/001/group/soc") => { assert_eq!(request.query["force_single_group"],"false"); Reply::json(200,batch(json!(["001"]),1)) }
        ("DELETE","/agents/001/group/soc") => Reply::json(200,json!({"error":0,"message":"removed"})),
        ("GET","/groups/soc/configuration") => Reply::json(200,batch(json!([{"filters":{"os":"Linux"},"config":{"localfile":[]}}]),1)),
        ("GET","/agents/001/group/is_sync") => Reply::json(200,batch(json!([{"id":"001","synced":true}]),1)),
        ("DELETE","/agents") => { assert_eq!(request.query["agents_list"],"001"); assert_eq!(request.query["older_than"],"0s"); Reply::json(200,batch(json!(["001"]),1)) }
        ("PUT","/syscheck") => Reply::json(200,batch(json!(["001"]),1)),
        ("GET","/syscheck/001/last_scan") => Reply::json(200,batch(json!([{"start":"2026-09-26T00:00:00Z","end":"2026-09-26T00:01:00Z"}]),1)),
        ("GET","/rules") => Reply::json(200,batch(json!([{"id":5710,"level":10}]),1)),
        ("GET","/decoders") => Reply::json(200,batch(json!([{"name":"sshd"}]),1)),
        ("PUT","/logtest") => { assert_eq!(request.body["event"],"example event"); Reply::json(200,json!({"error":0,"data":{"token":"logtest-secret","alert":false,"output":{},"messages":["New session logtest-secret"]}})) }
        _ => Reply::json(404,json!({})),
    }).await;
    let client = server.manager();
    client.check_compatibility().await.unwrap();
    let agent = AgentId::new("001").unwrap();
    let targets = AgentTargets::one(agent.clone());
    client.agents().groups(&Query::new()).await.unwrap();
    let created = client.agents().create_group("soc").await.unwrap();
    assert_eq!(created.message.as_deref(), Some("created"));
    assert!(created.extra.is_empty(), "{:?}", created.extra);
    client.agents().assign_group(&agent, "soc").await.unwrap();
    client
        .agents()
        .remove_from_group(&agent, "soc")
        .await
        .unwrap();
    let configuration = client
        .agents()
        .group_configuration("soc", &Query::new())
        .await
        .unwrap();
    assert_eq!(configuration.affected_items[0].filters["os"], "Linux");
    assert_eq!(
        configuration.affected_items[0].config,
        json!({"localfile":[]})
    );
    let sync = client.agents().configuration_sync(&agent).await.unwrap();
    assert!(sync.affected_items[0].synced);
    client.agents().remove(&targets, false).await.unwrap();
    client.fim().run_scan(&targets).await.unwrap();
    client.fim().last_scan(&agent).await.unwrap();
    client.detection().rules(&Query::new()).await.unwrap();
    client.detection().decoders(&Query::new()).await.unwrap();
    let logtest = client
        .detection()
        .logtest("example event", "/var/log/test", "syslog", None)
        .await
        .unwrap();
    assert_eq!(logtest.alert, Some(false));
    assert!(!format!("{logtest:?}").contains("logtest-secret"));
}

#[test]
fn composed_investigation_futures_remain_small_enough_for_normal_stacks() {
    use wazuh_rs::{
        AgentId, IndexerAuth, IndexerClient, ManagerAuth, ManagerClient,
        soc::{SocClient, TriageOptions},
    };

    let manager = ManagerClient::new("https://localhost", ManagerAuth::bearer("token")).unwrap();
    let indexer = IndexerClient::new("https://localhost", IndexerAuth::bearer("token")).unwrap();
    let client = SocClient::new("fixture", manager, indexer).unwrap();
    let agent = AgentId::new("001").unwrap();
    let options = TriageOptions::new(interval());
    let future = client.triage(&agent, &options);
    let bytes = size_of_val(&future);
    assert!(bytes < 32 * 1024, "triage future occupies {bytes} bytes");
}
