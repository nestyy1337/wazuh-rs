mod common;
use common::{Reply, Server, batch, interval, search};
use serde_json::json;
use wazuh_rs::{
    AgentId, AgentTargets, Query,
    indexer::CveId,
    response::ResponseCommand,
    soc::{HuntQuery, Section, SocClient, TriageOptions},
};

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
    let report = client
        .triage(
            &AgentId::new("001").unwrap(),
            &TriageOptions::new(interval()),
        )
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
    let Section::Available { data: checks, .. } = &report.failed_checks else {
        panic!("missing checks")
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
            chrono::Utc::now(),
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
        ("GET","/groups/soc/configuration") => Reply::json(200,batch(json!([{"config":{"localfile":[]}}]),1)),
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
    client.agents().create_group("soc").await.unwrap();
    client.agents().assign_group(&agent, "soc").await.unwrap();
    client
        .agents()
        .remove_from_group(&agent, "soc")
        .await
        .unwrap();
    client
        .agents()
        .group_configuration("soc", &Query::new())
        .await
        .unwrap();
    client.agents().configuration_sync(&agent).await.unwrap();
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
    let options = TriageOptions::new(common::interval());
    let future = client.triage(&agent, &options);
    let bytes = std::mem::size_of_val(&future);
    assert!(bytes < 32 * 1024, "triage future occupies {bytes} bytes");
}
