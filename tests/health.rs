mod common;

use common::{Reply, Server, batch};
use serde_json::json;
use wazuh_rs::{AgentId, Error, Query, StatusCode, health::Daemon};

#[tokio::test]
async fn collection_health_preserves_counters_timestamps_and_unknown_metrics() {
    let server = Server::start(|request| {
        assert_eq!(request.method, "GET");
        assert_eq!(request.authorization, "Bearer manager-secret");
        let items = match request.path.as_str() {
            "/agents/001/stats/agent" => json!([{"status":"connected","last_ack":"2026-09-26T12:00:00Z","msg_count":42,"msg_sent":40,"msg_buffer":2,"buffer_enabled":true,"future":17}]),
            "/agents/001/stats/logcollector" => json!([{"global":{"start":"2026-09-26T00:00:00Z","end":"2026-09-26T12:00:00Z","files":[{"location":"/var/log/auth.log","events":20,"bytes":1000,"targets":[{"name":"agent","drops":3,"future":true}]}]}}]),
            "/agents/001/daemons/stats" => {
                assert_eq!(request.query["daemons_list"], "wazuh-analysisd,wazuh-remoted");
                json!([{"name":"wazuh-remoted","timestamp":"2026-09-26T12:00:00Z","agents":[{"id":1,"metrics":{"messages":{"sent_breakdown":{"discarded":7}}}}]}])
            }
            "/manager/daemons/stats" => {
                assert!(!request.query.contains_key("daemons_list"));
                json!([{"name":"wazuh-analysisd","timestamp":"2026-09-26T12:00:00Z","metrics":{"queues":{"events":{"usage":0.5}},"future_counter":77}}])
            }
            "/manager/status" => json!([{"wazuh-analysisd":"running","future-daemon":"restarting"}]),
            "/manager/logs" => {
                assert_eq!(request.query["limit"], "1");
                assert_eq!(request.query["offset"], "2");
                assert_eq!(request.query["level"], "error");
                return Reply::json(200, batch(json!([{"timestamp":"2026-09-26T12:00:00Z","tag":"wazuh-remoted","level":"error","description":"queue full"}]), 4));
            }
            _ => panic!("unexpected path {}", request.path),
        };
        Reply::json(200, batch(items, 1))
    }).await;
    let client = server.manager();
    let health = client.health();
    let agent = AgentId::new("001").unwrap();
    let stats = health.agent_stats(&agent).await.unwrap();
    assert_eq!(stats.affected_items[0].msg_buffer, Some(2));
    assert_eq!(stats.affected_items[0].extra["future"], 17);
    assert_eq!(
        stats.affected_items[0].last_ack.as_deref(),
        Some("2026-09-26T12:00:00Z")
    );
    let collected = health.logcollector_stats(&agent).await.unwrap();
    let target = &collected.affected_items[0]
        .global
        .as_ref()
        .unwrap()
        .files
        .as_ref()
        .unwrap()[0]
        .targets
        .as_ref()
        .unwrap()[0];
    assert_eq!(target.drops, Some(3));
    assert_eq!(target.extra["future"], true);
    let daemons = health
        .agent_daemon_stats(&agent, &[Daemon::Analysisd, Daemon::Remoted])
        .await
        .unwrap();
    assert_eq!(
        daemons.affected_items[0].agents.as_ref().unwrap()[0]
            .metrics
            .as_ref()
            .unwrap()["messages"]["sent_breakdown"]["discarded"],
        7
    );
    let daemons = health.manager_daemon_stats(&[]).await.unwrap();
    assert_eq!(
        daemons.affected_items[0].metrics.as_ref().unwrap()["future_counter"],
        77
    );
    assert_eq!(
        health.manager_status().await.unwrap().affected_items[0].daemons["future-daemon"],
        "restarting"
    );
    let logs = health
        .manager_logs(&Query::new().limit(1).offset(2).filter("level", "error"))
        .await
        .unwrap();
    assert!(logs.has_more(2));
    assert_eq!(
        logs.affected_items[0].description.as_deref(),
        Some("queue full")
    );
}

#[tokio::test]
async fn cluster_queries_preserve_node_identity_synchronization_and_partial_failures() {
    let server = Server::start(|request| {
        let items = match request.path.as_str() {
            "/cluster/status" => return Reply::json(200, json!({"error":0,"data":{"enabled":"yes","running":"yes","future":1}})),
            "/cluster/nodes" => {
                assert_eq!(request.query["limit"], "10");
                json!([{"name":"worker1","type":"worker","version":"4.14.8","ip":"192.0.2.1"}])
            }
            "/cluster/healthcheck" => {
                assert_eq!(request.query["nodes_list"], "worker1,missing");
                let mut body = batch(json!([{"info":{"name":"worker1","n_active_agents":3},"status":{"last_keep_alive":"2026-09-26T12:00:00Z","last_sync_integrity":{"total_files":{"missing":2}},"future":true}}]), 1);
                body["error"] = json!(2);
                body["data"]["total_failed_items"] = json!(1);
                body["data"]["failed_items"] = json!([{"id":["missing"],"error":{"code":1730,"message":"missing node"}}]);
                return Reply::json(200, body);
            }
            "/cluster/worker1/status" => json!([{"wazuh-remoted":"running"}]),
            "/cluster/worker1/daemons/stats" => {
                assert_eq!(request.query["daemons_list"], "wazuh-db");
                json!([{"name":"wazuh-db","metrics":{"queries":7}}])
            }
            "/cluster/worker1/logs" => {
                assert_eq!(request.query["tag"], "wazuh-remoted");
                json!([{"level":"warning","description":"queue warning"}])
            }
            _ => panic!("unexpected path {}", request.path),
        };
        Reply::json(200, batch(items, 1))
    }).await;
    let client = server.manager();
    let health = client.health();
    assert_eq!(health.cluster_status().await.unwrap().running, "yes");
    assert_eq!(
        health
            .cluster_nodes(&Query::new().limit(10))
            .await
            .unwrap()
            .affected_items[0]
            .node_type
            .as_deref(),
        Some("worker")
    );
    let result = health
        .cluster_health(&["worker1", "missing"])
        .await
        .unwrap();
    assert!(!result.is_success());
    assert_eq!(result.failed_items[0].id, vec![json!("missing")]);
    let node = &result.affected_items[0];
    assert_eq!(node.info.as_ref().unwrap().n_active_agents, Some(3));
    assert_eq!(
        node.status
            .as_ref()
            .unwrap()
            .last_sync_integrity
            .as_ref()
            .unwrap()["total_files"]["missing"],
        2
    );
    assert_eq!(node.status.as_ref().unwrap().extra["future"], true);
    health.node_status("worker1").await.unwrap();
    health
        .node_daemon_stats("worker1", &[Daemon::Db])
        .await
        .unwrap();
    health
        .node_logs("worker1", &Query::new().filter("tag", "wazuh-remoted"))
        .await
        .unwrap();
}

#[tokio::test]
async fn health_errors_are_not_converted_to_empty_healthy_results() {
    let server = Server::start(|request| {
        if request.path == "/cluster/healthcheck" {
            Reply::json(200, json!({"error":1713,"message":"cluster disabled"}))
        } else {
            Reply::json(403, json!({"error":4000,"message":"permission denied"}))
        }
    })
    .await;
    let client = server.manager();
    let health = client.health();
    assert!(matches!(
        health.cluster_health(&[]).await,
        Err(Error::Api { code: 1713, .. })
    ));
    assert!(matches!(
        health.manager_status().await,
        Err(Error::Http {
            status: StatusCode::FORBIDDEN,
            ..
        })
    ));
    assert!(health.node_status("../manager").await.is_err());
    assert!(health.cluster_health(&["node,other"]).await.is_err());
    assert!(
        health
            .agent_daemon_stats(&AgentId::new("001").unwrap(), &[Daemon::Db])
            .await
            .is_err()
    );
    assert!(health.manager_logs(&Query::new().limit(501)).await.is_err());
    assert!(
        health
            .node_logs("worker1", &Query::new().limit(501))
            .await
            .is_err()
    );
    assert_eq!(server.requests().len(), 2);
}
