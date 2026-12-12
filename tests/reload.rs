mod common;
use common::{Reply, Server, batch};
use serde_json::json;
use wazuh_rs::{Error, configuration::ruleset_workflows_available};

#[tokio::test]
async fn native_reload_and_sync_retain_per_node_outcomes() {
    let server = Server::start(|request| match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/") => Reply::json(200, json!({"error":0,"data":{"api_version":"4.13.1"}})),
        ("PUT", "/manager/analysisd/reload") => {
            assert!(request.query.is_empty());
            assert_eq!(request.body, serde_json::Value::Null);
            Reply::json(200, batch(json!([{"name":"manager","msg":"request sent"}]), 1))
        }
        ("PUT", "/cluster/analysisd/reload") if request.query.is_empty() => {
            Reply::json(200, batch(json!([
                {"name":"master","msg":"reloaded"},
                {"name":"worker","msg":"request sent"}
            ]), 2))
        }
        ("PUT", "/cluster/analysisd/reload") => {
            assert_eq!(request.query["nodes_list"], "master,worker");
            Reply::json(200, json!({"error":0,"data":{
                "affected_items":[{"name":"master","msg":"request sent"}],
                "total_affected_items":1,
                "total_failed_items":1,
                "failed_items":[{"error":{"code":1000,"message":"unavailable"},"id":["worker"]}]
            }}))
        }
        ("GET", "/cluster/ruleset/synchronization") => {
            assert!(request.query.is_empty());
            Reply::json(200, batch(json!([
                {"name":"master","synced":true},
                {"name":"worker","synced":false,"future":true}
            ]), 2))
        }
        _ => panic!("unexpected request, including a restart"),
    }).await;

    let client = server.manager();
    let config = client.configuration();
    assert_eq!(
        config.reload_analysisd().await.unwrap().affected_items[0].name,
        "manager"
    );

    let result = config
        .reload_cluster_analysisd(&["master", "worker"])
        .await
        .unwrap();
    assert!(!result.is_success());
    assert_eq!(result.affected_items[0].name, "master");
    assert_eq!(result.failed_items[0].id[0], "worker");

    let all = config.reload_all_analysisd().await.unwrap();
    assert!(all.is_success());
    assert_eq!(all.affected_items.len(), 2);

    let sync = config.ruleset_synchronization(&[]).await.unwrap();
    assert!(!sync.affected_items[1].synced);
    assert_eq!(sync.affected_items[1].extra["future"], true);
    assert_eq!(server.requests().len(), 8);
}

#[tokio::test]
async fn empty_cluster_reload_is_rejected_before_any_request() {
    let server =
        Server::start(|_| Reply::json(200, json!({"error":0,"data":{"api_version":"4.14.11"}})))
            .await;
    let result = server
        .manager()
        .configuration()
        .reload_cluster_analysisd(&[])
        .await;

    assert!(matches!(
        result,
        Err(Error::InvalidInput { field: "nodes", .. })
    ));
    assert!(server.requests().is_empty());
}

#[tokio::test]
async fn unreviewed_versions_are_rejected_before_mutation() {
    for version in [
        "4.12.0",
        "5.0.0",
        "4.14.bad",
        "4.13.1-rc1",
        "vv4.14.1",
        "4.14.01",
    ] {
        let server = Server::start(move |request| {
            assert_eq!(request.path, "/");
            Reply::json(200, json!({"error":0,"data":{"api_version":version}}))
        })
        .await;
        let client = server.manager();
        assert!(matches!(
            client.configuration().reload_analysisd().await,
            Err(Error::UnsupportedOperation { .. })
        ));
        assert_eq!(server.requests().len(), 1);
    }
    assert!(ruleset_workflows_available("v4.14.8"));
    assert!(ruleset_workflows_available("4.13.1"));
}
