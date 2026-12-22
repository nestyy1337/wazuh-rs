mod common;
use common::{Reply, Server, batch};
use serde_json::json;
use wazuh_rs::Error;

#[tokio::test]
async fn restarts_name_their_nodes_and_keep_failures() {
    let server = Server::start(|request| {
        assert_eq!(request.method, "PUT");
        assert_eq!(request.bytes, b"");
        // 4.14.11 rejects any other parameter on these routes.
        assert!(request.query.keys().all(|name| name == "nodes_list"));
        match (request.path.as_str(), request.query.get("nodes_list").map(String::as_str)) {
            ("/manager/restart", None) => Reply::json(202, batch(json!(["manager"]), 1)),
            ("/cluster/restart", None) => Reply::json(202, batch(json!(["master", "worker"]), 2)),
            ("/cluster/restart", Some("worker,absent")) => Reply::json(202, json!({"error":2,"data":{
                "affected_items":["worker"],"total_affected_items":1,
                "failed_items":[{"id":["absent"],"error":{"code":1730,"message":"Node does not exist"}}],"total_failed_items":1
            }})),
            _ => panic!("unexpected restart"),
        }
    })
    .await;
    let client = server.manager();
    let config = client.configuration();

    let manager = config.restart_manager().await.unwrap();
    assert_eq!(manager.affected_items, ["manager"]);

    let named = config.restart_nodes(&["worker", "absent"]).await.unwrap();
    assert_eq!(named.affected_items, ["worker"]);
    assert_eq!(named.failed_items[0].error.code, 1730);

    let all = config.restart_all_nodes().await.unwrap();
    assert_eq!(all.affected_items.len(), 2);
    assert_eq!(server.requests().len(), 3);

    // Wazuh would run a request for `unknown` on the master.
    for nodes in [
        &[][..],
        &["worker,master"],
        &["../manager"],
        &["worker", "unknown"],
    ] {
        assert!(matches!(
            config.restart_nodes(nodes).await,
            Err(Error::InvalidInput { .. })
        ));
    }
    assert_eq!(server.requests().len(), 3);
}

#[tokio::test]
async fn a_restarted_master_is_not_also_a_failure() {
    // What 4.14.11 answers for a master and a worker that both restarted.
    let server = Server::start(|request| {
        let mut unknown = vec!["master"];
        if request.query["nodes_list"].contains("absent") {
            unknown.insert(0, "absent");
        }
        Reply::json(202, json!({"error":2,"data":{
            "affected_items":["master","worker"],"total_affected_items":2,
            "failed_items":[{"id":unknown,"error":{"code":1730,"message":"Node does not exist"}}],"total_failed_items":unknown.len()
        },"message":"Restart request was not sent to some nodes"}))
    })
    .await;
    let client = server.manager();
    let config = client.configuration();

    let restarted = config.restart_nodes(&["master", "worker"]).await.unwrap();
    assert_eq!(restarted.message, None);
    assert_eq!(restarted.into_result().unwrap().affected_items.len(), 2);

    let partial = config
        .restart_nodes(&["master", "worker", "absent"])
        .await
        .unwrap();
    assert!(!partial.is_success());
    assert_eq!(partial.total_failed_items, 1);
    assert_eq!(partial.failed_items[0].id, [json!("absent")]);
    assert!(partial.message.is_some());
}

#[tokio::test]
async fn a_restart_is_never_replayed() {
    let server = Server::start(|_| Reply::json(503, json!({"title":"unavailable"}))).await;
    let client = server.manager();
    assert!(client.configuration().restart_manager().await.is_err());
    assert_eq!(server.requests().len(), 1);
}

#[tokio::test]
async fn node_configuration_targets_one_node() {
    let xml = "<ossec_config><!-- kept --></ossec_config>";
    let server = Server::start(move |request| {
        match (request.method.as_str(), request.path.as_str()) {
            ("GET", "/cluster/worker/configuration") => {
                assert_eq!(request.query["raw"], "true");
                Reply::text(200, xml)
            }
            ("PUT", "/cluster/worker/configuration") => {
                assert_eq!(request.bytes, xml.as_bytes());
                assert_eq!(request.headers["content-type"], "application/octet-stream");
                Reply::json(200, batch(json!(["worker"]), 1))
            }
            ("PUT", "/cluster/master/configuration") => Reply::json(200, json!({"error":1,"data":{
                "affected_items":[],"total_affected_items":0,
                "failed_items":[{"id":["master"],"error":{"code":1908,"message":"Error validating configuration: (1235)"}}],"total_failed_items":1
            }})),
            ("GET", "/cluster/configuration/validation") => {
                assert_eq!(request.query.get("nodes_list").map(String::as_str), Some("worker"));
                Reply::json(200, batch(json!([{"name":"worker","status":"OK"}]), 1))
            }
            ("GET", "/manager/configuration/analysis/global") => {
                Reply::json(200, batch(json!([{"global":{"logall":"no"}}]), 1))
            }
            ("GET", "/cluster/worker/configuration/analysis/global") => {
                Reply::json(200, batch(json!([{"global":{"logall":"yes"}}]), 1))
            }
            _ => panic!("unexpected request"),
        }
    })
    .await;
    let client = server.manager();
    let config = client.configuration();

    assert_eq!(config.node("worker").await.unwrap(), xml);
    config.replace_node("worker", xml).await.unwrap();
    assert!(matches!(
        config.replace_node("master", xml).await,
        Err(Error::PartialBatch { failed_items, .. }) if failed_items[0].error.code == 1908
    ));

    let checked = config.validate_nodes(&["worker"]).await.unwrap();
    assert_eq!(checked.affected_items[0].status, "OK");

    let manager = config.active_manager("analysis", "global").await.unwrap();
    assert_eq!(manager.affected_items[0]["global"]["logall"], "no");
    let node = config
        .active_node("worker", "analysis", "global")
        .await
        .unwrap();
    assert_eq!(node.affected_items[0]["global"]["logall"], "yes");
    assert_eq!(server.requests().len(), 6);

    assert!(config.node("../manager").await.is_err());
    assert!(config.replace_node("worker", " ").await.is_err());

    // Wazuh would run these on the master.
    assert!(config.replace_node("unknown", xml).await.is_err());
    assert!(config.node("unknown").await.is_err());
    assert!(config.validate_nodes(&["unknown"]).await.is_err());
    assert!(
        config
            .active_node("unknown", "analysis", "global")
            .await
            .is_err()
    );
    assert!(client.health().node_status("unknown").await.is_err());
    assert_eq!(server.requests().len(), 6);
}

#[tokio::test]
async fn a_json_answer_is_not_returned_as_configuration_text() {
    let server = Server::start(|_| {
        Reply::json(200, json!({"error":1,"data":{
            "affected_items":[],"total_affected_items":0,
            "failed_items":[{"id":["worker"],"error":{"code":1000,"message":"unreadable"}}],"total_failed_items":1
        }}))
    })
    .await;
    let client = server.manager();
    for result in [
        client.configuration().node("worker").await,
        client.configuration().manager().await,
        client.configuration().group("team").await,
    ] {
        assert!(matches!(result, Err(Error::PartialBatch { .. })));
    }
}
