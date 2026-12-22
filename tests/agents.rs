mod common;
use common::{Reply, Server, batch};
use serde_json::json;
use wazuh_rs::{AgentId, AgentTargets, Error};

fn agent(id: &str) -> AgentId {
    AgentId::new(id).unwrap()
}

#[tokio::test]
async fn reconnects_and_scoped_restarts_keep_every_receipt() {
    let server = Server::start(|request| {
        assert_eq!(request.method, "PUT");
        assert_eq!(request.query["wait_for_complete"], "true");
        match request.path.as_str() {
            "/agents/reconnect" => {
                assert_eq!(request.query["agents_list"], "001,002");
                Reply::json(200, batch(json!(["001", "002"]), 2))
            }
            "/agents/group/team/restart" => Reply::json(200, json!({"error":2,"data":{
                "affected_items":["001"],"total_affected_items":1,
                "failed_items":[{"id":["002"],"error":{"code":1707,"message":"Agent is not active"}}],"total_failed_items":1
            }})),
            "/agents/group/empty/restart" => Reply::json(200, batch(json!([]), 0)),
            "/agents/node/worker/restart" => Reply::json(200, batch(json!(["003"]), 1)),
            _ => panic!("unexpected request"),
        }
    })
    .await;
    let client = server.manager();
    let agents = client.agents();

    let targets = AgentTargets::selected([agent("001"), agent("002")]).unwrap();
    let reconnected = agents.reconnect(&targets).await.unwrap();
    assert_eq!(reconnected.affected_items.len(), 2);

    let group = agents.restart_group("team").await.unwrap();
    assert_eq!(group.affected_items, [agent("001")]);
    assert_eq!(group.failed_items[0].error.code, 1707);
    assert!(agents.restart_group("empty").await.unwrap().is_success());

    let node = agents.restart_node_agents("worker").await.unwrap();
    assert_eq!(node.affected_items, [agent("003")]);
    assert_eq!(server.requests().len(), 4);

    for result in [
        agents.reconnect(&AgentTargets::one(agent("000"))).await,
        agents.restart_group("../all").await,
        agents.restart_node_agents("").await,
    ] {
        assert!(matches!(result, Err(Error::InvalidInput { .. })));
    }
    assert_eq!(server.requests().len(), 4);
}
