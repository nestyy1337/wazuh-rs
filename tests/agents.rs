mod common;
use common::{Reply, Server, batch};
use serde_json::json;
use std::time::Duration;
use wazuh_rs::{
    AgentId, AgentTargets, Error, SecretString,
    agents::{AgentImport, ReplaceExisting},
};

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

#[tokio::test]
async fn enrollment_states_when_an_existing_agent_may_be_replaced() {
    // `007 migrated any KEY`, as `client.keys` stores it, in base64.
    let raw = "0123456789abcdef".repeat(4);
    let line = "MDA3IG1pZ3JhdGVkIGFueSAwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVm";
    let server = Server::start(move |request| {
        assert_eq!(request.method, "POST");
        let force = &request.body["force"];
        match (request.path.as_str(), request.body["name"].as_str().unwrap()) {
            // Leaving `force` out would hand the decision to the manager's settings.
            ("/agents", "new") => assert_eq!(force, &json!({"enabled":false})),
            ("/agents", "rebuilt") => assert_eq!(
                force,
                &json!({"enabled":true,"disconnected_time":{"enabled":true,"value":"3600s"},"after_registration_time":"3600s"})
            ),
            ("/agents/insert", "migrated") => {
                assert_eq!(request.body["id"], "007");
                assert_eq!(request.body["ip"], "any");
                assert_eq!(request.body["key"], json!(raw));
                if force["enabled"] == true {
                    assert_eq!(
                        force,
                        &json!({"enabled":true,"disconnected_time":{"enabled":false},"after_registration_time":"0s"})
                    );
                } else {
                    assert_eq!(force, &json!({"enabled":false}));
                }
            }
            _ => panic!("unexpected request"),
        }
        Reply::json(200, json!({"error":0,"data":{"id":"007","key":line}}))
    })
    .await;
    let client = server.manager();
    let agents = client.agents();

    let registration = agents.register("new", "any").await.unwrap();
    agents
        .register_replacing("rebuilt", "any", &ReplaceExisting::new())
        .await
        .unwrap();

    let import = AgentImport::from_enrollment_key(&registration.key).unwrap();
    assert!(!format!("{import:?}").contains("0123456789abcdef"));
    agents.insert(&import, None).await.unwrap();
    let replace = ReplaceExisting::new()
        .even_if_connected()
        .registered_for(Duration::ZERO);
    let inserted = agents.insert(&import, Some(&replace)).await.unwrap();
    assert_eq!(inserted.id, agent("007"));
    assert_eq!(server.requests().len(), 4);
}

#[test]
fn imports_reject_keys_the_manager_cannot_use() {
    let import = |id: &str, key: &str| {
        AgentImport::new(agent(id), "host", "any", SecretString::new(key)).is_ok()
    };
    assert!(import("007", &"a".repeat(64)));
    assert!(!import("000", &"a".repeat(64)));
    assert!(!import("007", &"a".repeat(63)));
    assert!(!import("007", &"-".repeat(64)));

    // Not base64, and base64 of `007 host any` without a key.
    for key in ["not base64", "MDA3IGhvc3QgYW55"] {
        assert!(AgentImport::from_enrollment_key(&SecretString::new(key)).is_err());
    }
}
