mod common;
use common::{Reply, Server, batch};
use futures_util::TryStreamExt;
use serde_json::json;
use std::time::Duration;
use wazuh_rs::{
    AgentId, AgentTargets, Error, Query, SecretString,
    agents::{AgentImport, ReplaceExisting},
};

fn agent(id: &str) -> AgentId {
    AgentId::new(id).unwrap()
}

#[tokio::test]
async fn reconnects_keep_every_receipt() {
    let server = Server::start(|request| {
        assert_eq!(request.method, "PUT");
        assert_eq!(request.query["wait_for_complete"], "true");
        match request.path.as_str() {
            "/agents/reconnect" => {
                assert_eq!(request.query["agents_list"], "001,002");
                Reply::json(200, batch(json!(["001", "002"]), 2))
            }
            _ => panic!("unexpected request"),
        }
    })
    .await;
    let client = server.manager();
    let agents = client.agents();

    let targets = AgentTargets::selected([agent("001"), agent("002")]).unwrap();
    let reconnected = agents.reconnect(&targets).await.unwrap();
    assert_eq!(reconnected.affected_items.len(), 2);

    assert!(matches!(
        agents.reconnect(&AgentTargets::one(agent("000"))).await,
        Err(Error::InvalidInput { .. })
    ));
    assert_eq!(server.requests().len(), 1);
}

#[tokio::test]
async fn node_members_excludes_other_nodes_and_the_manager() {
    let server = Server::start(|request| {
        assert_eq!(request.path, "/agents");
        assert_eq!(request.query["select"], "id,node_name");
        // Wazuh ignores case, and drops the filter for `all`.
        assert!(["worker", "all"].contains(&request.query["node_name"].as_str()));
        let agents = json!([
            {"id":"000","node_name":"worker"},
            {"id":"001","node_name":"worker"},
            {"id":"002","node_name":"Worker"},
            {"id":"003"}
        ]);
        Reply::json(200, batch(agents, 4))
    })
    .await;

    let client = server.manager();
    let agents = client.agents();
    assert_eq!(agents.node_members("worker").await.unwrap(), [agent("001")]);
    assert_eq!(agents.node_members("all").await.unwrap(), []);
    assert!(agents.node_members("").await.is_err());
    assert_eq!(server.requests().len(), 2);
}

#[tokio::test]
async fn node_members_reads_all_agents_for_a_name_that_wazuh_would_rewrite() {
    let server = Server::start(|request| {
        assert_eq!(request.path, "/agents");
        // As a filter, `10.10` would become `10.1` and `null` an empty column.
        assert!(!request.query.contains_key("node_name"));
        let agents = json!([
            {"id":"001","node_name":"10.10"},
            {"id":"002","node_name":"10.1"},
            {"id":"003","node_name":"null"},
            {"id":"004"}
        ]);
        Reply::json(200, batch(agents, 4))
    })
    .await;

    let client = server.manager();
    let agents = client.agents();
    assert_eq!(agents.node_members("10.10").await.unwrap(), [agent("001")]);
    assert_eq!(agents.node_members("null").await.unwrap(), [agent("003")]);
}

#[tokio::test]
async fn group_members_excludes_groups_that_wazuh_matches_by_pattern() {
    let server = Server::start(|request| {
        assert_eq!(request.path, "/groups/web_1/agents");
        assert_eq!(request.query["select"], "id,group");
        // `LIKE '%,web_1,%'` selects all of these.
        let agents = [
            json!({"id":"001","group":["default","web_1"]}),
            json!({"id":"002","group":["web-1"]}),
            json!({"id":"003","group":["WEB_1"]}),
            json!({"id":"004","group":["web_1"]}),
            json!({"id":"005","group":["web","1"]}),
        ];
        let offset: usize = request.query["offset"].parse().unwrap();
        let page = &agents[offset..agents.len().min(offset + 3)];
        Reply::json(200, batch(json!(page), agents.len()))
    })
    .await;

    let client = server.manager();
    let members = client.agents().group_members("web_1").await.unwrap();
    assert_eq!(members, [agent("001"), agent("004")]);
    assert_eq!(server.requests().len(), 2);

    assert!(client.agents().group_members("../all").await.is_err());
    assert_eq!(server.requests().len(), 2);
}

#[tokio::test]
async fn an_ungrouped_filter_cannot_escape_the_group_condition() {
    let server = Server::start(|request| {
        assert_eq!(request.path, "/agents/no_group");
        // Wazuh sends `id!=000;group=null;` in front, where `;` is `and`.
        assert_eq!(request.query["q"], "(name=web,name=db)");
        Reply::json(200, batch(json!([]), 0))
    })
    .await;

    let client = server.manager();
    let query = Query::new().wql("name=web,name=db");
    client.agents().ungrouped(&query).await.unwrap();
    let pages = client.agents().ungrouped_pages(query);
    pages.items().try_collect::<Vec<_>>().await.unwrap();
    assert_eq!(server.requests().len(), 2);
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
            ("/agents", "new") => assert_eq!(force, &json!({"enabled":false})),
            ("/agents", "rebuilt") => assert_eq!(
                force,
                &json!({"enabled":true,"disconnected_time":{"enabled":true,"value":"3600s"},"after_registration_time":"3600s"})
            ),
            ("/agents/insert", "migrated") => {
                assert_eq!(request.body["id"], "007");
                assert_eq!(request.body["ip"], "any");
                assert_eq!(request.body["key"], json!(raw));
                assert_eq!(force, &json!({"enabled":false}));
            }
            ("/agents", "forced") => assert_eq!(
                force,
                &json!({"enabled":true,"disconnected_time":{"enabled":false},"after_registration_time":"0s"})
            ),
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
    let replace = ReplaceExisting::new()
        .even_if_connected()
        .registered_for(Duration::ZERO);
    agents
        .register_replacing("forced", "any", &replace)
        .await
        .unwrap();

    let import = AgentImport::from_enrollment_key(&registration.key).unwrap();
    assert!(!format!("{import:?}").contains("0123456789abcdef"));
    let inserted = agents.insert(&import).await.unwrap();
    assert_eq!(inserted.id, agent("007"));
    assert_eq!(server.requests().len(), 4);
}

#[test]
fn imports_reject_keys_the_manager_cannot_use() {
    let import = |id: &str, key: &str| {
        AgentImport::new(agent(id), "host", "any", SecretString::new(key)).is_ok()
    };
    assert!(import("007", &"a".repeat(64)));
    // These would collide with other agents in the manager's database.
    for id in ["000", "0000", "0007", "2147483648"] {
        assert!(!import(id, &"a".repeat(64)));
    }
    assert!(import("1234", &"a".repeat(64)));
    assert!(!import("007", &"a".repeat(63)));
    assert!(!import("007", &"-".repeat(64)));

    // Not base64, and base64 of `007 host any` without a key.
    for key in ["not base64", "MDA3IGhvc3QgYW55"] {
        assert!(AgentImport::from_enrollment_key(&SecretString::new(key)).is_err());
    }
}

#[tokio::test]
async fn fleet_summaries_decode_native_shapes() {
    let status = json!({
        "connection":{"active":2,"disconnected":1,"never_connected":0,"pending":0,"total":3},
        "configuration":{"synced":2,"not_synced":1,"total":3}
    });
    let server = Server::start(move |request| {
        assert_eq!(request.method, "GET");
        match request.path.as_str() {
            "/agents/summary/status" => Reply::json(200, json!({"error":0,"data":status})),
            "/overview/agents" => Reply::json(
                200,
                json!({"error":0,"data":{
                    "nodes":[{"node_name":"node01","count":3}],
                    "groups":[{"name":"default","count":3,"mergedSum":"a","configSum":"b"}],
                    "agent_os":[
                        {"os":{"name":"Ubuntu","platform":"ubuntu","version":"22.04"},"count":2},
                        {"os":{"name":"N/A","platform":"N/A","version":"N/A"},"count":1}
                    ],
                    "agent_status":status,
                    "agent_version":[{"version":"Wazuh v4.14.11","count":3}],
                    "last_registered_agent":[{"id":"003","name":"newest"}],
                    "future":true
                }}),
            ),
            path @ ("/agents/outdated" | "/agents/no_group") => {
                let offset: usize = request.query["offset"].parse().unwrap();
                assert_eq!(request.query["limit"], "1");
                let id = if path == "/agents/outdated" {
                    "001"
                } else {
                    "002"
                };
                Reply::json(
                    200,
                    batch(json!([{"id":id,"version":format!("page {offset}")}]), 2),
                )
            }
            _ => panic!("unexpected request"),
        }
    })
    .await;
    let client = server.manager();
    let agents = client.agents();

    let status = agents.status_summary().await.unwrap();
    assert_eq!(status.connection.disconnected, 1);
    assert_eq!(status.configuration.not_synced, 1);

    let overview = agents.overview().await.unwrap();
    assert_eq!(overview.agent_status.connection.total, 3);
    assert_eq!(overview.nodes[0].node_name.as_deref(), Some("node01"));
    let os = overview.agent_os[0].os.as_ref().unwrap();
    assert_eq!(
        (os.platform.as_deref(), overview.agent_os[0].count),
        (Some("ubuntu"), 2)
    );
    assert_eq!(overview.last_registered_agent[0].id, agent("003"));
    assert_eq!(overview.extra["future"], true);

    let query = Query::new().limit(1);
    let outdated = agents.outdated(&query).await.unwrap();
    assert_eq!(outdated.affected_items[0].id, agent("001"));
    let ungrouped = agents.ungrouped(&query).await.unwrap();
    assert_eq!(ungrouped.affected_items[0].id, agent("002"));

    let pages: Vec<_> = agents
        .outdated_pages(query.clone())
        .items()
        .try_collect()
        .await
        .unwrap();
    assert_eq!(pages.len(), 2);
    let pages: Vec<_> = agents
        .ungrouped_pages(query)
        .items()
        .try_collect()
        .await
        .unwrap();
    assert_eq!(pages.len(), 2);
}
