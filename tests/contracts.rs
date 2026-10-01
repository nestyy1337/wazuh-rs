mod common;

use common::{Reply, Server};
use serde_json::Value;
use wazuh_rs::{
    AgentId, AgentTargets, Query, SecretString,
    security::{Effect, PolicyDefinition},
    tasks::UpgradeOptions,
};

#[tokio::test]
async fn retained_schema_fixtures_exercise_typed_wire_requests_and_decoding() {
    for text in [
        include_str!("fixtures/contracts/user-create.json"),
        include_str!("fixtures/contracts/policy-create.json"),
        include_str!("fixtures/contracts/task-status.json"),
        include_str!("fixtures/contracts/upgrade-submit.json"),
    ] {
        let fixture: Value = serde_json::from_str(text).unwrap();
        let expected = fixture.clone();
        let server = Server::start(move |request| {
            assert_eq!(request.method, expected["method"].as_str().unwrap());
            assert_eq!(request.path, expected["path"].as_str().unwrap());
            if let Some(body) = expected.get("request") {
                assert_eq!(&request.body, body);
            } else {
                assert!(request.bytes.is_empty());
            }
            if let Some(query) = expected.get("query") {
                assert_eq!(serde_json::to_value(&request.query).unwrap(), *query);
            }
            Reply::json(
                expected["status"].as_u64().unwrap() as u16,
                expected["response"].clone(),
            )
        })
        .await;
        let manager = server.manager();
        match fixture["path"].as_str().unwrap() {
            "/security/users" => {
                let result = manager
                    .security()
                    .create_user("fixture-user", &SecretString::new("Fixture!1234"))
                    .await
                    .unwrap();
                assert!(result.is_success());
                assert_eq!(result.affected_items[0].id.get(), 100);
                assert_eq!(result.affected_items[0].allow_run_as, Some(false));
            }
            "/security/policies" => {
                let policy =
                    PolicyDefinition::new(Effect::Allow, ["agent:read"], ["agent:id:001"]).unwrap();
                let result = manager
                    .security()
                    .create_policy("fixture-policy", &policy)
                    .await
                    .unwrap();
                assert!(result.is_success());
                assert_eq!(
                    result.affected_items[0].policy,
                    fixture["request"]["policy"]
                );
            }
            "/tasks/status" => {
                let result = manager.tasks().list(&Query::new()).await.unwrap();
                assert!(result.is_success());
                let task = &result.affected_items[0];
                assert_eq!(task.task_id.get(), 1);
                assert_eq!(task.agent_id.as_ref().unwrap().as_str(), "001");
                assert_eq!(task.status.as_deref(), Some("Done"));
                assert_eq!(
                    task.last_update_time.as_deref(),
                    Some("2026-10-01T12:00:01Z")
                );
            }
            "/agents/upgrade" => {
                let targets = AgentTargets::one(AgentId::new("001").unwrap());
                let result = manager
                    .upgrades()
                    .submit(&targets, &UpgradeOptions::new("4.14.8").unwrap())
                    .await
                    .unwrap();
                assert!(result.is_success());
                assert_eq!(result.affected_items[0].agent.as_str(), "001");
                assert_eq!(result.affected_items[0].task_id.get(), 1);
            }
            path => panic!("unhandled retained fixture: {path}"),
        }
    }
}
