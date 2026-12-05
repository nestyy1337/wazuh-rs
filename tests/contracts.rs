#![allow(clippy::too_many_lines, reason = "scenario tests read top to bottom")]

mod common;

use common::{Reply, Server};
use serde_json::Value;
use std::path::Path;
use wazuh_rs::{
    AgentId, AgentTargets, Query, SecretString,
    agents::GroupAssignment,
    security::{Effect, PolicyDefinition},
    tasks::UpgradeOptions,
};

#[tokio::test]
async fn retained_schema_fixtures_exercise_typed_wire_requests_and_decoding() {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/contracts");
    let mut paths: Vec<_> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
        })
        .collect();
    paths.sort();
    assert!(
        !paths.is_empty(),
        "no retained contract fixtures discovered"
    );

    for path in paths {
        let fixture: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let expected = fixture.clone();
        let server = Server::start(move |request| {
            assert_eq!(request.method, expected["method"].as_str().unwrap());
            assert_eq!(request.path, expected["path"].as_str().unwrap());
            if let Some(body) = expected.get("request") {
                assert_eq!(&request.body, body);
            } else {
                assert_eq!(request.bytes, b"");
            }
            assert_eq!(
                serde_json::to_value(&request.query).unwrap(),
                expected
                    .get("query")
                    .cloned()
                    .unwrap_or(serde_json::json!({}))
            );
            Reply::json(
                u16::try_from(expected["status"].as_u64().unwrap()).unwrap(),
                expected["response"].clone(),
            )
        })
        .await;
        let manager = server.manager();
        match (
            fixture["method"].as_str().unwrap(),
            fixture["path"].as_str().unwrap(),
        ) {
            ("POST", "/security/users") => {
                let result = manager
                    .security()
                    .create_user("fixture-user", &SecretString::new("Fixture!1234"))
                    .await
                    .unwrap();
                assert!(result.is_success());
                assert_eq!(result.affected_items[0].id.get(), 100);
                assert_eq!(result.affected_items[0].allow_run_as, Some(false));
            }
            ("POST", "/security/policies") => {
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
            ("GET", "/tasks/status") => {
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
            ("PUT", "/agents/upgrade") => {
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
            ("PUT", "/agents/group") => {
                let targets = AgentTargets::selected([
                    AgentId::new("001").unwrap(),
                    AgentId::new("002").unwrap(),
                ])
                .unwrap();
                let mode = match fixture["query"]["force_single_group"].as_str().unwrap() {
                    "false" => GroupAssignment::Add,
                    "true" => GroupAssignment::ReplaceAll,
                    mode => panic!("unhandled assignment mode: {mode}"),
                };
                let result = manager
                    .agents()
                    .assign_group_many_with_mode(&targets, "team", mode)
                    .await
                    .unwrap();
                assert!(result.is_success());
                assert_eq!(result.affected_items.len(), 2);
            }
            operation => panic!(
                "unhandled retained fixture {}: {operation:?}",
                path.display()
            ),
        }
        assert_eq!(
            server.requests().len(),
            1,
            "fixture {} must dispatch exactly once",
            path.display()
        );
    }
}
