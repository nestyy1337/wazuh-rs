#![allow(clippy::too_many_lines, reason = "scenario tests read top to bottom")]

mod common;
use common::{Reply, Server, batch};
use serde_json::json;
use wazuh_rs::{
    AgentId, AgentTargets, Error, Query, SecretString,
    content::ContentKind,
    tasks::{CustomWpk, UpgradeOptions},
};

#[tokio::test]
async fn typed_logtest_output_keeps_extensions_and_redacts_event_data() {
    for id in [json!(110001), json!("110001")] {
        for decoder in [
            json!(null),
            json!("None"),
            json!({"name":"custom","parent":"json","future":true}),
        ] {
            let id = id.clone();
            let decoder = decoder.clone();
            let server = Server::start(move |_| Reply::json(200, json!({"error":0,"data":{
                "output":{"rule":{"id":id,"level":7,"description":"EVENT_SENTINEL","firedtimes":2,"groups":["custom"],"future":true},"decoder":decoder,"full_log":"EVENT_SENTINEL"}
            }}))).await;
            let result = server
                .manager()
                .detection()
                .logtest("event", "test", "syslog", None)
                .await
                .unwrap();
            let output = result.typed_output().unwrap().unwrap();
            assert_eq!(output.rule.as_ref().unwrap().level, Some(7));
            assert_eq!(output.rule.as_ref().unwrap().extra["future"], true);
            assert_eq!(output.extra["full_log"], "EVENT_SENTINEL");
            assert!(!format!("{output:?}").contains("EVENT_SENTINEL"));
            if let Some(decoder) = output.decoder {
                assert_eq!(decoder.name.as_deref(), Some("custom"));
                assert_eq!(decoder.extra["future"], true);
            }
            assert_eq!(
                result.output.as_ref().unwrap()["full_log"],
                "EVENT_SENTINEL"
            );
        }
    }
}

#[tokio::test]
async fn agent_lookup_supports_projection_and_preserves_the_requested_id() {
    let server = Server::start(|request| {
        assert_eq!(request.path, "/agents");
        assert_eq!(request.query["agents_list"], "001");
        if let Some(select) = request.query.get("select") {
            assert_eq!(select, "id,name,status");
            assert_eq!(request.query["limit"], "1");
        }
        Reply::json(
            200,
            batch(json!([{"id":"001","name":"host","status":"active"}]), 1),
        )
    })
    .await;
    let client = server.manager();
    let agent = AgentId::new("001").unwrap();
    client.agents().get(&agent).await.unwrap();
    let projected = client
        .agents()
        .get_with_query(
            &agent,
            &Query::new()
                .select("id,name,status")
                .limit(1)
                .filter("agents_list", "002"),
        )
        .await
        .unwrap();
    assert_eq!(projected.affected_items[0].id, agent);
    assert_eq!(
        client
            .agents()
            .identity(&agent)
            .await
            .unwrap()
            .affected_items[0]
            .name
            .as_deref(),
        Some("host")
    );
    assert_eq!(server.requests().len(), 3);
    assert!(!server.requests()[0].query.contains_key("select"));
}

#[tokio::test]
async fn smaller_native_reads_and_session_closure_use_native_routes() {
    let server=Server::start(|request| {
        match (request.method.as_str(),request.path.as_str()) {
            ("GET","/agents/001/key") => Reply::json(200,batch(json!([{"id":"001","key":"KEY_SENTINEL"}]),1)),
            ("DELETE","/logtest/sessions/SESSION_SENTINEL") => Reply::json(200,json!({"error":0,"data":{"codemsg":0,"messages":["SESSION_SENTINEL closed"]}})),
            ("GET","/lists/files/audit") => { if request.query.get("raw").is_some_and(|raw| raw=="true") { return Reply::text(200,"key:with:colons:value\nempty:\n"); } Reply::json(200,batch(json!([{"key:with:colons":"value","empty":""}]),1)) },
            ("GET","/syscollector/001/netproto") => Reply::json(200,batch(json!([{"iface":"eth0","gateway":"172.18.0.1","type":"ipv4"}]),1)),
            ("GET","/syscollector/001/browser_extensions") => Reply::json(200,batch(json!([{"browser":{"name":"Firefox"},"package":{"name":"example-extension"},"future":true}]),1)),
            ("GET","/syscollector/001/groups") => Reply::json(200,batch(json!([{"group":{"name":"wheel"},"future":true}]),1)),
            ("GET","/rootcheck/001") => { assert_eq!(request.query["status"],"outstanding"); Reply::json(200,batch(json!([{"log":"fixture finding","status":"outstanding","date_first":"2026-10-01T00:00:00Z","future":true}]),1)) },
            ("GET","/rootcheck/001/last_scan") => Reply::json(200,batch(json!([{"start":"2026-10-01T00:00:00Z","end":"2026-10-01T00:01:00Z"}]),1)),
            ("PUT","/rootcheck") => { assert_eq!(request.query["agents_list"],"001"); Reply::json(200,batch(json!(["001"]),1)) },
            ("GET",path) if path.starts_with("/mitre/") => { assert_eq!(request.query["limit"],"10"); Reply::json(200,batch(json!([{"id":"attack-pattern--fixture","external_id":"T1059","name":"Command and Scripting Interpreter","future":true}]),1)) },
            _ => panic!("unexpected request"),
        }
    }).await;
    let client = server.manager();
    let lists = client.content(ContentKind::Lists);
    let agent = AgentId::new("001").unwrap();
    let key = client.agents().enrollment_key(&agent).await.unwrap();
    assert_eq!(key.affected_items[0].key.expose_secret(), "KEY_SENTINEL");
    assert!(!format!("{key:?}").contains("KEY_SENTINEL"));
    let closed = client
        .detection()
        .close_logtest_session(&SecretString::new("SESSION_SENTINEL"))
        .await
        .unwrap();
    assert_eq!(closed.codemsg, 0);
    assert!(!format!("{closed:?}").contains("SESSION_SENTINEL"));
    assert_eq!(
        lists.read("audit").await.unwrap(),
        "key:with:colons:value\nempty:\n"
    );
    assert_eq!(
        lists.read_cdb("audit").await.unwrap().affected_items[0]["key:with:colons"],
        "value"
    );
    assert_eq!(
        client
            .inventory()
            .netproto(&agent, &Query::new())
            .await
            .unwrap()
            .affected_items[0]
            .r#type
            .as_deref(),
        Some("ipv4")
    );
    assert_eq!(
        client
            .inventory()
            .browser_extensions(&agent, &Query::new())
            .await
            .unwrap()
            .affected_items[0]
            .extra["future"],
        true
    );
    assert_eq!(
        client
            .inventory()
            .groups(&agent, &Query::new())
            .await
            .unwrap()
            .affected_items[0]
            .group
            .as_ref()
            .unwrap()["name"],
        "wheel"
    );
    assert_eq!(
        client
            .rootcheck()
            .findings(&agent, &Query::new().filter("status", "outstanding"))
            .await
            .unwrap()
            .affected_items[0]
            .extra["future"],
        true
    );
    assert!(
        client
            .rootcheck()
            .last_scan(&agent)
            .await
            .unwrap()
            .affected_items[0]
            .end
            .is_some()
    );
    client
        .rootcheck()
        .run_scan(&AgentTargets::one(agent))
        .await
        .unwrap();
    let query = Query::new().limit(10);
    assert_eq!(
        client
            .mitre()
            .techniques(&query)
            .await
            .unwrap()
            .affected_items[0]
            .external_id
            .as_deref(),
        Some("T1059")
    );
    client.mitre().tactics(&query).await.unwrap();
    client.mitre().groups(&query).await.unwrap();
    client.mitre().mitigations(&query).await.unwrap();
    client.mitre().software(&query).await.unwrap();
    assert_eq!(server.requests().len(), 15);
}

#[tokio::test]
async fn custom_wpk_sources_preserve_explicit_targets_and_receipts() {
    let server = Server::start(|request| {
        assert_eq!(request.method, "PUT");
        assert_eq!(request.query["agents_list"], "001");
        match request.path.as_str() {
            "/agents/upgrade" => {
                assert_eq!(
                    request.query["wpk_repo"],
                    "https://packages.example.test/custom/"
                );
                assert_eq!(request.query["use_http"], "false");
                assert_eq!(request.query["upgrade_version"], "4.14.8");
            }
            "/agents/upgrade_custom" => {
                assert_eq!(
                    request.query["file_path"],
                    "/var/ossec/var/upgrade/fixture.wpk"
                );
                assert_eq!(request.query["installer"], "upgrade.sh");
                assert!(!request.query.contains_key("force"));
            }
            _ => panic!("unexpected route"),
        }
        Reply::json(200, batch(json!([{"agent":"001","task_id":100}]), 1))
    })
    .await;
    let client = server.manager();
    let targets = AgentTargets::one(AgentId::new("001").unwrap());
    client
        .upgrades()
        .submit(
            &targets,
            &UpgradeOptions::new("4.14.8")
                .unwrap()
                .repository("https://packages.example.test/custom/", false),
        )
        .await
        .unwrap();
    assert_eq!(
        client
            .upgrades()
            .submit_custom(
                &targets,
                &CustomWpk::new("/var/ossec/var/upgrade/fixture.wpk")
                    .unwrap()
                    .installer("upgrade.sh")
            )
            .await
            .unwrap()
            .affected_items[0]
            .task_id
            .get(),
        100
    );
    assert!(matches!(
        client
            .upgrades()
            .submit(
                &targets,
                &UpgradeOptions::new("4.14.8")
                    .unwrap()
                    .repository("http://packages.example.test/", false),
            )
            .await,
        Err(Error::InvalidInput {
            field: "repository",
            ..
        })
    ));
    assert!(CustomWpk::new("/var/ossec/../fixture.wpk").is_err());
    assert!(CustomWpk::new("relative.wpk").is_err());
    assert_eq!(server.requests().len(), 2);
}

#[tokio::test]
async fn logtest_sessions_carry_their_token_and_close_once() {
    let server = Server::start(|request| match (request.method.as_str(), request.path.as_str()) {
        ("PUT", "/logtest") => Reply::json(
            200,
            json!({"error":0,"data":{"token":"SESSION_SENTINEL","messages":[],"alert":false,
                "output":{"rule":{"id":"5760","level":5,"description":"sshd: authentication failed."}}}}),
        ),
        ("DELETE", "/logtest/sessions/SESSION_SENTINEL") => Reply::json(
            200,
            json!({"error":0,"data":{"codemsg":0,"messages":["closed"]}}),
        ),
        _ => panic!("unexpected request"),
    })
    .await;
    let client = server.manager();

    let unused = client.detection().logtest_session();
    assert!(unused.close().await.unwrap().is_none());

    let mut session = client.detection().logtest_session();
    for _ in 0..2 {
        let result = session
            .send("sshd[1]: Failed password for root", "auth.log", "syslog")
            .await
            .unwrap();
        let rule = result.typed_output().unwrap().unwrap().rule.unwrap();
        assert_eq!(rule.id.as_u64(), Some(5760));
    }
    assert!(!format!("{session:?}").contains("SESSION_SENTINEL"));
    assert_eq!(session.close().await.unwrap().unwrap().codemsg, 0);

    let requests = server.requests();
    assert_eq!(requests.len(), 3);
    assert_eq!(requests[0].body.get("token"), None);
    assert_eq!(requests[1].body["token"], "SESSION_SENTINEL");
    assert_eq!(requests[2].method, "DELETE");
}
