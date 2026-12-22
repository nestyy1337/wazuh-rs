#![allow(clippy::too_many_lines, reason = "scenario tests read top to bottom")]

mod common;
use common::{Reply, Server, batch, options};
use futures_util::{StreamExt, pin_mut};
use serde_json::json;
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use wazuh_rs::{
    AgentId, AgentTargets, Error, ManagerAuth, ManagerClient, Method, Query, StatusCode,
    agents::GroupAssignment,
    poll::{WaitOptions, WaitOutcome},
    response::ResponseCommand,
};

#[tokio::test]
async fn concurrent_requests_share_login_and_refresh_after_401() {
    let logins = Arc::new(AtomicUsize::new(0));
    let count = logins.clone();
    let server = Server::start(move |request| {
        if request.path == "/security/user/authenticate" {
            assert_eq!(request.method, "POST");
            assert!(request.authorization.starts_with("Basic "));
            let token = if count.fetch_add(1, Ordering::SeqCst) == 0 {
                "expired-token"
            } else {
                "fresh-token"
            };
            return Reply::json(200, json!({"error": 0, "data": {"token": token}}))
                .delay(Duration::from_millis(25));
        }
        if request.authorization == "Bearer expired-token" {
            return Reply::json(401, json!({"error": 6002}));
        }
        assert_eq!(request.authorization, "Bearer fresh-token");
        Reply::json(
            200,
            batch(
                json!([{"id":"001","status":"future-status","new_field":42}]),
                1,
            ),
        )
    })
    .await;
    let client = server.manager_auth(ManagerAuth::credentials("soc", "password-secret"));
    let results = futures_util::future::join_all((0..20).map(|_| {
        let client = client.clone();
        async move { client.agents().list(&Query::new()).await.unwrap() }
    }))
    .await;
    assert_eq!(logins.load(Ordering::SeqCst), 2);
    assert_eq!(results[0].affected_items[0].id.as_str(), "001");
    assert_eq!(
        results[0].affected_items[0].status.as_deref(),
        Some("future-status")
    );
    assert_eq!(results[0].affected_items[0].extra["new_field"], 42);
}

#[tokio::test]
async fn token_expiration_is_refreshed_before_the_next_request() {
    use base64::Engine;
    let expired = format!(
        "e30.{}.signature",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"exp":1}"#)
    );
    let count = Arc::new(AtomicUsize::new(0));
    let logins = count.clone();
    let server = Server::start(move |request| {
        if request.path.ends_with("authenticate") {
            let token = if count.fetch_add(1, Ordering::SeqCst) == 0 {
                &expired
            } else {
                "fresh"
            };
            return Reply::json(200, json!({"error":0,"data":{"token":token}}));
        }
        Reply::json(200, batch(json!([]), 0))
    })
    .await;
    let client = server.manager_auth(ManagerAuth::credentials("soc", "password"));
    client.agents().list(&Query::new()).await.unwrap();
    client.agents().list(&Query::new()).await.unwrap();
    assert_eq!(logins.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn oversized_target_lists_are_rejected_unsent_and_can_be_split() {
    let server = Server::start(|_| Reply::json(200, batch(json!([]), 0))).await;
    let client = server.manager();
    let ids = |count: usize| (1..=count).map(|id| AgentId::new(format!("{id:010}")).unwrap());

    let targets = AgentTargets::selected(ids(AgentTargets::MAX_PER_REQUEST + 1)).unwrap();
    assert!(matches!(
        client.agents().restart(&targets).await,
        Err(Error::InvalidInput {
            field: "agents",
            ..
        })
    ));
    assert!(server.requests().is_empty());

    let sets: Vec<_> = targets.chunks().collect();
    assert_eq!(
        sets.iter().map(|set| set.ids().len()).collect::<Vec<_>>(),
        [1000, 1]
    );
    for set in &sets {
        client.agents().restart(set).await.unwrap();
    }
    let sent: Vec<_> = server
        .requests()
        .iter()
        .flat_map(|request| {
            let list = &request.query["agents_list"];
            // Commas are percent-encoded on the wire. The manager reads 16 KiB.
            assert!(list.replace(',', "%2C").len() < 14 * 1024);
            list.split(',').map(str::to_owned).collect::<Vec<_>>()
        })
        .collect();
    assert_eq!(
        sent,
        targets
            .ids()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn partial_and_total_batch_failures_survive_http_200() {
    let server = Server::start(|_| Reply::json(200, json!({"error":2,"message":"partial","data":{
        "affected_items":["001"],"total_affected_items":1,
        "failed_items":[{"id":["999"],"error":{"code":1701,"message":"missing"}}],"total_failed_items":1
    }}))).await;
    let targets =
        AgentTargets::selected([AgentId::new("001").unwrap(), AgentId::new("999").unwrap()])
            .unwrap();
    let result = server.manager().agents().restart(&targets).await.unwrap();
    assert!(!result.is_success());
    assert_eq!(result.failed_items[0].id, vec![json!("999")]);
    assert_eq!(result.affected_items[0].as_str(), "001");
    assert_eq!(server.requests()[0].query["agents_list"], "001,999");
    // Without this the manager drops the receipts of a slow dispatch after 10 seconds.
    assert_eq!(server.requests()[0].query["wait_for_complete"], "true");
    let server = Server::start(|_| Reply::json(200, json!({"error":1,"data":{
        "affected_items":[],"total_affected_items":0,
        "failed_items":[{"id":["001","999"],"error":{"code":1701,"message":"missing"}}],"total_failed_items":2
    }}))).await;
    let result = server.manager().agents().restart(&targets).await.unwrap();
    assert!(!result.is_success());
    assert!(
        result.affected_items.is_empty(),
        "{:?}",
        result.affected_items
    );
    assert_eq!(result.total_failed_items, 2);
}

#[tokio::test]
async fn api_errors_and_auth_errors_are_not_successful_empty_results() {
    let server =
        Server::start(|_| Reply::json(200, json!({"error":1701,"message":"secret-echo"}))).await;
    let err = server
        .manager()
        .agents()
        .list(&Query::new())
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Api { code: 1701, .. }));
    assert!(!format!("{err:?} {err}").contains("secret-echo"));
    let server = Server::start(|_| Reply::json(401, json!({"error":6002}))).await;
    assert!(matches!(
        server.manager().agents().list(&Query::new()).await,
        Err(Error::Http {
            status: StatusCode::UNAUTHORIZED,
            ..
        })
    ));
    assert_eq!(server.requests().len(), 1);
}

#[tokio::test]
async fn services_and_users_decode_nested_inventory_records() {
    let server = Server::start(|request| {
        let item = if request.path.ends_with("/services") {
            json!({"service":{"name":"sshd","enabled":"enabled","state":"running"},"process":{"pid":51,"executable":"/usr/sbin/sshd","args":"-D"},"scan":{"time":"2026-09-26T08:00:00Z"}})
        } else {
            json!({"user":{"name":"analyst","id":1000,"group_id":1000,"shell":"/bin/bash","password_status":"usable","uid_signed":1000},"process_pid":51})
        };
        Reply::json(200,batch(json!([item]),1))
    }).await;
    let client = server.manager();
    let agent = AgentId::new("001").unwrap();
    let services = client
        .inventory()
        .services(&agent, &Query::new())
        .await
        .unwrap();
    assert_eq!(
        services.affected_items[0]
            .service
            .as_ref()
            .unwrap()
            .name
            .as_deref(),
        Some("sshd")
    );
    assert_eq!(
        services.affected_items[0]
            .process
            .as_ref()
            .unwrap()
            .executable
            .as_deref(),
        Some("/usr/sbin/sshd")
    );
    let users = client
        .inventory()
        .users(&agent, &Query::new())
        .await
        .unwrap();
    let account = users.affected_items[0].user.as_ref().unwrap();
    assert_eq!(account.name.as_deref(), Some("analyst"));
    assert_eq!(account.extra["uid_signed"], 1000);
}

#[tokio::test]
async fn version_check_accepts_each_stable_matrix_row_and_rejects_unreviewed_lines() {
    let matrix: serde_json::Value =
        serde_json::from_str(include_str!("../ci/matrix.json")).unwrap();
    let pinned = matrix["include"].as_array().unwrap().iter().map(|row| {
        assert_eq!(row["policy"], "required");
        row["version"].as_str().unwrap()
    });
    for version in pinned.chain(["v4.10.5", "4.10.10", "4.11.0", "4.14.99"]) {
        let version = version.to_owned();
        let reply = json!({"error":0,"data":{"api_version":version}});
        let server = Server::start(move |_| Reply::json(200, reply.clone())).await;
        assert_eq!(
            server
                .manager()
                .check_compatibility()
                .await
                .unwrap()
                .api_version,
            version
        );
    }

    for version in [
        "4.9.9",
        "4.10.4",
        "4.15.0",
        "5.0.0",
        "4.14",
        "4.14.",
        "4.14.bad",
        "4.14.1.0",
        "4.14.1-rc1",
        "4.14.1+build",
        "vv4.14.1",
        "4.014.1",
        "4.14.01",
        "4.14.+1",
    ] {
        let server = Server::start(move |_| {
            Reply::json(200, json!({"error":0,"data":{"api_version":version}}))
        })
        .await;
        assert!(
            matches!(
                server.manager().check_compatibility().await,
                Err(Error::UnsupportedVersion { version: actual, .. }) if actual == version
            ),
            "{version}"
        );
    }
}

#[tokio::test]
async fn endpoint_mutations_reject_manager_identity_without_sending() {
    let server = Server::start(|_| panic!("invalid target must not reach the server")).await;
    let client = server.manager();
    let manager = AgentId::new("000").unwrap();
    let targets = AgentTargets::one(manager.clone());
    assert!(client.agents().restart(&targets).await.is_err());
    assert!(client.agents().remove(&targets, true).await.is_err());
    assert!(client.agents().assign_group(&manager, "soc").await.is_err());
    assert!(
        client
            .agents()
            .remove_from_group(&manager, "soc")
            .await
            .is_err()
    );
    assert!(client.fim().run_scan(&targets).await.is_err());
    assert!(
        client
            .response()
            .dispatch(&targets, &ResponseCommand::new("configured").unwrap())
            .await
            .is_err()
    );
    assert!(server.requests().is_empty());
}

#[tokio::test]
async fn pages_advance_by_actual_count_and_preserve_filters() {
    let server = Server::start(|request| {
        assert_eq!(request.query["q"], "status=active;name~web");
        match request.query["offset"].as_str() {
            "0" => Reply::json(200, batch(json!([{"id":"001"},{"id":"002"}]), 3)),
            "2" => Reply::json(200, batch(json!([{"id":"003"}]), 3)),
            _ => panic!("unexpected page"),
        }
    })
    .await;
    let pages = server
        .manager()
        .agents()
        .pages(Query::new().limit(500).wql("status=active;name~web"));
    pin_mut!(pages);
    let mut ids = Vec::new();
    while let Some(page) = pages.next().await {
        ids.extend(
            page.unwrap()
                .affected_items
                .into_iter()
                .map(|a| a.id.to_string()),
        );
    }
    assert_eq!(ids, ["001", "002", "003"]);
    assert_eq!(server.requests().len(), 2);
}

#[tokio::test]
async fn pagination_refuses_no_progress() {
    let server = Server::start(|_| Reply::json(200, batch(json!([]), 10))).await;
    let pages = server.manager().agents().pages(Query::new());
    pin_mut!(pages);
    assert!(matches!(
        pages.next().await,
        Some(Err(Error::Protocol { .. }))
    ));
    assert!(pages.next().await.is_none());
}

#[tokio::test]
async fn mutations_are_not_replayed_on_503_or_timeout() {
    let server = Server::start(|_| Reply::json(503, json!({"error":"busy"}))).await;
    let client = server.manager();
    let targets = AgentTargets::one(AgentId::new("001").unwrap());
    assert!(matches!(
        client
            .response()
            .dispatch(&targets, &ResponseCommand::new("firewall-drop").unwrap())
            .await,
        Err(Error::Http {
            status: StatusCode::SERVICE_UNAVAILABLE,
            ..
        })
    ));
    assert_eq!(server.requests().len(), 1);

    let slow = Server::start(|_| {
        Reply::json(200, batch(json!(["001"]), 1)).delay(Duration::from_millis(300))
    })
    .await;
    let client = ManagerClient::builder(&slow.url, ManagerAuth::bearer("secret"))
        .connection(options().timeout(Duration::from_millis(60)))
        .build()
        .unwrap();
    assert!(matches!(
        client.agents().restart(&targets).await,
        Err(Error::Transport {
            delivery: wazuh_rs::error::Delivery::Unknown,
            ..
        })
    ));
    assert_eq!(slow.requests().len(), 1);
}

#[tokio::test]
async fn reads_retry_transient_status_but_respect_long_retry_after() {
    let attempts = Arc::new(AtomicUsize::new(0));
    let count = attempts.clone();
    let server = Server::start(move |_| {
        if count.fetch_add(1, Ordering::SeqCst) < 2 {
            Reply::json(503, json!({})).header("retry-after", "0")
        } else {
            Reply::json(200, batch(json!([]), 0))
        }
    })
    .await;
    server.manager().agents().list(&Query::new()).await.unwrap();
    assert_eq!(attempts.load(Ordering::SeqCst), 3);
    let server = Server::start(|_| Reply::json(429, json!({})).header("retry-after", "120")).await;
    assert!(server.manager().agents().list(&Query::new()).await.is_err());
    assert_eq!(server.requests().len(), 1);
}

#[tokio::test]
async fn redirects_never_forward_credentials() {
    let destination = Server::start(|_| Reply::json(200, batch(json!([]), 0))).await;
    let url = destination.url.clone();
    let server = Server::start(move |_| Reply::json(302, json!({})).header("location", &url)).await;
    assert!(matches!(
        server.manager().agents().list(&Query::new()).await,
        Err(Error::Http {
            status: StatusCode::FOUND,
            ..
        })
    ));
    assert!(destination.requests().is_empty());
}

#[tokio::test]
async fn bounded_responses_include_chunked_bodies() {
    for chunked in [false, true] {
        let server = Server::start(move |_| {
            let reply = Reply::json(200, batch(json!([{"id":"001","blob":"x".repeat(4096)}]), 1));
            if chunked { reply.chunked() } else { reply }
        })
        .await;
        let client = ManagerClient::builder(&server.url, ManagerAuth::bearer("secret"))
            .connection(options().max_response_bytes(256))
            .build()
            .unwrap();
        assert!(matches!(
            client.agents().list(&Query::new()).await,
            Err(Error::ResponseTooLarge { .. })
        ));
    }
}

#[tokio::test]
async fn prefix_paths_are_preserved_and_unsafe_segments_rejected() {
    let server = Server::start(|r| {
        assert_eq!(r.path, "/proxy/wazuh/agents");
        Reply::json(200, batch(json!([]), 0))
    })
    .await;
    let client = ManagerClient::builder(
        format!("{}/proxy/wazuh", server.url),
        ManagerAuth::bearer("secret"),
    )
    .connection(options())
    .build()
    .unwrap();
    client.agents().list(&Query::new()).await.unwrap();
    for path in ["..", "%2e%2e", "//elsewhere", "a/b", "a\\b"] {
        assert!(matches!(
            client.raw_json(Method::GET, &[path], &[], None).await,
            Err(Error::InvalidInput { field: "path", .. })
        ));
    }
    assert_eq!(server.requests().len(), 1);
}

#[tokio::test]
async fn configuration_inventory_and_registration_use_their_actual_envelopes() {
    let server = Server::start(|r| match (r.method.as_str(), r.path.as_str()) {
        ("GET", "/agents/001/config/agent/client") => {
            Reply::json(200, json!({"error":0,"data":{"client":{"notify_time":20}}}))
        }
        ("GET", "/syscollector/001/os" | "/syscollector/001/hardware") => {
            assert!(r.query.is_empty());
            Reply::json(
                200,
                batch(
                    json!([{"scan":{"id":0,"time":"2020-01-01T00:00:00Z"},
                    "cpu":{"name":"Intel(R) Core(TM) Ultra 7 155H","cores":22,"mhz":3000.5},
                    "ram":{"total":32147736,"free":1048576,"usage":96}}]),
                    1,
                ),
            )
        }
        ("POST", "/agents") => Reply::json(
            200,
            json!({"error":0,"data":{"id":"001","key":"registration-secret"}}),
        ),
        _ => Reply::json(404, json!({})),
    })
    .await;
    let client = server.manager();
    let agent = AgentId::new("001").unwrap();
    assert_eq!(
        client
            .agents()
            .active_configuration(&agent, "agent", "client")
            .await
            .unwrap()["client"]["notify_time"],
        20
    );
    let os = client.inventory().os(&agent).await.unwrap();
    assert_eq!(
        os.affected_items[0].scan.as_ref().unwrap().time.as_deref(),
        Some("2020-01-01T00:00:00Z")
    );
    let hardware = client.inventory().hardware(&agent).await.unwrap();
    let hardware = &hardware.affected_items[0];
    let cpu = hardware.cpu.as_ref().unwrap();
    assert_eq!(cpu.cores, Some(22));
    assert_eq!(cpu.name.as_deref(), Some("Intel(R) Core(TM) Ultra 7 155H"));
    assert_eq!(hardware.ram.as_ref().unwrap().total, Some(32147736));
    let registration = client.agents().register("host", "any").await.unwrap();
    assert!(!format!("{registration:?}").contains("registration-secret"));
    assert_eq!(registration.key.expose_secret(), "registration-secret");
}

#[test]
fn invalid_configuration_and_empty_targets_fail_without_io() {
    assert!(ManagerClient::new("http://localhost", ManagerAuth::bearer("secret")).is_err());
    assert!(
        ManagerClient::new(
            "https://user:password@localhost",
            ManagerAuth::bearer("secret")
        )
        .is_err()
    );
    assert!(
        ManagerClient::new(
            "https://localhost/?key=secret",
            ManagerAuth::bearer("secret")
        )
        .is_err()
    );
    assert!(AgentTargets::selected([]).is_err());
    assert!(AgentId::new("all").is_err());
    assert!(AgentId::new("1").is_err());
    assert!(ResponseCommand::new("!shell.sh").is_err());
    assert!(
        !format!("{:?}", ManagerAuth::credentials("soc", "password-secret"))
            .contains("password-secret")
    );
}

#[tokio::test]
async fn inventory_routes_preserve_queries_and_decode_the_selected_source() {
    let expected = std::sync::Mutex::new(std::collections::VecDeque::from([
        "/syscollector/001/packages",
        "/syscollector/001/processes",
        "/syscollector/001/ports",
        "/syscollector/001/netiface",
        "/syscollector/001/netaddr",
        "/syscollector/001/hotfixes",
    ]));
    let server = Server::start(move |request| {
        assert_eq!(request.method, "GET");
        assert_eq!(request.path, expected.lock().unwrap().pop_front().unwrap());
        assert_eq!(request.query["limit"], "10");
        assert_eq!(request.query["offset"], "2");
        Reply::json(200, batch(json!([{"wire_route":request.path}]), 3))
    })
    .await;
    let client = server.manager();
    let agent = AgentId::new("001").unwrap();
    let query = Query::new().limit(10).offset(2);
    assert_eq!(
        client
            .inventory()
            .packages(&agent, &query)
            .await
            .unwrap()
            .affected_items[0]
            .extra["wire_route"],
        "/syscollector/001/packages"
    );
    assert_eq!(
        client
            .inventory()
            .processes(&agent, &query)
            .await
            .unwrap()
            .affected_items[0]
            .extra["wire_route"],
        "/syscollector/001/processes"
    );
    assert_eq!(
        client
            .inventory()
            .ports(&agent, &query)
            .await
            .unwrap()
            .affected_items[0]
            .extra["wire_route"],
        "/syscollector/001/ports"
    );
    assert_eq!(
        client
            .inventory()
            .netiface(&agent, &query)
            .await
            .unwrap()
            .affected_items[0]
            .extra["wire_route"],
        "/syscollector/001/netiface"
    );
    assert_eq!(
        client
            .inventory()
            .netaddr(&agent, &query)
            .await
            .unwrap()
            .affected_items[0]
            .extra["wire_route"],
        "/syscollector/001/netaddr"
    );
    assert_eq!(
        client
            .inventory()
            .hotfixes(&agent, &query)
            .await
            .unwrap()
            .affected_items[0]
            .extra["wire_route"],
        "/syscollector/001/hotfixes"
    );
    assert_eq!(server.requests().len(), 6);
}

#[tokio::test]
async fn assessment_and_fim_reads_use_the_named_routes_and_filters() {
    let server = Server::start(|request| {
        assert_eq!(request.method, "GET");
        assert_eq!(request.query["limit"], "10");
        let item = match request.path.as_str() {
            "/sca/001" => json!({"policy_id":"policy","description":"retained"}),
            "/sca/001/checks/policy" => {
                assert_eq!(request.query["result"], "failed");
                json!({"id":1001,"result":"failed"})
            }
            "/syscheck/001" => {
                assert_eq!(request.query["file"], "/tmp/fixture");
                json!({"file":"/tmp/fixture","sha256":"known"})
            }
            _ => panic!("unexpected route {}", request.path),
        };
        Reply::json(200, batch(json!([item]), 1))
    })
    .await;
    let client = server.manager();
    let agent = AgentId::new("001").unwrap();
    let query = Query::new().limit(10);
    assert_eq!(
        client
            .sca()
            .policies(&agent, &query)
            .await
            .unwrap()
            .affected_items[0]
            .policy_id,
        "policy"
    );
    assert_eq!(
        client
            .sca()
            .checks(&agent, "policy", &query.clone().filter("result", "failed"))
            .await
            .unwrap()
            .affected_items[0]
            .result
            .as_deref(),
        Some("failed")
    );
    assert_eq!(
        client
            .fim()
            .files(&agent, &query.filter("file", "/tmp/fixture"))
            .await
            .unwrap()
            .affected_items[0]
            .sha256
            .as_deref(),
        Some("known")
    );
    assert_eq!(server.requests().len(), 3);
}

#[tokio::test]
async fn group_assignment_modes_preserve_defaults_and_observe_synchronization() {
    let expected = std::sync::Mutex::new(std::collections::VecDeque::from([
        ("/agents/001/group/first", false),
        ("/agents/001/group/second", false),
        ("/agents/001/group/second", true),
        ("/agents/group", false),
        ("/agents/group", false),
        ("/agents/group", true),
    ]));
    let synchronization = AtomicUsize::new(0);
    let server = Server::start(move |request| {
        if request.path == "/agents/001/group/is_sync" {
            assert_eq!(request.method, "GET");
            assert!(expected.lock().unwrap().is_empty());
            let synced = synchronization.fetch_add(1, Ordering::SeqCst) > 0;
            return Reply::json(200, batch(json!([{"id":"001","synced":synced}]), 1));
        }
        assert_eq!(request.method, "PUT");
        let (path, replace) = expected.lock().unwrap().pop_front().unwrap();
        assert_eq!(request.path, path);
        assert_eq!(request.query["force_single_group"], replace.to_string());
        if path == "/agents/group" {
            assert_eq!(request.query["agents_list"], "001,002");
            assert_eq!(request.query["group_id"], "second");
            return Reply::json(200, json!({"error":2,"data":{
                "affected_items":["001"],"total_affected_items":1,
                "failed_items":[{"id":["002"],"error":{"code":1701,"message":"missing"}}],"total_failed_items":1
            }}));
        }
        Reply::json(200, batch(json!(["001"]), 1))
    }).await;
    let client = server.manager();
    let agent = AgentId::new("001").unwrap();
    let targets = AgentTargets::selected([agent.clone(), AgentId::new("002").unwrap()]).unwrap();
    client.agents().assign_group(&agent, "first").await.unwrap();
    client
        .agents()
        .assign_group_with_mode(&agent, "second", GroupAssignment::Add)
        .await
        .unwrap();
    client
        .agents()
        .assign_group_with_mode(&agent, "second", GroupAssignment::ReplaceAll)
        .await
        .unwrap();
    assert!(
        !client
            .agents()
            .assign_group_many(&targets, "second")
            .await
            .unwrap()
            .is_success()
    );
    for mode in [GroupAssignment::Add, GroupAssignment::ReplaceAll] {
        let batch = client
            .agents()
            .assign_group_many_with_mode(&targets, "second", mode)
            .await
            .unwrap();
        assert_eq!(
            batch.affected_items.as_slice(),
            std::slice::from_ref(&agent)
        );
        assert_eq!(batch.failed_items[0].id, [json!("002")]);
    }
    assert_eq!(server.requests().len(), 6);
    let synchronized = client
        .configuration()
        .wait_for_synchronization(
            &agent,
            WaitOptions::new(Duration::from_secs(1)).interval(Duration::from_millis(1)),
        )
        .await
        .unwrap();
    assert!(matches!(synchronized, WaitOutcome::Ready(batch) if batch.affected_items[0].synced));
    assert_eq!(server.requests().len(), 8);

    let manager = AgentId::new("000").unwrap();
    assert!(
        client
            .agents()
            .assign_group_with_mode(&manager, "second", GroupAssignment::ReplaceAll)
            .await
            .is_err()
    );
    assert!(
        client
            .agents()
            .assign_group_many_with_mode(
                &AgentTargets::one(manager),
                "second",
                GroupAssignment::ReplaceAll
            )
            .await
            .is_err()
    );
    assert!(
        client
            .agents()
            .assign_group_with_mode(&agent, "../invalid", GroupAssignment::ReplaceAll)
            .await
            .is_err()
    );
    assert_eq!(server.requests().len(), 8);
}

#[tokio::test]
async fn namespace_calls_can_run_concurrently_without_bindings() {
    let server = Server::start(|request| match request.path.as_str() {
        "/syscheck/001/last_scan" => Reply::json(
            200,
            batch(
                json!([{"start": "2026-12-09T18:11:17Z", "end": "2026-12-09T18:11:17Z"}]),
                1,
            ),
        ),
        "/agents/001/group/is_sync" => {
            Reply::json(200, batch(json!([{"id": "001", "synced": true}]), 1))
        }
        "/sca/001/checks/cis" => Reply::json(200, batch(json!([]), 0)),
        path => panic!("unexpected path {path}"),
    })
    .await;
    let client = server.manager();
    let agent = AgentId::new("001").unwrap();
    let query = Query::new();

    // Each future owns its namespace handle, so the temporaries returned by
    // `fim()` and `agents()` need no `let` bindings to outlive the join.
    let (scan, sync, checks) = tokio::join!(
        client.fim().last_scan(&agent),
        client.agents().configuration_sync(&agent),
        client.sca().checks(&agent, "cis", &query)
    );
    assert!(checks.unwrap().affected_items.is_empty());
    assert_eq!(scan.unwrap().affected_items.len(), 1);
    assert!(sync.unwrap().affected_items[0].synced);
}
