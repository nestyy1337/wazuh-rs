mod common;

use common::{Reply, Server, batch};
use serde_json::json;
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use wazuh_rs::{
    AgentId, AgentTargets, Error, Query,
    fim::LastScan,
    poll::{WaitOptions, WaitOutcome},
    tasks::{PackageType, TaskId, UpgradeOptions, UpgradeTask},
};

fn receipt() -> UpgradeTask {
    serde_json::from_value(json!({"agent":"001","task_id":9})).unwrap()
}
fn wait() -> WaitOptions {
    WaitOptions::new(Duration::from_secs(2)).interval(Duration::from_millis(10))
}

#[tokio::test]
async fn upgrades_are_explicit_acceptance_receipts_and_results_retain_wire_variants() {
    let server=Server::start(|request| match (request.method.as_str(),request.path.as_str()) {
        ("PUT","/agents/upgrade") => {
            assert_eq!(request.query["agents_list"],"001");
            assert_eq!(request.query["upgrade_version"],"4.14.8");
            assert_eq!(request.query["use_http"],"false");
            assert_eq!(request.query["force"],"false");
            assert_eq!(request.query["package_type"],"deb");
            Reply::json(200,batch(json!([{"agent":"001","task_id":9,"unknown":true}]),1))
        }
        ("GET","/agents/upgrade_result") => Reply::json(200,batch(json!([{"agent":1,"task_id":9,"status":"Updated","update_time":"2026-01-01T00:00:00Z"}]),1)),
        _ => panic!("unexpected request"),
    }).await;
    let client = server.manager();
    let targets = AgentTargets::one(AgentId::new("001").unwrap());
    let result = client
        .upgrades()
        .submit(
            &targets,
            &UpgradeOptions::new("4.14.8")
                .unwrap()
                .package_type(PackageType::Deb),
        )
        .await
        .unwrap();
    assert_eq!(result.affected_items[0].task_id, TaskId::new(9).unwrap());
    assert_eq!(result.affected_items[0].extra["unknown"], true);
    let result = client.upgrades().results(&targets).await.unwrap();
    assert_eq!(
        result.affected_items[0].agent_id.as_ref().unwrap().as_str(),
        "001"
    );
    assert!(result.affected_items[0].last_update_time.is_some());
    assert!(TaskId::new(0).is_err());
    assert!(UpgradeOptions::new("latest").is_err());
}

#[tokio::test]
async fn task_waits_bind_identity_and_stop_on_unknown_or_partial_results() {
    for status in ["Done", "Failed", "FutureStatus", "Legacy"] {
        let server=Server::start(move |request| {
            assert_eq!(request.path,"/tasks/status");
            assert_eq!(request.query["tasks_list"],"9");
            assert_eq!(request.query["agents_list"],"001");
            Reply::json(200,batch(json!([{"agent_id":"001","task_id":9,"status":status,"error_message":"retained"}]),1))
        }).await;
        let result = server
            .manager()
            .tasks()
            .wait_for_upgrade(&receipt(), wait())
            .await
            .unwrap();
        match result {
            WaitOutcome::Ready(batch) if matches!(status, "Done" | "Failed") => assert_eq!(
                batch.affected_items[0].error_message.as_deref(),
                Some("retained")
            ),
            WaitOutcome::Stopped(batch) if matches!(status, "FutureStatus" | "Legacy") => {
                assert_eq!(batch.affected_items[0].status.as_deref(), Some(status));
            }
            _ => panic!("wrong outcome"),
        }
    }
    let server = Server::start(|_| {
        Reply::json(
            200,
            batch(json!([{"agent_id":"002","task_id":9,"status":"Done"}]), 1),
        )
    })
    .await;
    assert!(matches!(
        server
            .manager()
            .tasks()
            .wait_for_upgrade(&receipt(), wait())
            .await,
        Err(Error::Protocol { .. })
    ));
    let server=Server::start(|_|Reply::json(200,json!({"error":2,"data":{"affected_items":[],"total_affected_items":0,"failed_items":[{"id":[9],"error":{"code":1817,"message":"missing"}}],"total_failed_items":1}}))).await;
    assert!(
        matches!(server.manager().tasks().wait_for_upgrade(&receipt(),wait()).await.unwrap(),WaitOutcome::Stopped(batch) if batch.failed_items.len()==1)
    );
}

#[tokio::test]
async fn task_timeout_retains_state_and_disappearance_is_not_success() {
    let server = Server::start(|_| {
        Reply::json(
            200,
            batch(
                json!([{"agent_id":"001","task_id":9,"status":"In progress"}]),
                1,
            ),
        )
    })
    .await;
    let result = server
        .manager()
        .tasks()
        .wait_for_upgrade(
            &receipt(),
            WaitOptions::new(Duration::from_millis(40)).interval(Duration::from_millis(10)),
        )
        .await
        .unwrap();
    assert!(
        matches!(result,WaitOutcome::TimedOut { last:Some(batch) } if batch.affected_items[0].status.as_deref()==Some("In progress"))
    );
    let count = Arc::new(AtomicUsize::new(0));
    let calls = count.clone();
    let server = Server::start(move |_| {
        Reply::json(
            200,
            if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                batch(
                    json!([{"agent_id":"001","task_id":9,"status":"Pending"}]),
                    1,
                )
            } else {
                batch(json!([]), 0)
            },
        )
    })
    .await;
    assert!(matches!(
        server
            .manager()
            .tasks()
            .wait_for_upgrade(&receipt(), wait())
            .await
            .unwrap(),
        WaitOutcome::Vanished { .. }
    ));
    let before = server.requests().len();
    assert!(matches!(
        server
            .manager()
            .tasks()
            .wait_for_upgrade(&receipt(), WaitOptions::new(Duration::ZERO))
            .await
            .unwrap(),
        WaitOutcome::TimedOut { last: None }
    ));
    assert_eq!(server.requests().len(), before);
}

#[tokio::test]
async fn scan_wait_treats_empty_and_sentinel_times_as_absent() {
    let baseline: LastScan =
        serde_json::from_value(json!({"start":"9999-12-31T23:59:59+00:00", "end":""})).unwrap();
    let calls = AtomicUsize::new(0);
    let server = Server::start(move |_| {
        let end = match calls.fetch_add(1, Ordering::SeqCst) {
            0 => "",
            1 => "9999-12-31T23:59:59+00:00",
            _ => "2026-01-02T00:01:00Z",
        };
        Reply::json(
            200,
            batch(json!([{"start":"2026-01-02T00:00:00Z", "end":end}]), 1),
        )
    })
    .await;

    let result = server
        .manager()
        .fim()
        .wait_for_scan(&AgentId::new("001").unwrap(), &baseline, wait())
        .await
        .unwrap();
    assert!(matches!(result, WaitOutcome::Ready(_)));
    assert_eq!(server.requests().len(), 3);
}

#[tokio::test]
async fn scan_wait_does_not_accept_an_old_end_timestamp_with_a_new_start() {
    let baseline: LastScan = serde_json::from_value(
        json!({"start":"2026-01-01T00:00:00Z","end":"2026-01-01T00:01:00Z"}),
    )
    .unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let calls = count.clone();
    let server = Server::start(move |_| {
        let end = if calls.fetch_add(1, Ordering::SeqCst) == 0 {
            "2026-01-01T00:01:00Z"
        } else {
            "2026-01-02T00:01:00Z"
        };
        Reply::json(
            200,
            batch(json!([{"start":"2026-01-02T00:00:00Z","end":end}]), 1),
        )
    })
    .await;
    let result = server
        .manager()
        .fim()
        .wait_for_scan(&AgentId::new("001").unwrap(), &baseline, wait())
        .await
        .unwrap();
    assert!(matches!(result, WaitOutcome::Ready(_)));
    assert_eq!(count.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn active_configuration_wait_checks_the_settings_not_just_agent_connectivity() {
    let count = Arc::new(AtomicUsize::new(0));
    let calls = count.clone();
    let server=Server::start(move |_|Reply::json(200,json!({"error":0,"data":{"client":{"notify_time":if calls.fetch_add(1,Ordering::SeqCst)==0 {10} else {20}}}}))).await;
    let result = server
        .manager()
        .configuration()
        .wait_for_active(
            &AgentId::new("001").unwrap(),
            "agent",
            "client",
            &json!({"client":{"notify_time":20}}),
            wait(),
        )
        .await
        .unwrap();
    assert!(matches!(result, WaitOutcome::Ready(_)));
    assert_eq!(count.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn bounded_pages_preserve_partial_batches_and_report_remaining_work() {
    use futures_util::StreamExt;
    let server = Server::start(|_| Reply::json(200, batch(json!([{"id":"001"}]), 2))).await;
    let stream = server
        .manager()
        .agents()
        .pages(Query::new().limit(1))
        .max_pages(1);
    futures_util::pin_mut!(stream);
    assert!(stream.next().await.unwrap().unwrap().is_success());
    assert!(matches!(
        stream.next().await,
        Some(Err(Error::PageLimit { pages: 1, .. }))
    ));
    assert!(stream.next().await.is_none());
    assert_eq!(server.requests().len(), 1);

    let stream = server
        .manager()
        .inventory()
        .packages_pages(&AgentId::new("001").unwrap(), Query::new())
        .max_pages(0);
    futures_util::pin_mut!(stream);
    assert!(matches!(
        stream.next().await,
        Some(Err(Error::PageLimit { pages: 0, .. }))
    ));
    assert_eq!(server.requests().len(), 1);

    let server=Server::start(|_|Reply::json(200,json!({"error":2,"data":{"affected_items":[{"id":"001"}],"total_affected_items":10,"failed_items":[{"id":["002"],"error":{"code":1,"message":"failed"}}],"total_failed_items":1}}))).await;
    let stream = server.manager().agents().pages(Query::new()).max_pages(1);
    futures_util::pin_mut!(stream);
    assert_eq!(stream.next().await.unwrap().unwrap().failed_items.len(), 1);
    assert!(stream.next().await.is_none());
}

#[tokio::test]
async fn synchronization_waits_for_checksums_and_preserves_scoped_options() {
    let observations = Arc::new(AtomicUsize::new(0));
    let count = observations.clone();
    let server = Server::start(move |request| {
        assert_eq!(request.path, "/agents/001/group/is_sync");
        assert_eq!(request.headers["x-opaque-id"], "scoped-wait");
        let synced = count.fetch_add(1, Ordering::SeqCst) > 0;
        Reply::json(
            200,
            batch(json!([{"id":"001","synced":synced,"unknown":true}]), 1),
        )
    })
    .await;
    let client = server
        .manager()
        .with_request_options(wazuh_rs::RequestOptions::new().header("x-opaque-id", "scoped-wait"));
    let agent = AgentId::new("001").unwrap();
    let WaitOutcome::Ready(result) = client
        .configuration()
        .wait_for_synchronization(&agent, wait())
        .await
        .unwrap()
    else {
        panic!("checksum did not converge")
    };
    assert!(result.affected_items[0].synced);
    assert_eq!(result.affected_items[0].extra["unknown"], true);
    assert_eq!(observations.load(Ordering::SeqCst), 2);

    let server =
        Server::start(|_| Reply::json(200, batch(json!([{"id":"002","synced":true}]), 1))).await;
    assert!(matches!(
        server
            .manager()
            .configuration()
            .wait_for_synchronization(&agent, wait())
            .await,
        Err(Error::Protocol { .. })
    ));
    assert!(matches!(
        client
            .configuration()
            .wait_for_synchronization(&AgentId::new("000").unwrap(), wait())
            .await,
        Err(Error::InvalidInput {
            field: "agent_id",
            ..
        })
    ));
}
