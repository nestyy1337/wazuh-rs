mod common;
use common::{Reply, Server, interval, search};
use serde_json::json;
use std::time::Duration;
use wazuh_rs::{
    AgentId, Error, StatusCode,
    indexer::{AlertQuery, CveId, Indicator, VulnerabilityQuery},
};

#[tokio::test]
async fn typed_queries_use_indexer_auth_and_preserve_evidence_fields() {
    let server = Server::start(|request| {
        assert_eq!(request.method,"POST");
        assert!(request.authorization.starts_with("Basic "));
        assert!(!request.authorization.contains("manager-secret"));
        if request.path.contains("vulnerabilities") {
            assert_eq!(request.body["query"]["bool"]["filter"][0],json!({"term":{"vulnerability.id":"CVE-2026-12345"}}));
            Reply::json(200,search(json!([{"_id":"v1","_index":"wazuh-states-vulnerabilities-test","_source":{
                "agent":{"id":"001"},"package":{"name":"openssl","version":"old","future_package_field":42},
                "vulnerability":{"id":"CVE-2026-12345","severity":"High","new_detail":true},"custom":{"retained":true}
            }}]),1))
        } else {
            assert_eq!(request.body["query"]["bool"]["filter"][0],json!({"term":{"agent.id":"001"}}));
            assert_eq!(request.body["track_total_hits"],true);
            assert!(request.body["query"]["bool"]["filter"].as_array().unwrap().contains(
                &json!({"range":{"timestamp":{"gte":"2026-09-25T00:00:00Z","lte":"2026-09-26T00:00:00Z"}}})
            ));
            assert_eq!(request.body["size"],20);
            assert!(request.body.to_string().contains("syscheck.sha256_after"));
            assert!(request.body["query"]["bool"]["filter"].as_array().unwrap().contains(&json!({"term":{"agent.name":"web-01"}})));
            Reply::json(200,search(json!([{"_id":"a1","_index":"wazuh-alerts-4.x-test","_source":{
                "timestamp":"2026-09-25T12:00:00Z","agent":{"id":"001"},
                "rule":{"id":"5710","level":10,"description":"synthetic alert"},"custom":{"retained":true},
                "data":{"srcip":"192.0.2.66","srcport":51234},"syscheck":{"path":"/srv/app.conf"}
            }}]),1))
        }
    }).await;
    let client = server.indexer();
    let agent = AgentId::new("001").unwrap();
    let query = AlertQuery::new(interval())
        .agent(&agent)
        .minimum_level(10)
        .agent_name("web-01")
        .indicator(&Indicator::file_hash("a".repeat(64)).unwrap())
        .page_size(20);
    let alerts = client.search_alerts(&query).await.unwrap();
    assert_eq!(alerts.hits.hits[0].id, "a1");
    assert_eq!(alerts.hits.hits[0].source.extra["custom"]["retained"], true);
    let alert = &alerts.hits.hits[0].source;
    assert_eq!(alert.data_str("srcip"), Some("192.0.2.66"));
    assert_eq!(alert.data_str("srcport"), None);
    assert_eq!(alert.data_str("dstuser"), None);
    assert_eq!(alert.syscheck_str("path"), Some("/srv/app.conf"));
    assert!(alert.time().unwrap().is_some());
    let vulns = client
        .search_vulnerabilities(
            &VulnerabilityQuery::new().cve(&CveId::new("cve-2026-12345").unwrap()),
        )
        .await
        .unwrap();
    assert_eq!(
        vulns.hits.hits[0].source.package.as_ref().unwrap().extra["future_package_field"],
        42
    );
    assert_eq!(
        vulns.hits.hits[0]
            .source
            .vulnerability
            .as_ref()
            .unwrap()
            .extra["new_detail"],
        true
    );
}

#[tokio::test]
async fn failed_shards_timeouts_and_lower_bound_counts_are_visible() {
    let server = Server::start(|_| {
        let mut body = search(json!([]), 10);
        body["timed_out"] = json!(true);
        body["_shards"]["failed"] = json!(1);
        body["hits"]["total"]["relation"] = json!("gte");
        Reply::json(200, body)
    })
    .await;
    let response = server
        .indexer()
        .search_alerts(&AlertQuery::new(interval()))
        .await
        .unwrap();
    assert!(!response.is_complete());
    assert!(response.is_truncated());
    assert!(!response.hits.total.is_exact());
}

#[tokio::test]
async fn scroll_preserves_cursor_rotation_and_closes_when_exhausted() {
    let server = Server::start(
        |request| match (request.method.as_str(), request.path.as_str()) {
            ("POST", "/wazuh-alerts-*/_search") => {
                assert_eq!(request.query["scroll"], "60s");
                assert_eq!(request.body["sort"], json!(["_doc"]));
                let mut body = search(json!([{"_index":"alerts","_id":"a1","_source":{}}]), 2);
                body["_scroll_id"] = json!("secret-cursor-1");
                Reply::json(200, body)
            }
            ("POST", "/_search/scroll") => {
                let mut body = if request.body["scroll_id"] == "secret-cursor-1" {
                    search(json!([{"_index":"alerts","_id":"a2","_source":{}}]), 2)
                } else {
                    search(json!([]), 2)
                };
                body["_scroll_id"] = json!("secret-cursor-2");
                Reply::json(200, body)
            }
            ("DELETE", "/_search/scroll") => {
                assert_eq!(request.body["scroll_id"], json!(["secret-cursor-2"]));
                Reply::json(200, json!({"succeeded":true,"num_freed":1}))
            }
            _ => Reply::json(404, json!({})),
        },
    )
    .await;
    let mut cursor = server
        .indexer()
        .scroll_alerts(&AlertQuery::new(interval()), Duration::from_secs(60))
        .await
        .unwrap();
    let first = cursor.next_page().await.unwrap().unwrap();
    assert!(!format!("{first:?}").contains("secret-cursor"));
    assert!(
        !serde_json::to_string(&first)
            .unwrap()
            .contains("secret-cursor")
    );
    assert_eq!(first.hits.hits[0].id, "a1");
    assert_eq!(
        cursor.next_page().await.unwrap().unwrap().hits.hits[0].id,
        "a2"
    );
    assert!(cursor.next_page().await.unwrap().is_none());
    cursor.close().await.unwrap();
    assert_eq!(server.requests().len(), 4);
}

#[tokio::test]
async fn failed_scroll_advance_is_never_retried_and_can_be_closed() {
    let server = Server::start(|request| {
        if request.method == "DELETE" {
            return Reply::json(200, json!({"succeeded":true}));
        }
        if request.path == "/_search/scroll" {
            return Reply::json(503, json!({}));
        }
        let mut body = search(json!([{"_index":"alerts","_id":"a1","_source":{}}]), 2);
        body["_scroll_id"] = json!("cursor");
        Reply::json(200, body)
    })
    .await;
    let mut cursor = server
        .indexer()
        .scroll_alerts(&AlertQuery::new(interval()), Duration::from_secs(60))
        .await
        .unwrap();
    cursor.next_page().await.unwrap();
    assert!(matches!(
        cursor.next_page().await,
        Err(Error::Http {
            status: StatusCode::SERVICE_UNAVAILABLE,
            ..
        })
    ));
    assert!(cursor.next_page().await.unwrap().is_none());
    cursor.close().await.unwrap();
    assert_eq!(server.requests().len(), 3);
}

#[tokio::test]
async fn early_scroll_close_is_explicit_and_invalid_queries_do_not_send() {
    let server = Server::start(|request| {
        if request.method == "DELETE" {
            return Reply::json(200, json!({"succeeded":true}));
        }
        let mut body = search(json!([]), 0);
        body["_scroll_id"] = json!("cursor");
        Reply::json(200, body)
    })
    .await;
    let client = server.indexer();
    assert!(
        client
            .search_alerts(&AlertQuery::new(interval()).page_size(0))
            .await
            .is_err()
    );
    assert!(
        client
            .search_alerts(&AlertQuery::new(interval()).filter(json!("bad")))
            .await
            .is_err()
    );
    assert!(server.requests().is_empty());
    let mut cursor = client
        .scroll_vulnerabilities(&VulnerabilityQuery::new(), Duration::from_secs(60))
        .await
        .unwrap();
    cursor.close().await.unwrap();
    assert!(cursor.next_page().await.unwrap().is_none());
    assert_eq!(server.requests().len(), 2);
}

#[tokio::test]
async fn malformed_scroll_pages_keep_the_latest_cleanup_identifier() {
    let server = Server::start(|request| {
        if request.method == "DELETE" {
            assert_eq!(request.body["scroll_id"], json!(["rotated"]));
            return Reply::json(200, json!({"succeeded":true}));
        }
        if request.path == "/_search/scroll" {
            return Reply::json(200, json!({"_scroll_id":"rotated","hits":"malformed"}));
        }
        let mut body = search(json!([{"_index":"alerts","_id":"a1","_source":{}}]), 2);
        body["_scroll_id"] = json!("first");
        Reply::json(200, body)
    })
    .await;
    let mut cursor = server
        .indexer()
        .scroll_alerts(&AlertQuery::new(interval()), Duration::from_secs(60))
        .await
        .unwrap();
    cursor.next_page().await.unwrap();
    assert!(matches!(cursor.next_page().await, Err(Error::Decode(_))));
    assert!(cursor.next_page().await.unwrap().is_none());
    cursor.close().await.unwrap();
    assert_eq!(server.requests().len(), 3);

    let server = Server::start(|request| {
        if request.method == "DELETE" {
            assert_eq!(request.body["scroll_id"], json!(["first"]));
            return Reply::json(200, json!({"succeeded":true}));
        }
        Reply::json(200, json!({"_scroll_id":"first","hits":"malformed"}))
    })
    .await;
    assert!(matches!(
        server
            .indexer()
            .scroll_alerts(&AlertQuery::new(interval()), Duration::from_secs(60))
            .await,
        Err(Error::Decode(_))
    ));
    assert_eq!(server.requests().len(), 2);
}
