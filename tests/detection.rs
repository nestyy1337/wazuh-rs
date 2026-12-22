mod common;
use common::{Reply, Server, batch};
use futures_util::TryStreamExt;
use serde_json::json;
use std::sync::atomic::{AtomicUsize, Ordering};
use wazuh_rs::{Error, ManagerAuth, Query, detection::Requirement};

#[tokio::test]
async fn rule_and_list_catalogs_page_through_native_routes() {
    let server = Server::start(|request| {
        assert_eq!(request.method, "GET");
        let offset: usize = request.query["offset"].parse().unwrap();
        match request.path.as_str() {
            "/rules/groups" => Reply::json(200, batch(json!([(["syslog", "sshd"][offset])]), 2)),
            "/rules/requirement/nist-800-53" => {
                Reply::json(200, batch(json!([(["AC.7", "AU.14"][offset])]), 2))
            }
            "/lists" => Reply::json(
                200,
                batch(
                    json!([{
                        "filename":format!("list-{offset}"),"relative_dirname":"etc/lists",
                        "items":[{"key":"203.0.113.7","value":""},{"key":"write","value":"w"}]
                    }]),
                    2,
                ),
            ),
            _ => panic!("unexpected request"),
        }
    })
    .await;
    let client = server.manager();
    let detection = client.detection();
    let query = Query::new().limit(1);

    let groups = detection.rule_groups(&query).await.unwrap();
    assert_eq!(groups.affected_items, ["syslog"]);
    let groups: Vec<_> = detection
        .rule_groups_pages(query.clone())
        .items()
        .try_collect()
        .await
        .unwrap();
    assert_eq!(groups, ["syslog", "sshd"]);

    let nist = Requirement::Nist80053;
    let requirements = detection.rule_requirements(nist, &query).await.unwrap();
    assert_eq!(requirements.affected_items, ["AC.7"]);
    let requirements: Vec<_> = detection
        .rule_requirements_pages(nist, query.clone())
        .items()
        .try_collect()
        .await
        .unwrap();
    assert_eq!(requirements, ["AC.7", "AU.14"]);

    let lists = detection.lists(&query).await.unwrap();
    assert_eq!(lists.affected_items[0].items[0].key, "203.0.113.7");
    assert_eq!(lists.affected_items[0].items[1].value, "w");
    let lists: Vec<_> = detection
        .lists_pages(query)
        .items()
        .try_collect()
        .await
        .unwrap();
    assert_eq!(lists[1].filename, "list-1");
}

#[tokio::test]
async fn events_are_bounded_sent_once_and_keep_partial_failures() {
    let server = Server::start(|request| {
        assert_eq!((request.method.as_str(), request.path.as_str()), ("POST", "/events"));
        assert_eq!(request.query["wait_for_complete"], "true");
        if request.body["events"][0] == "unavailable" {
            return Reply::json(503, json!({"title":"unavailable"}));
        }
        assert_eq!(request.body, json!({"events":["first","{\"second\":true}"]}));
        Reply::json(200, json!({"error":2,"data":{
            "affected_items":["first"],"total_affected_items":1,
            "failed_items":[{"id":["{\"second\":true}"],"error":{"code":1014,"message":"Error communicating with socket"}}],"total_failed_items":1
        }}))
    })
    .await;
    let client = server.manager();
    let detection = client.detection();

    let sent = detection
        .send_events(&["first", r#"{"second":true}"#])
        .await
        .unwrap();
    assert_eq!(sent.affected_items, ["first"]);
    assert_eq!(sent.failed_items[0].error.code, 1014);

    // Repeating a request would raise duplicate alerts.
    assert!(detection.send_events(&["unavailable"]).await.is_err());
    assert_eq!(server.requests().len(), 2);

    for events in [vec![], vec!["event"; 101], vec!["event", ""]] {
        assert!(matches!(
            detection.send_events(&events).await,
            Err(Error::InvalidInput {
                field: "events",
                ..
            })
        ));
    }
    assert_eq!(server.requests().len(), 2);
}

#[tokio::test]
async fn an_expired_login_repeats_the_events_once() {
    let logins = AtomicUsize::new(0);
    let server = Server::start(move |request| {
        if request.path == "/security/user/authenticate" {
            let token = format!("token-{}", logins.fetch_add(1, Ordering::SeqCst));
            return Reply::json(200, json!({"data":{"token":token},"error":0}));
        }
        let denied = request.body == json!({"events":["denied"]});
        if denied || request.authorization == "Bearer token-0" {
            return Reply::json(401, json!({"title":"Unauthorized"}));
        }
        Reply::json(200, batch(json!(["event"]), 1))
    })
    .await;

    let client = server.manager_auth(ManagerAuth::credentials("user", "secret"));
    let sent = client.detection().send_events(&["event"]).await.unwrap();
    assert_eq!(sent.affected_items, ["event"]);

    let paths: Vec<_> = server.requests().into_iter().map(|r| r.path).collect();
    let login = "/security/user/authenticate";
    assert_eq!(paths, [login, "/events", login, "/events"]);

    // A second rejection is final.
    assert!(client.detection().send_events(&["denied"]).await.is_err());
    let requests = server.requests();
    let denied = requests.iter().filter(|r| r.body["events"][0] == "denied");
    assert_eq!(denied.count(), 2);
}
