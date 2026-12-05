mod common;

use common::{Reply, Server, batch};
use futures_util::{StreamExt, pin_mut};
use serde_json::json;
use wazuh_rs::{Error, Query};

#[tokio::test]
async fn item_streams_preserve_limits_partial_failures_and_lazy_fetching() {
    let server = Server::start(|request| {
        assert_eq!(request.query["status"], "active");
        let offset: usize = request.query["offset"].parse().unwrap();
        Reply::json(200, batch(json!([{"id":format!("{:03}", offset + 1)}]), 3))
    })
    .await;
    let stream = server
        .manager()
        .agents()
        .pages(Query::new().limit(1).filter("status", "active"))
        .max_pages(2)
        .items();
    pin_mut!(stream);
    assert!(server.requests().is_empty());
    assert_eq!(stream.next().await.unwrap().unwrap().id.as_str(), "001");
    assert_eq!(stream.next().await.unwrap().unwrap().id.as_str(), "002");
    assert!(matches!(
        stream.next().await,
        Some(Err(Error::PageLimit { pages: 2, .. }))
    ));
    assert!(stream.next().await.is_none());
    assert_eq!(server.requests().len(), 2);

    let server = Server::start(|_| Reply::json(200, json!({"error":2,"message":"FAILURE_SENTINEL","data":{
        "affected_items":[{"id":"001"}],"total_affected_items":10,
        "failed_items":[{"id":["002"],"error":{"code":1701,"message":"FAILURE_SENTINEL"}}],"total_failed_items":1,
        "future":"kept"
    }}))).await;
    let stream = server.manager().agents().pages(Query::new()).items();
    pin_mut!(stream);
    assert_eq!(stream.next().await.unwrap().unwrap().id.as_str(), "001");
    let error = stream.next().await.unwrap().unwrap_err();
    assert!(
        matches!(&error, Error::PartialBatch { failed_items, total_failed_items: 1, extra, .. } if failed_items[0].id == [json!("002")] && extra["future"] == "kept")
    );
    assert!(!format!("{error:?}").contains("FAILURE_SENTINEL"));
    assert!(stream.next().await.is_none());
    assert_eq!(server.requests().len(), 1);

    let stream = server
        .manager()
        .agents()
        .pages(Query::new())
        .max_pages(0)
        .items();
    pin_mut!(stream);
    assert!(matches!(
        stream.next().await,
        Some(Err(Error::PageLimit { pages: 0, .. }))
    ));
    assert_eq!(server.requests().len(), 1);
}
