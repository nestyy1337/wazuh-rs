mod common;

use common::{Reply, Server, batch};
use futures_util::{StreamExt, pin_mut};
use serde_json::json;
use wazuh_rs::{AgentId, AgentTargets, Error, Query, content::ContentKind};

#[tokio::test]
async fn file_lifecycles_preserve_content_and_use_upstream_content_types() {
    for (kind, route, filename) in [
        (ContentKind::Rules, "rules", "local.xml"),
        (ContentKind::Decoders, "decoders", "local.xml"),
        (ContentKind::Lists, "lists", "allowlist"),
    ] {
        let server = Server::start(move |request| {
            assert_eq!(request.path, format!("/{route}/files{}", if request.path.ends_with(filename) { format!("/{filename}") } else { String::new() }));
            match request.method.as_str() {
                "GET" if request.path.ends_with(filename) => {
                    assert_eq!(request.query["raw"], "true");
                    Reply::text(200, "<!-- kept -->\ncontent")
                }
                "GET" => Reply::json(200, batch(json!([{"filename":filename,"relative_dirname":"etc/lists","unknown":true}]),1)),
                "PUT" => {
                    assert_eq!(request.headers["content-type"], "application/octet-stream");
                    assert_eq!(request.query["overwrite"], "false");
                    assert_eq!(request.bytes, b"<!-- kept -->\ncontent");
                    Reply::json(200, batch(json!([format!("etc/{route}/{filename}")]),1))
                }
                "DELETE" => Reply::json(200, batch(json!([filename]),1)),
                _ => panic!("unexpected request"),
            }
        }).await;
        let client = server.manager();
        let files = client.content(kind);
        assert_eq!(
            files.list(&Query::new()).await.unwrap().affected_items[0].extra["unknown"],
            true
        );
        assert_eq!(
            files.read(filename).await.unwrap(),
            "<!-- kept -->\ncontent"
        );
        assert!(
            files
                .put(filename, "<!-- kept -->\ncontent", false)
                .await
                .unwrap()
                .is_success()
        );
        assert!(files.delete(filename).await.unwrap().is_success());
        let pages = files.pages(Query::new()).max_pages(1);
        pin_mut!(pages);
        assert!(pages.next().await.unwrap().unwrap().is_success());
        assert!(pages.next().await.is_none());
    }
}

#[tokio::test]
async fn a_rejected_manager_configuration_keeps_the_manager_reason() {
    let server = Server::start(|_| {
        Reply::json(200, json!({"error":1,"message":"Could not update configuration","data":{
            "affected_items":[],"total_affected_items":0,
            "failed_items":[{"id":["manager"],"error":{"code":1908,"message":"Error validating configuration: (1235)"}}],"total_failed_items":1
        }}))
    })
    .await;

    let error = server
        .manager()
        .configuration()
        .replace_manager("<ossec_config/>")
        .await
        .unwrap_err();

    assert!(
        matches!(error, Error::PartialBatch { failed_items, .. } if failed_items[0].error.code == 1908)
    );
}

#[tokio::test]
async fn configuration_replacement_is_full_content_without_hidden_reload() {
    let xml = "<agent_config><!-- retained --><localfile><location>/tmp/probe</location><log_format>syslog</log_format></localfile></agent_config>";
    let server =
        Server::start(
            move |request| match (request.method.as_str(), request.path.as_str()) {
                ("GET", "/groups/team/files/agent.conf" | "/manager/configuration") => {
                    assert_eq!(request.query["raw"], "true");
                    Reply::text(200, xml)
                }
                ("PUT", "/groups/team/configuration" | "/manager/configuration") => {
                    assert_eq!(request.bytes, xml.as_bytes());
                    assert_eq!(
                        request.headers["content-type"],
                        if request.path.starts_with("/groups") {
                            "application/xml"
                        } else {
                            "application/octet-stream"
                        }
                    );
                    if request.path.starts_with("/groups") {
                        Reply::json(200, json!({"error":0,"message":"uploaded"}))
                    } else {
                        Reply::json(200, batch(json!(["manager"]), 1))
                    }
                }
                ("GET", "/manager/configuration/validation") => Reply::json(
                    200,
                    batch(json!([{"name":"manager","status":"OK","unknown":true}]), 1),
                ),
                _ => panic!("unexpected request"),
            },
        )
        .await;
    let client = server.manager();
    assert_eq!(client.configuration().group("team").await.unwrap(), xml);
    client
        .configuration()
        .replace_group("team", xml)
        .await
        .unwrap();
    assert_eq!(client.configuration().manager().await.unwrap(), xml);
    let uploaded = client.configuration().replace_manager(xml).await.unwrap();
    assert_eq!(uploaded.extra["data"]["affected_items"], json!(["manager"]));
    assert_eq!(
        client
            .configuration()
            .validate_manager()
            .await
            .unwrap()
            .affected_items[0]
            .extra["unknown"],
        true
    );
    assert_eq!(server.requests().len(), 5);
}

#[tokio::test]
async fn missing_raw_files_are_item_failures_not_file_content() {
    // Wazuh 4.14.8 answers a raw read of a missing file with HTTP 200 and this
    // JSON batch; only real file content uses an XML or text content type.
    let server = Server::start(|_| {
        Reply::json(
            200,
            json!({"error":1,"message":"No rule was returned","data":{
                "affected_items":[],"total_affected_items":0,"total_failed_items":1,
                "failed_items":[{"id":["nope.xml"],"error":{"code":1415,"message":"Rules file not found: nope.xml"}}]}}),
        )
    })
    .await;
    let client = server.manager();

    let error = client
        .content(ContentKind::Rules)
        .read("nope.xml")
        .await
        .unwrap_err();
    let Error::PartialBatch {
        code, failed_items, ..
    } = error
    else {
        panic!("expected an item failure, got {error:?}");
    };
    assert_eq!(code, 1);
    assert_eq!(failed_items[0].error.code, 1415);
}

#[tokio::test]
async fn into_result_turns_item_failures_into_errors() {
    let server = Server::start(|request| {
        if request.query.contains_key("search") {
            return Reply::json(200, batch(json!([{"filename":"a.xml"}]), 1));
        }
        Reply::json(
            200,
            json!({"error":2,"data":{"affected_items":[{"filename":"a.xml"}],"total_affected_items":1,"total_failed_items":1,
                "failed_items":[{"id":["b.xml"],"error":{"code":1415,"message":"Rules file not found"}}]}}),
        )
    })
    .await;
    let client = server.manager();

    let ok = client
        .content(ContentKind::Rules)
        .list(&Query::new().filter("search", "x"))
        .await
        .unwrap()
        .into_result()
        .unwrap();
    assert_eq!(ok.affected_items.len(), 1);

    let failed = client
        .content(ContentKind::Rules)
        .list(&Query::new())
        .await
        .unwrap()
        .into_result()
        .unwrap_err();
    assert!(matches!(
        failed,
        Error::PartialBatch {
            code: 2,
            total_failed_items: 1,
            ..
        }
    ));
}

#[tokio::test]
async fn file_mutations_preserve_item_failures_and_reject_unsafe_targets() {
    let server=Server::start(|_|Reply::json(200,json!({"error":2,"data":{"affected_items":["good.xml"],"total_affected_items":1,"failed_items":[{"id":["bad.xml"],"error":{"code":1910,"message":"invalid XML"}}],"total_failed_items":1}}))).await;
    let client = server.manager();
    let result = client
        .content(ContentKind::Rules)
        .put("local.xml", "invalid", true)
        .await
        .unwrap();
    assert!(!result.is_success());
    assert_eq!(result.failed_items[0].error.code, 1910);
    for name in ["../local.xml", "local.txt", "a/b.xml"] {
        assert!(matches!(
            client
                .content(ContentKind::Rules)
                .put(name, "data", true)
                .await,
            Err(Error::InvalidInput {
                field: "filename",
                ..
            })
        ));
    }
    for kind in [ContentKind::Rules, ContentKind::Lists] {
        let directory = if kind == ContentKind::Rules {
            "etc/../rules"
        } else {
            "etc/lists"
        };
        assert!(matches!(
            client
                .content(kind)
                .directory(directory)
                .read("local.xml")
                .await,
            Err(Error::InvalidInput {
                field: "directory",
                ..
            })
        ));
    }
    assert!(
        client
            .configuration()
            .replace_group("team", "")
            .await
            .is_err()
    );
    assert!(client.agents().delete_group("default").await.is_err());
    assert!(client.agents().delete_group("one,two").await.is_err());
    assert_eq!(server.requests().len(), 1);
}

#[tokio::test]
async fn group_deletion_and_bulk_membership_keep_explicit_targets() {
    let server = Server::start(|request| {
        if request.path == "/groups" {
            assert_eq!(request.method, "DELETE");
            assert_eq!(request.query["groups_list"], "team");
            Reply::json(200, batch(json!(["team"]), 1))
        } else {
            assert_eq!(request.path, "/agents/group");
            assert_eq!(request.query["group_id"], "team");
            assert_eq!(request.query["agents_list"], "001,002");
            Reply::json(200, batch(json!(["001", "002"]), 2))
        }
    })
    .await;
    let client = server.manager();
    let targets =
        AgentTargets::selected([AgentId::new("001").unwrap(), AgentId::new("002").unwrap()])
            .unwrap();
    client
        .agents()
        .assign_group_many(&targets, "team")
        .await
        .unwrap();
    client
        .agents()
        .remove_from_group_many(&targets, "team")
        .await
        .unwrap();
    client.agents().delete_group("team").await.unwrap();
    assert_eq!(server.requests().len(), 3);
}
