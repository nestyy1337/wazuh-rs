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
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wazuh_rs::{
    AgentId, AgentTargets, Error, IndexerAuth, IndexerClient, ManagerAuth, ManagerClient, Method,
    Query, RequestBody, RequestOptions, StatusCode, error::Delivery,
};

#[tokio::test]
async fn oversized_401_refreshes_without_reading_the_rejected_body() {
    let logins = Arc::new(AtomicUsize::new(0));
    let counter = logins.clone();
    let server = Server::start(move |request| {
        if request.path == "/security/user/authenticate" {
            let login = counter.fetch_add(1, Ordering::SeqCst);
            Reply::json(
                200,
                json!({"data":{"token":format!("token-{login}")},"error":0}),
            )
        } else if request.authorization == "Bearer token-0" {
            Reply::text(401, &"x".repeat(4096))
        } else {
            Reply::json(200, batch(json!([]), 0))
        }
    })
    .await;
    let client = ManagerClient::builder(&server.url, ManagerAuth::credentials("user", "password"))
        .connection(options().max_response_bytes(256).max_in_flight(1))
        .build()
        .unwrap();
    assert!(
        client
            .agents()
            .list(&Query::new())
            .await
            .unwrap()
            .is_success()
    );
    assert_eq!(logins.load(Ordering::SeqCst), 2);
    assert_eq!(server.requests().len(), 4);
}

#[tokio::test]
async fn errors_keep_headers_bounded_excerpts_and_decode_context() {
    let server = Server::start(|_| {
        Reply::text(429, &"ERROR_SENTINEL".repeat(100))
            .header("retry-after", "120")
            .header("x-evidence", "header-secret")
    })
    .await;
    let client = ManagerClient::builder(&server.url, ManagerAuth::bearer("token"))
        .connection(options().max_response_bytes(64))
        .build()
        .unwrap();
    let error = client.agents().list(&Query::new()).await.unwrap_err();
    assert_eq!(error.status().unwrap().as_u16(), 429);
    assert_eq!(error.retry_after(), Some(Duration::from_secs(120)));
    assert_eq!(error.headers().unwrap()["x-evidence"], "header-secret");
    assert!(
        matches!(&error, Error::Http { body_truncated: true, body, .. } if body.as_str().unwrap().len() == 64)
    );
    let debug = format!("{error:?}");
    assert!(!debug.contains("SENTINEL") && !debug.contains("header-secret"));
    assert!(
        debug.starts_with("Http {") && debug.contains("x-evidence"),
        "{debug}"
    );

    let server = Server::start(|_| {
        Reply::json(200, batch(json!([{"id":100,"level":"DECODE_SENTINEL"}]), 1))
            .header("x-evidence", "header-secret")
    })
    .await;
    let error = server
        .manager()
        .detection()
        .rules(&Query::new())
        .await
        .unwrap_err();
    assert_eq!(error.status().unwrap().as_u16(), 200);
    assert_eq!(error.headers().unwrap()["x-evidence"], "header-secret");
    let mut source: &dyn std::error::Error = &error;
    loop {
        assert!(!format!("{source} {source:?}").contains("SENTINEL"));
        match source.source() {
            Some(next) => source = next,
            None => break,
        }
    }
    assert!(
        matches!(&error, Error::Decode(source) if source.details().to_string().contains("DECODE_SENTINEL"))
    );
    assert!(
        matches!(&error, Error::Decode(source) if source.body_excerpt().unwrap().windows(15).any(|value| value == b"DECODE_SENTINEL"))
    );
}

#[tokio::test]
async fn decode_excerpts_are_bounded_and_envelope_errors_keep_http_evidence() {
    let body = format!("<html>BODY_SENTINEL{}</html>", "x".repeat(20_000));
    let server =
        Server::start(move |_| Reply::text(200, &body).header("x-evidence", "HEADER_SENTINEL"))
            .await;
    let error = server
        .manager()
        .raw(Method::GET, &["probe"], &[], None)
        .await
        .unwrap()
        .json::<serde_json::Value>()
        .await
        .unwrap_err();
    assert!(
        matches!(&error, Error::Decode(source) if source.body_excerpt().unwrap().len() == 16 * 1024 && source.body_truncated())
    );
    assert!(!format!("{error:?} {error}").contains("SENTINEL"));
    assert!(
        !serde_json::to_string(&error.diagnostics())
            .unwrap()
            .contains("SENTINEL")
    );

    for (body, api) in [
        (json!({"error":1701,"message":"BODY_SENTINEL"}), true),
        (json!({"data":{}}), false),
    ] {
        let server = Server::start(move |_| {
            Reply::json(200, body.clone()).header("x-evidence", "HEADER_SENTINEL")
        })
        .await;
        let error = server
            .manager()
            .agents()
            .list(&Query::new())
            .await
            .unwrap_err();
        assert_eq!(error.status().unwrap().as_u16(), 200);
        assert_eq!(error.headers().unwrap()["x-evidence"], "HEADER_SENTINEL");
        assert_eq!(matches!(error, Error::Api { .. }), api);
        assert!(!format!("{error:?}").contains("SENTINEL"));
    }
}

#[tokio::test]
async fn body_failures_keep_success_or_error_evidence() {
    for status in [200, 403] {
        let server = Server::start(move |_| {
            Reply::text(status, "partial-body")
                .header("x-evidence", "present")
                .interrupted()
        })
        .await;
        let error = server
            .manager()
            .raw(Method::GET, &["probe"], &[], None)
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap_err();
        assert_eq!(error.status().unwrap().as_u16(), status);
        assert_eq!(error.headers().unwrap()["x-evidence"], "present");
        let diagnostics = error.diagnostics();
        assert_eq!(diagnostics.http_status, Some(status));
        assert!(
            !serde_json::to_string(&diagnostics)
                .unwrap()
                .contains("partial-body")
        );
        if status == 200 {
            assert!(matches!(error, Error::Body { received: 12, .. }));
        } else {
            assert_eq!(diagnostics.body_incomplete, Some(true));
            assert_eq!(diagnostics.cause.as_ref().unwrap().kind, "body");
            assert!(
                matches!(&error, Error::Http { body_incomplete: true, body, body_error:Some(cause), .. } if body == "partial-body" && matches!(cause.as_ref(),Error::Body {received:12,..}))
            );
            assert!(std::error::Error::source(&error).is_some());
        }
    }
}

#[tokio::test]
async fn error_body_deadlines_retain_the_underlying_cause() {
    let server =
        Server::start(|_| Reply::text(403, "late").body_delay(Duration::from_secs(1))).await;
    let client = server
        .manager()
        .with_request_options(RequestOptions::new().operation_timeout(Duration::from_millis(30)));
    let error = client.agents().list(&Query::new()).await.unwrap_err();
    let diagnostics = error.diagnostics();
    assert_eq!(diagnostics.cause.as_ref().unwrap().kind, "deadline");
    assert!(diagnostics.cause.as_ref().unwrap().timed_out);
    assert!(
        matches!(error, Error::Http {status:StatusCode::FORBIDDEN,body_error:Some(cause),body_incomplete:true,..} if matches!(cause.as_ref(),Error::Deadline {response:Some(_),..}))
    );
}

#[tokio::test]
async fn named_typed_calls_expose_response_headers_on_scoped_clients() {
    use std::sync::Mutex;
    let server = Server::start(|request| match request.path.as_str() {
        "/agents" => {
            Reply::json(200, batch(json!([]), 0)).header("x-request-id", "AGENT_HEADER_SENTINEL")
        }
        "/security/roles" => Reply::json(201, batch(json!([{"id":100,"name":"role"}]), 1))
            .header("x-request-id", "ROLE_HEADER_SENTINEL"),
        _ => panic!("unexpected route"),
    })
    .await;
    let events = Arc::new(Mutex::new(Vec::new()));
    let captured = events.clone();
    let original = server.manager();
    let client = original.with_request_options(
        RequestOptions::new().observe_responses(move |event| captured.lock().unwrap().push(event)),
    );
    client.agents().list(&Query::new()).await.unwrap();
    client.security().create_role("role").await.unwrap();
    original.agents().list(&Query::new()).await.unwrap();
    let events = events.lock().unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].response.status.as_u16(), 200);
    assert_eq!(
        events[0].response.headers["x-request-id"],
        "AGENT_HEADER_SENTINEL"
    );
    assert_eq!(events[0].operation, "/agents");
    assert_eq!(events[1].response.status.as_u16(), 201);
    assert_ne!(events[0].operation_id, events[1].operation_id);
    assert_ne!(events[0].request_id, events[1].request_id);
    assert!(!format!("{events:?}").contains("SENTINEL"));
}

#[tokio::test]
async fn raw_content_and_streams_keep_limits_and_response_metadata() {
    let server = Server::start(|request| {
        assert_eq!(request.bytes, b"<xml><!-- preserved --></xml>");
        assert_eq!(request.headers["content-type"], "application/xml");
        Reply::text(200, "<result/>")
            .header("x-evidence", "present")
            .chunked()
    })
    .await;
    let response = server
        .manager()
        .raw(
            Method::PUT,
            &["probe"],
            &[],
            Some(RequestBody::Bytes {
                bytes: b"<xml><!-- preserved --></xml>",
                content_type: "application/xml",
            }),
        )
        .await
        .unwrap();
    assert_eq!(response.headers()["x-evidence"], "present");
    assert_eq!(response.text().await.unwrap(), "<result/>");

    let server = Server::start(|_| Reply::text(200, &"x".repeat(128)).chunked()).await;
    let client = ManagerClient::builder(&server.url, ManagerAuth::bearer("token"))
        .connection(options().max_response_bytes(64))
        .build()
        .unwrap();
    let response = client
        .raw(Method::GET, &["probe"], &[], None)
        .await
        .unwrap();
    let stream = response.bytes_stream();
    pin_mut!(stream);
    let mut count = 0;
    while let Some(chunk) = stream.next().await {
        match chunk {
            Ok(chunk) => count += chunk.len(),
            Err(error) => {
                assert_eq!(error.status().unwrap().as_u16(), 200);
                assert!(matches!(error, Error::ResponseTooLarge { .. }));
                break;
            }
        }
    }
    assert_eq!(count, 64);

    let server = Server::start(|_| Reply::text(204, "")).await;
    assert_eq!(
        server
            .manager()
            .raw(Method::DELETE, &["probe"], &[], None)
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
        b""
    );
}

#[tokio::test]
async fn operation_deadline_bounds_queueing_retries_and_body_reads() {
    let server = Server::start(|_| Reply::text(200, "held")).await;
    let client = ManagerClient::builder(&server.url, ManagerAuth::bearer("token"))
        .connection(options().max_in_flight(1))
        .build()
        .unwrap();
    let held = client
        .raw(Method::GET, &["probe"], &[], None)
        .await
        .unwrap();
    let bounded = client
        .with_request_options(RequestOptions::new().operation_timeout(Duration::from_millis(40)));
    let error = bounded
        .raw(Method::GET, &["probe"], &[], None)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        Error::Deadline {
            delivery: Delivery::NotSent,
            ..
        }
    ));
    assert_eq!(server.requests().len(), 1);
    drop(held);
    client
        .raw(Method::GET, &["probe"], &[], None)
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();

    let server = Server::start(|_| Reply::json(503, json!({})).header("retry-after", "1")).await;
    let client = server
        .manager()
        .with_request_options(RequestOptions::new().operation_timeout(Duration::from_millis(40)));
    assert!(matches!(
        client.agents().list(&Query::new()).await,
        Err(Error::Deadline { .. })
    ));
    assert_eq!(server.requests().len(), 1);

    let server =
        Server::start(|_| Reply::text(200, "late").body_delay(Duration::from_secs(1))).await;
    let client = server
        .manager()
        .with_request_options(RequestOptions::new().operation_timeout(Duration::from_millis(40)));
    let error = client
        .raw(Method::GET, &["probe"], &[], None)
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap_err();
    assert!(matches!(
        &error,
        Error::Deadline {
            delivery: Delivery::Unknown,
            ..
        }
    ));
    assert_eq!(error.status().unwrap().as_u16(), 200);
}

#[tokio::test]
async fn local_validation_and_zero_budgets_send_no_login() {
    let server = Server::start(|_| panic!("invalid request reached the server")).await;
    let client = server.manager_auth(ManagerAuth::credentials("user", "password"));
    let error = client
        .raw_json(Method::GET, &["SEGMENT_SENTINEL/.."], &[], None)
        .await
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "invalid path: is not a valid path segment"
    );
    let diagnostics = error.diagnostics();
    assert_eq!(
        (diagnostics.kind, diagnostics.field),
        ("invalid_input", Some("path"))
    );
    assert!(!format!("{error:?}").contains("SENTINEL"));
    assert!(matches!(
        client.raw_json(Method::GET, &[".."], &[], None).await,
        Err(Error::InvalidInput { field: "path", .. })
    ));
    assert!(matches!(
        client
            .raw(
                Method::PUT,
                &["probe"],
                &[],
                Some(RequestBody::Bytes {
                    bytes: b"x",
                    content_type: "invalid\r\nheader"
                })
            )
            .await,
        Err(Error::InvalidInput {
            field: "content_type",
            ..
        })
    ));
    let client =
        client.with_request_options(RequestOptions::new().operation_timeout(Duration::ZERO));
    assert!(matches!(
        client.raw_json(Method::GET, &["probe"], &[], None).await,
        Err(Error::Deadline {
            delivery: Delivery::NotSent,
            ..
        })
    ));
    assert!(server.requests().is_empty());
}

#[tokio::test]
async fn scoped_headers_do_not_modify_other_clones_or_authentication() {
    let server = Server::start(|_| Reply::text(200, "ok")).await;
    let client = server.manager();
    let scoped =
        client.with_request_options(RequestOptions::new().header("x-opaque-id", "correlation"));
    scoped
        .raw(Method::GET, &["probe"], &[], None)
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    client
        .raw(Method::GET, &["probe"], &[], None)
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let requests = server.requests();
    assert_eq!(requests[0].headers["x-opaque-id"], "correlation");
    assert!(!requests[1].headers.contains_key("x-opaque-id"));
    assert_eq!(requests[0].authorization, "Bearer manager-secret");
    for header in ["authorization", "host", "content-length", "content-type"] {
        let scoped = client.with_request_options(RequestOptions::new().header(header, "override"));
        assert!(matches!(
            scoped.raw(Method::GET, &["probe"], &[], None).await,
            Err(Error::InvalidInput {
                field: "header_name",
                ..
            })
        ));
    }
    assert_eq!(server.requests().len(), 2);
}

#[tokio::test]
async fn explicit_proxy_routes_requests_without_exchanging_credentials() {
    let proxy = Server::start(|request| {
        assert_eq!(
            request.headers["proxy-authorization"],
            "Basic cHJveHktdXNlcjpQUk9YWV9TRU5USU5FTA=="
        );
        assert_eq!(request.authorization, "Bearer manager-secret");
        Reply::text(200, "proxied")
    })
    .await;
    let proxy_url = proxy
        .url
        .replacen("http://", "http://proxy-user:PROXY_SENTINEL@", 1);
    let connection = options().proxy(&proxy_url);
    assert!(!format!("{connection:?}").contains("PROXY_SENTINEL"));
    let client = ManagerClient::builder(
        "http://unreachable.invalid",
        ManagerAuth::bearer("manager-secret"),
    )
    .connection(connection)
    .build()
    .unwrap();
    assert_eq!(
        client
            .raw(Method::GET, &["probe"], &[], None)
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "proxied"
    );
    assert_eq!(proxy.requests().len(), 1);

    let direct = Server::start(|request| {
        assert!(!request.headers.contains_key("proxy-authorization"));
        Reply::text(200, "direct")
    })
    .await;
    let client = ManagerClient::builder(&direct.url, ManagerAuth::bearer("token"))
        .connection(options().proxy(&proxy_url).no_proxy())
        .build()
        .unwrap();
    assert_eq!(
        client
            .raw(Method::GET, &["probe"], &[], None)
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "direct"
    );
    assert_eq!(proxy.requests().len(), 1);
}

#[tokio::test]
async fn deadlines_include_auth_lock_login_and_refresh() {
    let server = Server::start(|request| {
        assert_eq!(request.path, "/security/user/authenticate");
        Reply::json(200, json!({"error":0,"data":{"token":"late"}}))
            .body_delay(Duration::from_secs(1))
    })
    .await;
    let client = server.manager_auth(ManagerAuth::credentials("user", "password"));
    let first = client
        .with_request_options(RequestOptions::new().operation_timeout(Duration::from_millis(250)));
    let pending = tokio::spawn(async move { first.info().await });
    while server.requests().is_empty() {
        tokio::task::yield_now().await;
    }
    let second = client
        .with_request_options(RequestOptions::new().operation_timeout(Duration::from_millis(30)));
    assert!(matches!(
        second.info().await,
        Err(Error::Deadline {
            delivery: Delivery::NotSent,
            ..
        })
    ));
    assert_eq!(server.requests().len(), 1);
    assert!(matches!(
        pending.await.unwrap(),
        Err(Error::Deadline { .. })
    ));

    let logins = Arc::new(AtomicUsize::new(0));
    let counter = logins.clone();
    let server = Server::start(move |request| {
        if request.path != "/security/user/authenticate" {
            return Reply::text(401, "denied");
        }
        let response = Reply::json(200, json!({"error":0,"data":{"token":"cached"}}));
        if counter.fetch_add(1, Ordering::SeqCst) == 0 {
            response
        } else {
            response.body_delay(Duration::from_secs(1))
        }
    })
    .await;
    let client = server
        .manager_auth(ManagerAuth::credentials("user", "password"))
        .with_request_options(RequestOptions::new().operation_timeout(Duration::from_millis(60)));
    assert!(matches!(
        client.raw_json(Method::PUT, &["mutation"], &[], None).await,
        Err(Error::Deadline { .. })
    ));
    assert_eq!(
        server
            .requests()
            .iter()
            .filter(|r| r.path == "/mutation")
            .count(),
        1
    );
    assert_eq!(logins.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn per_attempt_limits_and_indexer_raw_readers_preserve_transport_rules() {
    let server = Server::start(|request| match request.path.as_str() {
        "/slow" => Reply::text(200, "late").delay(Duration::from_millis(500)),
        "/bytes" => {
            assert_eq!(request.headers["x-opaque-id"], "indexer-correlation");
            assert_eq!(
                request.authorization,
                "Basic aW5kZXhlcjppbmRleGVyLXNlY3JldA=="
            );
            Reply::bytes(200, &[0xff]).header("x-evidence", "present")
        }
        _ => panic!("unexpected request"),
    })
    .await;
    let manager = server
        .manager()
        .with_request_options(RequestOptions::new().request_timeout(Duration::from_millis(30)));
    assert!(
        matches!(manager.raw(Method::PUT, &["slow"], &[], None).await, Err(Error::Transport {delivery:Delivery::Unknown,source, ..}) if source.is_timeout())
    );
    assert_eq!(server.requests().len(), 1);

    let indexer = server
        .indexer()
        .with_request_options(RequestOptions::new().header("x-opaque-id", "indexer-correlation"));
    let error = indexer
        .raw(Method::GET, &["bytes"], &[], None)
        .await
        .unwrap()
        .text()
        .await
        .unwrap_err();
    assert!(matches!(error, Error::Text { .. }));
    assert_eq!(error.status().unwrap().as_u16(), 200);
    assert_eq!(error.headers().unwrap()["x-evidence"], "present");
    assert_eq!(
        indexer
            .raw(Method::GET, &["bytes"], &[], None)
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
        [0xff]
    );
}

/// Reads each request, then closes the first connection without answering, as a
/// server does when its keep-alive ends while a request is on the way.
async fn closing_server() -> (String, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let received = Arc::new(AtomicUsize::new(0));
    let count = received.clone();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                assert_ne!(stream.read_buf(&mut request).await.unwrap(), 0);
            }
            if count.fetch_add(1, Ordering::SeqCst) == 0 {
                continue;
            }

            let body = batch(json!([]), 0).to_string();
            let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", body.len());
            stream.write_all((head + &body).as_bytes()).await.unwrap();
        }
    });
    (url, received)
}

#[tokio::test]
async fn reads_survive_a_connection_closed_before_the_answer_but_writes_do_not_repeat() {
    let client = |url: String| {
        ManagerClient::builder(url, ManagerAuth::bearer("token"))
            .connection(options())
            .build()
            .unwrap()
    };

    let (url, received) = closing_server().await;
    client(url).agents().list(&Query::new()).await.unwrap();
    assert_eq!(received.load(Ordering::SeqCst), 2);

    let (url, received) = closing_server().await;
    let targets = AgentTargets::one(AgentId::new("001").unwrap());
    let error = client(url).agents().restart(&targets).await.unwrap_err();
    assert!(matches!(
        error,
        Error::Transport {
            delivery: Delivery::Unknown,
            ..
        }
    ));
    assert_eq!(received.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_raw_scroll_advance_is_not_repeated() {
    let (url, received) = closing_server().await;
    let indexer = IndexerClient::builder(url, IndexerAuth::basic("user", "password"))
        .connection(options())
        .build()
        .unwrap();

    // OpenSearch moves the cursor for GET as well, so a repeat would skip a page.
    let error = indexer
        .raw_json(
            Method::GET,
            &["_search", "scroll"],
            &[],
            Some(&json!({"scroll_id": "cursor"})),
        )
        .await
        .unwrap_err();

    assert!(matches!(error, Error::Transport { .. }));
    assert_eq!(received.load(Ordering::SeqCst), 1);
}

/// Answers any number of requests per connection and counts the connections.
async fn keep_alive_server() -> (String, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let connections = Arc::new(AtomicUsize::new(0));
    let count = connections.clone();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut request = Vec::new();
                while stream
                    .read_buf(&mut request)
                    .await
                    .is_ok_and(|read| read > 0)
                {
                    if !request.ends_with(b"\r\n\r\n") {
                        continue;
                    }

                    request.clear();
                    let body = batch(json!([]), 0).to_string();
                    let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", body.len());
                    stream.write_all((head + &body).as_bytes()).await.unwrap();
                }
            });
        }
    });
    (url, connections)
}

#[tokio::test]
async fn idle_connections_are_dropped_before_the_manager_closes_them() {
    let (url, connections) = keep_alive_server().await;
    let client = ManagerClient::builder(url, ManagerAuth::bearer("token"))
        .connection(options())
        .build()
        .unwrap();

    client.agents().list(&Query::new()).await.unwrap();
    client.agents().list(&Query::new()).await.unwrap();
    assert_eq!(connections.load(Ordering::SeqCst), 1);

    // The manager closes connections after 5 idle seconds.
    tokio::time::sleep(Duration::from_millis(4_300)).await;
    client.agents().list(&Query::new()).await.unwrap();
    assert_eq!(connections.load(Ordering::SeqCst), 2);
}
