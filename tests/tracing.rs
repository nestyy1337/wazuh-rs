#![cfg(feature = "tracing")]

mod common;

use common::{Reply, Server};
use std::sync::Arc;
use wazuh_rs::{Error, ManagerAuth, Method, RequestBody, RequestOptions, StatusCode};

#[cfg(feature = "tracing")]
#[tokio::test]
async fn tracing_records_failure_metadata_without_request_or_response_secrets() {
    use std::{
        io::{self, Write},
        sync::Mutex,
    };

    #[derive(Clone)]
    struct Capture(Arc<Mutex<Vec<u8>>>);
    impl Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let capture = Capture(Arc::new(Mutex::new(Vec::new())));
    let writer = capture.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .without_time()
        .with_writer(move || writer.clone())
        .finish();
    let server = Server::start(|_| {
        Reply::text(403, "BODY_SENTINEL")
            .header("x-secret", "HEADER_SENTINEL")
            .interrupted()
    })
    .await;
    tracing::subscriber::set_global_default(subscriber).unwrap();
    async {
        let client = server
            .manager_auth(ManagerAuth::bearer("AUTH_SENTINEL"))
            .with_request_options(
                RequestOptions::new()
                    .header("x-opaque-id", "CORRELATION_SENTINEL")
                    .unwrap(),
            );
        let response = client
            .raw(
                Method::PUT,
                &["PATH_SENTINEL"],
                &[("query".into(), "QUERY_SENTINEL".into())],
                Some(RequestBody::Bytes {
                    bytes: b"REQUEST_SENTINEL",
                    content_type: "application/xml",
                }),
            )
            .await
            .unwrap();
        assert!(matches!(
            response.text().await,
            Err(Error::Http {
                status: StatusCode::FORBIDDEN,
                body_incomplete: true,
                ..
            })
        ));
    }
    .await;
    let log = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    assert!(log.contains("HTTP attempt"), "{log}");
    assert!(log.contains("response body interrupted"), "{log}");
    assert!(log.contains("HTTP error response"), "{log}");
    assert!(log.contains("status=403"), "{log}");
    let mut request_ids = std::collections::BTreeSet::new();
    let mut operation_ids = std::collections::BTreeSet::new();
    for line in log.lines().filter(|line| line.contains("wazuh_rs")) {
        for (field, ids) in [
            ("request_id=", &mut request_ids),
            ("operation_id=", &mut operation_ids),
        ] {
            let value = line
                .split(field)
                .nth(1)
                .expect("correlation field missing")
                .split_whitespace()
                .next()
                .unwrap();
            ids.insert(value.to_string());
        }
        assert!(line.contains("operation=\"raw\""), "{line}");
    }
    assert_eq!(request_ids.len(), 1, "{log}");
    assert_eq!(operation_ids.len(), 1, "{log}");
    assert!(!log.contains("SENTINEL"), "{log}");
}
