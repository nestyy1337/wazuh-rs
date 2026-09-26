use std::{sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{self, pki_types::PrivatePkcs8KeyDer},
};
use wazuh_rs::{ConnectionOptions, ManagerAuth, ManagerClient, Query};

#[tokio::test]
async fn tls_requires_trust_and_matching_hostname() {
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.der().clone()],
        PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
    )
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let acceptor = TlsAcceptor::from(Arc::new(config));
        for _ in 0..3 {
            let (socket, _) = listener.accept().await.unwrap();
            let Ok(mut stream) = acceptor.accept(socket).await else {
                continue;
            };
            let mut request = Vec::new();
            loop {
                let mut chunk = [0; 1024];
                let read = stream.read(&mut chunk).await.unwrap();
                if read == 0 {
                    break;
                }
                request.extend_from_slice(&chunk[..read]);
                if request.windows(4).any(|s| s == b"\r\n\r\n") {
                    break;
                }
            }
            assert!(
                String::from_utf8_lossy(&request)
                    .to_ascii_lowercase()
                    .contains("authorization: bearer secret")
            );
            let body = r#"{"error":0,"data":{"affected_items":[],"total_affected_items":0,"failed_items":[],"total_failed_items":0}}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).await.unwrap();
            stream.shutdown().await.unwrap();
        }
    });
    let options = ConnectionOptions::default()
        .read_retries(0)
        .timeout(Duration::from_secs(2));
    let client = ManagerClient::builder(
        format!("https://localhost:{port}"),
        ManagerAuth::bearer("secret"),
    )
    .connection(options.clone())
    .build()
    .unwrap();
    assert!(
        client.agents().list(&Query::new()).await.is_err(),
        "self-signed server must be rejected"
    );
    let options = options.root_certificate_pem(cert.pem());
    let client = ManagerClient::builder(
        format!("https://localhost:{port}"),
        ManagerAuth::bearer("secret"),
    )
    .connection(options.clone())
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
    let client = ManagerClient::builder(
        format!("https://127.0.0.1:{port}"),
        ManagerAuth::bearer("secret"),
    )
    .connection(options)
    .build()
    .unwrap();
    assert!(
        client.agents().list(&Query::new()).await.is_err(),
        "trusted certificate still needs a matching hostname"
    );
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap();
}
