use std::{sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        self, NamedGroup, ProtocolVersion, SupportedProtocolVersion,
        crypto::{
            SupportedKxGroup,
            aws_lc_rs::{
                self,
                kx_group::{X25519, X25519MLKEM768},
            },
        },
        pki_types::PrivatePkcs8KeyDer,
        version::{TLS12, TLS13},
    },
};
use wazuh_rs::{ConnectionOptions, ManagerAuth, ManagerClient, Query};

async fn tls_server(
    versions: &[&'static SupportedProtocolVersion],
    groups: &[&'static dyn SupportedKxGroup],
) -> (
    u16,
    String,
    tokio::task::JoinHandle<(ProtocolVersion, NamedGroup)>,
) {
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = groups.to_vec();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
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
        // The trust test rejects two handshakes before making a valid request.
        let mut stream = loop {
            let (socket, _) = listener.accept().await.unwrap();
            if let Ok(stream) = acceptor.accept(socket).await {
                break stream;
            }
        };
        let (_, connection) = stream.get_ref();
        let version = connection.protocol_version().unwrap();
        let group = connection.negotiated_key_exchange_group().unwrap().name();

        let mut request = Vec::new();
        loop {
            let mut chunk = [0; 1024];
            let read = stream.read(&mut chunk).await.unwrap();
            assert_ne!(read, 0, "client closed before sending the request headers");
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
        (version, group)
    });
    (port, cert.pem(), server)
}

async fn list_agents(host: &str, port: u16, options: ConnectionOptions) -> wazuh_rs::Result<()> {
    let options = options
        .no_proxy()
        .read_retries(0)
        .timeout(Duration::from_secs(5));
    let client = ManagerClient::builder(
        format!("https://{host}:{port}"),
        ManagerAuth::bearer("secret"),
    )
    .connection(options)
    .build()
    .unwrap();
    let batch = client.agents().list(&Query::new()).await?;
    assert!(batch.is_success());
    Ok(())
}

#[tokio::test]
async fn tls_requires_trust_and_matching_hostname() {
    let (port, pem, server) =
        tls_server(rustls::DEFAULT_VERSIONS, aws_lc_rs::DEFAULT_KX_GROUPS).await;
    let options = ConnectionOptions::default();
    assert!(
        list_agents("localhost", port, options.clone())
            .await
            .is_err(),
        "self-signed server must be rejected"
    );

    let options = options.root_certificate_pem(pem);
    assert!(
        list_agents("127.0.0.1", port, options.clone())
            .await
            .is_err(),
        "trusted certificate still needs a matching hostname"
    );
    list_agents("localhost", port, options).await.unwrap();
    server.await.unwrap();
}

async fn negotiate(
    versions: &[&'static SupportedProtocolVersion],
    groups: &[&'static dyn SupportedKxGroup],
) -> (ProtocolVersion, NamedGroup) {
    let (port, pem, server) = tls_server(versions, groups).await;
    let options = ConnectionOptions::default().root_certificate_pem(pem);
    list_agents("localhost", port, options).await.unwrap();
    server.await.unwrap()
}

#[tokio::test]
async fn prefers_hybrid_key_exchange_when_both_groups_are_available() {
    assert_eq!(
        negotiate(&[&TLS13, &TLS12], &[X25519, X25519MLKEM768]).await,
        (ProtocolVersion::TLSv1_3, NamedGroup::X25519MLKEM768)
    );
}

#[tokio::test]
async fn connects_to_hybrid_only_servers() {
    assert_eq!(
        negotiate(&[&TLS13], &[X25519MLKEM768]).await,
        (ProtocolVersion::TLSv1_3, NamedGroup::X25519MLKEM768)
    );
}

#[tokio::test]
async fn supports_classical_key_exchange_on_tls13_and_tls12() {
    for version in [&TLS13, &TLS12] {
        assert_eq!(
            negotiate(&[version], &[X25519]).await,
            (version.version, NamedGroup::X25519)
        );
    }
}
