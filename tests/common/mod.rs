#![allow(dead_code)]
use axum::{
    Router,
    body::{Body, to_bytes},
    extract::{Request, State},
    http::Response,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use wazuh_rs::{ConnectionOptions, IndexerAuth, IndexerClient, ManagerAuth, ManagerClient};

#[derive(Clone, Debug)]
pub(crate) struct Recorded {
    pub method: String,
    pub path: String,
    pub query: BTreeMap<String, String>,
    pub authorization: String,
    pub body: Value,
    pub bytes: Vec<u8>,
    pub headers: BTreeMap<String, String>,
}

pub(crate) struct Reply {
    status: u16,
    body: Vec<u8>,
    content_type: &'static str,
    headers: Vec<(String, String)>,
    delay: Duration,
    chunked: bool,
    interrupted: bool,
    body_delay: Duration,
}
impl Reply {
    #[expect(
        clippy::needless_pass_by_value,
        reason = "call sites pass json! literals"
    )]
    pub(crate) fn json(status: u16, body: Value) -> Self {
        Self {
            status,
            body: body.to_string().into_bytes(),
            content_type: "application/json",
            headers: Vec::new(),
            delay: Duration::ZERO,
            chunked: false,
            interrupted: false,
            body_delay: Duration::ZERO,
        }
    }
    pub(crate) fn header(mut self, key: &str, value: &str) -> Self {
        self.headers.push((key.into(), value.into()));
        self
    }
    pub(crate) fn delay(mut self, delay: Duration) -> Self {
        self.delay = delay;
        self
    }
    pub(crate) fn chunked(mut self) -> Self {
        self.chunked = true;
        self
    }
    pub(crate) fn text(status: u16, body: &str) -> Self {
        Self::bytes(status, body.as_bytes())
    }
    pub(crate) fn bytes(status: u16, body: &[u8]) -> Self {
        let mut reply = Self::json(status, Value::Null);
        reply.body = body.to_vec();
        reply.content_type = "text/plain; charset=utf-8";
        reply
    }
    pub(crate) fn interrupted(mut self) -> Self {
        self.interrupted = true;
        self
    }
    pub(crate) fn body_delay(mut self, delay: Duration) -> Self {
        self.body_delay = delay;
        self.chunked = true;
        self
    }
}

struct ServerState {
    requests: Mutex<Vec<Recorded>>,
    handler: Box<dyn Fn(&Recorded) -> Reply + Send + Sync>,
}

pub(crate) struct Server {
    pub url: String,
    state: Arc<ServerState>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn handle(State(state): State<Arc<ServerState>>, request: Request) -> Response<Body> {
    let (parts, body) = request.into_parts();
    let bytes = to_bytes(body, 2 * 1024 * 1024).await.unwrap();
    let request = Recorded {
        method: parts.method.to_string(),
        path: parts.uri.path().into(),
        query: url::form_urlencoded::parse(parts.uri.query().unwrap_or_default().as_bytes())
            .into_owned()
            .collect(),
        authorization: parts
            .headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .into(),
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        bytes: bytes.to_vec(),
        headers: parts
            .headers
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_str().unwrap_or_default().into()))
            .collect(),
    };
    state.requests.lock().unwrap().push(request.clone());
    let reply = (state.handler)(&request);
    tokio::time::sleep(reply.delay).await;
    let mut response = Response::builder()
        .status(reply.status)
        .header("content-type", reply.content_type);
    for (key, value) in reply.headers {
        response = response.header(key, value);
    }
    let body = if reply.interrupted {
        Body::from_stream(async_stream::stream! {
            yield Ok::<_, std::io::Error>(reply.body);
            tokio::time::sleep(Duration::from_millis(20)).await;
            yield Err(std::io::Error::other("fixture interrupted"));
        })
    } else if !reply.body_delay.is_zero() {
        Body::from_stream(async_stream::stream! {
            tokio::time::sleep(reply.body_delay).await;
            yield Ok::<_, std::io::Error>(reply.body);
        })
    } else if reply.chunked {
        let chunks: Vec<_> = reply
            .body
            .chunks(32)
            .map(|part| Ok::<_, std::convert::Infallible>(part.to_vec()))
            .collect();
        Body::from_stream(futures_util::stream::iter(chunks))
    } else {
        Body::from(reply.body)
    };
    response.body(body).unwrap()
}

impl Server {
    pub(crate) async fn start(
        handler: impl Fn(&Recorded) -> Reply + Send + Sync + 'static,
    ) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let state = Arc::new(ServerState {
            requests: Mutex::new(Vec::new()),
            handler: Box::new(handler),
        });
        let app = Router::new().fallback(handle).with_state(state.clone());
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self { url, state, task }
    }
    pub(crate) fn requests(&self) -> Vec<Recorded> {
        self.state.requests.lock().unwrap().clone()
    }
    pub(crate) fn manager(&self) -> ManagerClient {
        self.manager_auth(ManagerAuth::bearer("manager-secret"))
    }
    pub(crate) fn manager_auth(&self, auth: ManagerAuth) -> ManagerClient {
        ManagerClient::builder(&self.url, auth)
            .connection(options())
            .build()
            .unwrap()
    }
    pub(crate) fn indexer(&self) -> IndexerClient {
        IndexerClient::builder(&self.url, IndexerAuth::basic("indexer", "indexer-secret"))
            .connection(options())
            .build()
            .unwrap()
    }
}

pub(crate) fn options() -> ConnectionOptions {
    ConnectionOptions::default()
        .allow_http(true)
        .timeout(Duration::from_secs(2))
}
#[expect(
    clippy::needless_pass_by_value,
    reason = "call sites pass json! literals"
)]
pub(crate) fn batch(items: Value, total: usize) -> Value {
    json!({"error": 0, "data": {"affected_items": items, "total_affected_items": total, "failed_items": [], "total_failed_items": 0}})
}
#[expect(
    clippy::needless_pass_by_value,
    reason = "call sites pass json! literals"
)]
pub(crate) fn search(hits: Value, total: usize) -> Value {
    json!({"took": 1, "timed_out": false, "_shards": {"total": 1, "successful": 1, "failed": 0}, "hits": {"total": {"value": total, "relation": "eq"}, "hits": hits}})
}
pub(crate) fn interval() -> wazuh_rs::indexer::TimeRange {
    wazuh_rs::indexer::TimeRange::new(
        "2026-09-25T00:00:00Z".parse().unwrap(),
        "2026-09-26T00:00:00Z".parse().unwrap(),
    )
    .unwrap()
}
